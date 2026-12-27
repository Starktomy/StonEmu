"""Explicit single-thread Android/bionic boundary models. No host filesystem/network.

These are declared environment substitutions, not a real Android system.
"""
from __future__ import annotations

import posixpath
import random
import re
import struct
import zlib
from collections import deque

from ..errors import ArtifactError, ExecutionError, Unsupported
from ..interfaces import SyscallHandler
from ..io import integer
from ..kernel import eventpoll
from ..kernel.binder import BinderProcess
from ..mode import COMPAT, resolve_mode
from .formatting import Arguments, render
from .linker import IMAGE_HANDLES, IMAGE_INDEX
from .properties import LONG_FLAG, LONG_OFFSET, PROP_INFO_SIZE, PROP_NAME_MAX, encode_prop_info, legacy_value
from .vfs import MemoryVFS, O_PATH
from .logcat import LOG_DEVICES, LOGD, Logcat
from . import ashmem, memory, mounts

ENTROPY_SCALAR_OPS = ("random", "rand", "lrand48")
ENTROPY_SEED_OPS = ("srandom", "srand", "srand48")
ENTROPY_BUFFER_OPS = ("arc4random_buf", "getrandom")
ENTROPY_IMPORT_OPS = frozenset(ENTROPY_SCALAR_OPS + ENTROPY_SEED_OPS + ("arc4random_buf",))
LINKER_FALLBACKS = frozenset(("dlopen", "dlsym", "dlerror", "dlclose", "__tls_get_addr"))


class Android(SyscallHandler):
    @property
    def jni(self):
        return self._jni

    @jni.setter
    def jni(self, value):
        if self.native_art and value is not None:
            raise ArtifactError("ART workspaces use the JNIEnv provided by libart.so")
        if value is getattr(self, "_jni", None) and hasattr(self, "_jni"):
            return
        if getattr(self, "_jni", None) is not None:
            for pointer, field in self._asset_fields.items():
                if self.m.rq(pointer) == field:
                    self.m.wq(pointer, 0)
            if getattr(self, "assets", None):
                self.assets.managers.clear()
                self.assets.contexts.clear()
        self._asset_fields = {}
        self._jni = value
        if value is not None:
            from .assets import bind_asset_field
            bind_asset_field(self)
            if getattr(self, "assets", None):
                self.assets.bind_java(value)

    def __init__(self, machine, environment=None, *, native_art=False):
        self.m = machine
        self.env = dict(environment or {})
        self.native_art = native_art
        self.apk_metadata = self.env.get("apk_metadata")
        if self.apk_metadata is not None and not isinstance(self.apk_metadata, dict):
            raise ArtifactError("apk_metadata must be an object")
        if type(self.env.get("single_thread", False)) is not bool:
            raise ArtifactError("single_thread must be boolean")
        native_threads = self.env.get("native_threads", False)
        if type(native_threads) is not bool or native_threads and self.env.get("single_thread", False):
            raise ArtifactError("native_threads requires single_thread=false")
        self.mode = resolve_mode(self.env)
        self.seed = self.env.get("seed", 0)
        self.rng = random.Random(self.seed)
        self.now = self.env.get("wall_time_ns", 0)
        self.pid = self.env.get("pid", 1000)
        self.uid = self.env.get("uid", 1000)
        nice = self.env.get("nice", 0)
        if type(nice) is not int or not -20 <= nice <= 19:
            raise ArtifactError("guest nice value must be between -20 and 19")
        if any(type(v) is not int or v < 0 or v >= 1 << 63 for v in (self.seed, self.now, self.pid, self.uid)):
            raise ArtifactError("invalid explicit environment integers")
        if self.pid >= 1 << 31:
            raise ArtifactError("explicit pid must fit the bionic signed cached-pid field")
        self._priorities = {self.pid: nice}
        self._schedulers = {self.pid: 0}
        self._worker_scheduling = {}
        self.thread_stack_size = integer(self.env.get("thread_stack_size", 256 * 1024),
                                         "thread_stack_size", maximum=16 * 1024 * 1024)
        if self.thread_stack_size < 0x4000 or self.thread_stack_size % 4096:
            raise ArtifactError("thread_stack_size must be page aligned and at least 16 KiB")
        self.thread_instructions = integer(self.env.get("thread_instructions", 20_000_000),
                                           "thread_instructions", maximum=4_000_000_000)
        if self.thread_instructions < 1:
            raise ArtifactError("thread_instructions must be positive")
        self.thread_timeout = self.env.get("thread_timeout", 30)
        if type(self.thread_timeout) not in (int, float) or not 0 < self.thread_timeout <= 3600:
            raise ArtifactError("thread_timeout must be between 0 and 3600 seconds")
        self.ifunc_hwcap = integer(self.env.get("ifunc_hwcap", 0), "ifunc hwcap")
        self.ifunc_hwcap2 = integer(self.env.get("ifunc_hwcap2", 0), "ifunc hwcap2")
        self.ifunc_hwcap_source = self.env.get("ifunc_hwcap_source", "explicit default zero (generic resolver selection)")
        if not isinstance(self.ifunc_hwcap_source, str) or not self.ifunc_hwcap_source:
            raise ArtifactError("ifunc hwcap source must be a nonempty string")
        self.cpus = integer(self.env.get("cpus", 1), "cpus", maximum=1024)
        if self.cpus < 1:
            raise ArtifactError("explicit cpus must be positive")
        machine.configure_thread(self.pid)
        self.props = dict(self.env.get("properties", {}))
        self.prop_handles = {}
        environ = self.env.get("environ", {})
        if (not isinstance(environ, dict) or len(environ) > 256 or any(
                not isinstance(k, str) or not isinstance(v, str) or not k or "\0" in k + v or len(k) > 1024 or len(v) > 1024 * 1024
                for k, v in environ.items())):
            raise ArtifactError("environ must be a bounded NUL-free string dictionary")
        self.environ = dict(environ)
        self.environ_strings = {}
        socket_domains = self.env.get("allowed_socket_domains", [])
        if (not isinstance(socket_domains, list) or len(socket_domains) > 64 or any(
                type(domain) is not int or not 0 <= domain <= 0xFFFFFFFF for domain in socket_domains)):
            raise ArtifactError("allowed_socket_domains must be a bounded integer list")
        self.allowed_socket_domains = frozenset(socket_domains)
        if any(not isinstance(k, str) or not isinstance(v, str) or "\0" in k + v for k, v in self.props.items()):
            raise ArtifactError("properties must be NUL-free string pairs")
        self.missing_property = self.env.get("missing_property", "error")
        if self.missing_property not in ("error", "empty"):
            raise ArtifactError("missing_property must be 'error' or 'empty'")
        self.clock_step_ns = integer(self.env.get("clock_step_ns", 0), "clock_step_ns", maximum=1_000_000_000)
        self._clock_stepped = set()
        self.offline_network = self.env.get("offline_network", False)
        if type(self.offline_network) is not bool:
            raise ArtifactError("offline_network must be boolean")
        self.data_symbol_models = {}
        self.install_data_symbol_models(self.env.get("data_symbol_models", {}))
        self._data_symbol_addresses = {}
        self.auxv = {integer(k, "auxv key"): integer(v, "auxv value") for k, v in self.env.get("auxv", {}).items()}
        self.clocks = {integer(k, "clock id"): integer(v, "clock nanoseconds", maximum=(1 << 63) - 1)
                       for k, v in self.env.get("clocks_ns", {}).items()}
        rlimits = self.env.get("rlimits", {})
        if not isinstance(rlimits, dict) or len(rlimits) > 64:
            raise ArtifactError("rlimits must be a bounded resource map")
        self.rlimits = {}
        for key, value in rlimits.items():
            resource = integer(key, "rlimit resource", maximum=0xFFFFFFFF)
            if (not isinstance(value, list) or len(value) != 2):
                raise ArtifactError("rlimit value must be [current, maximum]")
            current = integer(value[0], "rlimit current")
            maximum = integer(value[1], "rlimit maximum")
            if current > maximum:
                raise ArtifactError("rlimit current exceeds maximum")
            self.rlimits[resource] = (current, maximum)
        layout = self.env.get("mmap")
        if layout is not None:
            if (not isinstance(layout, dict) or not layout or
                    set(layout) - {"base", "limit", "source"} or
                    ("base" not in layout and "limit" not in layout)):
                raise ArtifactError("mmap layout needs optional base/limit integer values and source")
            if "source" in layout and (not isinstance(layout["source"], str) or not layout["source"].strip()):
                raise ArtifactError("mmap layout source must be a nonempty string")
            base = machine.mmap_next if "base" not in layout else integer(
                layout["base"], "mmap layout base", maximum=(1 << 64) - 1)
            limit = machine.mmap_limit if "limit" not in layout else integer(
                layout["limit"], "mmap layout limit", maximum=(1 << 64) - 1)
            if base % 4096 or limit % 4096:
                raise ArtifactError("mmap layout base and limit must be page aligned")
            if not 0 < base < limit:
                raise ArtifactError("mmap layout requires 0 < base < limit")
            machine.mmap_base = machine.mmap_next = base
            machine.mmap_limit = limit
            machine.mmap_min = base
        self.generic_models = self.env.get("imports", {})
        if not isinstance(self.generic_models, dict) or len(self.generic_models) > 4096:
            raise ArtifactError("invalid explicit import models")
        self._entropy_rules = self._parse_entropy(self.env.get("entropy"))
        self.vfs = MemoryVFS(now=self.now)
        self.files = self.vfs.files
        self.directories = self.vfs.directories
        self.inodes = self.vfs.inodes
        inodes = self.env.get("inodes", {})
        if not isinstance(inodes, dict) or len(inodes) > 4096:
            raise ArtifactError("VFS inodes need a bounded dictionary")
        for path, value in inodes.items():
            if (not isinstance(path, str) or not path.startswith("/") or "\0" in path or
                    posixpath.normpath(path) != path):
                raise ArtifactError("VFS inode path must be normalized absolute: " + repr(path))
            inode = integer(value, "VFS inode", maximum=(1 << 63) - 1)
            if inode == 0:
                raise ArtifactError("VFS inode must be positive")
            self.inodes[path] = inode
        directories = self.env.get("directories", [])
        if not isinstance(directories, list) or len(directories) > 4096 or any(
                not isinstance(path, str) or not path.startswith("/") or "\0" in path for path in directories):
            raise ArtifactError("VFS directories need absolute path strings")
        for path in directories:
            normalized = posixpath.normpath(path)
            if not normalized.startswith("/") or normalized != path:
                raise ArtifactError("VFS directory path must be normalized absolute: " + path)
            current = normalized
            while current not in self.directories:
                self.directories.add(current)
                if current == "/":
                    break
                current = posixpath.dirname(current)
        files = self.env.get("files", {})
        if not isinstance(files, dict) or len(files) > 4096:
            raise ArtifactError("VFS files need a bounded dictionary")
        for path, value in files.items():
            if not isinstance(value, dict):
                raise ArtifactError("VFS files need content descriptors")
            content = bytes.fromhex(value["hex"]) if "hex" in value else value.get("text", "").encode()
            if len(content) > 16 * 1024 * 1024:
                raise ArtifactError("VFS initial file budget")
            self.add_file(path, content, mtime=int(value.get("mtime", self.now // 10**9)),
                          mode=int(value.get("mode", 0o100600)))
        mounts.configure(self.vfs, self.env.get("mounts", {}))
        self.fds = {}
        self.next_fd = 10
        self.fd_flags = {}
        self.errno = machine.thread + 0x300  # bionic pthread_internal_t::errno_value
        self.symbols, self.functions = {}, {}
        self._next_tls_key = 1
        self._key_destructors = {}
        self.tls_keys = {}
        self.zstreams = {}
        self.dladdr_names = {}
        self.shared_globals = None
        self.dlerror_text = None
        self.sigactions = {}
        self.sigmask = 0
        self.altstack = bytes(24)
        self.thread_name = b""
        self._active_tid = self.pid
        self._next_tid = self.pid
        self.deferred_threads = []
        self._ready_threads = {}
        self._threads = {}
        self._thread_results = {}
        self._thread_states = {}
        self._thread_calls = []
        self._thread_names = {}
        self.file_mmaps = []
        self._dl_phdr_cache = {}
        self._dl_iterate_states = []
        self._dl_return_stub = None
        self.jni = None
        self.loader = None
        self.linker = None
        self.binder_domain = None
        self.application_target_sdk = 33
        self.logcat = Logcat(self)
        self._real_free_address = 0
        self._native_boundary_bindings = frozenset()
        self._entropy_bindings = frozenset()
        self._explicit_runtime_bindings = frozenset()
        self._model_library_bindings = frozenset()
        self._install()
        model_libraries = self.env.get("model_libraries", {})
        if not isinstance(model_libraries, dict) or len(model_libraries) > 64:
            raise ArtifactError("model_libraries must be a bounded dictionary")
        self.model_libraries = {}
        model_symbols = []
        for library, symbols in model_libraries.items():
            if (not isinstance(library, str) or not library or "/" in library or "\0" in library
                    or len(library) > 256):
                raise ArtifactError("model_libraries keys must be nonempty sonames without path separators")
            if not isinstance(symbols, list) or not 1 <= len(symbols) <= 1024:
                raise ArtifactError("model_libraries symbols must be a bounded nonempty list: " + library)
            normalized = []
            for symbol in symbols:
                if not isinstance(symbol, str) or not symbol or "\0" in symbol or len(symbol) > 256:
                    raise ArtifactError("model_libraries symbols must be bounded NUL-free names: " + library)
                if symbol not in self.functions:
                    raise ArtifactError("model_libraries symbol has no explicit Android model: " + symbol)
                if symbol in normalized:
                    raise ArtifactError("model_libraries duplicate symbol: " + symbol)
                normalized.append(symbol)
            self.model_libraries[library] = frozenset(normalized)
            model_symbols.extend(normalized)
        if "binder_services" in self.env:
            symbols = self.binder.symbols
            self.model_libraries["libbinder_ndk.so"] = frozenset(symbols)
            model_symbols.extend(symbols)
        if len(model_symbols) > 4096:
            raise ArtifactError("model_libraries total symbol budget exceeded")
        self._model_library_bindings = frozenset(model_symbols)
        overrides = self.env.get("runtime_import_overrides", [])
        if not isinstance(overrides, list) or len(overrides) > 256 or any(not isinstance(name, str) or name not in self.functions for name in overrides):
            raise ArtifactError("runtime_import_overrides must list explicitly modeled import names")
        entropy_imports = [row["op"] for row in self._entropy_rules if row["op"] in ENTROPY_IMPORT_OPS]
        self._entropy_bindings = frozenset(entropy_imports)
        self._explicit_runtime_bindings = frozenset(overrides)
        if native_art:
            # The workspace still supplies the linker ABI and owns its boundary memory.
            boundaries = [name for name in self.functions if name.startswith("__loader_")]
            boundaries.append("free")
            self._native_boundary_bindings = frozenset(boundaries) | LINKER_FALLBACKS
        else:
            boundaries = model_symbols
        self.runtime_import_overrides = frozenset(overrides + entropy_imports + boundaries)
        machine.syscall = self.handle
        self.scheduler = None
        if native_threads:
            from ..kernel.tasks import TaskScheduler
            self.clocks.setdefault(1, 0)
            self.scheduler = machine.scheduler = TaskScheduler(self)

    def _parse_entropy(self, raw):
        if raw is None:
            return []
        if not isinstance(raw, dict) or set(raw) != {"source", "rules"}:
            raise ArtifactError("entropy must contain exact source and rules fields")
        source = raw["source"]
        if not isinstance(source, str) or not source.strip():
            raise ArtifactError("entropy source must be a nonempty string")
        rules = raw["rules"]
        if not isinstance(rules, list) or len(rules) > 512:
            raise ArtifactError("entropy rules must be a bounded list")
        parsed, seen = [], set()
        for index, row in enumerate(rules):
            label = f"entropy.rules[{index}]"
            if not isinstance(row, dict) or not {"op", "values"} <= set(row) or set(row) - {"op", "values", "lr", "skip", "source"}:
                raise ArtifactError(label + " needs op and values, optional lr, skip and source")
            op = row["op"]
            if op not in ENTROPY_SCALAR_OPS + ENTROPY_SEED_OPS + ENTROPY_BUFFER_OPS:
                raise ArtifactError(label + " has unknown entropy operation: " + repr(op))
            lr = integer(row["lr"], label + " lr") if "lr" in row else None
            skip = integer(row["skip"], label + " skip", maximum=1_000_000) if "skip" in row else 0
            if (op, lr) in seen:
                raise ArtifactError(label + " duplicates an entropy op/lr rule")
            seen.add((op, lr))
            if "source" in row and (not isinstance(row["source"], str) or not row["source"].strip()):
                raise ArtifactError(label + " source must be a nonempty string")
            values = row["values"]
            if not isinstance(values, list) or not 1 <= len(values) <= 4096:
                raise ArtifactError(label + " values must be a bounded nonempty list")
            normalized = []
            if op in ENTROPY_SCALAR_OPS:
                normalized = [integer(value, label + " value", maximum=0x7FFFFFFF) for value in values]
            elif op in ENTROPY_SEED_OPS:
                normalized = [integer(value, label + " seed value", maximum=0xFFFFFFFF) for value in values]
            else:
                total = 0
                for value in values:
                    if not isinstance(value, str) or len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
                        raise ArtifactError(label + " buffer values must be even-length hex strings")
                    chunk = bytes.fromhex(value)
                    total += len(chunk)
                    if total > 16 * 1024 * 1024:
                        raise ArtifactError(label + " buffer values exceed the entropy budget")
                    normalized.append(chunk)
            parsed.append({"op": op, "lr": lr, "skip": skip, "values": list(normalized),
                           "source": row.get("source") or source})
        return parsed

    def _entropy_take(self, op, machine, record=True):
        lr = machine.reg(30)
        for rule in self._entropy_rules:
            if rule["op"] != op:
                continue
            if rule["lr"] is not None and rule["lr"] != lr:
                continue
            if rule["skip"] > 0:
                rule["skip"] -= 1
                if record:
                    machine.substitute("entropy-stream-skip", op=op, lr=hex(lr),
                                       remaining_skip=rule["skip"], source=rule["source"])
                return None
            if not rule["values"]:
                raise ExecutionError(f"explicit entropy stream exhausted for {op} at lr {lr:#x}")
            return rule["values"].pop(0), lr, rule
        return None

    def _entropy_real_address(self, name):
        if self.loader is None:
            return None
        found = self.loader._find_provider(name)
        if found is None:
            return None
        image, symbol = found
        kind = symbol.info & 15
        if kind == 6:
            return None
        if kind == 10:
            return self.loader.resolve_ifunc(image, symbol)
        return image.symbol_address(symbol)

    def _entropy_delegate(self, name, machine):
        address = self._entropy_real_address(name)
        if address is None:
            return False
        machine.substitute("entropy-delegate", op=name, lr=hex(machine.reg(30)), target=hex(address),
                           source="unmatched explicit entropy rule delegates to the loaded ELF provider")
        machine.tail_call(address)
        return True

    def _entropy_scalar(self, name, machine):
        taken = self._entropy_take(name, machine)
        if taken is None:
            if self._entropy_delegate(name, machine):
                return None
            return self.rng.getrandbits(31)
        value, lr, rule = taken
        machine.substitute("entropy-stream", op=name, lr=hex(lr), value=hex(value), source=rule["source"])
        return value

    def _entropy_seed(self, name, machine):
        taken = self._entropy_take(name, machine)
        if taken is None:
            if self._entropy_delegate(name, machine):
                return None
            seed = machine.reg(0)
        else:
            seed, lr, rule = taken
            machine.substitute("entropy-stream", op=name, lr=hex(lr), value=hex(seed), source=rule["source"])
        self.rng.seed(seed)
        return None

    def _entropy_buffer(self, name, machine, size):
        taken = self._entropy_take(name, machine)
        if taken is None:
            return None
        value, lr, rule = taken
        if len(value) != size:
            raise ExecutionError(f"explicit entropy stream size mismatch for {name}: wanted {size}, got {len(value)}")
        machine.substitute("entropy-stream", op=name, lr=hex(lr), length=size, hex=value.hex(),
                           source=rule["source"])
        return value

    def add_file(self, path, content, *, mtime=None, mode=0o100644, inode=None):
        """Register one hash-bound workspace/inline VFS file; large read-only files allowed."""
        if mtime is None:
            mtime = self.now // 10**9
        self.vfs.add_file(path, content, mtime=mtime, mode=mode, inode=inode)

    def native_binding_provider(self, name):
        if not self.native_art:
            return "android-model"
        if name in self.generic_models:
            return "explicit-import-model"
        if name == "free":
            return "guest-ownership-guard"
        if name in self._native_boundary_bindings:
            return "virtual-linker-abi"
        if name in self._entropy_bindings:
            return "deterministic-entropy"
        if name in self._explicit_runtime_bindings:
            return "explicit-runtime-override"
        if name in self._model_library_bindings:
            return "explicit-model-library"
        if name == "syscall":
            return "virtual-kernel-abi"
        raise ArtifactError("unclassified ART import binding: " + name)

    def resolve(self, name):
        if (self.native_art and name not in self.generic_models and name not in self.runtime_import_overrides
                and name not in LINKER_FALLBACKS and name != "syscall"
                and not any(name in symbols for symbols in self.model_libraries.values())):
            return None
        if name in self.generic_models and name not in self.symbols:
            model = self.generic_models[name]
            if not isinstance(model, dict) or model.get("kind") != "constant" or not model.get("source"):
                raise ArtifactError("explicit import model needs kind=constant, value and source: " + name)
            value = integer(model.get("value"), "import constant")
            def invoke(m):
                m.substitute("import-constant", name=name, source=model["source"], value=hex(value))
                return value
            self.symbols[name] = self.m.stub(name, invoke, provenance="explicit manifest import override")
        if name in self.symbols:
            return self.symbols[name]
        if name not in self.functions:
            return None
        if name not in self.symbols:
            provenance = "explicit Android ABI model"
            if self.native_art:
                if name.startswith("__loader_") or name in LINKER_FALLBACKS:
                    provenance = "Android virtual linker ABI"
                elif name == "free":
                    provenance = "guest allocation ownership guard"
            self.symbols[name] = self.m.stub(name, self.functions[name], provenance=provenance)
        return self.symbols[name]

    def install_data_symbol_models(self, data_symbols):
        """Validate initial and late-loaded models before publishing any new bindings."""
        if not isinstance(data_symbols, dict) or len(self.data_symbol_models) + len(data_symbols) > 4096:
            raise ArtifactError("data_symbol_models must be a bounded dictionary")
        additions = {}
        total_size = sum(row["size"] for row in self.data_symbol_models.values())
        for name, spec in data_symbols.items():
            if not isinstance(name, str) or not name or "\0" in name or len(name) > 1024:
                raise ArtifactError("data_symbol_models keys must be bounded NUL-free names")
            if (not isinstance(spec, dict) or "size" not in spec or
                    not set(spec) <= {"size", "image", "provider", "source"}):
                raise ArtifactError("data symbol model needs size and optional image/provider/source: " + name)
            size = integer(spec["size"], "data symbol model size", maximum=1 << 20)
            if not 1 <= size <= 1 << 20:
                raise ArtifactError("data symbol model size must be 1..1048576: " + name)
            total_size += size
            if total_size > 16 * 1024 * 1024:
                raise ArtifactError("data symbol models exceed 16 MiB")
            for key in ("image", "provider", "source"):
                if key in spec and (not isinstance(spec[key], str) or not spec[key].strip() or len(spec[key]) > 1024):
                    raise ArtifactError("data symbol model " + key + " must be a bounded nonempty string: " + name)
            additions[name] = {
                "size": size, "image": spec.get("image"),
                "provider": spec.get("provider"), "source": spec.get("source")}
        self.data_symbol_models.update(additions)

    def data_symbol(self, name, image_key=None):
        spec = self.data_symbol_models[name]
        if spec.get("image") and spec["image"] != image_key:
            return None
        if name not in self._data_symbol_addresses:
            address = self.m.alloc(spec["size"])
            self._data_symbol_addresses[name] = address
            self.m.substitute("data-symbol-model", symbol=name, size=spec["size"],
                              address=hex(address), image=spec.get("image"),
                              provider=spec.get("provider") or "missing dependency",
                              source=spec.get("source") or "explicit data symbol model")
        return self._data_symbol_addresses[name]

    def unresolved(self, name):
        key = "unresolved:" + name
        if key not in self.symbols:
            if self.mode == COMPAT:
                def fallback(m):
                    m.substitute("compat-unmodeled-import", name=name, result="0")
                    return 0
                self.symbols[key] = self.m.stub(key, fallback, provenance="compat unresolved import fallback")
            else:
                def fail(m):
                    raise Unsupported("unmodeled import: " + name)
                self.symbols[key] = self.m.stub(key, fail, provenance="strict unresolved import trap")
        return self.symbols[key]

    def _sub(self, name, function):
        source = "manifest.environment / deterministic single-thread model"
        if self.native_art and (name.startswith("__loader_") or name in LINKER_FALLBACKS):
            source = "Android virtual linker ABI"
        def invoke(m):
            m.substitute(name, source=source)
            return function(m)
        self.functions[name] = invoke

    def error(self, code):
        self.m.write(self.errno, struct.pack("<i", code))
        return -1

    def _real_free(self):
        if getattr(self, "_real_free_address", 0):
            return self._real_free_address
        if self.loader is None:
            return 0
        found = self.loader._find_provider("free")
        if found is None:
            return 0
        image, symbol = found
        if symbol.info & 15 == 10:
            address = self.loader.resolve_ifunc(image, symbol)
        elif symbol.info & 15 == 6:
            raise Unsupported("free resolves to a TLS symbol")
        else:
            address = image.symbol_address(symbol)
        self._real_free_address = address
        self.m.substitute("guarded-free-delegation", soname=image.elf.soname, address=hex(address),
                          source="free import guard keeps harness/boundary allocations audited and "
                                 "delegates all other mmap pointers to the resolved real ELF symbol")
        return address

    def _install(self):
        f, m = self.functions, self.m
        f["__errno"] = lambda m: self.errno
        f["malloc"] = lambda m: m.alloc(m.reg(0))

        def free(m):
            pointer = m.reg(0)
            if not pointer:
                return None
            if pointer in m.boundary_allocations:
                m.event("boundary-free-ignored", address=hex(pointer),
                        label=m.boundary_allocations[pointer])
                return None
            if pointer in m.allocations:
                m.free(pointer)
                return None
            if m._reservation(pointer, 1) is None:
                raise ExecutionError(f"free of unknown pointer outside mmap reservations: {pointer:#x}")
            target = self._real_free()
            if not target:
                raise Unsupported("free of mmap allocation without a real free provider")
            m.tail_call(target)
            return None
        f["free"] = free
        f["calloc"] = lambda m: m.alloc(m.reg(0) * m.reg(1))

        def realloc(m):
            old, size = m.reg(0), m.reg(1)
            if old and old not in m.allocations:
                raise ExecutionError("realloc unknown allocation")
            if not size:
                m.free(old)
                return 0
            new = m.alloc(size)
            if old:
                m.write(new, m.read(old, min(size, m.allocations[old])))
                m.free(old)
            return new
        f["realloc"] = realloc

        def copy(m):
            n = m.reg(2)
            if n > 16 * 1024 * 1024:
                raise ExecutionError("memcpy size limit")
            m.write(m.reg(0), m.read(m.reg(1), n))
            return m.reg(0)

        def fill(m):
            n = m.reg(2)
            if n > 16 * 1024 * 1024:
                raise ExecutionError("memset size limit")
            m.write(m.reg(0), bytes([m.reg(1) & 255]) * n)
            return m.reg(0)
        f.update(memcpy=copy, memmove=copy, memset=fill)
        def memcmp(m):
            if m.reg(2) > 16 * 1024 * 1024:
                raise ExecutionError("memcmp size limit")
            return compare(m.read(m.reg(0), m.reg(2)), m.read(m.reg(1), m.reg(2)))
        f["memcmp"] = memcmp
        f["strlen"] = lambda m: len(m.cstr(m.reg(0)))

        def string_copy(m, bounded=False, append=False):
            dest = m.reg(0)
            if append:
                dest += len(m.cstr(dest))
            data = m.strn(m.reg(1), m.reg(2)) if bounded else m.cstr(m.reg(1))
            if bounded:
                n = m.reg(2)
                if n > 1024 * 1024:
                    raise ExecutionError("strncpy size budget")
                data = data[:n]
                data = data + (b"\0" if append else bytes(max(0, n - len(data))))
            else:
                data += b"\0"
            m.write(dest, data)
            return m.reg(0)
        for name, bounded, append in (("strcpy", False, False), ("strncpy", True, False), ("strcat", False, True), ("strncat", True, True)):
            f[name] = lambda m, bounded=bounded, append=append: string_copy(m, bounded, append)
        f["strdup"] = lambda m: m.alloc(m.cstr(m.reg(0)) + b"\0")
        f["strndup"] = lambda m: m.alloc(m.strn(m.reg(0), m.reg(1)) + b"\0")
        for name in ("strcmp", "strncmp", "strcasecmp", "strncasecmp"):
            def cmp(m, name=name):
                bounded = name in ("strncmp", "strncasecmp")
                left = m.strn(m.reg(0), m.reg(2)) if bounded else m.cstr(m.reg(0))
                right = m.strn(m.reg(1), m.reg(2)) if bounded else m.cstr(m.reg(1))
                if "casecmp" in name:
                    left, right = left.lower(), right.lower()
                if name in ("strncmp", "strncasecmp"):
                    left, right = left[:m.reg(2)], right[:m.reg(2)]
                return compare(left, right)
            f[name] = cmp
        for name in ("strchr", "strrchr", "strstr", "strcasestr"):
            def find(m, name=name):
                haystack = m.cstr(m.reg(0))
                needle = bytes([m.reg(1) & 255]) if name in ("strchr", "strrchr") else m.cstr(m.reg(1))
                if name == "strcasestr":
                    haystack, needle = haystack.lower(), needle.lower()
                if name in ("strchr", "strrchr"):
                    haystack += b"\0"
                index = haystack.rfind(needle) if name == "strrchr" else haystack.find(needle)
                return 0 if index < 0 else m.reg(0) + index
            f[name] = find

        for name in ("atoi", "atol", "atoll", "strtol", "strtoul", "strtoull"):
            f[name] = lambda m, name=name: self._strtol(m, name)
        for name in ("snprintf", "sprintf", "vsnprintf", "__vsnprintf_chk", "__vsprintf_chk"):
            f[name] = lambda m, name=name: self._printf(m, name)
        for alias, target in (("__memcpy_chk", "memcpy"), ("__memset_chk", "memset"),
                              ("__strcpy_chk", "strcpy"), ("__strcat_chk", "strcat"),
                              ("__strlen_chk", "strlen"), ("__strchr_chk", "strchr"), ("__strrchr_chk", "strrchr")):
            def checked(m, alias=alias, target=target):
                if alias in ("__memcpy_chk", "__memset_chk") and m.reg(2) > m.reg(3):
                    raise ExecutionError("fortify memory size exceeded")
                if alias in ("__strcpy_chk", "__strcat_chk"):
                    needed = len(m.cstr(m.reg(1))) + 1 + (len(m.cstr(m.reg(0))) if target == "strcat" else 0)
                    if needed > m.reg(2):
                        raise ExecutionError("fortify string size exceeded")
                if alias == "__strlen_chk" and len(m.strn(m.reg(0), m.reg(1))) == m.reg(1):
                    raise ExecutionError("fortify strlen bound")
                if alias in ("__strchr_chk", "__strrchr_chk"):
                    size, character = m.reg(1), m.reg(2)
                    if len(m.strn(m.reg(0), size)) == size:
                        raise ExecutionError("fortify strchr bound")
                    m.set_reg(1, character)
                return f[target](m)
            f[alias] = checked
        self._sub("getpid", lambda m: self.pid)
        self._sub("gettid", lambda m: self._active_tid)
        self._sub("getuid", lambda m: self.uid)
        self._sub("gettimeofday", lambda m: self._gettimeofday(m.reg(0), m.reg(1)))
        self._sub("clock_gettime", lambda m: self._clock(m.reg(0), m.reg(1)))
        self._sub("getauxval", self._auxval)
        self._sub("time", lambda m: self._time_seconds(m.reg(0)))
        for name in ENTROPY_SCALAR_OPS:
            self._sub(name, lambda m, name=name: self._entropy_scalar(name, m))
        for name in ENTROPY_SEED_OPS:
            self._sub(name, lambda m, name=name: self._entropy_seed(name, m))

        def arc4(m):
            n = m.reg(1)
            if n > 16 * 1024 * 1024:
                raise ExecutionError("entropy buffer limit")
            data = self._entropy_buffer("arc4random_buf", m, n)
            if data is None:
                if self._entropy_delegate("arc4random_buf", m):
                    return
                data = bytes(self.rng.randrange(256) for _ in range(n))
            m.write(m.reg(0), data)
        self._sub("arc4random_buf", arc4)
        if not self.native_art:
            self._sub("__system_property_get", self._property)
            self._sub("__system_property_find", self._property_find)
            self._sub("__system_property_read", self._property_read)
            self._sub("__system_property_read_callback", self._property_callback)
        self._sub("getenv", self._getenv)
        self._sub("secure_getenv", self._getenv)
        self._sub("open", lambda m: self._open(self._vfs_path(m, m.reg(0)), m.reg(1)))
        self._sub("__open_2", lambda m: self._open(self._vfs_path(m, m.reg(0)), m.reg(1)))
        self._sub("read", lambda m: self._read(m.reg(0), m.reg(1), m.reg(2)))
        def read_chk(m):
            if m.reg(2) > m.reg(3):
                raise ExecutionError("fortify read bound")
            return self._read(m.reg(0), m.reg(1), m.reg(2))
        self._sub("__read_chk", read_chk)
        self._sub("write", lambda m: self._write(m.reg(0), m.reg(1), m.reg(2)))
        self._sub("close", lambda m: self._close(m.reg(0)))
        self._sub("access", lambda m: self._access(self._vfs_path(m, m.reg(0)), m.reg(1)))
        self._sub("readlink", lambda m: self._readlink(self._vfs_path(m, m.reg(0)), m.reg(1), m.reg(2)))
        self._sub("stat", lambda m: self._stat(m.cstr(m.reg(0)).decode(), m.reg(1)))
        self._sub("fstat", lambda m: self._stat_record(self.fds[m.reg(0)]["file"], m.reg(1)) if m.reg(0) in self.fds else self.error(9))
        for name, query in (("statfs", mounts.statfs), ("fstatfs", mounts.fstatfs)):
            def statfs_import(m, query=query):
                result = query(self, m.reg(0), m.reg(1))
                return self.error(-result) if result < 0 else result
            self._sub(name, statfs_import)
            self._sub(name + "64", statfs_import)
        self._sub("fopen", self._fopen)
        self._sub("fclose", lambda m: self._close(m.reg(0)))
        self._sub("fread", self._fread)
        self._sub("fwrite", self._fwrite)
        self._sub("ftell", lambda m: self.fds[m.reg(0)]["position"] if m.reg(0) in self.fds else self.error(9))
        self._sub("fseek", self._fseek)
        self._sub("fflush", lambda m: 0 if m.reg(0) == 0 or m.reg(0) in self.fds else self.error(9))
        self._sub("ferror", lambda m: self.fds[m.reg(0)]["error"] if m.reg(0) in self.fds else self.error(9))
        self._sub("feof", lambda m: int(self.fds[m.reg(0)]["eof"]) if m.reg(0) in self.fds else self.error(9))
        for name in ("unlink", "remove"):
            self._sub(name, lambda m: self._unlink(self._vfs_path(m, m.reg(0))))
        for name in ("sleep", "usleep"):
            self._sub(name, lambda m: 0)  # Explicit model: does not advance configured wall clock.
        self._sub("__android_log_print", lambda m: self.logcat.native(m, formatted=True))
        self._sub("__android_log_write", lambda m: self.logcat.native(m))
        self.event_loop = None
        self.binder = None
        if self.native_art:
            replay = self.env.keys() & {"binder_services", "sensors", "frame_interval_ns"}
            if replay:
                raise ArtifactError("SO replay settings require a modeled userspace: " + ", ".join(sorted(replay)))
        else:
            from .events import EventLoop
            self.event_loop = EventLoop(self)
            if "binder_services" in self.env:
                from .binder import Binder
                self.binder = Binder(self, self.env["binder_services"])
        for name in ("__cxa_atexit", "__cxa_finalize"):
            self._sub(name, lambda m: 0)
        for name in ("abort", "exit", "_exit", "__stack_chk_fail"):
            def fail(m, name=name):
                raise ExecutionError("target called " + name)
            f[name] = fail
        if not self.native_art and self.env.get("single_thread", False):
            for name in ("pthread_mutex_init", "pthread_mutex_destroy", "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_unlock",
                         "pthread_mutexattr_init", "pthread_mutexattr_destroy", "pthread_mutexattr_settype", "pthread_rwlock_init", "pthread_rwlock_destroy",
                         "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_unlock", "pthread_cond_init", "pthread_cond_destroy",
                         "pthread_cond_signal", "pthread_cond_broadcast", "pthread_attr_init", "pthread_attr_destroy", "pthread_attr_setstacksize",
                         "pthread_attr_setdetachstate", "pthread_setname_np", "pthread_sigmask"):
                self._sub(name, lambda m: 0)
            self._sub("pthread_self", lambda m: self._thread_calls[-1] if self._thread_calls else self.pid)
            self._sub("pthread_key_create", self._key_create)
            self._sub("pthread_key_delete", self._key_delete)
            self._sub("pthread_setspecific", self._set_specific)
            self._sub("pthread_getspecific", lambda m: self.tls_keys.get(m.reg(0), 0)
                      if m.reg(0) in self._key_destructors else 0)
            self._sub("sched_yield", self._yield_thread)
            self._sub("pthread_create", self._pthread_create)
            self._sub("pthread_join", self._pthread_join)
            self._sub("pthread_detach", self._pthread_detach)
        # Waiting, worker creation and signals are never declared successful no-ops.
        f["crc32"] = lambda m: zlib.crc32(m.read(m.reg(1), m.reg(2)), m.reg(0)) & 0xFFFFFFFF if m.reg(1) else 0
        for name in ("inflateInit_", "inflateInit2_", "inflate", "inflateEnd", "deflateInit_", "deflate", "deflateEnd", "deflateBound"):
            self._sub(name, lambda m, name=name: self._zlib(m, name))
        self._sub("__tls_get_addr", self._tls_get_addr)
        self._sub("dlopen", self._dlopen)
        self._sub("dlsym", self._dlsym)
        self._sub("dlerror", self._dlerror)
        self._sub("dlclose", self._dlclose)
        self._sub("__loader_dlopen", self._dlopen)
        self._sub("__loader_dlsym", self._dlsym)
        self._sub("__loader_dlvsym", self._dlvsym)
        self._sub("__loader_dlerror", self._dlerror)
        self._sub("__loader_dlclose", self._dlclose)
        self._sub("__loader_dladdr", self._dladdr)
        self._sub("__loader_android_dlopen_ext", self._android_dlopen_ext)
        self._sub("__loader_android_get_exported_namespace", self._exported_namespace)
        self._sub("__loader_android_get_LD_LIBRARY_PATH", self._get_ld_library_path)
        self._sub("__loader_android_create_namespace", self._create_namespace)
        self._sub("__loader_android_link_namespaces", self._link_namespaces)
        self._sub("__loader_android_set_application_target_sdk_version", self._set_application_target_sdk)
        self._sub("__loader_android_get_application_target_sdk_version", lambda m: self.application_target_sdk)
        for name in (
                "__loader_cfi_fail",
                "__loader_android_dlwarning", "__loader_android_init_anonymous_namespace",
                "__loader_android_update_LD_LIBRARY_PATH",
                "__loader_add_thread_local_dtor", "__loader_remove_thread_local_dtor"):
            def loader_service(m, name=name):
                raise Unsupported("Android dynamic linker service not modeled: " + name)
            self._sub(name, loader_service)
        self._sub("__loader_dl_iterate_phdr", self._dl_iterate_phdr)
        self._sub("__loader_shared_globals", self._linker_shared_globals)
        f["syscall"] = lambda m: self.syscall(m, explicit=True)

    def set_wall_time_ns(self, value, *, source="explicit environment boundary"):
        """Move the explicit wall clock at a caller-defined boundary; monotonic clocks do not change."""
        if type(value) is not int or not 0 <= value < 1 << 63:
            raise ArtifactError("wall_time_ns must be an integer in 0..2^63-1")
        previous = self.now
        self.now = value
        self.vfs.now = value
        self.m.substitute("wall-time-boundary", previous_ns=previous, wall_time_ns=value, source=source)
        return self.now

    def _gettimeofday(self, pointer, timezone):
        if timezone:
            raise Unsupported("gettimeofday timezone not modeled")
        if pointer:
            self.m.write(pointer, struct.pack("<qq", self.now // 10**9, self.now % 10**9 // 1000))
        return 0

    def _clock(self, clock, pointer):
        if clock == 0:
            value = self.now
        elif clock in self.clocks:
            value = self.clocks[clock]
        else:
            raise Unsupported("clock value not supplied for id " + str(clock))
        self.m.write(pointer, struct.pack("<qq", value // 10**9, value % 10**9))
        self.step_clock(clock, value)
        return 0

    def step_clock(self, clock, value):
        if clock in (1, 4, 6, 7) and self.clock_step_ns:
            self.clocks[clock] = min(value + self.clock_step_ns, (1 << 63) - 1)
            if clock not in self._clock_stepped:
                self._clock_stepped.add(clock)
                self.m.substitute("clock-advance", clock=clock, step_ns=self.clock_step_ns,
                                  source="deterministic monotonic step per clock read")

    def _auxval(self, m):
        key = m.reg(0)
        if key not in self.auxv:
            raise Unsupported("auxv key not supplied: " + str(key))
        return self.auxv[key]

    def _time_seconds(self, pointer):
        value = self.now // 10**9
        if pointer:
            self.m.wq(pointer, value)
        return value

    def _property(self, m):
        key = m.cstr(m.reg(0)).decode()
        if key not in self.props:
            if self.missing_property == "empty":
                m.substitute("property-missing", key=key, result="empty")
                m.write(m.reg(1), b"\0")
                return 0
            raise Unsupported("property not supplied: " + key)
        value = legacy_value(key, self.props[key].encode())
        m.write(m.reg(1), value + b"\0")
        return len(value)

    def _property_find(self, m):
        key = m.cstr(m.reg(0)).decode()
        if key not in self.props:
            m.substitute("property-find", key=key, found=False)
            return 0
        handle = self.prop_handles.get(key)
        if handle is None:
            handle = m.alloc(encode_prop_info(key, self.props[key]))
            self.prop_handles[key] = handle
            self.prop_handles[handle] = key
        m.substitute("property-find", key=key, found=True)
        return handle

    def _property_read(self, m):
        pi, name_out, value_out = m.reg(0), m.reg(1), m.reg(2)
        key = self.prop_handles.get(pi)
        if key is None:
            raise ExecutionError("__system_property_read on unknown property handle")
        value = legacy_value(key, self.props[key].encode())
        if name_out:
            m.write(name_out, key.encode()[:PROP_NAME_MAX - 1] + b"\0")
        if value_out:
            m.write(value_out, value + b"\0")
        m.substitute("property-read", key=key, length=len(value))
        return len(value)

    def _property_callback(self, m):
        pi, callback, cookie = m.reg(0), m.reg(1), m.reg(2)
        if pi not in self.prop_handles:
            raise ExecutionError("property callback on unknown handle")
        serial, = struct.unpack("<I", m.read(pi, 4))
        value_offset = struct.unpack("<I", m.read(pi + LONG_OFFSET, 4))[0] if serial & LONG_FLAG else 4
        for i, value in enumerate((cookie, pi + PROP_INFO_SIZE, pi + value_offset, serial)):
            m.set_reg(i, value)
        m.tail_call(callback)

    def _getenv(self, m):
        key = m.cstr(m.reg(0)).decode()
        if key not in self.environ:
            m.substitute("getenv-missing", key=key)
            return 0
        pointer = self.environ_strings.get(key)
        if pointer is None:
            pointer = m.alloc(self.environ[key].encode() + b"\0")
            self.environ_strings[key] = pointer
        m.substitute("getenv", key=key, value=self.environ[key])
        return pointer

    def _strtol(self, m, name):
        raw = m.cstr(m.reg(0))
        base = 10 if name in ("atoi", "atol", "atoll") else m.reg(2)
        if base != 0 and not 2 <= base <= 36:
            return self.error(22)
        match = re.match(rb"[ \t\r\n\v\f]*([+-]?)", raw)
        pos = match.end()
        sign = -1 if match[1] == b"-" else 1
        if base == 0:
            base = 16 if raw[pos:pos + 2].lower() == b"0x" else 8 if raw[pos:pos + 1] == b"0" else 10
        if base == 16 and raw[pos:pos + 2].lower() == b"0x" and pos + 2 < len(raw) and raw[pos + 2:pos + 3].lower() in b"0123456789abcdef":
            pos += 2
        start = pos
        value = 0
        while pos < len(raw):
            byte = raw[pos:pos + 1].lower()
            digit = b"0123456789abcdefghijklmnopqrstuvwxyz".find(byte)
            if digit < 0 or digit >= base:
                break
            value = min(1 << 65, value * base + digit)
            pos += 1
        if name.startswith("str") and m.reg(1):
            m.wq(m.reg(1), m.reg(0) + (pos if pos > start else 0))
        signed = name not in ("strtoul", "strtoull")
        lo, hi = (-(1 << 63), (1 << 63) - 1) if signed else (0, (1 << 64) - 1)
        overflow = value > hi if not signed else sign * value < lo or sign * value > hi
        value = sign * value if signed else (sign * value) & ((1 << 64) - 1) if value <= hi else hi
        if overflow:
            self.m.write(self.errno, struct.pack("<i", 34))
        value = min(hi, max(lo, value))
        if name == "atoi":
            value &= 0xFFFFFFFF
        return value

    def _printf(self, m, name):
        dest = m.reg(0)
        if name == "snprintf":
            limit, fmt, args = m.reg(1), m.reg(2), Arguments(m, 3)
        elif name == "sprintf":
            limit, fmt, args = 1024 * 1024, m.reg(1), Arguments(m, 2)
        elif name == "vsnprintf":
            limit, fmt, args = m.reg(1), m.reg(2), Arguments(m, va_list=m.reg(3))
        elif name == "__vsnprintf_chk":
            limit, fmt, args = m.reg(1), m.reg(4), Arguments(m, va_list=m.reg(5))
            if limit > m.reg(3):
                raise ExecutionError("fortify snprintf bound")
        else:
            limit, fmt, args = m.reg(2), m.reg(3), Arguments(m, va_list=m.reg(4))
        raw = render(m, m.cstr(fmt), args)
        if name == "__vsprintf_chk" and len(raw) >= limit:
            raise ExecutionError("fortify sprintf bound")
        if limit:
            m.write(dest, raw[:limit - 1] + b"\0")
        return len(raw)

    def _vfs_path(self, m, pointer):
        raw = m.cstr(pointer)
        try:
            text = raw.decode("utf-8")
        except UnicodeError as error:
            raise ExecutionError("non-UTF8 VFS path") from error
        if not text.startswith("/") or len(text) > 4096:
            raise ExecutionError("VFS path must be bounded absolute UTF-8")
        normalized = posixpath.normpath(text)
        if not normalized.startswith("/"):
            raise ExecutionError("invalid VFS path")
        return normalized

    def _access(self, path, mode):
        if mode & ~7:
            return self.error(22)
        file = self.vfs.lookup(path)
        if file is None:
            return 0 if path in self.directories else self.error(2)
        if file.get("readonly") and mode & 2:
            return self.error(13)
        return 0

    def _readlink(self, path, pointer, size):
        if not size:
            return self.error(22)
        target = self.vfs.readlink(path)
        if target is None:
            return self.error(22 if self.vfs.exists(path) else 2)
        data = target.encode()[:size]
        self.m.write(pointer, data)
        return len(data)

    def _directory_entries(self, path):
        result = [(".", 4), ("..", 4)]
        for name, is_dir in self.vfs.list_children(path):
            full = posixpath.join(path, name)
            kind = 4 if is_dir else 8
            if self.vfs.readlink(full) is not None:
                kind = 10
            elif self.vfs.resolver and full in self.vfs.resolver.devices and full not in self.files:
                kind = 2
            result.append((name, kind))
        return result

    def _getdents64(self, fd, pointer, size):
        if size > 16 * 1024 * 1024:
            raise ExecutionError("getdents64 size budget")
        record = self.fds.get(fd)
        if record is None:
            return self.error(9)
        if record["flags"] & O_PATH:
            return self.error(9)
        if not record.get("directory"):
            return self.error(20)
        entries = self._directory_entries(record["path"])
        start = record["dir_index"]
        if start >= len(entries):
            return 0
        output = bytearray()
        for index in range(start, len(entries)):
            name, kind = entries[index][0], entries[index][1]
            encoded = name.encode("utf-8") + b"\0"
            reclen = (19 + len(encoded) + 7) & ~7
            if len(output) + reclen > size:
                if not output:
                    return self.error(22)
                break
            output += struct.pack("<QqHB", 0x1000 + index, index + 1, reclen, kind) + encoded
            output += bytes(reclen - 19 - len(encoded))
            record["dir_index"] = index + 1
        self.m.write(pointer, bytes(output))
        return len(output)

    def _stat_path(self, path, pointer):
        return 0 if self._stat_raw(path, pointer) == 0 else self.error(2)

    def _stat_raw(self, path, pointer, nofollow=False):
        record = self.vfs.lookup(path)
        target = self.vfs.readlink(path) if nofollow else None
        if target is not None:
            record = {"content": target.encode(), "mtime": self.now // 10**9, "mode": 0o120777}
        elif path in self.directories:
            record = {"content": bytearray(), "mtime": self.now // 10**9,
                      "mode": 0o040755, "inode": self.inodes.get(path, 0)}
        elif record is None:
            return -2
        self._stat_record(record, pointer, path)
        return 0

    def _open(self, raw_path, flags):
        path = raw_path
        self._sync_file_mmaps(path=path)
        if flags & O_PATH:
            return self._open_path_descriptor(path, flags)
        if flags & ~(3 | 0x40 | 0x80 | 0x4000 | 0x8000 | 0x200 | 0x400 | 0x800 | 0x80000 | 0x20000) or flags & 3 == 3:
            raise Unsupported(f"VFS open flags {flags:#x}")
        if flags & 0x20000 and self.vfs.readlink(path) is not None:
            return self.error(40)
        if flags & 0x4000:
            if flags & (0x40 | 0x80 | 0x200 | 0x400):
                return self.error(22)
            if flags & 3:
                return self.error(21)
            if path not in self.directories:
                return self.error(20 if self.vfs.is_file(path) else 2)
            pseudo = {"content": bytearray(), "mtime": self.now // 10**9, "mode": 0o040755,
                      "inode": self.inodes.get(path, 0)}
            return self._store_open_file(path, pseudo, flags, directory=True)
        if path in self.directories:
            return self.error(21)  # EISDIR for a regular open.
        file = self.vfs.lookup(path)
        if file is None:
            if not flags & 0x40:
                return self.error(2)
            if self.vfs.protected(path):
                return self.error(30)
            if posixpath.dirname(path) not in self.directories:
                return self.error(2)
            file = self.files[path] = {"content": bytearray(), "mtime": self.now // 10**9, "mode": 0o100600,
                                "inode": self.inodes.get(path, 0)}
        elif flags & 0x40 and flags & 0x80:
            return self.error(17)
        if file.get("socket"):
            return self.error(6)
        if file.get("readonly") and flags & (3 | 0x200):
            return self.error(13)
        if flags & 0x200 and not file.get("device"):
            if not flags & 3:
                return self.error(22)
            memory.trim_cache(file, 0)
            file["content"] = b""
        return self._store_open_file(path, file, flags)

    def _open_path_descriptor(self, path, flags):
        flags &= O_PATH | 0x4000 | 0x20000 | 0x80000
        target = self.vfs.readlink(path) if flags & 0x20000 else None
        if target is not None:
            file = {"content": target.encode(), "mtime": self.now // 10**9, "mode": 0o120777}
            directory = False
        elif self.vfs.is_dir(path):
            file = {"content": b"", "mtime": self.now // 10**9, "mode": 0o040755,
                    "inode": self.inodes.get(path, 0)}
            directory = True
        else:
            file = self.vfs.lookup(path)
            if file is None:
                return self.error(2)
            directory = False
        if flags & 0x4000 and not directory:
            return self.error(20)
        return self._store_open_file(path, file, flags, directory=directory)

    def _store_open_file(self, path, file, flags, *, directory=False):
        fd = self.next_fd
        self.next_fd += 1
        while self.next_fd in self.fds:
            self.next_fd += 1
        entry = {"path": path, "file": file, "flags": flags, "position": 0, "eof": False, "error": 0}
        if file.get("binder") and not flags & O_PATH:
            entry["binder"] = BinderProcess(self, self.binder_domain)
        if directory:
            entry.update(directory=True, dir_index=0)
        self.fds[fd] = entry
        return fd

    def _read(self, fd, pointer, size):
        if fd not in self.fds or self.fds[fd]["flags"] & O_PATH:
            return self.error(9)
        if size > 16 * 1024 * 1024:
            raise ExecutionError("VFS read budget")
        record = self.fds[fd]
        if "binder" in record:
            return self.error(22)
        if "eventfd" in record:
            result = eventpoll.read_counter(self, record, pointer, size)
            return self.error(-result) if result < 0 else result
        if "epoll" in record:
            return self.error(22)
        if record.get("socket") and "pipe" not in record:
            return self.error(11)
        if "pipe" in record:
            if not record["read"]:
                return self.error(9)
            if size == 0:
                return 0
            pipe = record["pipe"]
            if "packets" in pipe:
                if not pipe["packets"]:
                    if pipe["write_closed"]:
                        return 0
                    if record["flags"] & 0x800:
                        return self.error(11)
                    raise Unsupported("blocking pipe read would stall the single-thread harness")
                packet = pipe["packets"].popleft()
                pipe["queued"] -= len(packet)
                data = packet[:size]
            else:
                data = bytes(pipe["buffer"][:size])
                del pipe["buffer"][:len(data)]
            if data:
                self.m.write(pointer, data)
                return len(data)
            if pipe["write_closed"]:
                return 0
            if record["flags"] & 0x800:
                return self.error(11)  # EAGAIN for a nonblocking empty pipe.
            raise Unsupported("blocking pipe read would stall the single-thread harness")
        if record["flags"] & 3 == 1 or record.get("directory"):
            return self.error(21 if record.get("directory") else 9)
        if "ashmem" in record["file"]:
            area = record["file"]["ashmem"]
            if not area["size"]:
                return 0
            if area["data"] is None:
                return self.error(9)
            n = min(size, max(0, area["size"] - record["position"]))
            if n:
                self.m.write(pointer, area["data"][record["position"]:record["position"] + n])
                record["position"] += n
            return n
        if record["file"].get("device"):
            data = self.vfs.resolver.read_device(self, record["file"]["device"], size)
            if data:
                self.m.write(pointer, data)
            return len(data)
        data = memory.read_file(record["file"], record["position"], size)
        self.m.write(pointer, data)
        record["position"] += len(data)
        record["eof"] = len(data) < size
        return len(data)

    def _write(self, fd, pointer, size):
        if size > 16 * 1024 * 1024:
            raise ExecutionError("VFS write budget")
        record = self.fds.get(fd)
        if record is not None and record["flags"] & O_PATH:
            return self.error(9)
        if fd in (1, 2):
            self.m.read(pointer, size)
            self.m.event("target-output", fd=fd, bytes=size)  # No secret payloads in default logs.
            return size
        if record is None:
            return self.error(9)
        if "binder" in record:
            return self.error(22)
        if "eventfd" in record:
            result = eventpoll.write_counter(self, record, pointer, size)
            return self.error(-result) if result < 0 else result
        if "epoll" in record:
            return self.error(22)
        if record.get("socket") and "pipe" not in record:
            if not record.get("logd"):
                return self.error(89)
            return self.logcat.datagram(self.m.read(pointer, size))
        if "pipe" in record:
            if record["read"] and not record.get("duplex"):
                return self.error(9)
            pipe = record.get("write_pipe", record["pipe"])
            if pipe["read_closed"]:
                return self.error(32)  # EPIPE; signal delivery is not modeled.
            packet_queue = "packets" in pipe
            queued = pipe.get("queued", 0) if packet_queue else len(pipe["buffer"])
            if queued + size > 64 * 1024 or packet_queue and len(pipe["packets"]) >= 64:
                if record["flags"] & 0x800:
                    return self.error(11)
                raise Unsupported("blocking pipe write would stall the single-thread harness")
            data = self.m.read(pointer, size)
            if packet_queue:
                pipe["packets"].append(data)
                pipe["queued"] += len(data)
            else:
                pipe["buffer"].extend(data)
            return size
        if record.get("directory"):
            return self.error(21)
        if not record["flags"] & 3:
            return self.error(9)
        if record["file"].get("device"):
            if "ashmem" in record["file"]:
                return self.error(22)
            if record["file"]["device"] in LOG_DEVICES:
                return self.logcat.append(LOG_DEVICES[record["path"]], self.m.read(pointer, size))
            return size
        content = record["file"]["content"]
        at = len(content) if record["flags"] & 0x400 else record["position"]
        if at + size > 16 * 1024 * 1024:
            raise ExecutionError("VFS file budget")
        if not size:
            return 0
        data = self.m.read(pointer, size)
        content = self.vfs.writable_content(record["file"])
        if len(content) < at + size:
            memory.trim_cache(record["file"], len(content))
            content.extend(bytes(at + size - len(content)))
        content[at:at + size] = data
        memory.write_cache(record["file"], at, data)
        record["position"] = at + size
        return size

    def _duplicate(self, fd, low=10, *, fixed=False, cloexec=False):
        if fd not in self.fds:
            return -9
        if low >= 1 << 20:
            return -9 if fixed else -22
        if fixed:
            if low == fd:
                return -22
            if low in self.fds:
                self._close(low)
        else:
            low = max(low, 10)
            while low in self.fds:
                low += 1
            if low >= 1 << 20:
                return -24
        self.fds[low] = self.fds[fd]
        self.fd_flags[low] = int(cloexec)
        while self.next_fd in self.fds:
            self.next_fd += 1
        self.m.substitute("fd-dup3" if fixed else "fd-dup", oldfd=fd, newfd=low, cloexec=cloexec)
        return low

    def _close(self, fd):
        if fd not in self.fds:
            return self.error(9)
        record = self.fds[fd]
        self._sync_file_mmaps(fd=fd)
        del self.fds[fd]
        self.fd_flags.pop(fd, None)
        if "binder" in record and not any(r is record for r in self.fds.values()):
            record["binder"].close()
        if ("pipe" in record or "eventfd" in record) and not any(r is record for r in self.fds.values()):
            if self.binder_domain is not None and self.binder_domain.shared_files:
                with self.binder_domain.lock():
                    self.binder_domain.release_open_file(record)
            else:
                record["poll_closed"] = True
                if record.get("duplex"):
                    record["pipe"]["read_closed"] = True
                    record["write_pipe"]["write_closed"] = True
                elif "pipe" in record:
                    record["pipe"]["read_closed" if record["read"] else "write_closed"] = True
        return 0

    def _close_file_record(self, record):
        """Close every guest descriptor that still refers to an open file record."""
        for fd, current in tuple(self.fds.items()):
            if current is record:
                self._close(fd)

    def _sync_file_mmaps(self, *, path=None, fd=None, start=0, end=1 << 64):
        for mapping in tuple(self.file_mmaps):
            if not mapping["shared"] or not mapping["writable"]:
                continue
            if path is not None and mapping["path"] != path:
                continue
            if fd is not None and mapping["file"] is not self.fds[fd].get("file"):
                continue
            record = mapping["file"]
            base, offset = mapping["address"], mapping["offset"]
            # The final VMA page is accessible through its end, even when the
            # original mmap length stopped earlier. Never extend the file on sync.
            limit = min(end, base + mapping["size"], base + len(record["content"]) - offset)
            for address in range(max(start, base), limit, 1 << 20):
                size = min(limit - address, 1 << 20)
                # Kernel writeback still sees dirty pages after guest read access is revoked.
                if not self.m.contains(address, size):
                    continue
                data = self.m.backend.mem_read(address, size)
                pos = offset + address - base
                if memoryview(record["content"])[pos:pos + size] != data:
                    self.vfs.writable_content(record)[pos:pos + size] = data

    def _stat(self, path, pointer):
        return self._stat_path(path, pointer)

    def _stat_record(self, file, pointer, path=None):
        # Linux AArch64 asm-generic struct stat, 128 bytes (not host CRT stat).
        data = bytearray(128)
        inode = file.get("inode", self.inodes.get(path, 0) if path is not None else 0)
        struct.pack_into("<Q", data, 8, inode)
        struct.pack_into("<II", data, 16, file["mode"], 1)
        struct.pack_into("<II", data, 24, file.get("uid", self.uid), file.get("gid", self.uid))
        struct.pack_into("<Q", data, 32, file.get("rdev", 0))
        struct.pack_into("<q", data, 48, len(file["content"]))
        struct.pack_into("<i", data, 56, 4096)
        struct.pack_into("<q", data, 64, (len(file["content"]) + 511) // 512)
        for off in (72, 88, 104):
            struct.pack_into("<q", data, off, file["mtime"])
        self.m.write(pointer, data)
        return 0

    def _fopen(self, m):
        mode = m.cstr(m.reg(1)).decode()
        flags = {"r": 0, "rb": 0, "r+": 2, "rb+": 2, "w": 0x241, "wb": 0x241,
                 "w+": 0x242, "wb+": 0x242, "a": 0x441, "ab": 0x441, "a+": 0x442}.get(mode)
        if flags is None:
            raise Unsupported("VFS fopen mode: " + mode)
        fd = self._open(self._vfs_path(m, m.reg(0)), flags)
        return 0 if fd < 0 else fd

    def _fread(self, m):
        size, count = m.reg(1), m.reg(2)
        value = self._read(m.reg(3), m.reg(0), size * count)
        return value // size if size and value >= 0 else 0

    def _fwrite(self, m):
        size, count = m.reg(1), m.reg(2)
        value = self._write(m.reg(3), m.reg(0), size * count)
        return value // size if size and value >= 0 else 0

    def _fseek(self, m):
        fd, offset, whence = m.reg(0), m.reg(1), m.reg(2)
        if fd not in self.fds:
            return self.error(9)
        if offset >= 1 << 63:
            offset -= 1 << 64
        record = self.fds[fd]
        if "pipe" in record:
            return self.error(29)
        if whence not in (0, 1, 2):
            return self.error(22)
        offset += (0, record["position"], len(record["file"]["content"]))[whence]
        if not 0 <= offset <= max(16 * 1024 * 1024, len(record["file"]["content"])):
            return self.error(22)
        record["position"], record["eof"] = offset, False
        return 0

    def _unlink(self, path):
        if self.vfs.protected(path):
            return self.error(30)
        if path in self.files:
            del self.files[path]
            return 0
        if path in self.directories and path != "/":
            if any(file.startswith(path + "/") for file in self.files) or any(d != path and d.startswith(path + "/") for d in self.directories):
                return self.error(39)  # ENOTEMPTY
            self.directories.remove(path)
            return 0
        return self.error(2)

    def _tls_get_addr(self, m):
        if self.loader is None:
            raise Unsupported("TLS lookup requires a loader")
        return self.loader.tls_address(*struct.unpack("<QQ", m.read(m.reg(0), 16)))

    def _key_create(self, m):
        if len(self._key_destructors) >= 128:
            return 11
        if m.reg(1) and (m.reg(1) % 4 or not m.contains(m.reg(1), 4, 4)):
            return 22
        key = self._next_tls_key
        self._next_tls_key += 1
        m.write(m.reg(0), struct.pack("<I", key))
        self._key_destructors[key] = m.reg(1)
        return 0

    def _key_delete(self, m):
        if m.reg(0) not in self._key_destructors:
            return 22
        del self._key_destructors[m.reg(0)]
        self.tls_keys.pop(m.reg(0), None)
        return 0

    def _set_specific(self, m):
        if m.reg(0) not in self._key_destructors:
            return 22
        self.tls_keys[m.reg(0)] = m.reg(1)
        return 0

    def _destroy_thread_keys(self, m, sp, timeout, count):
        # POSIX clears a slot before its destructor. A destructor can repopulate
        # it for the next pass, up to PTHREAD_DESTRUCTOR_ITERATIONS.
        for _ in range(4):
            invoked = False
            for key in tuple(self.tls_keys):
                destructor, value = self._key_destructors.get(key), self.tls_keys.get(key)
                if destructor and value:
                    self.tls_keys[key] = 0
                    m.call_nested(destructor, [value], stack_pointer=sp,
                                  timeout=timeout, max_instructions=count)
                    invoked = True
            if not invoked:
                break

    def _zlib(self, m, name):
        pointer = m.reg(0)
        if name in ("inflateInit_", "inflateInit2_", "deflateInit_"):
            size_index = 3 if name in ("inflateInit2_", "deflateInit_") else 2
            if m.reg(size_index) != 112:
                raise Unsupported("z_stream ABI size is not Android ARM64 112")
            mode = "deflate" if name.startswith("deflate") else "inflate"
            window = m.reg(1) if name == "inflateInit2_" else 15
            if window >= 1 << 63:
                window -= 1 << 64
            level = m.reg(1) & 0xFFFFFFFF
            if level >= 1 << 31:
                level -= 1 << 32
            if mode == "deflate" and not -1 <= level <= 9:
                return -2
            obj = zlib.compressobj(level) if mode == "deflate" else zlib.decompressobj(window)
            self.zstreams[pointer] = {"obj": obj, "mode": mode, "pending": b"", "finished": False}
            m.wq(pointer + 56, 1)
            return 0
        if name.endswith("End"):
            return 0 if self.zstreams.pop(pointer, None) is not None else -2
        if name == "deflateBound":
            n = m.reg(1)
            return n + (n >> 12) + (n >> 14) + (n >> 25) + 13
        if pointer not in self.zstreams:
            return -2
        stream = self.zstreams[pointer]
        incoming = m.rq(pointer)
        n, = struct.unpack("<I", m.read(pointer + 8, 4))
        outgoing = m.rq(pointer + 24)
        cap, = struct.unpack("<I", m.read(pointer + 32, 4))
        if n > 16 * 1024 * 1024 or cap > 16 * 1024 * 1024:
            raise ExecutionError("zlib resource budget")
        raw = m.read(incoming, n) if n else b""
        if stream["mode"] == "inflate":
            if not cap:
                return -5
            try:
                output = stream["obj"].decompress(raw, cap)
            except zlib.error:
                return -3
            used = n - len(stream["obj"].unconsumed_tail) - len(stream["obj"].unused_data)
            finished = stream["obj"].eof
        else:
            output = stream["pending"]
            used = 0
            if not stream["finished"]:
                output += stream["obj"].compress(raw)
                used = n
                flush = m.reg(1)
                if flush == 4:
                    output += stream["obj"].flush()
                    stream["obj"] = None  # Only pending bytes remain. Finished compressors cannot be copied.
                    stream["finished"] = True
                elif flush not in (0,):
                    raise Unsupported("deflate flush mode not modeled")
            stream["pending"] = output[cap:]
            output = output[:cap]
            finished = stream["finished"] and not stream["pending"]
        m.write(outgoing, output)
        m.wq(pointer, incoming + used)
        m.write(pointer + 8, struct.pack("<I", n - used))
        m.wq(pointer + 16, m.rq(pointer + 16) + used)
        m.wq(pointer + 24, outgoing + len(output))
        m.write(pointer + 32, struct.pack("<I", cap - len(output)))
        m.wq(pointer + 40, m.rq(pointer + 40) + len(output))
        return 1 if finished else 0 if used or output else -5

    def _pthread_create(self, m):
        thread_out, attr, start, arg = [m.reg(i) for i in range(4)]
        if start % 4 or not m.contains(start, 4, 4):
            raise ExecutionError("pthread_create start routine is not executable")
        if len(self.deferred_threads) >= 65536:
            return 11  # EAGAIN
        handle = m.alloc(16)
        if thread_out:
            m.wq(thread_out, handle)
        entry = {"handle": handle, "start_routine": start, "arg": arg, "attr": attr, "executed": False}
        self._worker_scheduling[handle] = (self._priorities[self._active_tid], self._schedulers[self._active_tid])
        self.deferred_threads.append(entry)
        self._threads[handle] = entry
        self._ready_threads[handle] = entry
        m.event("deferred-thread", handle=hex(handle), start=hex(start), arg=hex(arg),
                attr=hex(attr), scheduling="serially deferred; no concurrent execution")
        return 0

    def _execute_deferred_thread(self, m, entry, trigger, *, timeout=None, max_instructions=None):
        """Run one deferred start routine with its own stack, bionic TLS and JNIEnv cell."""
        handle = entry["handle"]
        start = entry["start_routine"]
        if start % 4 or not m.contains(start, 4, 4):
            raise ExecutionError("deferred thread start routine is not executable")
        state = self._thread_states.setdefault(handle, {})
        stack = m.mmap_anonymous(self.thread_stack_size, 3, label=f"deferred-thread.stack@{handle:#x}")
        try:
            context = m.allocate_thread_context(label=f"deferred-thread.tls@{handle:#x}")
        except Exception:
            m.unmap(stack, self.thread_stack_size)
            self._thread_states.pop(handle, None)
            raise
        state.update(stack=stack, tls_base=context["base"])
        tid = entry.get("looper_tid")
        if tid is None:
            self._next_tid += 1
            tid = self._next_tid
        m.write(context["thread"] + 0x10, struct.pack("<I", self.pid))
        m.write(context["thread"] + 0x14, struct.pack("<I", tid))
        scheduling = self._worker_scheduling.get(handle, (self._priorities[self._active_tid],
                                                           self._schedulers[self._active_tid]))
        self._priorities[tid], self._schedulers[tid] = scheduling
        saved = {
            "active_stack": m.active_stack,
            "tls": m.tls, "dtv": m.dtv, "bionic_tls": m.bionic_tls, "thread": m.thread,
            "errno": self.errno, "active_tid": self._active_tid, "thread_name": self.thread_name,
            "tls_keys": self.tls_keys, "thread_pointer": m.thread_pointer(),
        }
        env_cell = None
        if self.jni is not None:
            saved["pending"] = self.jni.clear_exception()
            saved["java_thread"] = self.jni.main_thread
            self.jni.main_thread = None
            env_cell = self.jni.new_env_cell()
            self.jni.thread_env_stack.append(env_cell)
        resolver = getattr(self.vfs, "resolver", None)
        if resolver is not None and getattr(resolver, "proc", None) is not None:
            resolver.proc.add_thread(tid)
        self._thread_calls.append(handle)
        self._thread_names[self._active_tid] = self.thread_name
        state["running"] = True
        completed = False
        try:
            m.tls, m.dtv, m.bionic_tls, m.thread = (context["tls"], context["dtv"],
                                                    context["bionic_tls"], context["thread"])
            self.errno = m.thread + 0x300
            self._active_tid = tid
            self.thread_name = b""
            self.tls_keys = {}
            m.set_thread_pointer(context["tls"])
            if self.loader is not None:
                self.loader.attach_tls(context["tls"])
            m.active_stack = (stack, stack + self.thread_stack_size)
            stack_pointer = stack + self.thread_stack_size - 0x100
            seconds = self.thread_timeout if timeout is None else timeout
            count = self.thread_instructions if max_instructions is None else max_instructions
            result = m.call_nested(start, [entry["arg"]], timeout=seconds, max_instructions=count,
                                   stack_pointer=stack_pointer)
            self._destroy_thread_keys(m, stack_pointer, seconds, count)
            completed = True
        finally:
            if self.loader is not None:
                self.loader.detach_tls(context["tls"])
            # HandlerThread keeps its logical TID and Looper between cooperative turns.
            # Each turn still owns a fresh native stack, TLS and JNIEnv.
            if "looper_tid" in entry:
                self._ready_threads.pop(handle, None)
            elif self.event_loop is not None:
                self.event_loop.retire(tid)
            self._thread_calls.pop()
            state.pop("running", None)
            m.active_stack = saved["active_stack"]
            m.set_thread_pointer(saved["thread_pointer"])
            m.tls, m.dtv, m.bionic_tls, m.thread = (saved["tls"], saved["dtv"],
                                                    saved["bionic_tls"], saved["thread"])
            self.errno = saved["errno"]
            self._active_tid = saved["active_tid"]
            scheduling = self._priorities.pop(tid), self._schedulers.pop(tid)
            self._worker_scheduling.pop(handle, None)
            if completed and "looper_tid" in entry:
                self._worker_scheduling[handle] = scheduling
            self.thread_name = saved["thread_name"]
            self.tls_keys = saved["tls_keys"]
            if env_cell is not None:
                self.jni.thread_env_stack.pop()
                self.jni.envs.discard(env_cell)
                self.jni.pending_exception = saved["pending"]
                self.jni.main_thread = saved["java_thread"]
                m.free(env_cell)
            if not completed or "looper_tid" in entry:
                self._release_worker(handle)
            resolver = getattr(self.vfs, "resolver", None)
            if resolver is not None and getattr(resolver, "proc", None) is not None:
                resolver.proc.remove_thread(tid)
        self._ready_threads.pop(handle, None)
        if "looper_tid" in entry:
            return result
        entry.update(executed=True, trigger=trigger, return_value=hex(result))
        self._thread_results[handle] = result
        m.event("deferred-thread-run", handle=hex(handle), start=hex(entry["start_routine"]),
                return_value=hex(result), trigger=trigger, scheduling="synchronous single-thread execution")
        return result

    def _release_worker(self, handle):
        state = self._thread_states.pop(handle, {})
        for name, size in (("stack", self.thread_stack_size), ("tls_base", self.m.tls_region_size)):
            if name in state and self.m._reservation(state[name], size):
                self.m.unmap(state[name], size)

    def _yield_thread(self, m):
        # Cooperative scheduling only. Limit nested clones when workers yield recursively.
        if len(self._thread_calls) < 2:
            if self.event_loop is not None:
                self.event_loop.ready_workers()
            for handle, entry in self._ready_threads.items():
                if not self._thread_states.get(handle, {}).get("running"):
                    self._execute_deferred_thread(m, entry, "sched_yield")
                    break
        return 0

    def run_deferred_threads(self, machine=None, *, timeout=None, max_instructions=None, limit=None):
        """Execute at most limit ready tasks, in creation order, once per scheduling turn."""
        if limit is not None and (type(limit) is not int or not 1 <= limit <= 65536):
            raise ArtifactError("invalid deferred thread limit")
        m = self.m if machine is None else machine
        if m is not self.m:
            raise ArtifactError("thread belongs to a different machine")
        results = []
        if self.event_loop is not None:
            self.event_loop.ready_workers()
        for handle, entry in tuple(self._ready_threads.items()):
            if handle not in self._ready_threads or self._thread_states.get(handle, {}).get("running"):
                continue
            result = self._execute_deferred_thread(m, entry, "explicit", timeout=timeout,
                                                   max_instructions=max_instructions)
            results.append({"handle": hex(handle), "return_value": hex(result)})
            if len(results) == limit:
                break
        return results

    def _start_deferred_thread(self, m, trigger, retval):
        """Run once on an independent thread stack/TLS. pthread APIs return positive errors."""
        handle = m.reg(0)
        entry = self._threads.get(handle)
        if entry is None:
            m.substitute("deferred-thread-missing", trigger=trigger, thread=hex(handle), result="ESRCH")
            return 3
        if self._thread_states.get(handle, {}).get("running"):
            return 35 if trigger == "pthread_join" else 22  # EDEADLK / EINVAL
        if retval and not m.contains(retval, 8, 2):
            raise ExecutionError("pthread_join return slot is not writable")
        if entry.get("executed"):
            result = self._thread_results.get(handle, 0)
        else:
            result = self._execute_deferred_thread(m, entry, trigger)
        if retval:
            m.wq(retval, result)
        self._release_worker(handle)
        self._threads.pop(handle, None)
        self._thread_results.pop(handle, None)
        return 0

    def _pthread_join(self, m):
        return self._start_deferred_thread(m, "pthread_join", m.reg(1))

    def _pthread_detach(self, m):
        return self._start_deferred_thread(m, "pthread_detach", 0)

    def _dl_iterate_prepare(self, m):
        info_size = 64
        entries = []
        for image in self.loader.images.values():
            cached = self._dl_phdr_cache.get(image.key)
            if cached is None:
                if len(image.elf.segments) > 4096:
                    raise ExecutionError("dl_iterate_phdr segment budget")
                phdr_blob = b"".join(struct.pack("<IIQQQQQQ", s.kind, s.flags, s.offset, s.vaddr,
                                                 0, s.filesz, s.memsz, s.align)
                                     for s in image.elf.segments)
                name = image.elf.name
                if re.fullmatch(r"[0-9a-f]{64}\.so", name or "") or not name:
                    name = image.elf.soname or image.key
                path = getattr(image, "guest_path", "/" + name)
                name_addr = m.alloc_boundary(path.encode() + b"\0", "dl_phdr_info:name")
                phdr_addr = m.alloc_boundary(phdr_blob, "dl_phdr_info:phdr")
                info_addr = m.alloc_boundary(bytes(info_size), "dl_phdr_info:struct")
                info = bytearray(info_size)
                struct.pack_into("<QQQI", info, 0, image.base, name_addr, phdr_addr,
                                 len(image.elf.segments))
                struct.pack_into("<QQQQ", info, 32, 1, 0, 0, 0)
                m.write(info_addr, info)
                cached = (info_addr, name_addr, phdr_addr)
                self._dl_phdr_cache[image.key] = cached
            if image.tls_id:
                # dlpi_tls_data reports an existing block. Enumeration must not allocate it.
                m.write(cached[0] + 48, struct.pack("<QQ", image.tls_id, m.rq(m.dtv + image.tls_id * 8)))
            entries.append(cached[0])
        return entries

    def _dl_iterate_phdr(self, m):
        if self.loader is None:
            raise Unsupported("dl_iterate_phdr without explicit loaded dependencies")
        callback, data = m.reg(0), m.reg(1)
        if not callback or callback % 4 or not m.contains(callback, 4, 4):
            raise ExecutionError("dl_iterate_phdr callback is not executable")
        if self._dl_return_stub is None:
            self._dl_return_stub = m.stub("__loader_dl_iterate_phdr.callback-return",
                                          self._dl_iterate_return)
        state = {"saved_lr": m.reg(30), "callback": callback, "data": data,
                 "entries": self._dl_iterate_prepare(m), "index": 0}
        self._dl_iterate_states.append(state)
        return self._dl_iterate_next(m)

    def _dl_iterate_next(self, m):
        state = self._dl_iterate_states[-1]
        if state["index"] >= len(state["entries"]):
            self._dl_iterate_states.pop()
            m.set_reg(0, 0)
            m.set_reg(30, state["saved_lr"])
            m.substitute("dl-iterate-phdr", images=state["index"], callback_result=0)
            return None
        info_addr = state["entries"][state["index"]]
        m.set_reg(0, info_addr)
        m.set_reg(1, 64)
        m.set_reg(2, state["data"])
        m.set_reg(30, self._dl_return_stub)
        m.tail_call(state["callback"])
        return None

    def _dl_iterate_return(self, m):
        state = self._dl_iterate_states[-1]
        result = m.reg(0)
        state["index"] += 1
        if result or state["index"] >= len(state["entries"]):
            self._dl_iterate_states.pop()
            m.set_reg(0, result)
            m.set_reg(30, state["saved_lr"])
            m.substitute("dl-iterate-phdr", images=state["index"], callback_result=result)
            return None
        return self._dl_iterate_next(m)

    def _linker_shared_globals(self, m):
        # libc initializes linker-owned pointers inside this struct; zeroing
        # it is an explicit model, not a reconstruction of the linker state.
        if self.shared_globals is None:
            self.shared_globals = m.alloc(0x1000)
            # Android 13 bionic __libc_init_common copies init_environ from
            # +0x638 into environ. Even an empty environment needs a NULL
            # terminator that native callers walking char **environ can read.
            entries = [m.alloc(f"{key}={value}".encode() + b"\0")
                       for key, value in sorted(self.environ.items())]
            entries.append(0)
            envp = m.alloc(struct.pack(f"<{len(entries)}Q", *entries))
            m.wq(self.shared_globals + 0x638, envp)
            # libc's getauxval reads the AT_* pair vector from offset 0x418
            # of linkers' shared globals (confirmed in this libc's getauxval).
            auxv_values = dict(self.auxv)
            if 25 not in auxv_values:  # AT_RANDOM must point at 16 in-emulator image bytes.
                auxv_values[25] = m.alloc(self.rng.randbytes(16))
                m.substitute("auxv-AT_RANDOM", source="deterministic synthetic environment seed")
            pairs = [(key, value) for key, value in sorted(auxv_values.items()) if key]
            pairs.append((0, 0))
            auxv = m.alloc(b"".join(struct.pack("<QQ", key, value) for key, value in pairs))
            m.wq(self.shared_globals + 0x418, auxv)
            # Android 13 bionic StaticTlsLayout (linker_shared_globals+0x450):
            # offset_=0x3050 (0x3000 bionic_tls + 0x48 TCB + 8 libc TLS),
            # alignment_=8, offset_bionic_tcb_=0, offset_bionic_tls_=0x48.
            layout_size = 0x3050 if self.scheduler is None else m.tls_static_end + 0x20
            m.wq(self.shared_globals + 0x450, layout_size)
            m.wq(self.shared_globals + 0x458, 8)
            m.wq(self.shared_globals + 0x468, 0)
            m.wq(self.shared_globals + 0x470, 0x48)
        return self.shared_globals

    def _dlopen(self, m, *, namespace=None):
        if self.loader is None:
            raise Unsupported("dlopen without explicit loaded dependencies")
        pointer = m.reg(0)
        name = "" if pointer == 0 else m.cstr(pointer).decode()
        leaf = name.rsplit("/", 1)[-1]
        platform = self.linker.platform_libraries if self.linker else None
        if platform and leaf in platform.libraries and not platform.accepts(name, leaf):
            self._set_dlerror_text(name + ": path is absent from the workspace")
            return 0
        if platform and leaf in self.linker.apk_archive_paths and not self.linker.can_load(name, leaf):
            self._set_dlerror_text(name + ": path is absent from the APK workspace")
            return 0
        if name == "":
            return 0xD1FF  # RTLD_DEFAULT-like handle for the manifest's global scope.
        for i, image in enumerate(self.loader.images.values()):
            if name in (image.key, image.elf.name, image.elf.soname) or leaf in (image.elf.name, image.elf.soname):
                if self.linker:
                    return self.linker.start(self.linker.open_image(image.key))
                return IMAGE_HANDLES[i]
        for i, library in enumerate(self.model_libraries):
            if name == library or leaf == library:
                return 0xD200 + i
        if self.linker and self.linker.can_load(name, leaf) and not m.reg(1) & 4:  # RTLD_NOLOAD
            return self.linker.start(self.linker.load(leaf, namespace=namespace))
        self.dlerror_text = (name + ": library not supplied").encode() + b"\0"
        m.substitute("dlopen-missing", name=name, result="NULL")
        return 0

    def _exported_namespace(self, m):
        namespaces = self.linker.namespaces if self.linker else None
        if namespaces is None:
            raise Unsupported("Android exported namespaces require a platform linker configuration")
        name = m.cstr(m.reg(0), 256).decode()
        handle = namespaces.handles.get(name, 0)
        m.substitute("android-exported-namespace", name=name, found=bool(handle))
        return handle

    def _get_ld_library_path(self, m):
        namespaces = self.linker.namespaces if self.linker else None
        paths = namespaces.search_paths("default") if namespaces else "/system/lib64"
        data = paths.encode() + b"\0"
        if len(data) > m.reg(1):
            raise ExecutionError("android_get_LD_LIBRARY_PATH buffer is too small")
        m.write(m.reg(0), data)
        m.substitute("android-ld-library-path", paths=paths)
        return 0

    def _set_application_target_sdk(self, m):
        sdk = m.reg(0) & 0xFFFFFFFF
        if sdk >= 1 << 31:
            sdk -= 1 << 32
        self.application_target_sdk = sdk or 33
        m.substitute("android-target-sdk", target_sdk=self.application_target_sdk)
        # Bionic's libc_shared_globals places the target-SDK hook immediately
        # before init_progname (0x630) and init_environ (0x638).
        hook = m.rq(self.shared_globals + 0x628) if self.shared_globals is not None else 0
        if hook:
            m.set_reg(0, self.application_target_sdk)
            m.tail_call(hook)
        return 0

    def _create_namespace(self, m):
        if not self.linker or not self.linker.namespaces:
            raise Unsupported("Android classloader namespaces need a pinned platform")

        def arg(index, limit=4096):
            return m.cstr(m.reg(index), limit).decode() if m.reg(index) else ""

        try:
            name = arg(0, 256)
            handle = self.linker.namespaces.create(name, arg(1), arg(2), m.reg(3), arg(4), m.reg(5))
        except UnicodeDecodeError:
            self._set_dlerror_text("invalid UTF-8 in Android classloader namespace")
            return 0
        except ArtifactError as error:
            self._set_dlerror_text(str(error))
            return 0
        namespace = self.linker.namespaces.names[handle]
        m.substitute("android-namespace-create", name=name, handle=hex(handle),
                     search_paths=self.linker.namespaces.search_paths(namespace))
        return handle

    def _link_namespaces(self, m):
        if not self.linker or not self.linker.namespaces:
            raise Unsupported("Android namespace links need a pinned platform")
        source, target, libraries = m.reg(0), m.reg(1), m.reg(2)
        if not libraries:
            self._set_dlerror_text("missing Android namespace library list")
            return 0
        try:
            self.linker.namespaces.link(source, target, m.cstr(libraries, 16384).decode())
        except UnicodeDecodeError:
            self._set_dlerror_text("invalid UTF-8 in Android namespace library list")
            return 0
        except ArtifactError as error:
            self._set_dlerror_text(str(error))
            return 0
        m.substitute("android-namespace-link", source_namespace=hex(source), target_namespace=hex(target))
        return 1

    def _android_dlopen_ext(self, m):
        ext = m.reg(2)
        if not ext or not m.rq(ext):
            return self._dlopen(m)
        flags = m.rq(ext)
        if not self.linker or not self.linker.namespaces or flags & ~0x243:
            raise Unsupported(f"Android dlopen extension flags {flags:#x} not modeled")
        path = m.cstr(m.reg(0), 4096).decode()
        if flags & 0x43:  # RESERVED_ADDRESS, RESERVED_ADDRESS_HINT or FORCE_LOAD.
            # The workspace linker has one mapping per SONAME at its own
            # load bias. ART can retry OAT files through its own ELF loader.
            reason = "workspace linker cannot provide the requested load address or a second image"
            self._set_dlerror_text(path + ": " + reason)
            m.substitute("android-dlopen-ext-unavailable", name=path, flags=hex(flags), reason=reason)
            return 0
        handle = m.rq(ext + 40)
        namespace = self.linker.namespaces.names.get(handle)
        soname = path.rsplit("/", 1)[-1]
        if not self.linker.can_load(path, soname):
            self._set_dlerror_text(path + ": library is absent from the pinned workspace")
            m.substitute("android-namespace-missing", name=path, namespace=namespace)
            return 0
        if not self.linker.allows_namespace_load(handle, path, soname):
            self._set_dlerror_text(path + ": library is not visible in the requested namespace")
            m.substitute("android-namespace-denied", name=path, namespace=namespace)
            return 0
        m.substitute("android-namespace-load", name=path, namespace=namespace)
        return self._dlopen(m, namespace=handle)

    def _dlerror(self, m):
        if self.dlerror_text is None:
            return 0
        data, self.dlerror_text = self.dlerror_text, None
        return m.alloc(data)

    def _set_dlerror_text(self, text):
        self.dlerror_text = text.encode() + b"\0"

    def _dlclose(self, m):
        handle = m.reg(0)
        images = list(self.loader.images.values()) if self.loader is not None else []
        index = IMAGE_INDEX.get(handle, -1)
        valid = (handle in (0, 0xD1FF) or 0 <= index < len(images)
                 or 0xD200 <= handle < 0xD200 + len(self.model_libraries))
        if not valid:
            self._set_dlerror_text("invalid dlopen handle")
            m.substitute("dlclose", handle=hex(handle), result=-1)
            return self.error(22)
        if self.linker and 0 <= index < len(images):
            image = images[index]
            if not image.references:
                self._set_dlerror_text("closed dlopen handle")
                return self.error(22)
            image.references -= 1
        m.substitute("dlclose", handle=hex(handle), result=0, unloaded=False)
        return 0

    def _dlvsym(self, m):
        if m.reg(2):
            raise Unsupported("dlvsym version selection not modeled")
        return self._dlsym(m)

    def _dladdr(self, m):
        if self.loader is None:
            raise Unsupported("dladdr without loader")
        address, info = m.reg(0), m.reg(1)
        if not info:
            raise ExecutionError("dladdr with NULL Dl_info pointer")
        found = None
        for image in self.loader.images.values():
            end = max((image.base + segment.vaddr + segment.memsz for segment in image.elf.loads), default=image.base)
            if image.base <= address < end:
                found = image
                break
        if found is None:
            m.write(info, bytes(32))
            m.substitute("dladdr", address=hex(address), result=0)
            return 0
        offset = address - found.base
        covering, nearest = None, None
        for item in found.elf.symbols:
            if (not item.defined or not item.name or item.visibility in (1, 2) or
                    item.info >> 4 not in (1, 2) or item.info & 15 in (6, 10) or item.value > offset):
                continue
            if item.size and offset < item.value + item.size:
                if covering is None or item.value > covering.value:
                    covering = item
            if item.info & 15 == 2 and (nearest is None or item.value > nearest.value):
                nearest = item
        symbol = covering or nearest
        if found.key not in self.dladdr_names:
            self.dladdr_names[found.key] = m.alloc(getattr(found, "guest_path", found.elf.name).encode() + b"\0")
        name_pointer = self.dladdr_names[found.key]
        symbol_name, symbol_address = 0, 0
        if symbol is not None:
            key = (found.key, symbol.index)
            if key not in self.dladdr_names:
                self.dladdr_names[key] = m.alloc(symbol.name.encode() + b"\0")
            symbol_name = self.dladdr_names[key]
            symbol_address = found.base + symbol.value
        m.write(info, struct.pack("<QQQQ", name_pointer, found.base, symbol_name, symbol_address))
        m.substitute("dladdr", address=hex(address), image=found.key,
                     symbol=symbol.name if symbol is not None else None, result=1)
        return 1

    def _dlsym(self, m):
        if self.loader is None:
            raise Unsupported("dlsym without loader")
        name = m.cstr(m.reg(1)).decode()
        handle = m.reg(0)
        if handle in (0, 0xD1FF):
            if self.linker and name not in self.loader.runtime_first:
                provider = self.loader._find_provider(name)
                if provider and provider[1].info & 15 == 10:
                    return self.linker.start(self.loader.ifunc_steps(*provider))
            address, _ = self.loader.resolve(name)
        elif handle == (1 << 64) - 1:
            raise Unsupported("dlsym RTLD_NEXT scope")
        elif 0xD200 <= handle < 0xD200 + len(self.model_libraries):
            library = list(self.model_libraries)[handle - 0xD200]
            address = self.resolve(name) if name in self.model_libraries[library] else None
        else:
            images = list(self.loader.images.values())
            index = IMAGE_INDEX.get(handle, -1)
            if not 0 <= index < len(images):
                raise ExecutionError("invalid dlopen handle")
            image = images[index]
            if self.linker and not image.references:
                self._set_dlerror_text("closed dlopen handle")
                return 0
            symbol = next((s for s in self.loader._symbols_for(image).get(name, ())
                           if not (image.elf.versions[s.index] or {}).get("hidden")), None)
            if name in self.loader.runtime_first and (symbol is not None or not self.native_art):
                address = self.resolve(name)
            elif symbol is None:
                address = None
            elif symbol.info & 15 == 10:
                if self.linker:
                    return self.linker.start(self.loader.ifunc_steps(image, symbol))
                address = self.loader.resolve_ifunc(image, symbol)
            elif symbol.info & 15 == 6:
                address = self.loader.tls_address(image.tls_id, symbol.value)
            else:
                address = image.symbol_address(symbol)
        if address is None:
            self.dlerror_text = (name + ": symbol not supplied").encode() + b"\0"
            m.substitute("dlsym-missing", symbol=name, result="NULL")
            return 0
        return address

    def _getsockopt(self, fd, level, option, output, length):
        record = self.fds.get(fd)
        if record is None or record["flags"] & O_PATH:
            return -9  # EBADF
        if not record.get("socket"):
            return -88  # ENOTSOCK
        m = self.m
        if not m.contains(length, 4, 3):
            return -14  # EFAULT
        count, = struct.unpack("<i", m.read(length, 4))
        if count < 0:
            return -22  # EINVAL
        options = {3: record["type"] & 15, 4: 0, 38: record["protocol"], 39: record["domain"]}
        if level != 1 or option not in options:
            return -92  # ENOPROTOOPT
        count = min(4, count)
        if count:
            if not m.contains(output, count, 2):
                return -14
            m.write(output, struct.pack("<I", options[option])[:count])
        m.write(length, struct.pack("<I", count))
        return 0

    def handle(self, m, explicit=False):
        return self.syscall(m, explicit)

    def syscall(self, m, explicit=False):
        domain = self.binder_domain
        number = m.reg(0) if explicit else m.reg(8)
        # BinderProcess owns its own transaction lock.  Avoid taking the
        # shared syscall lock around binder ioctl so local service handlers can
        # issue nested calls without retaining the outer domain lock.
        if domain is not None and domain.shared and number == 29:
            result = self._syscall(m, explicit)
        elif domain is not None and domain.shared:
            with domain.lock():
                result = self._syscall(m, explicit)
                if domain.shared_files:
                    domain.notify()
        else:
            result = self._syscall(m, explicit)
        if not explicit and result == -1:
            code, = struct.unpack("<i", m.read(self.errno, 4))
            return -code
        return result

    def _syscall(self, m, explicit):
        number = m.reg(0) if explicit else m.reg(8)
        args = [m.reg(i + (1 if explicit else 0)) for i in range(6)]
        m.substitute("syscall", number=number, args=[hex(value) for value in args[:4]])
        if 19 <= number <= 22:
            if number == 19:  # eventfd2
                result = eventpoll.eventfd(self, *args[:2])
            elif number == 20:  # epoll_create1
                result = eventpoll.create(self, args[0])
            elif number == 21:  # epoll_ctl
                result = eventpoll.control(self, *args[:4])
            else:  # epoll_pwait
                timeout = args[3] & 0xFFFFFFFF
                if timeout >= 1 << 31:
                    timeout -= 1 << 32
                result = eventpoll.wait(self, *args[:3], timeout, args[4], explicit=explicit)
            return self.error(-result) if result == -1 or explicit and result < 0 else result
        if self.scheduler:
            if number == 220:
                result = self.scheduler.clone(*args[:5])
                return self.error(-result) if explicit and result < 0 else result
            if number == 98:
                result = self.scheduler.futex(*args, explicit=explicit)
                return self.error(-result) if explicit and result < 0 else result
            if number == 137:  # rt_sigtimedwait.
                result = self.scheduler.wait_signal(*args[:4], explicit=explicit)
                return self.error(-result) if explicit and result < 0 else result
            if number in (129, 130, 131):  # kill, tkill, tgkill within the guest.
                if number == 129:
                    if args[0] not in (0, self.pid):
                        return -3
                    result = self.scheduler.send_process_signal(args[1])
                    return self.error(-result) if explicit and result < 0 else result
                elif number == 130:
                    tid, signal = args[0], args[1]
                else:
                    if args[0] != self.pid:
                        return -3
                    tid, signal = args[1:3]
                result = self.scheduler.send_signal(tid, signal, code=-6)
                return self.error(-result) if explicit and result < 0 else result
            if number == 136:  # rt_sigpending.
                if args[1] != 8:
                    return -22
                if not m.contains(args[0], 8, 2):
                    return -14
                pending = {signal for signal, _ in self.scheduler.current.signals}
                m.wq(args[0], sum(1 << (signal - 1) for signal in pending))
                return 0
            if number in (101, 115):  # nanosleep / clock_nanosleep.
                result = self.scheduler.sleep(1, 0, args[0], explicit=explicit) if number == 101 else (
                    self.scheduler.sleep(*args[:3], explicit=explicit))
                return self.error(-result) if explicit and result < 0 else result
            if number == 124:
                return self.scheduler.yield_current()
            if number == 96:  # set_tid_address.
                self.scheduler.current.clear_tid = args[0]
                return self._active_tid
            if number == 93:  # exit, one thread.
                return self.scheduler.exit_current(args[0] & 0xFF)
            if number == 94:  # exit_group.
                raise ExecutionError(f"guest process exited with status {args[0] & 0xFF}")
        if number == 124 and self.env.get("single_thread"):
            return self._yield_thread(m)
        if number == 17:  # AArch64 getcwd. The guest process has a fixed cwd of /.
            if args[1] < 2:
                return -34  # ERANGE
            if not m.contains(args[0], 2, 2):
                return -14
            m.write(args[0], b"/\0")
            return 2
        if number == 29:  # ioctl
            record = self.fds.get(args[0])
            if not record or record.get("flags", 0) & O_PATH:
                return -9
            if "binder" in record:
                result = record["binder"].ioctl(args[1] & 0xFFFFFFFF, args[2], explicit=explicit,
                                               nonblocking=bool(record["flags"] & 0x800))
                return self.error(-result) if result == -1 or explicit and result < 0 else result
            area = record.get("file", {}).get("ashmem")
            if area is None:
                return -25
            return ashmem.ioctl(m, area, args[1] & 0xffffffff, args[2])
        if number in (43, 44):  # AArch64 statfs / fstatfs.
            query = mounts.statfs if number == 43 else mounts.fstatfs
            result = query(self, *args[:2])
            return self.error(-result) if explicit and result < 0 else result
        if number in (82, 83):  # fsync / fdatasync on the guest's in-memory filesystem.
            fd = args[0]
            record = self.fds.get(fd)
            if record is None or record.get("flags", 0) & O_PATH:
                return self.error(9) if explicit else -9
            file = record.get("file", {})
            if file.get("mode", 0) & 0o170000 not in (0o100000, 0o040000):
                return self.error(22) if explicit else -22
            self._sync_file_mmaps(fd=fd)
            return 0
        if number == 48:  # AArch64 faccessat.
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C:
                return -9  # Only AT_FDCWD is modeled.
            if args[3] != 0 or args[2] & ~7:
                return -22
            try:
                path = self._vfs_path(m, args[1])
            except ExecutionError:
                return -14
            return self._access(path, args[2])
        if number == 78:  # readlinkat
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C:
                return -9
            return self._readlink(self._vfs_path(m, args[1]), args[2], args[3])
        if number == 34:  # AArch64 mkdirat.
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C:
                return -9
            try:
                path = self._vfs_path(m, args[1])
            except ExecutionError:
                return -14
            if path in self.files or path in self.directories:
                return -17
            if posixpath.dirname(path) not in self.directories:
                return -2
            self.directories.add(path)
            m.substitute("vfs-mkdir", path=path, mode=args[2] & 0o7777)
            return 0
        if number == 35:  # AArch64 unlinkat.
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C:
                return -9
            try:
                path = self._vfs_path(m, args[1])
            except ExecutionError:
                return -14
            flags = args[2]
            if self.vfs.protected(path):
                return -30
            if flags & ~0x200:
                return -22
            if flags & 0x200:
                if path in self.directories and path != "/":
                    if any(file.startswith(path + "/") for file in self.files) or any(d != path and d.startswith(path + "/") for d in self.directories):
                        return -39
                    self.directories.remove(path)
                    return 0
                return -20 if path in self.files else -2
            if path not in self.files:
                return -21 if path in self.directories else -2
            del self.files[path]
            return 0
        if number == 79:  # AArch64 newfstatat.
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C or args[3] not in (0, 0x100):
                return -22
            try:
                path = self._vfs_path(m, args[1])
            except ExecutionError:
                return -14
            return self._stat_raw(path, args[2], bool(args[3] & 0x100))
        if number == 80:  # AArch64 fstat.
            if args[0] not in self.fds:
                return -9
            self._stat_record(self.fds[args[0]]["file"], args[1])
            return 0
        if number == 278:  # AArch64 getrandom.
            pointer, size, flags = args[:3]
            if flags & ~1:
                return -22
            if size > 16 * 1024 * 1024:
                raise ExecutionError("getrandom size budget")
            data = self._entropy_buffer("getrandom", m, size)
            m.write(pointer, self.rng.randbytes(size) if data is None else data)
            return size
        if number == 163:  # AArch64 getrlimit.
            resource, pointer = args[0], args[1]
            if resource not in self.rlimits:
                raise Unsupported(f"rlimit resource {resource} not supplied")
            current, maximum = self.rlimits[resource]
            m.write(pointer, struct.pack("<QQ", current, maximum))
            return 0
        if number == 164:  # AArch64 setrlimit.
            resource, pointer = args[0], args[1]
            if resource not in self.rlimits:
                raise Unsupported(f"rlimit resource {resource} not supplied")
            current, maximum = struct.unpack("<QQ", m.read(pointer, 16))
            if current > maximum:
                return -22
            self.rlimits[resource] = (current, maximum)
            return 0
        if number == 59:  # AArch64 pipe2: anonymous in-process FIFO pair with bounded buffering.
            pointer, flags = args[0], args[1] & 0xFFFFFFFF
            if flags & ~(0x800 | 0x80000):  # O_NONBLOCK | O_CLOEXEC
                return -22
            if pointer == 0:
                return -14
            read_fd = self.next_fd
            write_fd = read_fd + 1
            while write_fd in self.fds:
                write_fd += 1
            self.next_fd = write_fd + 1
            while self.next_fd in self.fds:
                self.next_fd += 1
            pipe = {"buffer": bytearray(), "read_closed": False, "write_closed": False}
            nonblock = flags & 0x800
            for fd, is_read in ((read_fd, True), (write_fd, False)):
                self.fds[fd] = {
                    "pipe": pipe, "read": is_read,
                    "flags": (0 if is_read else 1) | nonblock | (flags & 0x80000),
                    "file": {"content": bytearray(), "mtime": self.now // 10**9,
                             "mode": 0o010600, "inode": 0},
                }
            m.write(pointer, struct.pack("<ii", read_fd, write_fd))
            m.substitute("pipe2-modeled", read_fd=read_fd, write_fd=write_fd, flags=hex(flags),
                         buffering="in-process byte queue, no kernel wait queue")
            return 0
        if number in (172, 178):
            return self.pid if number == 172 else self._active_tid
        if number == 160:  # AArch64 uname, six 65-byte UTS fields.
            if not m.contains(args[0], 6 * 65, 2):
                return -14
            release = self.env.get("kernel_release", "5.15.0")
            if not isinstance(release, str) or len(release.encode()) > 64 or "\0" in release:
                raise ArtifactError("invalid guest kernel release")
            fields = ("Linux", "localhost", release, "#1 SMP PREEMPT", "aarch64", "(none)")
            m.write(args[0], b"".join(value.encode().ljust(65, b"\0") for value in fields))
            return 0
        if number in (140, 141):  # AArch64 setpriority / getpriority.
            which, who = (value & 0xffffffff for value in args[:2])
            if which > 2:
                return -22
            if which == 0:
                tids = (who or self._active_tid,)
                if tids[0] not in self._priorities:
                    return -3
            else:
                if who not in (0, self.pid if which == 1 else self.uid):
                    return -3
                tids = tuple(self._priorities)
            if number == 141:
                return 20 - min(self._priorities[tid] for tid in tids)
            nice = args[2] & 0xffffffff
            if nice >= 1 << 31:
                nice -= 1 << 32
            requested = min(19, max(-20, nice))
            if self.uid and any(requested < self._priorities[tid] for tid in tids):
                return -13  # EACCES for priority elevation in an unprivileged guest.
            for tid in tids:
                self._priorities[tid] = requested
            return 0
        if number == 32:  # AArch64 flock: uncontended single-process advisory lock.
            fd, operation = args[0], args[1]
            if fd not in self.fds or self.fds[fd]["flags"] & O_PATH:
                return -9
            if (operation & ~4) not in (1, 2, 8):  # LOCK_SH / LOCK_EX / LOCK_UN plus optional LOCK_NB.
                return -22
            m.substitute("flock", fd=fd, operation=operation, result=0)
            return 0
        if number == 167:  # AArch64 prctl.
            option = args[0] & 0xFFFFFFFF
            if option == 15:  # PR_SET_NAME
                self.thread_name = m.strn(args[1], 16)[:15]
                m.substitute("prctl", option="PR_SET_NAME", name=self.thread_name.decode("utf-8", "replace"))
                return 0
            if option == 16:  # PR_GET_NAME
                m.write(args[1], (self.thread_name + bytes(16))[:16])
                m.substitute("prctl", option="PR_GET_NAME")
                return 0
            if option == 0x53564D41:  # PR_SET_VMA (Android anonymous VMA naming).
                if args[1] != 0:
                    return -22
                name = m.strn(args[4], 128).decode("utf-8", "replace") if args[4] else ""
                m.substitute("prctl-vma-name", address=hex(args[2]), length=hex(args[3]), name=name)
                return 0
            if option == 3:  # PR_GET_DUMPABLE
                return 1
            if option in (4, 38):  # PR_SET_DUMPABLE / PR_SET_NO_NEW_PRIVS
                m.substitute("prctl", option=hex(option), value=args[1], result=0)
                return 0
            if option == 39:  # PR_GET_NO_NEW_PRIVS
                return 0
            raise Unsupported(f"prctl option {option:#x} not modeled")
        if number in (174, 175, 176, 177):
            return self.uid
        if number == 169:
            return self._gettimeofday(args[0], args[1])
        if number == 113:  # AArch64 clock_gettime, not the x86 syscall number.
            return self._clock(args[0], args[1])
        if number == 63:
            return self._read(*args[:3])
        if number == 38:  # AArch64 renameat.
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C or args[2] & 0xFFFFFFFF != 0xFFFFFF9C:
                return -9
            try:
                old = self._vfs_path(m, args[1])
                new = self._vfs_path(m, args[3])
            except ExecutionError:
                return -14
            if self.vfs.protected(old) or self.vfs.protected(new):
                return -30
            if old not in self.files and old not in self.directories:
                return -2
            if old == "/" or new == "/" or old == new:
                return 0 if old == new else -22
            if posixpath.dirname(new) not in self.directories:
                return -2
            if old in self.files:
                if new in self.directories:
                    return -21
                self.files[new] = self.files.pop(old)
                return 0
            if new.startswith(old + "/"):
                return -22
            if any(f.startswith(old + "/") for f in self.files) or any(d.startswith(old + "/") for d in self.directories):
                if new in self.directories or new in self.files:
                    return -39 if new in self.directories else -21
            if new in self.files:
                return -21
            if new in self.directories:
                if any(f.startswith(new + "/") for f in self.files) or any(d != new and d.startswith(new + "/") for d in self.directories):
                    return -39
                self.directories.remove(new)
            moved_dirs = [d for d in self.directories if d == old or d.startswith(old + "/")]
            for d in moved_dirs:
                self.directories.remove(d)
            for d in moved_dirs:
                self.directories.add(new + d[len(old):])
            moved_files = [(f, data) for f, data in self.files.items() if f.startswith(old + "/")]
            for f, data in moved_files:
                del self.files[f]
                self.files[new + f[len(old):]] = data
            return 0
        if number == 46:  # AArch64 ftruncate on a writable VFS file.
            fd, length = args[0], args[1]
            if length >= 1 << 63:
                length -= 1 << 64
            if fd not in self.fds or self.fds[fd]["flags"] & O_PATH:
                return -9
            record = self.fds[fd]
            if record.get("directory"):
                return -22
            if not record["flags"] & 3:
                return -22
            if not 0 <= length <= 16 * 1024 * 1024:
                return -22
            content = record["file"]["content"]
            if length < len(content):
                memory.trim_cache(record["file"], length)
                record["file"]["content"] = content[:length]
            elif length > len(content):
                memory.trim_cache(record["file"], len(content))
                self.vfs.writable_content(record["file"]).extend(bytes(length - len(content)))
            return 0
        if number == 53:  # AArch64 fchmodat.
            if args[0] & 0xFFFFFFFF != 0xFFFFFF9C or args[3] not in (0, 0x100):
                return -22
            try:
                path = self._vfs_path(m, args[1])
            except ExecutionError:
                return -14
            mode = args[2] & 0o7777
            if self.vfs.protected(path):
                return -30
            if path in self.directories:
                return 0
            if path not in self.files:
                return -2
            self.files[path]["mode"] = 0o100000 | mode
            return 0
        if number == 61:  # AArch64 getdents64.
            return self._getdents64(args[0], args[1], args[2])
        if number == 62:  # AArch64 lseek.
            fd, offset, whence = args[:3]
            record = self.fds.get(fd)
            if record is None or record["flags"] & O_PATH:
                return -9
            if "pipe" in record or "eventfd" in record or "epoll" in record:
                return -29  # ESPIPE
            area = record.get("file", {}).get("ashmem")
            if area is None and record.get("file", {}).get("device"):
                return 0
            if offset >= 1 << 63:
                offset -= 1 << 64
            if record.get("directory"):
                # rewinddir(3) uses lseek(fd, 0, SEEK_SET); cookies stay harness-internal.
                if whence == 0 and offset == 0:
                    record["dir_index"] = 0
                    return 0
                return -22
            if whence not in (0, 1, 2):
                return -22
            length = area["size"] if area else len(record["file"]["content"])
            base = (0, record["position"], length)[whence]
            position = base + offset
            if not 0 <= position <= max(16 * 1024 * 1024, length):
                return -22
            record["position"], record["eof"] = position, False
            return position
        if number == 67:  # pread64 leaves the open description offset unchanged
            fd, pointer, size, offset = args[:4]
            entry = self.fds.get(fd)
            if not entry or entry["flags"] & O_PATH or entry["flags"] & 3 == 1:
                return -9
            if "pipe" in entry or "eventfd" in entry or "epoll" in entry or "file" not in entry:
                return -29
            if offset >= 1 << 63 or size > 16 * 1024 * 1024:
                return -22
            content = memory.read_file(entry["file"], offset, size)
            m.write(pointer, content)
            return len(content)
        if number == 64:
            return self._write(*args[:3])
        if number == 66:  # AArch64 writev
            fd, iov, count = args[:3]
            record = self.fds.get(fd, {})
            channel = LOG_DEVICES.get(record.get("file", {}).get("device"))
            if record.get("flags", 0) & O_PATH or (fd not in (1, 2) and not record.get("logd") and channel is None):
                return -9
            if count > 1024:
                raise ExecutionError("writev iovec budget")
            total = 0
            chunks = []
            for index in range(count):
                base, size = struct.unpack("<QQ", m.read(iov + index * 16, 16))
                if size > 16 * 1024 * 1024 - total:
                    raise ExecutionError("writev size budget")
                chunks.append(m.read(base, size))
                total += size
            if record.get("logd"):
                return self.logcat.datagram(b"".join(chunks))
            if channel is not None:
                return self.logcat.append(channel, b"".join(chunks))
            m.event("target-output", fd=fd, bytes=total)
            return total
        if number == 57:
            return self._close(args[0])
        if number == 23:  # dup
            return self._duplicate(args[0])
        if number == 24:  # dup3
            if args[0] not in self.fds:
                return -9
            if args[2] & ~0x80000:
                return -22
            return self._duplicate(args[0], args[1], fixed=True, cloexec=bool(args[2]))
        if number == 56 and args[0] & 0xFFFFFFFF == 0xFFFFFF9C:
            return self._open(self._vfs_path(m, args[1]), args[2])
        if number == 98:  # AArch64 futex; wake is truthful for one modeled thread.
            uaddr, opcode, value = args[:3]
            base = opcode & 0x7F
            if base == 1:  # FUTEX_WAKE / FUTEX_WAKE_PRIVATE: no waiters exist.
                return 0
            if base == 0:  # FUTEX_WAIT
                current, = struct.unpack("<I", m.read(uaddr, 4))
                if current != value & 0xFFFFFFFF:
                    return -11  # EAGAIN, matching the kernel compare.
                raise Unsupported("futex wait would block the single-thread harness")
            raise Unsupported(f"futex operation {opcode:#x} not modeled")
        if number in (118, 119, 120, 121):  # Non-realtime policies for modeled guest tasks.
            tid = args[0] & 0xffffffff
            if tid & (1 << 31):
                return -22
            tid = tid or self._active_tid
            if tid not in self._schedulers:
                return -3
            if number == 120:
                return self._schedulers[tid]
            params = args[2] if number == 119 else args[1]
            if not params:
                return -22
            if number == 121:
                if not m.contains(params, 4, 2):
                    return -14
                m.write(params, bytes(4))
                return 0
            if not m.contains(params, 4, 1):
                return -14
            policy = (args[1] & 0xffffffff) if number == 119 else self._schedulers[tid]
            if policy in (1, 2) and self.uid:
                return -1  # EPERM, no CAP_SYS_NICE.
            if policy not in (0, 3, 5) or m.read(params, 4) != bytes(4):
                return -22
            self._schedulers[tid] = policy
            return 0
        if number == 123:  # AArch64 sched_getaffinity.
            pid, size, mask = args[:3]
            if pid not in (0, self.pid):
                return -3
            if size < 8:
                return -22
            bits = 0
            for cpu in range(self.cpus):
                bits |= 1 << cpu
            m.wq(mask, bits)
            return 8
        if number == 25:  # AArch64 fcntl; POSIX record locking is uncontended single-process.
            fd, command = args[0], args[1]
            if fd not in self.fds:
                return -9
            record = self.fds[fd]
            if command == 1:  # F_GETFD
                return self.fd_flags.get(fd, int(bool(record.get("flags", 0) & 0x80000)))
            if command == 2:  # F_SETFD
                if args[2] & ~1:
                    return -22
                self.fd_flags[fd] = args[2]
                return 0
            if command == 3:  # F_GETFL
                if record["flags"] & O_PATH:
                    return record["flags"] & (O_PATH | 0x4000 | 0x20000)
                return record["flags"] & (3 | 0x400 | 0x800)
            if command in (0, 1030):  # F_DUPFD / F_DUPFD_CLOEXEC.
                return self._duplicate(fd, args[2], cloexec=command == 1030)
            if record["flags"] & O_PATH:
                return -9
            if command == 4:  # F_SETFL
                if args[2] & ~(0x400 | 0x800):
                    return -22
                record["flags"] = (record["flags"] & ~(0x400 | 0x800)) | (args[2] & (0x400 | 0x800))
                return 0
            if command in (6, 7):  # F_SETLK / F_SETLKW.
                m.substitute("fcntl-lock", fd=fd, command=command, result=0)
                return 0
            raise Unsupported(f"fcntl command {command:#x} not modeled")
        if number == 132:  # AArch64 sigaltstack: record requested stack metadata only.
            current = m.read(args[0], 24) if args[0] else self.altstack
            if args[1]:
                m.write(args[1], self.altstack)
            if args[0]:
                self.altstack = current
            m.substitute("sigaltstack", requested=bool(args[0]), delivery="not modeled")
            return 0
        if number == 134:  # AArch64 rt_sigaction: metadata only, no signal delivery.
            signum, act, oldact, sigsetsize = args[:4]
            if not 1 <= signum <= 64 or sigsetsize != 8 or signum in (9, 19):
                return -22
            if oldact:
                m.write(oldact, self.sigactions.get(signum, bytes(32)))
            if act:
                self.sigactions[signum] = m.read(act, 32)
            m.substitute("signal-action", signum=signum, installed=bool(act), delivery="not modeled")
            return 0
        if number == 135:  # AArch64 rt_sigprocmask.
            how, set_ptr, oldset, sigsetsize = args[:4]
            if sigsetsize != 8 or how not in (0, 1, 2):
                return -22
            if oldset:
                m.wq(oldset, self.sigmask)
            if set_ptr:
                requested = m.rq(set_ptr)
                requested &= ~((1 << (9 - 1)) | (1 << (19 - 1)))
                self.sigmask = self.sigmask | requested if how == 0 else self.sigmask & ~requested if how == 1 else requested
            m.substitute("signal-mask", how=how, delivery="not modeled")
            return 0
        if number == 208:  # setsockopt: private socket buffers retain their modeled defaults.
            record = self.fds.get(args[0])
            return 0 if record and record.get("socket") else -88
        if number == 199:  # AArch64 socketpair: BitTube's private in-process transport.
            domain, stype, protocol, output = args[:4]
            base_type = stype & 15
            if domain != 1 or base_type != 5 or protocol != 0:
                return -97
            if not m.contains(output, 8, 2):
                return -14
            first = self.next_fd
            while first in self.fds:
                first += 1
            second = first + 1
            while second in self.fds:
                second += 1
            if second >= 1 << 20:
                return -24
            self.next_fd = second + 1
            forward = {"buffer": bytearray(), "packets": deque(), "queued": 0,
                       "read_closed": False, "write_closed": False}
            reverse = {"buffer": bytearray(), "packets": deque(), "queued": 0,
                       "read_closed": False, "write_closed": False}
            file = {"content": b"", "mtime": self.now // 10**9, "mode": 0o140600}
            nonblocking = 0x800 if stype & 0x800 else 0
            common = {"socket": True, "domain": domain, "type": base_type, "protocol": protocol,
                      "file": file, "position": 0, "eof": False, "error": 0, "duplex": True}
            self.fds[first] = {**common, "flags": nonblocking, "read": True,
                               "pipe": forward, "write_pipe": reverse}
            self.fds[second] = {**common, "flags": nonblocking | 1, "read": True,
                                "pipe": reverse, "write_pipe": forward}
            for fd in (first, second):
                self.fd_flags[fd] = int(bool(stype & 0x80000))
            m.write(output, struct.pack("<ii", first, second))
            m.substitute("socketpair-modeled", domain=domain, first=first, second=second,
                         transport="shared guest socket")
            return 0
        if number == 198:  # Only an in-memory destination is available to logd sockets.
            domain, stype, protocol = args[0] & 0xFFFFFFFF, args[1], args[2] & 0xFFFFFFFF
            local_log = bool(self.vfs.resolver and domain == 1 and stype & 15 == 2 and protocol == 0)
            if not local_log and domain not in self.allowed_socket_domains:
                m.substitute("socket-denied", domain=domain, type=hex(stype), result="-EACCES")
                return -13
            fd = self.next_fd
            self.next_fd += 1
            while self.next_fd in self.fds:
                self.next_fd += 1
            self.fd_flags[fd] = int(bool(stype & 0x80000))
            self.fds[fd] = {"socket": True, "domain": domain, "type": stype, "protocol": protocol,
                            "flags": 2, "position": 0, "eof": False, "error": 0, "local_log": local_log,
                            "file": {"content": b"", "mode": 0o140777, "mtime": self.now // 10**9}}
            m.substitute("socket-modeled", domain=domain, type=hex(stype), protocol=protocol, fd=fd,
                         transport="offline guest socket")
            return fd
        if number == 203:  # connect(AF_UNIX, SOCK_DGRAM)
            fd, address, size = args[:3]
            record = self.fds.get(fd)
            if not record or not record.get("socket"):
                return -9
            if not record.get("local_log") or not 3 <= size <= 110:
                return -13
            dest = m.read(address, size)
            if dest[:2] != b"\x01\0" or dest[2:].partition(b"\0")[0] != LOGD.encode():
                return -13
            record["logd"] = True
            return 0
        if number == 206:  # AArch64 sendto on explicitly modeled socket domains.
            fd, buffer, length, flags, address, address_length = args
            record = self.fds.get(fd)
            if not record or not record.get("socket"):
                return -9  # EBADF / ENOTSOCK
            if length > 16 * 1024 * 1024:
                raise ExecutionError("sendto payload budget")
            m.read(buffer, length)
            if address != 0:
                if self.offline_network:
                    m.substitute("sendto-offline", fd=fd, domain=record["domain"], length=length,
                                 address=hex(address), address_length=address_length,
                                 result="-ENETUNREACH")
                    return -101
                raise Unsupported("sendto with destination address is not modeled")
            if record.get("local_log") or "pipe" in record:
                return self._write(fd, buffer, length)
            m.substitute("sendto-modeled", fd=fd, domain=record["domain"], length=length,
                         flags=flags, result=length)
            return length
        if number == 207:  # recvfrom on in-process display event channels.
            fd, buffer, length, flags, address, address_length = args
            record = self.fds.get(fd)
            if record is not None and "pipe" in record:
                return self._read(fd, buffer, length)
            if record is None or not record.get("socket"):
                return -9
            return self.error(11)
        if number == 209:  # getsockopt on offline guest descriptors.
            fd, level, option, output, length = args[:5]
            result = self._getsockopt(fd & 0xFFFFFFFF, level & 0xFFFFFFFF, option & 0xFFFFFFFF, output, length)
            return self.error(-result) if explicit and result < 0 else result
        if number == 220:  # AArch64 clone: this harness has no guest thread scheduler.
            if not self.env.get("single_thread", False):
                raise Unsupported("clone requires an explicit thread scheduler model")
            m.substitute("clone-thread-unavailable", flags=hex(args[0]), result="-EAGAIN")
            return -11
        if number in memory.SYSCALLS:
            result = memory.SYSCALLS[number](self, *args)
            return self.error(-result) if explicit and result < 0 else result
        if self.mode == COMPAT:
            m.substitute("compat-unmodeled-syscall", number=number, result=-38)
            return -38
        raise Unsupported(f"unmodeled syscall: {number}")


def compare(left, right):
    for a, b in zip(left, right):
        if a != b:
            return a - b
    return (len(left) > len(right)) - (len(left) < len(right))
