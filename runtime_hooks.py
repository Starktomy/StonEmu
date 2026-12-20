"""Hash-bound declarative runtime hooks for cold-start boundary substitutions.

The adapter owns every RVA and operand tuple; this module only validates and
executes the declared mechanics. It never guesses a missing method or silently
turns invalid memory into zero.
"""
from __future__ import annotations

import io
import struct
import zipfile

from .errors import ArtifactError, ExecutionError
from .io import digest, integer


def _bounded_u64(value, label):
    result = integer(value, label, maximum=(1 << 64) - 1)
    return result


def _vreg_map(raw, label, *, allow_empty=False):
    if not isinstance(raw, dict) or (not raw and not allow_empty):
        raise ArtifactError(label + " must be a nonempty vreg map")
    result = {}
    for key, value in raw.items():
        index = integer(key, label + " vreg index", maximum=255)
        result[index] = _bounded_u64(value, label + " vreg value")
    return result


def _module_spec(raw, label):
    if not isinstance(raw, dict) or set(raw) != {"magic", "total"}:
        raise ArtifactError(label + " needs exact magic and total fields")
    magic = raw["magic"]
    if not isinstance(magic, str) or len(magic) != 8:
        raise ArtifactError(label + " magic must be an 8-character byte hex string")
    try:
        bytes.fromhex(magic)
    except ValueError as error:
        raise ArtifactError(label + " magic is not hex") from error
    total = integer(raw["total"], label + " total", maximum=16 * 1024 * 1024)
    if not total:
        raise ArtifactError(label + " total must be positive")
    return {"magic": magic.lower(), "total": total}


def _handler(elf, row, label):
    if not isinstance(row, dict) or not isinstance(row.get("handler_bytes"), str):
        raise ArtifactError(label + " needs handler_rva and handler_bytes evidence")
    rva = integer(row.get("handler_rva"), label + " handler_rva")
    if rva % 4 or not elf.contains(rva, 4, 1):
        raise ArtifactError(label + " handler_rva is not executable")
    try:
        expected = bytes.fromhex(row["handler_bytes"])
    except (ValueError, TypeError) as error:
        raise ArtifactError(label + " handler_bytes is not hex") from error
    if not expected or len(expected) > 64 or not elf.contains(rva, len(expected), 1):
        raise ArtifactError(label + " handler evidence length is invalid")
    if elf.at(rva, len(expected)) != expected:
        raise ArtifactError(label + " handler evidence bytes mismatch")
    return rva


def validate_runtime_hooks(document, elf):
    hooks = document.get("runtime_hooks")
    if hooks is None:
        return
    if not isinstance(hooks, dict) or hooks.get("schema") != 1:
        raise ArtifactError("runtime_hooks schema must be 1")
    if not isinstance(hooks.get("source"), str) or not hooks["source"].strip():
        raise ArtifactError("runtime_hooks needs a source description")
    rewrites = hooks.get("vm_call_rewrites", [])
    actions = hooks.get("vm_enter_actions", [])
    if not isinstance(rewrites, list) or len(rewrites) > 16:
        raise ArtifactError("vm_call_rewrites must be a bounded list")
    if not isinstance(actions, list) or len(actions) > 16:
        raise ArtifactError("vm_enter_actions must be a bounded list")
    names = set()
    for index, row in enumerate(rewrites):
        label = f"vm_call_rewrites[{index}]"
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"]:
            raise ArtifactError(label + " needs a name")
        if row["name"] in names:
            raise ArtifactError("runtime hook names must be unique")
        names.add(row["name"])
        _handler(elf, row, label)
        _vreg_map(row.get("match_vregs"), label + " match_vregs")
        _vreg_map(row.get("replace_vregs"), label + " replace_vregs", allow_empty=True)
        integer(row.get("context_vreg"), label + " context_vreg", maximum=255)
        integer(row.get("context_size", 512), label + " context_size", maximum=65536)
        env_key = row.get("context_string_env")
        if not isinstance(env_key, str) or not env_key:
            raise ArtifactError(label + " needs context_string_env")
        if type(row.get("once", True)) is not bool:
            raise ArtifactError(label + " once must be boolean")
        branch = row.get("after_call_branch")
        if branch is not None:
            if not isinstance(branch, dict):
                raise ArtifactError(label + " after_call_branch must be an object")
            _handler(elf, branch, label + " after_call_branch")
            _module_spec(branch.get("module"), label + " after_call_branch module")
            integer(branch.get("vpc_offset"), label + " after_call_branch vpc_offset", maximum=0xFFFFFFFF)
            integer(branch.get("vreg"), label + " after_call_branch vreg", maximum=255)
            _u64_signed(branch.get("expected"), label + " after_call_branch expected")
            _u64_signed(branch.get("replace"), label + " after_call_branch replace")
    for index, row in enumerate(actions):
        label = f"vm_enter_actions[{index}]"
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"]:
            raise ArtifactError(label + " needs a name")
        if row["name"] in names:
            raise ArtifactError("runtime hook names must be unique")
        names.add(row["name"])
        if row.get("kind") != "apk-entry-view":
            raise ArtifactError(label + " kind must be apk-entry-view")
        _handler(elf, row, label)
        _module_spec(row.get("module"), label + " module")
        offsets = row.get("offsets")
        if not isinstance(offsets, list) or not 1 <= len(offsets) <= 64:
            raise ArtifactError(label + " offsets must be a bounded integer list")
        for value in offsets:
            integer(value, label + " offset", maximum=0xFFFFFFFF)
        restore_offsets = row.get("restore_offsets", [])
        if not isinstance(restore_offsets, list) or len(restore_offsets) > 64:
            raise ArtifactError(label + " restore_offsets must be a bounded integer list")
        for value in restore_offsets:
            integer(value, label + " restore offset", maximum=0xFFFFFFFF)
        if {integer(value, "offset", maximum=0xFFFFFFFF) for value in offsets} & {
                integer(value, "restore offset", maximum=0xFFFFFFFF) for value in restore_offsets}:
            raise ArtifactError(label + " offsets and restore_offsets must be disjoint")
        if not isinstance(row.get("vfs_path_env"), str) and not isinstance(row.get("vfs_path"), str):
            raise ArtifactError(label + " needs vfs_path_env or vfs_path")
        entry = row.get("entry")
        if (not isinstance(entry, str) or not entry or "\0" in entry or entry.startswith("/") or
                ".." in entry.split("/")):
            raise ArtifactError(label + " entry must be a safe relative ZIP name")
        if type(row.get("once", True)) is not bool:
            raise ArtifactError(label + " once must be boolean")
        if "activate_on" in row and (not isinstance(row["activate_on"], str) or not row["activate_on"]):
            raise ArtifactError(label + " activate_on must be a nonempty hook name")
    for row in list(rewrites) + list(actions):
        if "activate_on" in row and row["activate_on"] not in names:
            raise ArtifactError("activate_on references an unknown runtime hook")


def _u64_signed(value, label):
    if type(value) is not int or not -(1 << 63) <= value < (1 << 63):
        raise ArtifactError(label + " must fit a signed 64-bit integer")
    return value


def _build_entry_view(apk_bytes, entry):
    try:
        with zipfile.ZipFile(io.BytesIO(apk_bytes)) as source:
            info = source.getinfo(entry)
            data = source.read(entry)
            compress_type = info.compress_type
            external_attr = info.external_attr
    except (KeyError, zipfile.BadZipFile, OSError) as error:
        raise ExecutionError("runtime hook APK entry unavailable: " + entry) from error
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as view:
        item = zipfile.ZipInfo(entry, date_time=(1980, 1, 1, 0, 0, 0))
        item.compress_type = compress_type
        item.external_attr = external_attr
        item.create_system = 0
        view.writestr(item, data)
    return target.getvalue()


class RuntimeHooks:
    def __init__(self, machine, android, image, adapter):
        self.m, self.android, self.image, self.adapter = machine, android, image, adapter
        self.config = adapter["runtime_hooks"]
        self._modules = {}
        self._rewrites = {row["name"]: row for row in self.config.get("vm_call_rewrites", [])}
        self._actions = {row["name"]: row for row in self.config.get("vm_enter_actions", [])}
        self._installed = set()
        self._activated = set()

    def names(self):
        return sorted(set(self._rewrites) | set(self._actions))

    def _module_at(self, address, magic, total):
        if type(address) is not int or address < 0 or address % 16:
            return False
        if address not in self.m.allocations and self.m._reservation(address, 12) is None:
            return False
        try:
            head = self.m.read(address, 12)
        except ExecutionError:
            return False
        return head[:4] == magic and struct.unpack_from("<I", head, 8)[0] == total

    def _path(self, row):
        if isinstance(row.get("vfs_path_env"), str):
            path = self.android.env.get(row["vfs_path_env"])
        else:
            path = row.get("vfs_path")
        if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
            raise ExecutionError("runtime hook VFS path is not declared by the environment")
        return path

    def _install_rewrite(self, row):
        state = {"fired": False, "normalized": False, "context": 0}
        handler_rva = integer(row["handler_rva"], "rewrite handler RVA")
        match = {int(key): integer(value, "match vreg") for key, value in row["match_vregs"].items()}
        replace = {int(key): integer(value, "replace vreg") for key, value in row["replace_vregs"].items()}
        context_vreg = integer(row["context_vreg"], "context vreg", maximum=255)
        context_size = integer(row.get("context_size", 512), "context size", maximum=65536)
        once = row.get("once", True)
        branch = row.get("after_call_branch")

        def on_helper(machine, address):
            if state["fired"] and once:
                return
            x25 = machine.reg(25)
            if any(machine.rq(x25 + index * 8) != value for index, value in match.items()):
                return
            path = self.android.env.get(row["context_string_env"])
            if not isinstance(path, str) or not path or "\0" in path:
                raise ExecutionError("runtime hook context string environment is missing or invalid")
            name = row["name"]
            string_pointer = machine.alloc_boundary(path.encode("utf-8") + b"\0", name + ":context-string")
            context = machine.alloc_boundary(bytes(context_size), name + ":context")
            machine.wq(context, string_pointer)
            for index, value in replace.items():
                machine.wq(x25 + index * 8, value)
            machine.wq(x25 + context_vreg * 8, context)
            state["fired"] = True
            state["context"] = context
            machine.substitute("runtime-helper-rewrite", hook=name, handler_rva=hex(handler_rva),
                               vpc=hex(machine.reg(21)), replace_vregs={str(k): v for k, v in replace.items()},
                               context_vreg=context_vreg, context=hex(context), path=path)
        self.m.add_probe(self.image.base + handler_rva, on_helper)
        if branch is not None:
            self._install_branch(row, branch, state)

    def activate(self, name):
        if not isinstance(name, str) or not name:
            raise ArtifactError("runtime hook activation name must be a nonempty string")
        if name in self._activated:
            return
        if name in self._rewrites:
            self._installed.add(name)
            self._install_rewrite(self._rewrites[name])
        elif name in self._actions:
            self._installed.add(name)
            self._install_enter(self._actions[name])
        else:
            raise ArtifactError("unknown runtime hook: " + name)
        self._activated.add(name)
        self.m.event("runtime-hooks-activate", hook=name)
        for dependent_name, row in self._actions.items():
            if row.get("activate_on") == name and dependent_name not in self._installed:
                self._installed.add(dependent_name)
                self._install_enter(row)

    def _install_branch(self, row, branch, state):
        module_spec = _module_spec(branch["module"], row["name"] + " branch module")
        magic = bytes.fromhex(module_spec["magic"])
        total = module_spec["total"]
        handler_rva = integer(branch["handler_rva"], "branch handler RVA")
        offset = integer(branch["vpc_offset"], "branch vpc_offset")
        vreg = integer(branch["vreg"], "branch vreg", maximum=255)
        expected = branch["expected"]
        replace = branch["replace"]

        def on_branch(machine, address):
            if not state["fired"] or state["normalized"]:
                return
            vpc = machine.reg(21)
            if vpc < offset or not self._module_at(vpc - offset, magic, total):
                return
            x25 = machine.reg(25)
            value = machine.rq(x25 + vreg * 8)
            if value == replace:
                state["normalized"] = True
                return
            if value != expected:
                raise ExecutionError(f"runtime hook observed an unexpected init status value: {value:#x}")
            machine.wq(x25 + vreg * 8, replace)
            state["normalized"] = True
            machine.substitute("runtime-helper-status-normalized", hook=row["name"], handler_rva=hex(handler_rva),
                               vpc=hex(machine.reg(21)), vreg=vreg, observed=hex(value), replacement=hex(replace))
        self.m.add_probe(self.image.base + handler_rva, on_branch)

    def _install_enter(self, row):
        state = {"fired": False, "view_active": False, "original": None}
        module_spec = _module_spec(row["module"], row["name"] + " module")
        magic = bytes.fromhex(module_spec["magic"])
        total = module_spec["total"]
        handler_rva = integer(row["handler_rva"], "enter handler RVA")
        offsets = sorted({integer(value, "enter action offset", maximum=0xFFFFFFFF) for value in row["offsets"]})
        restore_offsets = sorted({integer(value, "enter restore offset", maximum=0xFFFFFFFF)
                                  for value in row.get("restore_offsets", [])})
        once = row.get("once", True)

        def on_enter(machine, address):
            vpc = machine.reg(21)
            restore = None
            for candidate in restore_offsets:
                if vpc >= candidate and self._module_at(vpc - candidate, magic, total):
                    restore = candidate
                    break
            if restore is not None:
                if not state["view_active"]:
                    return
                path = self._path(row)
                record = self.android.files.get(path)
                if record is None:
                    raise ExecutionError("runtime hook VFS path is not present: " + path)
                restored = state["original"]
                record["content"] = restored
                state["view_active"] = False
                machine.substitute("runtime-vfs-view-restore", hook=row["name"],
                                   handler_rva=hex(handler_rva), trigger_offset=hex(restore),
                                   module_total=hex(module_spec["total"]), vfs_path=path,
                                   restored_size=len(restored), restored_sha256=digest(restored))
                return
            if state["fired"] and once:
                return
            offset = None
            for candidate in offsets:
                if vpc >= candidate and self._module_at(vpc - candidate, magic, total):
                    offset = candidate
                    break
            if offset is None or state["view_active"]:
                return
            path = self._path(row)
            record = self.android.files.get(path)
            if record is None:
                raise ExecutionError("runtime hook VFS path is not present: " + path)
            if state["original"] is None:
                state["original"] = record["content"]
            original = state["original"]
            view = _build_entry_view(bytes(original), row["entry"])
            record["content"] = bytearray(view)
            state["view_active"] = True
            state["fired"] = True
            machine.substitute("runtime-vfs-view-switch", hook=row["name"], handler_rva=hex(handler_rva),
                               trigger_offset=hex(offset), module_total=hex(module_spec["total"]), vfs_path=path,
                               entry=row["entry"], original_size=len(original), view_size=len(view),
                               view_sha256=digest(view),
                               note="derived single-entry ZIP view, not the complete bound APK")
        self.m.add_probe(self.image.base + handler_rva, on_enter)

    def install(self):
        return self


def install_runtime_hooks(machine, android, image, adapter):
    if not adapter or adapter.get("runtime_hooks") is None:
        return None
    validate_runtime_hooks(adapter, image.elf)
    return RuntimeHooks(machine, android, image, adapter).install()
