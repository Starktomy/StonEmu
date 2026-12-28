"""Prepare and probe an offline Android 13 ARM64 ART workspace."""
from collections import deque
import json
from pathlib import Path, PurePosixPath
import re
import struct
import sys
from tempfile import TemporaryDirectory
import zipfile

from ..core.elf import MAX_IMAGES, Elf
from ..errors import ArtifactError, ExecutionError, ResearchError
from ..io import checked_bytes, child_path, digest, integer, parse_json, read_bytes
from . import ANDROID_API33_ART


ART_ROOT = "/apex/com.android.art"
ART_ELF = ART_ROOT + "/lib64/libart.so"
FRAMEWORK_RUNTIME = "libandroid_runtime.so"
LINKER_CONFIG = "/linkerconfig/ld.config.txt"
ROOTS = ("ANDROID_ART_ROOT", "ANDROID_ROOT", "ANDROID_I18N_ROOT", "ANDROID_TZDATA_ROOT")
CLASSPATHS = ("BOOTCLASSPATH", "DEX2OATBOOTCLASSPATH")
DEFAULT_VM_OPTIONS = ("-Xint", "-Xms16m", "-Xmx64m")


def _default_vm_options(work):
    """Honor Android's per-process heap properties and APK largeHeap."""
    options = list(DEFAULT_VM_OPTIONS)
    properties = work.doc.get("environment", {}).get("properties", {})
    application = (work.apk_metadata or {}).get("application", {})
    key = "dalvik.vm.heapsize" if application.get("largeHeap") else "dalvik.vm.heapgrowthlimit"
    value = properties.get(key)
    if not isinstance(value, str):
        return tuple(options)
    match = re.fullmatch(r"([1-9][0-9]{0,5})([kKmMgG])", value)
    if not match:
        return tuple(options)
    kib = int(match[1]) * {"k": 1, "m": 1 << 10, "g": 1 << 20}[match[2].lower()]
    if not 16 << 10 <= kib <= 1 << 30:
        return tuple(options)
    heap = f"-Xmx{match[1]}{match[2].lower()}"
    options = [heap if item.lower().startswith("-xmx") else item for item in options]
    return tuple(options)


ART_TIMEOUT = 150
ART_INSTRUCTIONS = 1_800_000_000
DEFAULT_MAIN_LOOP_MS = 30_000
MAX_PLATFORM_FILES = 512
GUEST_PATH = re.compile(r"/(?:system|apex|linkerconfig)/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+)*")
SONAME = re.compile(r"[A-Za-z0-9._@+-]+\.so")
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")


def guest_path(value):
    if (not isinstance(value, str) or len(value) > 4095 or not GUEST_PATH.fullmatch(value)
            or {".", ".."}.intersection(value.split("/"))):
        raise ArtifactError("invalid ART guest path: " + repr(value))
    return value


def _identity(row):
    if not isinstance(row, dict):
        raise ArtifactError("invalid ART file record")
    sha = row.get("sha256")
    if not isinstance(sha, str) or not HEX_SHA256.fullmatch(sha):
        raise ArtifactError("invalid ART file SHA-256")
    size = row.get("size")
    if type(size) is not int or not 0 <= size <= 512 * 1024 * 1024:
        raise ArtifactError("invalid ART file size")
    return sha, size


def _read_catalog(bundle, framework_cache):
    if bundle is None:
        bundle = ANDROID_API33_ART
        if not (bundle / "manifest.json").is_file():
            raise ArtifactError("API 33 ART resources are missing: install a complete export with art-install "
                                "or supply --bundle")
    path = Path(bundle) / "manifest.json"
    raw = read_bytes(path, limit=8 * 1024 * 1024)
    manifest = parse_json(raw, path.name)
    if not isinstance(manifest, dict) or manifest.get("schema", 1) != 1:
        raise ArtifactError("unsupported ART manifest")
    properties = manifest.get("properties")
    if (not isinstance(properties, dict) or properties.get("ro.build.version.sdk") != "33"
            or properties.get("ro.product.cpu.abi") != "arm64-v8a" or manifest.get("pagesize") != 4096
            or not properties.get("ro.build.fingerprint")
            or any(not isinstance(v, str) or not k or "\0" in k + v for k, v in properties.items())):
        raise ArtifactError("ART bundle must describe Android API 33 ARM64 with 4 KiB pages")
    versions = manifest.get("active_apex_versions")
    version = versions.get("com.android.art") if isinstance(versions, dict) else None
    if not isinstance(version, str) or not version.isdecimal():
        raise ArtifactError("ART bundle needs the active ART APEX version")
    rows = manifest.get("files")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_PLATFORM_FILES:
        raise ArtifactError("invalid ART file list")
    files = {}
    for row in rows:
        sha, size = _identity(row)
        guest = guest_path(row.get("guest_path"))
        if guest in files:
            raise ArtifactError("duplicate ART file path: " + guest)
        files[guest] = (child_path(path.parent / "rootfs", guest[1:]), sha, size)
    available = dict(files)
    if framework_cache is not None:
        index_path = Path(framework_cache) / "dependencies.json"
        index_data = read_bytes(index_path, limit=8 * 1024 * 1024)
        expected = manifest.get("verified_framework_cache")
        if not isinstance(expected, dict) or digest(index_data) != expected.get("sha256"):
            raise ArtifactError("framework cache manifest does not match the ART bundle")
        index = parse_json(index_data, index_path.name)
        if not isinstance(index, dict) or index.get("api") != 33 or index.get("abi") != "arm64-v8a":
            raise ArtifactError("framework cache must describe Android API 33 ARM64")
        records = index.get("libraries")
        if not isinstance(records, list) or len(records) > 256:
            raise ArtifactError("invalid framework library list")
        for row in records:
            sha, size = _identity(row)
            guest = guest_path(row.get("source"))
            if row.get("soname") != PurePosixPath(guest).name:
                raise ArtifactError("framework library name mismatch: " + guest)
            existing = available.get(guest)
            if existing is not None and existing[1:] != (sha, size):
                raise ArtifactError("framework file does not match the ART bundle: " + guest)
            available.setdefault(guest, (child_path(index_path.parent, row.get("file")), sha, size))
    return manifest, digest(raw), files, available


def _environment(manifest, files):
    environ = manifest.get("environment")
    if not isinstance(environ, dict) or environ.get("ANDROID_ART_ROOT") != ART_ROOT:
        raise ArtifactError("invalid ART bundle environment")
    variables = {}
    for name in ROOTS:
        if name in environ:
            root = environ[name]
            if root != "/system":
                guest_path(root)
            variables[name] = root
    if variables.get("ANDROID_ROOT") != "/system":
        raise ArtifactError("ART bundle needs ANDROID_ROOT=/system")
    for name in CLASSPATHS:
        value = environ.get(name)
        if not isinstance(value, str) or len(value) > 65536:
            raise ArtifactError("invalid ART " + name)
        paths = value.split(":")
        if len(paths) != len(set(paths)) or any(guest_path(path) not in files or not path.endswith(".jar") for path in paths):
            raise ArtifactError("ART bundle must contain every " + name + " JAR in load order")
        variables[name] = value
    boot = variables["BOOTCLASSPATH"].split(":")
    compiled = variables["DEX2OATBOOTCLASSPATH"].split(":")
    if boot[:len(compiled)] != compiled:
        raise ArtifactError("DEX2OATBOOTCLASSPATH must be a prefix of BOOTCLASSPATH")
    # The original API 33 export predated limit collection.
    rlimits = manifest.get("rlimits", {})
    if not isinstance(rlimits, dict):
        raise ArtifactError("invalid ART resource limits")
    rlimits = {"3": [8 * 1024 * 1024, (1 << 64) - 1], "7": [32768, 32768],
               "13": [40, 40], **rlimits}
    stack_limit = rlimits["3"]
    if not isinstance(stack_limit, list) or len(stack_limit) != 2:
        raise ArtifactError("invalid ART stack resource limit")
    soft, hard = (integer(value, "ART stack limit") for value in stack_limit)
    if soft > hard or soft < 0x20000:
        raise ArtifactError("ART bundle stack limit outside supported range")
    stack_size = min(soft, 64 * 1024 * 1024) & -4096
    if soft % 4096 and soft < 64 * 1024 * 1024:
        raise ArtifactError("ART stack resource limit must be page aligned")
    rlimits["3"] = [stack_size, hard]
    return {
        "process_name": "stonemu-art",
        "environ": dict(variables, ANDROID_DATA="/data"),
        "properties": manifest["properties"],
        "kernel_release": manifest.get("kernel", "5.15.0"),
        "missing_property": "empty",
        "clocks_ns": {"2": 0, "3": 0},
        "rlimits": rlimits,
        "main_stack_size": stack_size,
        "single_thread": False,
        "native_threads": True,
        "directories": ["/data/dalvik-cache/arm64", "/data/misc/apexdata/com.android.art/dalvik-cache/arm64"],
    }


def _library_graph(files, available):
    by_name = {}
    for guest, source in available.items():
        name = PurePosixPath(guest).name
        if not SONAME.fullmatch(name):
            continue
        if name in by_name and available[by_name[name]][1:] != source[1:]:
            raise ArtifactError("conflicting binaries for ART library: " + name)
        if name not in by_name or guest.startswith(ART_ROOT + "/lib64/"):
            by_name[name] = guest
    if by_name.get("libart.so") != ART_ELF:
        raise ArtifactError("ART bundle is missing " + ART_ELF)

    elfs = {}

    def dependencies(roots):
        seen = {}
        queue = deque(roots)
        while queue:
            name = queue.popleft()
            if name in seen:
                continue
            path = by_name.get(name)
            if path is None:
                raise ArtifactError("missing ART dependency: " + name)
            if name not in elfs:
                host, sha, size = available[path]
                elf = Elf(checked_bytes(host, sha, size=size), name)
                if elf.soname != name:
                    raise ArtifactError("ART dependency SONAME mismatch: " + path)
                elfs[name] = elf.needed
            seen[name] = path
            queue.extend(elfs[name])
        return seen

    initial = dependencies(["libart.so"])
    all_libraries = dependencies(PurePosixPath(path).name for path in files if path.endswith(".so"))
    if len(initial) > MAX_IMAGES:
        raise ArtifactError("ART initial dependencies exceed ELF image budget")
    if len(all_libraries) > MAX_PLATFORM_FILES:
        raise ArtifactError("ART library catalog exceeds platform file budget")
    return initial, all_libraries


def _boot_classpath(environment, files):
    for path in environment["environ"]["BOOTCLASSPATH"].split(":"):
        try:
            with zipfile.ZipFile(files[path][0]) as archive:
                if not any(re.fullmatch(r"classes[0-9]*\.dex", item.filename) for item in archive.infolist()):
                    raise ArtifactError("boot classpath JAR contains no DEX: " + path)
        except (OSError, zipfile.BadZipFile) as error:
            raise ArtifactError("invalid boot classpath JAR: " + path) from error


def install_bundle(bundle, directory=None):
    """Install a complete, verified ART export as one SDK resource tree."""
    directory = Path(directory) if directory is not None else ANDROID_API33_ART
    bundle = Path(bundle).resolve()
    manifest, sha, files, available = _read_catalog(bundle, None)
    environment = _environment(manifest, files)
    _, libraries = _library_graph(files, available)
    if FRAMEWORK_RUNTIME not in libraries or sum(row[2] for row in files.values()) > 1024 * 1024 * 1024:
        raise ArtifactError("the default ART runtime requires a complete Android Framework export within 1 GiB")
    _boot_classpath(environment, files)
    if directory.exists():
        _, current_sha, current, _ = _read_catalog(directory, None)
        if current_sha != sha:
            raise ArtifactError("a different ART runtime is already installed: " + str(directory))
        for host, digest_value, size in current.values():
            checked_bytes(host, digest_value, size=size)
    else:
        directory.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix=".stonemu-art-install-", dir=directory.parent) as temp:
            stage = Path(temp) / "art"
            stage.mkdir()
            for guest, (host, digest_value, size) in files.items():
                output = child_path(stage / "rootfs", guest[1:])
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(checked_bytes(host, digest_value, size=size))
            (stage / "manifest.json").write_bytes(checked_bytes(bundle / "manifest.json", sha))
            stage.rename(directory)
    return {"ok": True, "directory": str(directory), "manifest_sha256": sha, "files": len(files),
            "art_apex_version": manifest["active_apex_versions"]["com.android.art"]}


def prepare(directory, bundle=None, framework_cache=None, *, apk=None, splits=()):
    """Validate platform inputs and publish a portable workspace after it reopens."""
    from ..workspace import Workspace, create

    directory = Path(directory)
    if directory.exists():
        raise ArtifactError("workspace must be a new directory")
    if apk is None and splits:
        raise ArtifactError("split APKs require a base APK")
    manifest, bundle_sha, files, available = _read_catalog(bundle, framework_cache)
    environment = _environment(manifest, files)
    if apk is not None:
        environment.pop("process_name")
        environment["uid"] = 10000
    initial, libraries = _library_graph(files, available)
    platform_files = dict(files)
    for path in libraries.values():
        platform_files[path] = available[path]
    if sum(row[2] for row in platform_files.values()) > 1024 * 1024 * 1024:
        raise ArtifactError("ART platform files exceed 1 GiB")
    _boot_classpath(environment, files)
    bundle_info = {
        "schema": 1,
        "manifest_sha256": bundle_sha,
        "build_fingerprint": manifest["properties"]["ro.build.fingerprint"],
        "art_apex_version": manifest["active_apex_versions"]["com.android.art"],
        "libraries": libraries,
    }
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".stonemu-art-", dir=directory.parent) as temp:
        stage = Path(temp) / "workspace"
        doc = create(stage, available[ART_ELF][0],
                     dependencies=[available[path][0] for path in list(initial.values())[1:]],
                     environment=environment, system_files=platform_files, art_bundle=bundle_info,
                     apk=apk, splits=splits, package_name=None)
        work = Workspace(stage)
        if work.packages and not work.packages.dex_paths():
            raise ArtifactError("headless APK needs at least one classes.dex")
        if directory.exists():
            raise ArtifactError("workspace directory appeared during import")
        stage.rename(directory)
    return doc


def run_apk(apk, bundle=None, *, splits=(), framework_cache=None, workspace=None, **options):
    """Import and cold-start an APK with the installed or explicitly supplied ART runtime."""
    options.setdefault("activity", "auto")
    if options.get("loop_ms") is None:
        diagnostic = options.get("entry") is not None or options.get("main_messages") or options.get("activity_actions")
        options["loop_ms"] = 0 if diagnostic else DEFAULT_MAIN_LOOP_MS
    if workspace is not None:
        prepare(workspace, bundle, framework_cache, apk=apk, splits=splits)
        return probe(workspace, start_application=True, **options)
    with TemporaryDirectory(prefix="stonemu-apk-") as temp:
        directory = Path(temp) / "workspace"
        prepare(directory, bundle, framework_cache, apk=apk, splits=splits)
        return probe(directory, start_application=True, **options)


class ArtLibraries:
    """Read selected ELF images from the workspace's hash-pinned, read-only files."""

    def __init__(self, work):
        from ..android.namespaces import ExportedNamespaces

        self.info = work.doc["art_bundle"]
        if (not isinstance(self.info, dict) or self.info.get("schema") != 1
                or work.runtime["name"] != "api33" or work.main_elf.soname != "libart.so"):
            raise ArtifactError("invalid workspace ART catalog")
        if not isinstance(self.info.get("manifest_sha256"), str) or not HEX_SHA256.fullmatch(self.info["manifest_sha256"]):
            raise ArtifactError("invalid workspace ART source manifest hash")
        self.libraries = self.info.get("libraries")
        if not isinstance(self.libraries, dict) or not 1 <= len(self.libraries) <= MAX_PLATFORM_FILES:
            raise ArtifactError("invalid ART library catalog")
        file_rows = {row["path"]: row for row in work.vfs_files if row.get("readonly")}
        self.files = {}
        for name, path in self.libraries.items():
            if (not SONAME.fullmatch(name) or PurePosixPath(guest_path(path)).name != name
                    or path not in file_rows):
                raise ArtifactError("ART library must reference a pinned platform file: " + name)
            self.files[path] = work._vfs_data[path]
        for _, elf, _ in work.images:
            path = self.libraries.get(elf.soname)
            if path not in self.files or elf.sha256 != file_rows[path]["sha256"]:
                raise ArtifactError("ART workspace image is outside its pinned catalog: " + elf.soname)
        self.aliases = {
            path for path, row in file_rows.items()
            if (selected := self.libraries.get(PurePosixPath(path).name))
            and file_rows[selected]["sha256"] == row["sha256"]
        }
        if LINKER_CONFIG not in file_rows:
            raise ArtifactError("ART workspace needs a pinned linker configuration")
        self.namespaces = ExportedNamespaces(work._vfs_data[LINKER_CONFIG])

    def accepts(self, path, name):
        return name in self.libraries and (path == name or path in self.aliases)

    def library(self, name, *, strict_dynamic=False):
        path = self.libraries[name]
        elf = Elf(self.files[path], name, strict_dynamic=strict_dynamic)
        if elf.soname != name:
            raise ArtifactError("ART library SONAME mismatch: " + path)
        return PurePosixPath(path), elf


def probe(directory, *, query_only=False, timeout=ART_TIMEOUT, instructions=ART_INSTRUCTIONS,
          vm_options=None, environment=None, entry=None, expected=None, framework=False,
          start_application=False, main_messages=0, activity=None, activity_actions=(), loop_ms=None,
          binder_domain=None, _after_start=None):
    if binder_domain is None and loop_ms and not (query_only or entry or main_messages or activity_actions):
        from .processes import run_application_group

        return run_application_group(directory, timeout=timeout, instructions=instructions, vm_options=vm_options,
                                     environment=environment, framework=framework, start_application=True,
                                     activity=activity, loop_ms=loop_ms, expected=expected,
                                     _after_start=_after_start)
    from ..batch import timer_period
    from ..workspace import Workspace

    work = Workspace(directory)
    if work.art is None:
        raise ArtifactError("art-probe requires a workspace created by art-init")
    if (not isinstance(activity_actions, (tuple, list)) or len(activity_actions) > 32 or
            any(action not in ("restart", "recreate", "destroy") for action in activity_actions) or
            "destroy" in activity_actions[:-1]):
        raise ArtifactError("invalid Activity lifecycle actions (destroy must be last)")
    if activity is False and activity_actions:
        raise ArtifactError("Activity actions require an Activity launch")
    if activity_actions and activity is None:
        activity = "launcher"
    if activity is False:
        start_application = True
    if activity is not None and activity is not False:
        if not isinstance(activity, str) or not activity:
            raise ArtifactError("Activity selection must be a component name or launcher")
        start_application = True
    main_messages = integer(main_messages, "ART main message limit", maximum=10_000)
    loop_ms = integer(0 if loop_ms is None else loop_ms, "ART main Looper time limit", maximum=3_600_000)
    if loop_ms:
        start_application = True
    if main_messages and not start_application:
        raise ArtifactError("ART main message dispatch requires application startup")
    if start_application:
        if not work.packages or not work.apk_metadata or not work.packages.dex_paths():
            raise ArtifactError("ART application startup requires a prepared APK workspace")
        framework = True
    if framework and (query_only or FRAMEWORK_RUNTIME not in work.art.libraries):
        raise ArtifactError("Framework initialization needs VM creation and a pinned " + FRAMEWORK_RUNTIME)
    if entry is not None:
        if query_only or not work.packages or not work.packages.dex_paths():
            raise ArtifactError("ART entry execution requires a prepared APK workspace")
        if not re.fullmatch(r"[a-zA-Z_$][a-zA-Z0-9_$]*(?:[.][a-zA-Z_$][a-zA-Z0-9_$]*)*#[a-zA-Z_$][a-zA-Z0-9_$]*", entry):
            raise ArtifactError("ART entry must be a Java class and static ()I method, for example demo.Main#run")
    if expected is not None and (entry is None or type(expected) is not int or not -(1 << 31) <= expected < 1 << 31):
        raise ArtifactError("expected result needs an ART entry and a signed 32-bit integer")
    vm_options = _default_vm_options(work) if vm_options is None else vm_options
    if len(vm_options) > 64 or any(not isinstance(option, str) or not option or "\0" in option or len(option) > 4096
                                   for option in vm_options):
        raise ArtifactError("invalid ART VM options")
    if work.packages:
        if any(option.startswith(("-Djava.class.path=", "-Djava.library.path=")) for option in vm_options):
            raise ArtifactError("APK workspace determines the ART class and native library paths")
        classpath = ":".join(work.packages.dex_paths())
        vm_options = (*vm_options, "-Djava.class.path=" + classpath)
        if work.packages.libraries:
            native_path = work.apk_metadata["native_library_dir"]
            vm_options = (*vm_options, "-Djava.library.path=" + native_path)
    instructions = integer(instructions, "ART instruction budget", maximum=16_000_000_000)
    if not 0 < timeout <= 3600 or instructions < 1:
        raise ArtifactError("invalid ART probe execution budget")
    if environment is not None and not isinstance(environment, dict):
        raise ArtifactError("ART probe environment must be an object")
    settings = dict(work.doc["environment"])
    selected_activity = None
    if "native_threads" not in settings:
        settings.update(native_threads=True, single_thread=False)
    if start_application:
        from .application import dispatch_main_messages, process_name, run_main_looper, start_application as launch
        from .components import activities, select_activity

        if activity is not None and activity is not False:
            manifests = [work.packages.manifest(), *(work.packages.manifest(path)
                         for path in work.apk_metadata["split_source_dirs"])]
            definitions = activities(work.apk_metadata, manifests)
            selected_activity = select_activity(work.apk_metadata, definitions, None if activity == "auto" else activity,
                                                required=activity != "auto" or bool(activity_actions))
        settings.update(uid=10000, process_name=selected_activity.process if selected_activity else process_name(work.apk_metadata))
    settings.update(environment or {})
    if loop_ms and not settings["native_threads"]:
        raise ArtifactError("the Android main Looper requires native guest thread scheduling")
    if selected_activity is not None and settings["process_name"] != selected_activity.process:
        raise ArtifactError("Activity must launch in its declared Android process")
    result = {"ok": False, "stage": "constructors", "art_bundle_sha256": work.art.info["manifest_sha256"],
              "vm_options": list(vm_options), "calls": [], "vm_created": False,
              "environment_sha256": digest(json.dumps(settings, sort_keys=True, allow_nan=False).encode())}
    if work.packages:
        result["apk"] = work.apk_metadata
        result["apk_files"] = [{"path": row["path"], "sha256": row["sha256"]} for row in work.vfs_files
                               if row["path"] in work.packages.archives]
    with timer_period(sys.platform == "win32"):
        machine, android, loader = work.build(environment=settings, compact_reports=True, binder_domain=binder_domain)
        image = loader.images[work.target]

        def call(name, address, args, *, registers=None):
            result["stage"] = name
            previous = machine.last_report
            try:
                return machine.call(address, args, timeout=timeout, max_instructions=instructions, registers=registers)
            finally:
                if machine.last_report is not previous and machine.last_report is not None:
                    result["calls"].append(dict(machine.last_report, entrypoint=name))

        try:
            loader.initialize(work.target, timeout=timeout, total_timeout=timeout)
            count = machine.alloc(b"\xff" * 4)
            slots = machine.alloc(8)
            status = call("JNI_GetCreatedJavaVMs", image.address("JNI_GetCreatedJavaVMs"), (slots, 1, count))
            result["initial_vm_count"], = struct.unpack("<I", machine.read(count, 4))
            if status & 0xFFFFFFFF or result["initial_vm_count"]:
                raise ExecutionError("ART VM query returned an unexpected result")
            if not query_only:
                jni = _create_and_check_vm(machine, image, call, result, vm_options)
                app_loader = None
                if framework:
                    looper, wake_file = _prepare_framework(machine, loader, jni, call, result, track_main_poll=bool(loop_ms))
                if start_application:
                    app_loader = launch(work, android, jni, result)
                    if android.binder_domain is not None and android.binder_domain.application_group is not None:
                        _install_android_thread_factory(machine, loader, jni, call, result)
                    session = None
                    group = android.binder_domain.application_group
                    if group is not None:
                        group.initialize(android, jni, selected_activity, result)
                    elif selected_activity is not None:
                        from .activity import ActivitySession

                        # Native registration installs libhwui's renderer start hook;
                        # repeating it after the renderer starts triggers a fatal assert.
                        _install_android_thread_factory(machine, loader, jni, call, result)
                        session = ActivitySession(android, jni, selected_activity, result)
                        session.launch()
                        for action in activity_actions:
                            session.action(action)
                    if main_messages:
                        dispatch_main_messages(android, jni, looper, main_messages, result)
                if entry is not None:
                    _run_entry(machine, jni, entry, expected, result, app_loader=app_loader)
                if _after_start is not None:
                    _after_start(android, jni, app_loader, result)
                if start_application and session is not None and session.report["stage"] != "destroyed" and session.finished():
                    session.finish()
                if loop_ms:
                    run_main_looper(android, jni, wake_file, loop_ms, result)
            result["ok"] = True
        except (ResearchError, OSError) as error:
            result["error"] = str(error)
            if "java_exception" in result:
                stage = result["stage"]
                try:
                    _describe_exception(machine, jni, result)
                except (ResearchError, OSError):
                    pass
                result["stage"] = stage
        if android.binder_domain is not None:
            domain = android.binder_domain
            if domain.platform_services is not None:
                with domain.lock():
                    domain.platform_services.close_process(android)
            if binder_domain is None:
                result["binder"] = list(android.binder_domain.events)
            else:
                for process in tuple(binder_domain.processes):
                    if process.android is android:
                        process.close()
        if android.scheduler:
            android.scheduler.shutdown()
        result["kernel"] = {"backend": "rust", "syscalls": android.kernel.stats()}
        result.update(loader=loader.summary(), constructors=loader.initialization_reports,
                      substitutions=machine.substitutions, logcat=list(android.logcat.records),
                      deferred_threads=android.deferred_threads, committed_guest_bytes=sum(r.size for r in machine.regions),
                      memory_budget=machine.max_memory, event_overflow=machine.event_overflow)
        if android.scheduler:
            result["tasks"] = android.scheduler.summary()
    return result


def _create_and_check_vm(machine, image, call, result, vm_options):
    from ..android.jni import JNI

    options = [machine.alloc(option.encode() + b"\0") for option in vm_options]
    rows = machine.alloc(b"".join(struct.pack("<QQ", ptr, 0) for ptr in options)) if options else 0
    args = machine.alloc(struct.pack("<iiQB7x", 0x10006, len(options), rows, 0))
    vm_out, env_out = machine.alloc(8), machine.alloc(8)
    status = call("JNI_CreateJavaVM", image.address("JNI_CreateJavaVM"), (vm_out, env_out, args))
    status = struct.unpack("<i", struct.pack("<I", status & 0xFFFFFFFF))[0]
    result["jni_status"] = status
    if status:
        raise ExecutionError(f"JNI_CreateJavaVM returned {status}")
    vm, env = machine.rq(vm_out), machine.rq(env_out)
    if not machine.contains(vm, 8, 1) or not machine.contains(env, 8, 1):
        raise ExecutionError("ART returned an invalid JavaVM or JNIEnv pointer")
    functions = machine.rq(env)

    def jni(name, *args, registers=None):
        slot = JNI[name]
        address = machine.rq(functions + slot * 8)
        if not image.elf.contains(address - image.base, 4, 1) or not machine.contains(address, 4, 4):
            raise ExecutionError("ART JNIEnv entry points outside libart.so: " + name)
        return call("JNIEnv." + name, address, (env, *args), registers=registers)

    result.update(vm_created=True, java_vm=hex(vm), jni_env=hex(env))
    result["jni_version"] = hex(jni("GetVersion"))
    string = jni("FindClass", machine.alloc(b"java/lang/String\0"))
    if not string or jni("ExceptionCheck") & 0xFF:
        raise ExecutionError("ART could not resolve java/lang/String without an exception")
    result["string_class"] = hex(string)
    return jni


def _prepare_framework(machine, loader, jni, call, result, *, track_main_poll=False):
    framework = result["framework"] = {"library": FRAMEWORK_RUNTIME, "main_looper_prepared": False}
    if FRAMEWORK_RUNTIME not in loader.images:
        address, _ = loader.resolve("dlopen")
        path = machine.alloc(FRAMEWORK_RUNTIME.encode() + b"\0")
        if address is None or not call("dlopen(" + FRAMEWORK_RUNTIME + ")", address, (path, 2)):
            raise ExecutionError("ART could not load " + FRAMEWORK_RUNTIME)
    image = loader.images[FRAMEWORK_RUNTIME]
    _check_jni(jni, jni("PushLocalFrame", 200) & 0xFFFFFFFF == 0, "allocate framework JNI local frame", result)
    status = call("registerFrameworkNatives", image.address("registerFrameworkNatives"),
                  (int(result["jni_env"], 16),))
    framework["registration_status"], = struct.unpack("<i", struct.pack("<I", status & 0xFFFFFFFF))
    framework["registration_entrypoint"] = "registerFrameworkNatives"
    _check_jni(jni, not framework["registration_status"], "register Android Framework natives", result)
    jni("PopLocalFrame", 0)

    # ActivityThread.main initializes the mainline service managers before it
    # prepares the main Looper.  App processes inherit this state; without it
    # TelephonyManager/StatsLog dereference a null TelephonyServiceManager.
    activity_thread = jni("FindClass", machine.alloc(b"android/app/ActivityThread\0"))
    _check_jni(jni, activity_thread, "find android.app.ActivityThread", result)
    initialize_mainline = jni("GetStaticMethodID", activity_thread,
                              machine.alloc(b"initializeMainlineModules\0"),
                              machine.alloc(b"()V\0"))
    _check_jni(jni, initialize_mainline, "resolve ActivityThread.initializeMainlineModules", result)
    jni("CallStaticVoidMethodA", activity_thread, initialize_mainline, 0)
    _check_jni(jni, True, "initialize Android mainline modules", result)
    framework["mainline_modules"] = True

    looper = jni("FindClass", machine.alloc(b"android/os/Looper\0"))
    _check_jni(jni, looper, "find android.os.Looper", result)
    prepare = jni("GetStaticMethodID", looper, machine.alloc(b"prepareMainLooper\0"), machine.alloc(b"()V\0"))
    _check_jni(jni, prepare, "resolve Looper.prepareMainLooper", result)
    android = loader.runtime
    previous_polls = {id(record) for record in android.fds.values() if "epoll" in record} if track_main_poll else None
    jni("CallStaticVoidMethodA", looper, prepare, 0)
    _check_jni(jni, True, "prepare the Android main Looper", result)
    wake_file = None
    if track_main_poll:
        # Capture the original libutils wake eventfd. Its open file survives epoll rebuilds.
        main_polls = {id(record): record for record in android.fds.values() if record.get("creator_tid") == android.pid
                      and len(record["epoll"]) == 1 and "eventfd" in record["epoll"].first()}
        opened = [record for identity, record in main_polls.items() if identity not in previous_polls]
        candidates = opened or list(main_polls.values())
        if len(candidates) != 1:
            raise ExecutionError("could not identify the Android main Looper wake eventfd")
        wake_file = candidates[0]["epoll"].first()
    get = jni("GetStaticMethodID", looper, machine.alloc(b"getMainLooper\0"),
              machine.alloc(b"()Landroid/os/Looper;\0"))
    _check_jni(jni, get, "resolve Looper.getMainLooper", result)
    main_looper = jni("CallStaticObjectMethodA", looper, get, 0)
    _check_jni(jni, main_looper, "get the Android main Looper", result)
    framework["main_looper_prepared"] = True
    return main_looper, wake_file


def _install_android_thread_factory(machine, loader, jni, call, result):
    image = loader.images[FRAMEWORK_RUNTIME]
    vm_slot = image.address("_ZN7android14AndroidRuntime7mJavaVME")
    vm = int(result["java_vm"], 16)
    if not machine.contains(vm_slot, 8, 3) or machine.rq(vm_slot) not in (0, vm):
        raise ExecutionError("invalid AndroidRuntime JavaVM slot")
    machine.wq(vm_slot, vm)
    status = call("AndroidRuntime::startReg", image.address("_ZN7android14AndroidRuntime8startRegEP7_JNIEnv"),
                  (int(result["jni_env"], 16),))
    if status & 0xFFFFFFFF:
        raise ExecutionError("AndroidRuntime::startReg failed after Application initialization")
    result["framework"]["thread_factory"] = "AndroidRuntime::startReg"


def _run_entry(machine, jni, entry, expected, result, *, app_loader=None):
    class_name, method = entry.split("#")
    result["entry"] = {"class": class_name, "method": method, "signature": "()I"}
    if app_loader is None:
        cls = jni("FindClass", machine.alloc(class_name.replace(".", "/").encode() + b"\0"))
    else:
        from .application import _FrameworkJNI

        j = _FrameworkJNI(machine, jni, result)
        cls = j.call(j.cls("java/lang/ClassLoader"), app_loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;",
                     j.string(class_name))
    _check_jni(jni, cls, "find " + class_name, result)
    method_id = jni("GetStaticMethodID", cls, machine.alloc(method.encode() + b"\0"), machine.alloc(b"()I\0"))
    _check_jni(jni, method_id, "resolve " + entry, result)
    value = jni("CallStaticIntMethodA", cls, method_id, 0)
    _check_jni(jni, True, "invoke " + entry, result)
    value = struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0]
    result["entry"]["return_value"] = value
    if expected is not None and value != expected:
        raise ExecutionError(f"APK entry returned {value}, expected {expected}")


def _check_jni(jni, nonnull, operation, result):
    if jni("ExceptionCheck") & 0xFF:
        result["java_exception"] = hex(jni("ExceptionOccurred"))
        raise ExecutionError("ART raised a Java exception while trying to " + operation)
    if not nonnull:
        raise ExecutionError("ART could not " + operation)


def _describe_exception(machine, jni, result):
    exception = jni("ExceptionOccurred")
    if not exception:
        return
    jni("ExceptionClear")
    clazz = jni("FindClass", machine.alloc(b"java/lang/Throwable\0"))
    to_string = jni("GetMethodID", clazz, machine.alloc(b"toString\0"), machine.alloc(b"()Ljava/lang/String;\0"))
    cause = jni("GetMethodID", clazz, machine.alloc(b"getCause\0"), machine.alloc(b"()Ljava/lang/Throwable;\0"))

    def read_string(message):
        if not message or jni("ExceptionCheck") & 0xFF:
            return None
        text = jni("GetStringUTFChars", message, 0)
        if not text:
            return None
        try:
            return machine.cstr(text, 4096).decode("utf-8", errors="replace")
        finally:
            jni("ReleaseStringUTFChars", message, text)

    messages = []
    for _ in range(5):
        message = read_string(jni("CallObjectMethodA", exception, to_string, 0))
        if message is None:
            break
        messages.append(message)
        result["java_exception_text"] = " caused by ".join(messages)
        following = jni("CallObjectMethodA", exception, cause, 0)
        if not following or jni("ExceptionCheck") & 0xFF or jni("IsSameObject", exception, following) & 0xFF:
            break
        exception = following
    if jni("ExceptionCheck") & 0xFF:
        return
    method = jni("GetMethodID", clazz, machine.alloc(b"getStackTrace\0"), machine.alloc(b"()[Ljava/lang/StackTraceElement;\0"))
    frames = jni("CallObjectMethodA", exception, method, 0)
    if not frames or jni("ExceptionCheck") & 0xFF:
        return
    frame_class = jni("FindClass", machine.alloc(b"java/lang/StackTraceElement\0"))
    to_string = jni("GetMethodID", frame_class, machine.alloc(b"toString\0"), machine.alloc(b"()Ljava/lang/String;\0"))
    result["java_exception_stack"] = []
    for index in range(min(12, jni("GetArrayLength", frames))):
        frame = jni("GetObjectArrayElement", frames, index)
        message = read_string(jni("CallObjectMethodA", frame, to_string, 0))
        if message is None:
            break
        result["java_exception_stack"].append(message)
