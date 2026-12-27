"""Portable artifact bundles: SHA256 binds the ELF, companions, handlers and dumps."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import posixpath

from .core.elf import MAX_IMAGES, Elf
from .errors import ArtifactError
from .io import checked_bytes, child_path, digest, integer, load_json, read_bytes, write_json
from .profile import load_adapter
from .runtime.platform import (DEFAULT_RUNTIME, combined_patches, environment_for, load_runtime,
                               mount_runtime, resolve_runtime, save_runtime)


def _bounded_text(value, label, *, allow_none=True):
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or len(value) > 4096 or "\0" in value:
        raise ArtifactError(label + " must be a bounded NUL-free string")
    return value


def _validate_primitive_mapping(raw, label, *, maximum):
    if not isinstance(raw, dict) or len(raw) > maximum:
        raise ArtifactError(label + " must be a bounded dictionary")
    for key, value in raw.items():
        _bounded_text(key, label + " key", allow_none=False)
        if not key:
            raise ArtifactError(label + " key must be nonempty")
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int):
            if not -(1 << 63) <= value < 1 << 64:
                raise ArtifactError(label + " integer out of range")
            continue
        if isinstance(value, str) and len(value) <= 4096 and "\0" not in value:
            continue
        raise ArtifactError(label + " value must be a bounded primitive")
    return raw


def _validate_apk_metadata(raw):
    if not isinstance(raw, dict) or set(raw) != {
            "package", "version_code", "version_name", "min_sdk", "target_sdk",
            "source_dir", "split_source_dirs", "data_dir", "native_library_dir",
            "application", "metadata"}:
        raise ArtifactError("invalid workspace APK metadata")
    for key in ("package", "version_name", "source_dir", "data_dir", "native_library_dir"):
        _bounded_text(raw[key], "APK metadata " + key)
    for key in ("version_code", "min_sdk", "target_sdk"):
        value = raw[key]
        if value is not None and (type(value) is not int or not 0 <= value < 1 << 31):
            raise ArtifactError("APK metadata " + key + " must be a 31-bit integer")
    split_dirs = raw["split_source_dirs"]
    if (not isinstance(split_dirs, list) or len(split_dirs) > 32 or
            any(_bounded_text(item, "APK metadata split_source_dirs", allow_none=False) is None
                for item in split_dirs)):
        raise ArtifactError("APK metadata split_source_dirs must be a bounded string list")
    _validate_primitive_mapping(raw["application"], "APK metadata application", maximum=64)
    _validate_primitive_mapping(raw["metadata"], "APK metadata metadata", maximum=256)
    return raw


def _apk_directories(metadata):
    data = metadata["data_dir"]
    native = metadata["native_library_dir"]
    package = metadata["package"]
    user_de = "/data/user_de/0/" + package
    user_ce = "/data/user/0/" + package
    return [data, data + "/files", data + "/cache", data + "/shared_prefs",
            user_de, user_de + "/files", user_de + "/cache", user_de + "/shared_prefs",
            user_ce, user_ce + "/files", user_ce + "/cache", user_ce + "/shared_prefs",
            posixpath.dirname(metadata["source_dir"]), posixpath.dirname(native), native, "/data/local/tmp"]


def create(directory, so=None, *, dependencies=(), modules=(), handler_source=None, adapter=None,
           java_model=None, vfs_files=(), runtime=DEFAULT_RUNTIME, apk=None, library=None,
           splits=(), package_name="stonemu", environment=None, system_files=None, art_bundle=None):
    directory = Path(directory)
    if directory.exists():
        raise ArtifactError("workspace must be a new directory")
    if (so is None) == (library is None) or (apk is None and (library is not None or splits)):
        raise ArtifactError("provide --so or --apk with --library, split APKs require a base APK")
    packages = None
    if apk is not None:
        from .android.apk import ApkSet
        packages = ApkSet.open(apk, splits, package_name)
        if art_bundle is not None:
            art_libraries = art_bundle.get("libraries")
            if not isinstance(art_libraries, dict):
                raise ArtifactError("ART bundle needs a library catalog")
            # System ART libraries own their SONAMEs. APK copies can be linker
            # scripts or private builds and must not shadow the pinned runtime.
            for name in sorted(packages.libraries.keys() & art_libraries.keys()):
                del packages.libraries[name]
        if package_name is None:
            package_name = posixpath.basename(posixpath.dirname(next(iter(packages.archives))))
    main_path, main = packages.library(library) if library is not None else (Path(so), Elf.open(so))
    loaded = [("primary", main_path, main), *[(Path(p).name, Path(p), Elf.open(p)) for p in dependencies]]
    if len({key for key, _, _ in loaded}) != len(loaded):
        raise ArtifactError("duplicate dependency keys")
    adapter_doc = load_adapter(adapter, main) if adapter else None
    extra, platform = resolve_runtime(runtime, loaded, packages)
    loaded.extend(extra)
    if len(loaded) > MAX_IMAGES:
        raise ArtifactError(f"workspace exceeds {MAX_IMAGES} ELF images including platform dependencies")
    combined_patches(platform, adapter_doc)
    handler_doc = None
    if handler_source:
        from .vm.handlers import import_table
        handler_doc = import_table(handler_source, main)
    elif adapter_doc and adapter_doc.get("dispatch"):
        from .vm.handlers import from_dispatch
        dispatch = adapter_doc["dispatch"]
        handler_doc = from_dispatch(main, integer(dispatch["table_rva"]), integer(dispatch["count"]),
            vpc_register=adapter_doc["vm"]["registers"]["vpc"], source=dispatch["source"], adjustments=dispatch.get("adjustments", []))
    module_data = [(Path(path).stem, Path(path), read_bytes(path)) for path in modules]
    if len({name for name, _, _ in module_data}) != len(module_data):
        raise ArtifactError("duplicate module dump labels")
    java_model_file = None
    if java_model is not None:
        from .android.javamodel import load_model
        java_model_file = (read_bytes(java_model), load_model(java_model)["sha256"], Path(java_model).name)
    prepared_vfs = []
    seen_vfs = set()
    if packages:
        for path, data in packages.archives.items():
            prepared_vfs.append((path, Path(path), data, digest(data), None))
            seen_vfs.add(path)
        library_dir = f"/data/app/{package_name}/lib/arm64"
        if len(packages.archives) + len(packages.libraries) > 256:
            raise ArtifactError("too many APK workspace files")
        remaining = 512 * 1024 * 1024
        for leaf in sorted(packages.libraries):
            vfs_path = library_dir + "/" + leaf
            if vfs_path in seen_vfs:
                raise ArtifactError("duplicate VFS file path: " + vfs_path)
            data = packages._read(packages.libraries[leaf], "lib/arm64-v8a/" + leaf,
                                  min(remaining, 128 * 1024 * 1024))
            remaining -= len(data)
            prepared_vfs.append((vfs_path, Path(leaf), data, digest(data), None))
            seen_vfs.add(vfs_path)
    for item in vfs_files:
        if not isinstance(item, (tuple, list)) or len(item) not in (2, 3):
            raise ArtifactError("vfs_files needs (VFS path, host path) or (VFS path, host path, mtime) pairs")
        vfs_path, host_path = item[0], item[1]
        if not isinstance(vfs_path, str) or not vfs_path.startswith("/") or "\0" in vfs_path:
            raise ArtifactError("VFS file path must be a bounded absolute string")
        if posixpath.normpath(vfs_path) != vfs_path or vfs_path == "/":
            raise ArtifactError("VFS file path must be normalized absolute: " + vfs_path)
        if vfs_path in seen_vfs:
            raise ArtifactError("duplicate VFS file path: " + vfs_path)
        seen_vfs.add(vfs_path)
        host_path = Path(host_path)
        data = read_bytes(host_path, limit=512 * 1024 * 1024)
        mtime = integer(item[2], "VFS file mtime", maximum=(1 << 63) - 1) if len(item) == 3 else None
        prepared_vfs.append((vfs_path, host_path, data, digest(data), mtime))
    system_files = system_files or {}
    for vfs_path, (host_path, sha, size) in system_files.items():
        if (not isinstance(vfs_path, str) or not vfs_path.startswith("/") or "\0" in vfs_path or
                vfs_path.startswith("//")
                or posixpath.normpath(vfs_path) != vfs_path or vfs_path == "/" or vfs_path in seen_vfs):
            raise ArtifactError("invalid or duplicate platform VFS file path: " + repr(vfs_path))
        seen_vfs.add(vfs_path)
        data = checked_bytes(host_path, sha, size=size)
        prepared_vfs.append((vfs_path, Path(host_path), data, sha, None))
    if len(prepared_vfs) > (512 if art_bundle is not None else 256):
        raise ArtifactError("too many workspace files")
    manifest = {"schema": 1, "format": "stonemu-workspace", "target": "primary", "images": [],
                "modules": {}, "vfs_files": [],
                "environment": {"wall_time_ns": 0, "pid": 1000, "uid": 1000,
                "seed": 0, "single_thread": platform["environment"]["single_thread"] if platform else False,
                "properties": {}, "files": {}},
                "boundary": "synthetic environment, no automatic device collection or unknown-input fallback"}
    if packages:
        manifest["apk_paths"] = list(packages.archives)
        manifest["environment"].update(package_code_path=manifest["apk_paths"][0], process_name=package_name,
                                       package_name=package_name)
        parsed = packages.manifest()
        app_meta = {
            "package": parsed.get("package") or package_name,
            "version_code": parsed.get("version_code"),
            "version_name": parsed.get("version_name"),
            "min_sdk": parsed.get("min_sdk"),
            "target_sdk": parsed.get("target_sdk"),
            "source_dir": manifest["apk_paths"][0],
            "split_source_dirs": manifest["apk_paths"][1:],
            "data_dir": f"/data/data/{package_name}",
            "native_library_dir": f"/data/app/{package_name}/lib/arm64",
            "application": parsed.get("application", {}),
            "metadata": parsed.get("metadata", {}),
        }
        manifest["apk_metadata"] = _validate_apk_metadata(app_meta)
        manifest["environment"]["directories"] = _apk_directories(app_meta)
    if environment is not None:
        if not isinstance(environment, dict):
            raise ArtifactError("workspace environment must be an object")
        if art_bundle is not None and packages and isinstance(environment.get("directories"), list):
            environment = {**environment,
                           "directories": manifest["environment"]["directories"] + environment["directories"]}
        manifest["environment"].update(environment)
    if art_bundle is not None:
        manifest["art_bundle"] = art_bundle
    directory.mkdir(parents=True)
    (directory / "artifacts").mkdir()
    manifest["runtime"] = save_runtime(directory, platform)
    # ART's 64-bit heap reserves its compressed-pointer space below 4 GiB.
    # Keep initial ELF images out of that region for real ART workspaces.
    image_base = 0x100000000 if art_bundle is not None else 0x40000000
    for index, (key, path, elf) in enumerate(loaded):
        name = f"artifacts/{elf.sha256}.so"
        if not (directory / name).exists():
            with (directory / name).open("xb") as stream:
                stream.write(elf.data)
        manifest["images"].append({"key": key, "file": name, "sha256": elf.sha256,
                                  "size": len(elf.data), "base": hex(image_base + index * 0x40000000),
                                  "source_name": path.name})
        if packages and path.as_posix() == packages.libraries.get(elf.soname, "") + "!/lib/arm64-v8a/" + elf.soname:
            manifest["images"][-1]["guest_path"] = path.as_posix()
    for name, path, data in module_data:
        filename = "artifacts/" + digest(data) + ".bin"
        if not (directory / filename).exists():
            with (directory / filename).open("xb") as stream:
                stream.write(data)
        manifest["modules"][name] = {"file": filename, "sha256": digest(data), "size": len(data),
                                     "source_name": path.name, "data_base": None,
                                     "provenance": "explicit input dump; runtime identity not inferred from filename"}
    if adapter_doc:
        write_json(directory / "adapter.json", adapter_doc)
        manifest["adapter"] = "adapter.json"
    if handler_doc:
        write_json(directory / "handlers.json", handler_doc)
        manifest["handlers"] = "handlers.json"
    if java_model_file:
        data, sha, source_name = java_model_file
        with (directory / "java-model.json").open("xb") as stream:
            stream.write(data)
        manifest["java_model"] = {"file": "java-model.json", "sha256": sha, "source_name": source_name}
    for vfs_path, host_path, data, sha, mtime in prepared_vfs:
        filename = f"artifacts/{sha}.bin"
        if not (directory / filename).exists():
            with (directory / filename).open("xb") as stream:
                stream.write(data)
        row = {"path": vfs_path, "file": filename, "sha256": sha,
               "size": len(data), "source_name": host_path.name, "mode": 0o100644}
        if vfs_path in system_files:
            row.update(mode=0o100555 if "/bin/" in vfs_path else 0o100444, readonly=True)
        if mtime is not None:
            row["mtime"] = mtime
        manifest["vfs_files"].append(row)
    write_json(directory / "workspace.json", manifest)
    return manifest


class Workspace:
    def __init__(self, path, *, strict_elf=False):
        self.path = Path(path)
        if self.path.is_dir():
            self.path = self.path / "workspace.json"
        self.root = self.path.parent
        self.strict_elf = bool(strict_elf)
        self.doc = load_json(self.path)
        if not isinstance(self.doc, dict) or self.doc.get("schema") != 1 or self.doc.get("format") != "stonemu-workspace":
            raise ArtifactError("invalid workspace manifest")
        rows = self.doc.get("images")
        if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_IMAGES:
            raise ArtifactError("invalid ELF image list")
        self.images = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("key"), str) or not row["key"]:
                raise ArtifactError("invalid ELF image record")
            data = checked_bytes(child_path(self.root, row.get("file")), row.get("sha256"), size=row.get("size"))
            elf = Elf(data, row.get("source_name", row["key"]), strict_dynamic=self.strict_elf)
            self.images.append((row["key"], elf, integer(row.get("base"), "ELF load bias")))
        if len({key for key, _, _ in self.images}) != len(self.images):
            raise ArtifactError("duplicate workspace image keys")
        self.target = self.doc.get("target")
        if self.target not in {key for key, _, _ in self.images}:
            raise ArtifactError("workspace target missing")
        self.main_elf = next(elf for key, elf, _ in self.images if key == self.target)
        # Workspaces created before SDK support retain their original dependency graph.
        self.runtime = self.doc.get("runtime", {"name": "none"})
        self.platform = load_runtime(self.root, self.runtime, self.images)
        self.adapter = load_adapter(child_path(self.root, self.doc["adapter"]), self.main_elf) if self.doc.get("adapter") else None
        self.handlers = load_json(child_path(self.root, self.doc["handlers"])) if self.doc.get("handlers") else None
        if self.handlers:
            from .vm.handlers import verify_table
            verify_table(self.handlers, self.main_elf)
        self.java_model = None
        self.vfs_files = []
        self._vfs_data = {}
        vfs_rows = self.doc.get("vfs_files", [])
        if not isinstance(vfs_rows, list) or len(vfs_rows) > (512 if "art_bundle" in self.doc else 256):
            raise ArtifactError("invalid workspace VFS file list")
        seen_vfs = set()
        for row in vfs_rows:
            if (not isinstance(row, dict) or not isinstance(row.get("path"), str) or not row["path"].startswith("/") or
                    "\0" in row["path"] or posixpath.normpath(row["path"]) != row["path"] or row["path"] == "/"):
                raise ArtifactError("invalid workspace VFS file path")
            if row["path"] in seen_vfs or not isinstance(row.get("file"), str) or not row.get("sha256"):
                raise ArtifactError("duplicate or incomplete workspace VFS file record")
            if type(row.get("mode", 0o100644)) is not int or not 0 <= row.get("mode", 0o100644) <= 0o177777:
                raise ArtifactError("invalid workspace VFS file mode")
            if type(row.get("readonly", False)) is not bool:
                raise ArtifactError("invalid workspace VFS readonly flag")
            if "mtime" in row and (type(row["mtime"]) is not int or not 0 <= row["mtime"] < 1 << 63):
                raise ArtifactError("invalid workspace VFS file mtime")
            data = checked_bytes(child_path(self.root, row["file"]), row["sha256"], size=row.get("size"))
            self._vfs_data[row["path"]] = data
            seen_vfs.add(row["path"])
            self.vfs_files.append(row)
        self.apk_metadata = None
        if "apk_metadata" in self.doc:
            self.apk_metadata = _validate_apk_metadata(self.doc["apk_metadata"])
        self.packages = None
        if "apk_paths" in self.doc:
            from .android.apk import ApkSet
            paths = self.doc["apk_paths"]
            if (not isinstance(paths, list) or not paths or
                    any(not isinstance(p, str) or p not in self._vfs_data for p in paths) or
                    len(set(paths)) != len(paths)):
                raise ArtifactError("invalid workspace APK paths")
            self.packages = ApkSet({p: self._vfs_data[p] for p in paths})
        self.art = None
        if "art_bundle" in self.doc:
            from .runtime.art import ArtLibraries
            self.art = ArtLibraries(self)
            if self.packages is not None:
                # Older or manually assembled workspaces may still list APK
                # libraries shadowed by the pinned ART catalog.
                for name in sorted(self.packages.libraries.keys() & self.art.libraries.keys()):
                    del self.packages.libraries[name]
        if self.doc.get("java_model"):
            from .android.javamodel import load_model
            row = self.doc["java_model"]
            if not isinstance(row, dict) or not row.get("file") or not row.get("sha256"):
                raise ArtifactError("workspace Java model needs file and sha256")
            model_path = child_path(self.root, row["file"])
            checked_bytes(model_path, row["sha256"])
            model = load_model(model_path)
            if model["sha256"] != row["sha256"]:
                raise ArtifactError("workspace Java model identity mismatch")
            self.java_model = model

    def module(self, name):
        modules = self.doc.get("modules", {})
        if name not in modules:
            raise ArtifactError("workspace module not found: " + name)
        row = modules[name]
        raw = checked_bytes(child_path(self.root, row["file"]), row.get("sha256"), size=row.get("size"))
        from .vm.module import Module
        # A runtime dump can have its TLV erased. Explicit execution only needs its
        # header/code bytes; do not import unrelated old-version template tables.
        module = Module(raw, template=self._template(row) if row.get("template") else None)
        return module, row

    def _template(self, row):
        from .vm.module import Module
        if not isinstance(row.get("template"), dict):
            raise ArtifactError("runtime module needs an explicit hash-bound compact template")
        template = row["template"]
        return Module(checked_bytes(child_path(self.root, template["file"]), template["sha256"]))

    def build(self, *, environment=None, trace=False, backend=None, compact_reports=False, binder_domain=None):
        from .core.machine import Machine
        from .core.loader import Loader
        from .android.runtime import Android
        native_art = self.art is not None
        settings = self.doc.get("environment", {}) if environment is None else environment
        if native_art or self.packages:
            settings = {**self.doc["environment"], **settings}
        if native_art:
            # Older ART workspaces may have copied SDK replay tables into their
            # manifest. Remove those defaults when the caller did not replace
            # them with a distinct explicit value.
            for key in ("model_libraries", "data_symbol_models"):
                if (key in self.doc.get("environment", {}) and
                        settings.get(key) == self.doc["environment"][key]):
                    settings.pop(key, None)
        if self.packages:
            settings.setdefault("package_code_path", self.doc["apk_paths"][0])
        if self.apk_metadata is not None:
            settings = {**settings, "apk_metadata": self.apk_metadata}
            directories = settings.get("directories", [])
            if self.art is not None and self.packages and isinstance(directories, list) and all(
                    self.apk_metadata[field] for field in ("data_dir", "native_library_dir", "source_dir")):
                settings["directories"] = directories + [value for value in _apk_directories(self.apk_metadata)
                                                          if value not in directories]
        machine = Machine(trace=trace, backend=backend, compact_reports=compact_reports,
                          stack_size=settings.get("main_stack_size", 4 * 1024 * 1024),
                          max_memory=(4096 if self.art else 512) * 1024 * 1024)
        android = Android(machine, environment_for(self.platform, settings, native_art=native_art),
                          native_art=native_art)
        if native_art or binder_domain is not None:
            from .kernel.binder import BinderDomain

            android.binder_domain = binder_domain if binder_domain is not None else BinderDomain()
        if native_art:
            native_libraries = set(self.art.libraries)
            if self.packages:
                native_libraries.update(self.packages.libraries)
            conflicts = android.model_libraries.keys() & native_libraries
            if conflicts:
                raise ArtifactError("ART model libraries conflict with pinned ELF libraries: " + ", ".join(sorted(conflicts)))
        elif self.packages:
            from .android.assets import Assets
            android.assets = Assets(android, self.packages)
            catalog = (self.platform or {}).get("dynamic", {}).get("libraries", [])
            android.assets.install(sdk_libandroid=any(
                item["soname"] == "libandroid.so" and item.get("auto_load", True) for item in catalog))
            if self.platform and "libandroid.so" in self.platform["libraries"]:
                android.runtime_import_overrides = android.runtime_import_overrides.union(android.assets.symbols)
        loader = Loader(machine, android)
        android.loader = loader
        with machine.batch_updates():
            for (key, elf, base), row in zip(self.images, self.doc["images"]):
                image = loader.add(key, elf, base)
                if "guest_path" in row:
                    if not self.packages or row["guest_path"] != (
                            self.packages.libraries.get(elf.soname, "") + "!/lib/arm64-v8a/" + elf.soname):
                        raise ArtifactError("invalid workspace APK image path")
                    image.guest_path = row["guest_path"]
            loader.relocate()
            patches = combined_patches(self.platform, self.adapter)
            if patches:
                from .runtime_patches import apply_library_patches
                apply_library_patches(machine, loader, patches)
        for row in self.vfs_files:
            if row["path"] in android.files:
                raise ArtifactError("VFS file defined in both environment and workspace: " + row["path"])
            android.add_file(row["path"], self._vfs_data[row["path"]], mtime=row.get("mtime"),
                             mode=row.get("mode", 0o100644))
            if row.get("readonly"):
                android.files[row["path"]].update(uid=0, gid=0, readonly=True)
            if self.packages and row["path"] in self.packages.archives:
                android.files[row["path"]].update(readonly=True, mode=0o100444)
        mount_runtime(self.platform, android, self.images, packages=self.packages, strict_elf=self.strict_elf,
                      sdk_data_models=not native_art and "data_symbol_models" not in settings,
                      native_binder=android.binder_domain is not None)
        if self.art is not None:
            android.linker.platform_libraries = self.art
            android.linker.namespaces = deepcopy(self.art.namespaces)
            for image in loader.images.values():
                image.guest_path = self.art.libraries[image.elf.soname]
        if self.adapter and self.adapter.get("runtime_hooks") is not None:
            from .runtime_hooks import install_runtime_hooks
            android.runtime_hooks = install_runtime_hooks(machine, android, loader.images[self.target], self.adapter)
        elif android.env.get("vm_helper_responses"):
            raise ArtifactError("environment vm_helper_responses requires workspace adapter runtime_hooks.vm_helper_provider")
        return machine, android, loader
