"""Incremental guest linking with constructor and IFUNC calls on the active guest stack."""
from __future__ import annotations

from ..core.elf import MAX_IMAGES
from ..errors import ArtifactError, ExecutionError
from ..runtime import ANDROID_API33_SDK, _platform
from ..runtime.platform import platform_data_models, platform_overrides, select_libraries
from ..runtime_patches import apply_library_patches
from .apk import LIB

# Keep 0xD1FF for global lookup and 0xD200 onward for modeled libraries.
GLOBAL_HANDLE = 0xD1FF
MODEL_HANDLE_BASE = 0xD200
IMAGE_HANDLE_BASE = 0x10000
IMAGE_HANDLES = tuple(range(IMAGE_HANDLE_BASE, IMAGE_HANDLE_BASE + MAX_IMAGES))
IMAGE_INDEX = {handle: index for index, handle in enumerate(IMAGE_HANDLES)}


class AndroidLinker:
    def __init__(self, android, catalog, packages=None, *, strict_elf=False, sdk_data_models=True):
        self.android = android
        self.strict_elf = strict_elf
        self.sdk_data_models = sdk_data_models
        self.catalog = catalog
        self.packages = packages
        self.platform_libraries = None
        self.namespaces = None
        self.apk_archive_paths = {name: archive + "!/" + LIB + name
                                  for name, archive in self.packages.libraries.items()} if self.packages else {}
        native_dir = (android.apk_metadata or {}).get("native_library_dir")
        self.apk_library_paths = {name: native_dir + "/" + name
                                  for name in self.apk_archive_paths} if native_dir else {}
        self.pending = []
        self.resume_stub = None

    def start(self, steps):
        m = self.android.m
        self.pending.append((steps, m.reg(30)))
        return self._advance(m, None)

    def _resume(self, m):
        return self._advance(m, m.reg(0))

    def _advance(self, m, result):
        # Never re-enter emu_start from Unicorn callbacks. The caller's timeout,
        # instruction budget and event budget also cover the entire load sequence.
        steps, lr = self.pending[-1]
        try:
            entry, args = steps.send(result)
        except StopIteration as done:
            self.pending.pop()
            m.set_reg(30, lr)
            return done.value
        except Exception:
            self.pending.pop()
            raise
        if not m.contains(entry, 4, 4) or entry % 4:
            raise ExecutionError("dynamic linker callback is not executable")
        if self.resume_stub is None:
            self.resume_stub = m.stub("linker.resume", self._resume)
        for i, value in enumerate(args):
            m.set_reg(i, value)
        m.set_reg(30, self.resume_stub)
        m.tail_call(entry)

    def can_load(self, path, name):
        if self.platform_libraries and name in self.platform_libraries.libraries:
            return self.platform_libraries.accepts(path, name)
        if name in self.apk_archive_paths:
            return path in (name, self.apk_archive_paths[name],
                            self.apk_library_paths.get(name))
        if self.platform_libraries:
            return False
        return (path in (name, "/system/lib64/" + name, "/apex/com.android.runtime/lib64/bionic/" + name)
                and any(row["soname"] == name and row.get("auto_load", True) for row in self.catalog["libraries"]))

    def allows_namespace_load(self, namespace, path, name):
        if not self.namespaces or namespace not in self.namespaces.names:
            return False
        aliases = self.platform_libraries.aliases
        if name in self.apk_archive_paths:
            aliases = {self.apk_archive_paths[name]}
            if name in self.apk_library_paths:
                aliases.add(self.apk_library_paths[name])
        return self.namespaces.allows(self.namespaces.names[namespace], path, name, aliases)

    def load(self, name, *, namespace=None):
        a = self.android
        loader = a.loader
        loaded = [(key, None, image.elf) for key, image in loader.images.items()]
        extra, matched = select_libraries(ANDROID_API33_SDK, self.catalog, loaded, [name], self.packages,
                                         strict_elf=self.strict_elf, platform=self.platform_libraries)
        if namespace is not None:
            for key, _, elf in extra:
                if key not in self.apk_archive_paths:
                    continue
                for dep in elf.needed:
                    if not self.allows_namespace_load(namespace, dep, dep):
                        a._set_dlerror_text(f"{key}: dependency {dep} is not visible in the requested namespace")
                        a.m.substitute("android-namespace-denied", name=dep, requester=key,
                                       namespace=self.namespaces.names[namespace])
                        return 0
        new = {key for key, _, _ in extra if key in matched}
        profile = (_platform(ANDROID_API33_SDK, self.catalog, replay=True) if new
                   else {"overrides": {}, "runtime_library_patches": []})
        if not extra:
            raise ArtifactError("empty dynamic load")
        if not a.native_art:
            overrides = set(platform_overrides(profile, new, a.env.get("single_thread")))
            if self.packages and "libandroid.so" in new:
                overrides.update(a.assets.symbols)
            if not overrides.issubset(a.functions):
                raise ArtifactError("unmodeled SDK dynamic override")
            if new and self.sdk_data_models:
                # Late images are keyed by SONAME. Install their data before relocation.
                models = platform_data_models(profile, {name: name for name in new}, matched)
                if models:
                    a.install_data_symbol_models(models)
            a.runtime_import_overrides = loader.runtime_first = loader.runtime_first.union(overrides)
        items = []
        for key, source, elf in extra:
            guest_path = source.as_posix()
            if key in new and (self.platform_libraries is None or key not in self.platform_libraries.libraries):
                guest_path = "/system/lib64/" + key
                a.vfs.add_system_file(guest_path, elf.data)
            items.append((key, elf, guest_path))
        yield from loader.load_more(items)
        if a.jni is not None:
            from .assets import bind_asset_field
            bind_asset_field(a)
        patches = [row for row in profile["runtime_library_patches"] if row["soname"] in new]
        apply_library_patches(a.m, loader, patches)
        for key, elf, path in items:
            a.m.substitute("dynamic-library", soname=key, sha256=elf.sha256, path=path,
                           base=hex(loader.images[key].base))
        return (yield from self.open_image(name))

    def open_image(self, key):
        loader = self.android.loader
        for entry, owner in loader.initializers(key):
            active = loader.machine.dynamic_constructors
            active.append({"image": owner, "entry": hex(entry), "dynamic": True})
            try:
                yield entry, ()
                loader.initialization_reports.append(dict(active[-1], ok=True, stop_reason="return"))
            finally:
                active.pop()
        loader.images[key].references += 1
        return IMAGE_HANDLES[list(loader.images).index(key)]
