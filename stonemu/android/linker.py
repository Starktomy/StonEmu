"""Incremental guest linking with constructor and IFUNC calls on the active guest stack."""
from __future__ import annotations

from ..errors import ArtifactError, ExecutionError
from ..runtime import ANDROID_API33_SDK, _platform
from ..runtime.platform import platform_data_models, platform_overrides, select_libraries
from ..runtime_patches import apply_library_patches

# Keep 0xD1FF for global lookup and 0xD200 onward for modeled libraries.
IMAGE_HANDLES = (*range(0xD100, 0xD1FF), 0xD0FF)
IMAGE_INDEX = {handle: index for index, handle in enumerate(IMAGE_HANDLES)}


class AndroidLinker:
    def __init__(self, android, catalog, assets=None, *, strict_elf=False, sdk_data_models=True):
        self.android = android
        self.strict_elf = strict_elf
        self.sdk_data_models = sdk_data_models
        self.catalog = catalog
        self.packages = assets.apk if assets else None
        self.platform_libraries = None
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
        if self.packages and name in self.packages.libraries:
            return path in (name, self.packages.libraries[name] + "!/lib/arm64-v8a/" + name)
        return (path in (name, "/system/lib64/" + name, "/apex/com.android.runtime/lib64/bionic/" + name)
                and any(row["soname"] == name and row.get("auto_load", True) for row in self.catalog["libraries"]))

    def load(self, name):
        a = self.android
        loader = a.loader
        loaded = [(key, None, image.elf) for key, image in loader.images.items()]
        packages = (self.platform_libraries if self.platform_libraries and name in self.platform_libraries.libraries
                    else self.packages)
        extra, matched = select_libraries(ANDROID_API33_SDK, self.catalog, loaded, [name], packages,
                                         strict_elf=self.strict_elf)
        new = {key for key, _, _ in extra if key in matched}
        profile = (_platform(ANDROID_API33_SDK, self.catalog, replay=True) if new
                   else {"overrides": {}, "runtime_library_patches": []})
        if not extra:
            raise ArtifactError("empty dynamic load")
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
