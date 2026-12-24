import json
import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from stonemu.errors import ArtifactError
from stonemu.io import digest
from stonemu.runtime.art import ART_ELF, ART_ROOT, LINKER_CONFIG, prepare, probe
from stonemu.runtime.collect_art import _preload_names
from stonemu.workspace import Workspace
from .fixtures import elf_image
from .test_builtin_models import build_axml


class ArtWorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "bundle"
        self.work = self.root / "work"
        core = ART_ROOT + "/javalib/core-oj.jar"
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as archive:
            archive.writestr("classes.dex", b"fixture DEX entry")
        extras = {
            ART_ELF: elf_image(soname="libart.so", export="JNI_GetCreatedJavaVMs",
                               imports=["__loader_android_get_exported_namespace", "__loader_android_dlopen_ext",
                                        "__loader_android_get_LD_LIBRARY_PATH", "__loader_android_create_namespace",
                                        "__loader_android_link_namespaces", "__loader_dlerror"],
                               code=bytes.fromhex("5f0000b900008052c0035fd6"))[0],
            ART_ROOT + "/lib64/libextra.so": elf_image(soname="libextra.so", constructors=True)[0],
            "/system/lib64/libvisible.so": elf_image(soname="libvisible.so", constructors=True)[0],
            "/system/lib64/libhidden.so": elf_image(soname="libhidden.so")[0],
            LINKER_CONFIG: b"""[system]
namespace.com_android_art.visible = true
namespace.com_android_art.isolated = true
namespace.com_android_art.search.paths = /apex/com.android.art/${LIB}
namespace.com_android_art.link.default.shared_libs = libnotpresent.so
namespace.com_android_art.links = default
namespace.default.search.paths = /system/${LIB}
[vendor]
namespace.vendor_only.visible = true
""",
            core: jar.getvalue(),
        }
        rows = []
        for path, data in extras.items():
            file = self.bundle / "rootfs" / path[1:]
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
            rows.append({"guest_path": path, "sha256": digest(data), "size": len(data)})
        self.manifest = {
            "schema": 1,
            "properties": {"ro.build.version.sdk": "33", "ro.product.cpu.abi": "arm64-v8a",
                           "ro.build.fingerprint": "stonemu/test:13/fixture"},
            "pagesize": 4096,
            "active_apex_versions": {"com.android.art": "330400000"},
            "environment": {"ANDROID_ROOT": "/system", "ANDROID_ART_ROOT": ART_ROOT,
                            "BOOTCLASSPATH": core, "DEX2OATBOOTCLASSPATH": core},
            "files": rows,
        }
        self.save_manifest()

    def save_manifest(self):
        (self.bundle / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def test_offline_workspace_queries_art_and_loads_namespaced_library_on_demand(self):
        prepare(self.work, self.bundle)
        self.bundle.rename(self.root / "moved")
        result = probe(self.work, query_only=True)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["initial_vm_count"], 0)
        self.assertEqual(result["calls"][0]["entrypoint"], "JNI_GetCreatedJavaVMs")
        self.assertEqual(result["loader"]["missing_dependencies"], [])
        work = Workspace(self.work)
        m, android, loader = work.build()
        self.assertEqual(m.stack_size, android.rlimits[3][0])
        self.assertTrue(android.files[ART_ELF]["readonly"])
        self.assertEqual(list(loader.images), ["primary"])
        main = loader.images["primary"]
        got = sorted(r.offset for r in main.elf.relocations if r.symbol)
        get_namespace, dlopen_ext, get_path = [m.rq(main.base + slot) for slot in got[:3]]
        path = m.alloc(128)
        m.call(get_path, [path, 128])
        self.assertEqual(m.cstr(path), b"/system/lib64")

        def pointer(value):
            return m.alloc(value.encode() + b"\0")

        handle = m.call(get_namespace, [pointer("com_android_art")])
        self.assertNotEqual(handle, 0)
        self.assertEqual(m.call(get_namespace, [pointer("vendor_only")]), 0)
        info = m.alloc(struct.pack("<Q32xQ", 0x200, handle))
        self.assertEqual(m.call(dlopen_ext, [pointer("libhidden.so"), 2, info]), 0)
        reserved = m.alloc(struct.pack("<QQQ16xQ", 0x241, 0x60000000, 0x1000, handle))
        self.assertEqual(m.call(dlopen_ext, [pointer("libextra.so"), 2, reserved]), 0)
        self.assertEqual(list(loader.images), ["primary"])
        self.assertTrue(m.call(dlopen_ext, [pointer("libextra.so"), 2, info]))
        self.assertEqual(list(loader.images), ["primary", "libextra.so"])
        self.assertTrue(loader.images["libextra.so"].initialized)

    def test_app_namespace_dlopen_resolves_apk_and_pinned_dependencies(self):
        base = self.root / "app.apk"
        with zipfile.ZipFile(base, "w") as archive:
            archive.writestr("AndroidManifest.xml", build_axml(("manifest", [("package", "demo.art")], [])))
            archive.writestr("classes.dex", b"fixture DEX entry")
            for name, deps in (("libapp.so", ["libhelper.so", "libvisible.so"]),
                               ("libdenied.so", ["libhidden.so"]), ("libhelper.so", [])):
                archive.writestr("lib/arm64-v8a/" + name, elf_image(soname=name, needed=deps, constructors=True)[0])
        prepare(self.work, self.bundle, apk=base)
        work = Workspace(self.work)
        m, _, loader = work.build()
        image = loader.images["primary"]
        relocations = {image.elf.symbols[rel.symbol].name: rel.offset
                       for rel in image.elf.relocations if rel.symbol}
        got = {name: m.rq(image.base + slot) for name, slot in relocations.items()}

        def cstr(value):
            return m.alloc(value.encode() + b"\0")

        native = work.apk_metadata["native_library_dir"]
        pkg = work.apk_metadata["source_dir"]
        create = got["__loader_android_create_namespace"]
        handle = m.call(create, [cstr("classloader"), 0, cstr(native), 1, cstr(pkg + "!/lib"), 0, 0])
        self.assertNotEqual(handle, 0)
        self.assertEqual(m.call(create, [cstr("bad"), 0, cstr("relative"), 1, 0, 0, 0]), 0)
        dlopen = got["__loader_android_dlopen_ext"]
        err = got["__loader_dlerror"]
        info = m.alloc(struct.pack("<Q32xQ", 0x200, handle))
        self.assertEqual(m.call(dlopen, [cstr(native + "/libapp.so"), 2, info]), 0)
        self.assertIn(b"dependency libvisible.so", m.cstr(m.call(err)))
        link = got["__loader_android_link_namespaces"]
        self.assertEqual(m.call(link, [handle, 0, cstr("/system/lib64/libhidden.so")]), 0)
        self.assertEqual(m.call(link, [handle, 0, cstr("libextra.so")]), 1)
        self.assertEqual(m.call(link, [handle, 0, cstr("libvisible.so")]), 1)
        self.assertEqual(m.call(dlopen, [cstr("libdenied.so"), 2, info]), 0)
        self.assertIn(b"dependency libhidden.so", m.cstr(m.call(err)))
        self.assertEqual(list(loader.images), ["primary"])
        loaded = m.call(dlopen, [cstr(native + "/libapp.so"), 2, info])
        self.assertNotEqual(loaded, 0)
        self.assertEqual(m.call(dlopen, [cstr(pkg + "!/lib/arm64-v8a/libapp.so"), 2, info]), loaded)
        self.assertEqual(m.call(dlopen, [cstr("/data/other/libapp.so"), 2, info]), 0)
        self.assertIn(b"absent from the pinned workspace", m.cstr(m.call(err)))
        self.assertEqual(m.call(dlopen, [cstr("libhidden.so"), 2, info]), 0)
        self.assertIn(b"not visible in the requested namespace", m.cstr(m.call(err)))
        self.assertEqual(set(loader.images), {"primary", "libapp.so", "libhelper.so", "libvisible.so"})
        self.assertTrue(all(i.initialized for key, i in loader.images.items() if key != "primary"))
        self.assertEqual(loader.images["libvisible.so"].guest_path, "/system/lib64/libvisible.so")
        other, _, another_loader = work.build()
        other_image = another_loader.images["primary"]
        other_dlopen = other.rq(other_image.base + relocations["__loader_android_dlopen_ext"])
        other_info = other.alloc(struct.pack("<Q32xQ", 0x200, handle))
        self.assertEqual(other.call(other_dlopen, [other.alloc(b"libapp.so\0"), 2, other_info]), 0)

    def test_public_library_preload_filter_for_arm64(self):
        public = "libandroid.so\nlibz.so 64 # public\nlibextra.so 32\nliboptional.so nopreload\n"
        self.assertEqual(_preload_names(public), {"libandroid.so", "libz.so"})
        with self.assertRaisesRegex(ArtifactError, "invalid Android public"):
            _preload_names("/system/lib64/other.so")

    def test_framework_probe_requires_pinned_framework_runtime(self):
        prepare(self.work, self.bundle)
        with self.assertRaisesRegex(ArtifactError, "pinned libandroid_runtime.so"):
            probe(self.work, framework=True)

    def test_apk_workspace_provides_pinned_code_without_a_primary_app_so(self):
        base = self.root / "input.apk"
        split = self.root / "feature.apk"
        manifest = build_axml(("manifest", [("package", "demo.art")], []))
        with zipfile.ZipFile(base, "w") as archive:
            archive.writestr("AndroidManifest.xml", manifest)
            archive.writestr("classes.dex", b"test DEX placeholder")
        with zipfile.ZipFile(split, "w") as archive:
            archive.writestr("classes.dex", b"test split DEX placeholder")
        prepare(self.work, self.bundle, apk=base, splits=[split])
        base.unlink()
        split.unlink()
        work = Workspace(self.work)
        self.assertEqual(work.main_elf.soname, "libart.so")
        self.assertEqual(work.packages.dex_paths(), ["/data/app/demo.art/base.apk", "/data/app/demo.art/feature.apk"])
        self.assertEqual(work.apk_metadata["package"], "demo.art")
        self.assertEqual(work.doc["environment"]["process_name"], "demo.art")
        result = probe(self.work, query_only=True)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["vm_options"][-1],
                         "-Djava.class.path=/data/app/demo.art/base.apk:/data/app/demo.art/feature.apk")

    def test_import_stops_before_publish_on_hash_or_classpath_mismatch(self):
        (self.bundle / "rootfs" / ART_ELF[1:]).write_bytes(b"modified")
        with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
            prepare(self.work, self.bundle)
        self.assertFalse(self.work.exists())
        self.manifest["environment"]["BOOTCLASSPATH"] = ART_ROOT + "/javalib/missing.jar"
        self.save_manifest()
        with self.assertRaisesRegex(ArtifactError, "BOOTCLASSPATH"):
            prepare(self.work, self.bundle)
        self.assertFalse(self.work.exists())
