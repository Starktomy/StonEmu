import json
import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.core.machine import MASK64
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

    def test_art_catalog_can_exceed_the_loaded_image_limit(self):
        # Exercise the catalog/image distinction with the small pinned fixture.
        with patch("stonemu.runtime.art.MAX_IMAGES", 2):
            prepare(self.work, self.bundle)
            work = Workspace(self.work)
            self.assertGreater(len(work.art.libraries), 2)
            self.assertEqual(len(work.images), 1)
            self.assertTrue(probe(self.work, query_only=True)["ok"])

    def test_framework_probe_requires_pinned_framework_runtime(self):
        prepare(self.work, self.bundle)
        with self.assertRaisesRegex(ArtifactError, "pinned libandroid_runtime.so"):
            probe(self.work, framework=True)
        with self.assertRaisesRegex(ArtifactError, "prepared APK workspace"):
            probe(self.work, start_application=True)
        with self.assertRaisesRegex(ArtifactError, "requires application startup"):
            probe(self.work, main_messages=1)

    def test_binder_driver_service_lookup_through_arm64_abi(self):
        prepare(self.work, self.bundle)
        m, _, _ = Workspace(self.work).build()
        addr = 0x100000
        m.map(addr, 4096, 5, "binder-svc")
        m.write(addr, bytes.fromhex("010000d4c0035fd6"), force=True)

        def syscall(number, *args):
            return m.call(addr, args, registers={UC_ARM64_REG_X8: number})

        fd = syscall(56, -100, m.alloc(b"/dev/binder\0"), 0x80002)
        self.assertLess(fd, 100)
        version = m.alloc(4)
        self.assertEqual(syscall(29, fd, 0xC0046209, version), 0)
        self.assertEqual(m.read(version, 4), struct.pack("<i", 8))
        buffer = syscall(222, 0, 4096, 1, 0x4002, fd, 0)
        self.assertTrue(m.contains(buffer, 4096, 1))
        self.assertFalse(m.contains(buffer, 4096, 2))

        def string16(text):
            value = text.encode("utf-16-le") + b"\0\0"
            return struct.pack("<i", len(text)) + value.ljust((len(value) + 3) & ~3, b"\0")

        body = struct.pack("<IiI", 0, -1, 0x53595354) + string16("android.os.IServiceManager") + string16("display")
        read = m.alloc(256)
        transaction = struct.Struct("<QQIIiI4Q")

        def send(payload):
            write = m.alloc(payload)
            state = m.alloc(struct.pack("<6Q", len(payload), 0, write, 256, 0, read))
            self.assertEqual(syscall(29, fd, 0xC0306201, state), 0)
            _, sent, _, _, received, _ = struct.unpack("<6Q", m.read(state, 48))
            self.assertEqual(sent, len(payload))
            return m.read(read, received)

        ping = struct.pack("<I", 0x40406300) + transaction.pack(0, 0, 0x5F504E47, 0, 0, 0, 0, 0, 0, 0)
        self.assertEqual(send(ping), struct.pack("<II", 0x7206, 0x80407203) + bytes(64))
        check = struct.pack("<I", 0x40406300) + transaction.pack(0, 0, 2, 0, 0, 0, len(body), 0, m.alloc(body), 0)
        result = send(check)
        self.assertEqual(struct.unpack_from("<II", result), (0x7206, 0x80407203))
        size, offsets_size, data, offsets = transaction.unpack_from(result, 8)[-4:]
        self.assertEqual((size, offsets_size), (32, 8))
        self.assertEqual(m.rq(offsets), 4)
        self.assertEqual(m.read(data, size), struct.pack("<iIIQQi", 0, 0x73622A85, 0, 0, 0, 0))
        self.assertEqual(send(struct.pack("<IQ", 0x40086303, data)), b"")
        unknown = struct.pack("<I", 0x40406300) + transaction.pack(0, 0, 8, 0, 0, 0, 0, 0, 0, 0)
        result = send(unknown)
        self.assertEqual(struct.unpack_from("<II", result), (0x7206, 0x80407203))
        reply = transaction.unpack_from(result, 8)
        self.assertEqual(reply[3] & 8, 8)  # TF_STATUS_CODE
        self.assertEqual(struct.unpack("<i", m.read(reply[-2], 4)), (-22,))
        self.assertEqual(syscall(29, fd, 0xC0046209, 0), (-14) & MASK64)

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
        files = work.apk_metadata["data_dir"] + "/files"
        self.assertIn(files, work.doc["environment"]["directories"])
        m, _, _ = work.build(environment={"directories": []})
        svc = 0x100000
        m.map(svc, 4096, 5, "app-directory-svc")
        m.write(svc, bytes.fromhex("010000d4c0035fd6"), force=True)
        path = m.alloc((files + "/probe\0").encode())
        fd = m.call(svc, (-100, path, 0x41, 0o600), registers={UC_ARM64_REG_X8: 56})
        self.assertLess(fd, 100)
        self.assertEqual(m.call(svc, (fd,), registers={UC_ARM64_REG_X8: 57}), 0)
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
