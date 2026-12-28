import contextlib
import io
import json
import struct
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from stonemu.android.apk import ApkSet, _pkcs7_certificates
from stonemu.android.assets import CLASS
from stonemu.android.jni import Jni
from stonemu.batch import timer_period
from stonemu.cli import main
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.snapshot import RuntimeCheckpoint
from stonemu.workspace import Workspace, create
from .fixtures import elf_image
from .java_calls import method_id, table_call


class ApkTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.base = self.root / "demo.apk"
        self.split = self.root / "config.arm64_v8a.apk"
        with zipfile.ZipFile(self.base, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("lib/arm64-v8a/libmain.so", elf_image(soname="libmain.so", needed=["libapp.so"],
                       imports=["dep", "dlopen", "AAssetManager_open"])[0])
            z.writestr("lib/x86/libapp.so", b"ignored")
            z.writestr("assets/data/a", b"example")
        with zipfile.ZipFile(self.split, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", elf_image(soname="libapp.so", needed=["libdl.so"], export="dep")[0])
            z.writestr("lib/arm64-v8a/liblate.so", elf_image(soname="liblate.so", constructors=True)[0])
            z.writestr("assets/b", b"split")

    def test_cli_base_and_split(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["init", str(self.work), "--apk", str(self.base), "--library", "libmain.so",
                         "--split-apk", str(self.split), "--package-name", "com.example"])
        self.assertEqual(code, 0, out.getvalue())
        result = json.loads(out.getvalue())
        self.assertEqual(result["images"], 4)
        self.assertEqual(result["runtime"]["auto_dependencies"], ["libdl.so", "ld-android.so"])
        self.split.write_bytes(b"changed")
        m, a, loader = Workspace(self.work).build()
        self.assertEqual(a.env["package_code_path"], "/data/app/com.example/base.apk")
        self.assertEqual(loader.resolve("dep")[1], "libapp.so")
        self.assertFalse(loader.missing_dependencies)
        self.assertNotIn("liblate.so", loader.images)
        self.assertTrue(m.call(a.resolve("dlopen"), [m.alloc(b"liblate.so\0"), 2]))
        self.assertTrue(loader.images["liblate.so"].initialized)
        self.assertIn("config.arm64_v8a.apk!", loader.images["liblate.so"].guest_path)
        self.assertIn(b"libmain.so", a.vfs.lookup("/proc/self/maps")["content"])

    def test_pkcs7_signing_certificate_extraction(self):
        def der(tag, body):
            if len(body) >= 128:
                encoded = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
                return bytes([tag, 0x80 | len(encoded)]) + encoded + body
            return bytes([tag, len(body)]) + body

        cert = der(0x30, b"\x02\x01\x07")
        signed = der(0x30, der(0x02, b"\x01") + der(0x31, b"") + der(0x30, b"")
                     + der(0xA0, cert) + der(0x31, b""))
        block = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010702")) + der(0xA0, signed))
        self.assertEqual(_pkcs7_certificates(block), (cert,))
        with zipfile.ZipFile(self.base, "a") as archive:
            archive.writestr("META-INF/CERT.RSA", block)
        packages = ApkSet({"/data/app/demo/base.apk": self.base.read_bytes()})
        self.assertEqual(packages.signing_certificates(), (cert,))

    def test_strict_elf_applies_to_late_apk_libraries(self):
        raw = bytearray(elf_image(soname="libshort.so")[0])
        struct.pack_into("<Q", raw, 176 + 32, 16)
        with zipfile.ZipFile(self.split, "a") as z:
            z.writestr("lib/arm64-v8a/libshort.so", raw)
        create(self.work, apk=self.base, splits=[self.split], library="libmain.so")
        m, a, loader = Workspace(self.work, strict_elf=True).build()
        with self.assertRaisesRegex(ExecutionError, "unterminated dynamic table"):
            m.call(a.resolve("dlopen"), [m.alloc(b"libshort.so\0"), 2])
        self.assertNotIn("libshort.so", loader.images)
        m, a, loader = Workspace(self.work).build()
        self.assertTrue(m.call(a.resolve("dlopen"), [m.alloc(b"libshort.so\0"), 2]))
        self.assertTrue(loader.images["libshort.so"].elf.dynamic_overrun)

    def test_apk_libandroid_dependency_preserves_asset_imports(self):
        raw, at = elf_image(soname="libasset.so", needed=["libandroid.so"], imports=["AAssetManager_open"])
        with zipfile.ZipFile(self.base, "a") as z:
            z.writestr("lib/arm64-v8a/libasset.so", raw)
        create(self.work, apk=self.base, library="libasset.so")
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work).build()
            loader.initialize("primary")
        self.assertTrue(loader.images["libandroid.so"].initialized)
        native = loader.images["libandroid.so"]
        got = loader.images["primary"].base + at["got"]
        self.assertEqual(m.rq(got), android.resolve("AAssetManager_open"))
        handle = m.call(android.resolve("dlopen"), [m.alloc(b"libandroid.so\0"), 2])
        for symbol in ("AAssetManager_open", "ALooper_prepare"):
            expected = android.resolve(symbol) if symbol.startswith("AAsset") else native.address(symbol)
            self.assertEqual(m.call(android.resolve("dlsym"), [handle, m.alloc(symbol.encode() + b"\0")]),
                             expected)

    def test_apk_assets_do_not_shadow_cold_libandroid_dlopen(self):
        create(self.work, apk=self.base, splits=[self.split], library="libmain.so")
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work).build()
            loader.initialize("primary")
            android.jni = jni = Jni(m)
            self.assertNotIn("libandroid.so", loader.images)
            handle = m.call(android.resolve("dlopen"), [m.alloc(b"libandroid.so\0"), 2], timeout=120)
        self.assertTrue(loader.images["libandroid.so"].initialized)
        slot = next(iter(android._asset_fields))
        self.assertEqual(m.rq(slot), jni.field(CLASS, "mObject", "J"))
        android.jni = jni = Jni(m)
        self.assertEqual(m.rq(slot), jni.field(CLASS, "mObject", "J"))
        def lookup(name):
            return m.call(android.resolve("dlsym"), [handle, m.alloc(name.encode() + b"\0")])
        manager = m.call(lookup("AAssetManager_fromJava"), [jni.env, jni.object("android/content/res/AssetManager")])
        asset = m.call(lookup("AAssetManager_open"), [manager, m.alloc(b"data/a\0"), 2])
        self.assertEqual(m.call(lookup("AAsset_getLength64"), [asset]), 7)

    def test_asset_fields_close_and_checkpoint(self):
        create(self.work, apk=self.base, splits=[self.split], library="libmain.so")
        m, a, loader = Workspace(self.work).build()
        a.jni = j = Jni(m)
        ctx = j.object("android/content/Context")
        _, get = method_id(j, "android/content/Context", "getAssets", "()Landroid/content/res/AssetManager;")
        obj = table_call(j, "CallObjectMethodA", ctx, get, 0)
        self.assertEqual(obj, table_call(j, "CallObjectMethodA", ctx, get, 0))

        def manager(obj):
            return m.call(a.resolve("AAssetManager_fromJava"), [j.env, obj])

        alias = table_call(j, "NewGlobalRef", obj)
        field = j.field(CLASS, "mObject", "J")
        token = table_call(j, "GetLongField", alias, field)
        self.assertTrue(token)
        self.assertEqual(token, manager(obj))
        self.assertNotEqual(token, manager(j.object(CLASS)))
        name = m.alloc(b"data/a\0")
        asset = m.call(a.resolve("AAssetManager_open"), [token, name, 2])
        checkpoint = RuntimeCheckpoint(loader)
        _, close = method_id(j, CLASS, "close", "()V")
        table_call(j, "CallVoidMethodA", alias, close, 0)
        table_call(j, "CallVoidMethodA", obj, close, 0)
        self.assertEqual(manager(obj), 0)
        self.assertEqual(table_call(j, "GetLongField", obj, field), 0)
        self.assertEqual(m.call(a.resolve("AAssetManager_open"), [token, name, 2]), 0)
        self.assertEqual(m.call(a.resolve("AAsset_getLength"), [asset]), 7)
        self.assertNotEqual(table_call(j, "CallObjectMethodA", ctx, get, 0), obj)
        checkpoint.restore()
        self.assertEqual(manager(alias), token)
        with self.assertRaises(ArtifactError):
            j.field(CLASS, "mObject", "I")
        with self.assertRaisesRegex(ExecutionError, "descriptor"):
            table_call(j, "GetIntField", obj, field)
        with self.assertRaisesRegex(ExecutionError, "receiver"):
            table_call(j, "GetLongField", j.object("java/lang/Object"), field)

    def test_jni_assets(self):
        create(self.work, apk=self.base, splits=[self.split], library="libmain.so")
        m, a, loader = Workspace(self.work).build()
        a.jni = jni = Jni(m)
        def call(name, *args):
            return m.call(a.resolve("AAsset" + name), args)
        manager = call("Manager_fromJava", jni.env, jni.object("android/content/res/AssetManager"))
        self.assertTrue(manager)
        handle = call("Manager_open", manager, m.alloc(b"data/a\0"), 2)
        self.assertEqual(call("_getLength64", handle), 7)
        buffer = m.alloc(16)
        self.assertEqual(call("_read", handle, buffer, 3), 3)
        self.assertEqual(m.read(buffer, 3), b"exa")
        checkpoint = RuntimeCheckpoint(loader)
        self.assertEqual(call("_seek", handle, -1, 2), 6)
        self.assertEqual(call("_getRemainingLength", handle), 1)
        self.assertEqual(m.read(call("_getBuffer", handle), 7), b"example")
        call("_close", handle)
        with self.assertRaises(ExecutionError):
            call("_getLength", handle)
        checkpoint.restore()
        self.assertEqual(call("_getRemainingLength", handle), 4)
        self.assertEqual(call("Manager_open", manager, m.alloc(b"../missing\0"), 1), 0)
        other = call("Manager_open", manager, m.alloc(b"b\0"), 1)
        self.assertEqual(m.read(call("_getBuffer", other), 5), b"split")
        call("_close", other)

    def test_reject_broken_and_ambiguous_zips(self):
        with self.assertRaisesRegex(ArtifactError, "missing"):
            create(self.work, apk=self.base, library="libmissing.so")
        with zipfile.ZipFile(self.split, "a") as z:
            z.writestr("lib/arm64-v8a/libmain.so", b"ambiguous")
        with self.assertRaisesRegex(ArtifactError, "ambiguous"):
            create(self.work, apk=self.base, splits=[self.split], library="libmain.so")
        with zipfile.ZipFile(self.base, "a") as z:
            z.writestr("assets/../bad", b"x")
        with self.assertRaisesRegex(ArtifactError, "unsafe"):
            create(self.work, apk=self.base, library="libmain.so")
        self.base.write_bytes(b"broken")
        with self.assertRaisesRegex(ArtifactError, "invalid APK"):
            create(self.work, apk=self.base, library="libmain.so")
        self.assertFalse(self.work.exists())

    def test_reuse_read_only_archive_across_snapshots(self):
        create(self.work, apk=self.base, splits=[self.split], library="libmain.so")
        work = Workspace(self.work)
        _, android, loader = work.build()
        with patch("stonemu.android.apk.zipfile.ZipFile", side_effect=AssertionError("ZIP reopened")):
            checkpoint = RuntimeCheckpoint(loader)
            for _ in range(2):
                self.assertEqual(android.assets.apk.asset("data/a"), b"example")
                self.assertEqual(android.assets.apk.asset("b"), b"split")
                checkpoint.restore()
                self.assertIs(android.assets.apk, work.packages)
