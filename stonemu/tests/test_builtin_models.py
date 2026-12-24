import base64
import hashlib
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from stonemu.android.axml import parse_axml
from stonemu.android.builtin_models import install_builtin_models
from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.cli import parser
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.workspace import Workspace, create
from .fixtures import elf_image

MANIFEST_TREE = (
    "manifest", [("package", "com.example"), ("versionCode", 42), ("versionName", "1.2.3")], [
        ("uses-sdk", [("minSdkVersion", 24), ("targetSdkVersion", 33)], []),
        ("application", [("label", "Demo")], [
            ("meta-data", [("name", "mtguard_appkey"), ("value", "test-app-key")], []),
            ("meta-data", [("name", "mtguard_pic"), ("value", "pic.png")], []),
        ]),
    ])


def build_axml(tree=MANIFEST_TREE):
    strings, index = [], {}

    def sid(text):
        if text not in index:
            index[text] = len(strings)
            strings.append(text)
        return index[text]

    def collect(node):
        name, attrs, children = node
        sid(name)
        for attr_name, value in attrs:
            sid(attr_name)
            if isinstance(value, str):
                sid(value)
        for child in children:
            collect(child)

    collect(tree)
    data, offsets = bytearray(), []
    for text in strings:
        offsets.append(len(data))
        raw = text.encode("utf-8")
        assert len(text) < 128 and len(raw) < 128
        data += bytes([len(text), len(raw)]) + raw + b"\0"
    while len(data) % 4:
        data.append(0)
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(data)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, pool_size, len(strings), 0, 0x100,
                       strings_start, 0)
    pool += b"".join(struct.pack("<I", offset) for offset in offsets) + bytes(data)

    def start_chunk(name, attrs):
        pieces = []
        for attr_name, value in attrs:
            if isinstance(value, str):
                raw_index = sid(value)
                data_type, typed = 0x03, sid(value)
            elif isinstance(value, bool):
                raw_index, data_type, typed = 0xFFFFFFFF, 0x12, int(value)
            else:
                raw_index, data_type, typed = 0xFFFFFFFF, 0x10, value & 0xFFFFFFFF
            pieces.append(struct.pack("<IIIHBBI", 0xFFFFFFFF, sid(attr_name), raw_index,
                                      8, 0, data_type, typed))
        extension = struct.pack("<IIHHHHHH", 0xFFFFFFFF, sid(name), 20, 20,
                                len(attrs), 0, 0, 0)
        body = extension + b"".join(pieces)
        return struct.pack("<HHIII", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

    def end_chunk(name):
        body = struct.pack("<II", 0xFFFFFFFF, sid(name))
        return struct.pack("<HHIII", 0x0103, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

    def emit(node):
        name, attrs, children = node
        out = start_chunk(name, attrs)
        for child in children:
            out += emit(child)
        return out + end_chunk(name)

    elements = emit(tree)
    total = 8 + len(pool) + len(elements)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + elements


class AxmlTests(unittest.TestCase):
    def test_manifest_scopes_metadata_and_validates_end_tag(self):
        nested = ("meta-data", [("name", "component"), ("value", "child")], [])
        raw = build_axml(("manifest", [], [("application", [], [("activity", [], [nested])])]))
        self.assertEqual(parse_axml(raw)["metadata"], {})
        with self.assertRaisesRegex(ArtifactError, "mismatched"):
            parse_axml(raw[:-4] + struct.pack("<I", 1))
        with self.assertRaises(ArtifactError):
            parse_axml(raw + b"tail")

    def test_parse_binary_manifest_metadata(self):
        parsed = parse_axml(build_axml())
        self.assertEqual(parsed["package"], "com.example")
        self.assertEqual(parsed["version_code"], 42)
        self.assertEqual(parsed["version_name"], "1.2.3")
        self.assertEqual((parsed["min_sdk"], parsed["target_sdk"]), (24, 33))
        self.assertEqual(parsed["application"]["label"], "Demo")
        self.assertEqual(parsed["metadata"], {"mtguard_appkey": "test-app-key",
                                              "mtguard_pic": "pic.png"})
        for bad in (b"", b"\0" * 8, b"\x03\x00\x08\x00\x10\x00\x00\x00" + bytes(8)):
            with self.subTest(bad=bad[:8]), self.assertRaises(ArtifactError):
                parse_axml(bad)


class BuiltinModelTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.metadata = {
            "package": "com.example", "version_code": 42, "version_name": "1.2.3",
            "min_sdk": 24, "target_sdk": 33,
            "source_dir": "/data/app/com.example/base.apk", "split_source_dirs": [],
            "data_dir": "/data/data/com.example",
            "native_library_dir": "/data/app/com.example/lib/arm64",
            "application": {"label": "Demo"}, "metadata": {"mtguard_appkey": "test-app-key"},
        }
        self.android = Android(self.m, {
            "single_thread": True,
            "apk_metadata": self.metadata,
            "directories": ["/data/data/com.example", "/data/data/com.example/files",
                            "/data/app/com.example/lib/arm64"],
            "files": {
                "/data/app/com.example/lib/arm64/libextra.so": {"text": "FAKE-ELF"},
                "/data/data/com.example/files/state": {"text": "abc"},
            },
            "properties": {"ro.product.model": "Pixel", "ro.build.version.sdk": "33",
                           "ro.build.version.release": "13"},
        })
        self.jni = Jni(self.m, single_thread=True)
        self.state = install_builtin_models(self.m, self.android, self.jni)

    def handler(self, cls, name, desc, args=(), *, obj=None, static=None):
        if static is None:
            static = obj is None
        return self.jni.handlers[(cls, name, desc, static)](obj or 0, list(args))

    def byte_array(self, raw):
        handle = self.jni.object("[B", bytearray(raw))
        self.jni.objects[handle]["width"] = 1
        return handle

    def test_build_properties_clock_uuid_and_package_metadata(self):
        jni = self.jni
        self.assertEqual(jni.text(jni.static_fields[("android/os/Build", "MODEL")]), "Pixel")
        self.assertEqual(jni.static_fields[("android/os/Build$VERSION", "SDK_INT")], 33)
        self.assertEqual(jni.text(jni.static_fields[("android/os/Build$VERSION", "RELEASE")]), "13")
        key = jni.string("ro.product.model")
        self.assertEqual(jni.text(self.handler("android/os/SystemProperties", "get",
                                               "(Ljava/lang/String;)Ljava/lang/String;", [key])), "Pixel")
        self.assertEqual(jni.text(self.handler("java/lang/System", "getProperty",
                                               "(Ljava/lang/String;)Ljava/lang/String;",
                                               [jni.string("os.arch")])), "aarch64")
        context = jni.named_object("context")
        self.assertEqual(jni.text(self.handler("android/content/Context", "getPackageName",
                                               "()Ljava/lang/String;", obj=context)), "com.example")
        app_info = self.handler("android/content/Context", "getApplicationInfo",
                                "()Landroid/content/pm/ApplicationInfo;", obj=context)
        fields = jni.get(app_info)["fields"]
        self.assertEqual(jni.text(fields["dataDir"]), "/data/data/com.example")
        self.assertEqual(jni.text(fields["nativeLibraryDir"]), "/data/app/com.example/lib/arm64")
        bundle = fields["metaData"]
        self.assertEqual(jni.text(self.handler("android/os/Bundle", "getString",
                                               "(Ljava/lang/String;)Ljava/lang/String;",
                                               [jni.string("mtguard_appkey")], obj=bundle)),
                         "test-app-key")
        pm = self.handler("android/content/Context", "getPackageManager",
                          "()Landroid/content/pm/PackageManager;", obj=context)
        package_info = self.handler("android/content/pm/PackageManager", "getPackageInfo",
                                    "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
                                    [jni.string("com.example"), 0], obj=pm)
        pkg_fields = jni.get(package_info)["fields"]
        self.assertEqual(pkg_fields["versionCode"], 42)
        self.assertEqual(jni.text(pkg_fields["versionName"]), "1.2.3")
        self.assertEqual(pkg_fields["minSdkVersion"], 24)
        self.assertEqual(pkg_fields["targetSdkVersion"], 33)
        first = self.handler("java/lang/System", "currentTimeMillis", "()J")
        second = self.handler("java/lang/System", "currentTimeMillis", "()J")
        self.assertEqual(second, first + 1)
        one = self.handler("java/util/UUID", "randomUUID", "()Ljava/util/UUID;")
        two = self.handler("java/util/UUID", "randomUUID", "()Ljava/util/UUID;")
        self.assertNotEqual(jni.text(self.handler("java/util/UUID", "toString",
                                                  "()Ljava/lang/String;", obj=one)),
                            jni.text(self.handler("java/util/UUID", "toString",
                                                  "()Ljava/lang/String;", obj=two)))

    def test_string_base64_file_bundle_and_class_loader(self):
        jni = self.jni
        encoded = self.handler("android/util/Base64", "encodeToString",
                               "([BI)Ljava/lang/String;", [self.byte_array(b"abc"), 2])
        self.assertEqual(jni.text(encoded), "YWJj")
        wrapped = self.handler("android/util/Base64", "encodeToString",
                               "([BI)Ljava/lang/String;", [self.byte_array(b"abc"), 0])
        self.assertEqual(jni.text(wrapped), "YWJj\n")
        decoded = self.handler("android/util/Base64", "decode", "(Ljava/lang/String;I)[B",
                               [jni.string("YWJj\n"), 2])
        self.assertEqual(bytes(jni.get(decoded)["value"]), b"abc")
        text = jni.string("你好")
        raw = self.handler("java/lang/String", "getBytes", "()[B", obj=text)
        self.assertEqual(bytes(jni.get(raw)["value"]), "你好".encode("utf-8"))
        string_obj = jni.object("java/lang/String")
        self.handler("java/lang/String", "<init>", "([BLjava/lang/String;)V",
                     [raw, jni.string("UTF-8")], obj=string_obj, static=False)
        self.assertEqual(jni.text(string_obj), "你好")
        formatted = self.handler("java/lang/String", "format",
                                 "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;",
                                 [jni.string("%s=%d"), jni.object_array([jni.string("x"), 7])])
        self.assertEqual(jni.text(formatted), "x=7")
        path = jni.string("/data/app/com.example/lib/arm64/libextra.so")
        file = jni.object("java/io/File")
        self.handler("java/io/File", "<init>", "(Ljava/lang/String;)V", [path], obj=file, static=False)
        self.assertEqual(self.handler("java/io/File", "exists", "()Z", obj=file, static=False), 1)
        self.assertEqual(self.handler("java/io/File", "isFile", "()Z", obj=file, static=False), 1)
        self.assertEqual(self.handler("java/io/File", "length", "()J", obj=file, static=False), 8)
        listing = self.handler("java/io/File", "listFiles", "()[Ljava/io/File;", obj=file, static=False)
        self.assertEqual(listing, 0)
        directory = jni.object("java/io/File")
        self.handler("java/io/File", "<init>", "(Ljava/lang/String;)V",
                     [jni.string("/data/app/com.example/lib/arm64")], obj=directory, static=False)
        children = self.handler("java/io/File", "listFiles", "()[Ljava/io/File;",
                                obj=directory, static=False)
        self.assertEqual(len(jni.get(children)["value"]), 1)
        new_dir = jni.object("java/io/File")
        self.handler("java/io/File", "<init>", "(Ljava/lang/String;)V",
                     [jni.string("/data/data/com.example/files/new/sub")], obj=new_dir, static=False)
        self.assertEqual(self.handler("java/io/File", "mkdirs", "()Z", obj=new_dir, static=False), 1)
        self.assertIn("/data/data/com.example/files/new/sub", self.android.directories)
        loader = jni.object("dalvik/system/DexClassLoader")
        self.handler("dalvik/system/DexClassLoader", "<init>",
                     "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
                     [jni.string("/x"), jni.string("/opt"), 0, jni.named_object("loader")],
                     obj=loader, static=False)
        self.assertEqual(jni.get(loader)["model"], "class_loader")

    def test_bigint_message_digest_and_explicit_model_override(self):
        jni = self.jni
        value = jni.object("java/math/BigInteger", value=123456789)
        text = self.handler("java/math/BigInteger", "toString", "(I)Ljava/lang/String;",
                            [16], obj=value, static=False)
        self.assertEqual(jni.text(text), "75bcd15")
        digest = self.handler("java/security/MessageDigest", "getInstance",
                              "(Ljava/lang/String;)Ljava/security/MessageDigest;",
                              [jni.string("SHA-256")])
        out = self.handler("java/security/MessageDigest", "digest", "([B)[B",
                           [self.byte_array(b"abc")], obj=digest, static=False)
        self.assertEqual(bytes(jni.get(out)["value"]), hashlib.sha256(b"abc").digest())
        m2 = Machine()
        jni2 = Jni(m2, single_thread=True)
        jni2.load_model({"schema": 1, "source": "override test", "objects": {}, "methods": [{
            "class": "java/io/File", "name": "exists", "signature": "()Z", "static": False,
            "action": {"kind": "constant", "value": 0}}]})
        install_builtin_models(m2, Android(m2, {}), jni2)
        file = jni2.object("java/io/File")
        self.assertEqual(jni2.handlers[("java/io/File", "exists", "()Z", False)](file, []), 0)

    def test_cli_accepts_builtin_models_flag(self):
        args = parser().parse_args(["boot", "work", "--jni", "--builtin-models"])
        self.assertTrue(args.builtin_models)

    def test_builder_and_nonvirtual_utf16_calls(self):
        j = self.jni
        builder = "java/lang/StringBuilder"
        obj = j.object(builder)
        self.handler(builder, "<init>", "(I)V", [20], obj=obj)
        text = j.string("a\U0001f600z")
        self.handler(builder, "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", [text], obj=obj)
        self.assertEqual(self.handler(builder, "length", "()I", obj=obj), 4)
        cls = j.class_handle("java/lang/String")
        method = j.method("java/lang/String", "substring", "(II)Ljava/lang/String;")
        entry = self.m.rq(j.table + 66 * 8)
        args = self.m.alloc(struct.pack("<QQ", 1, 3))
        self.assertEqual(j.text(self.m.call(entry, [j.env, text, cls, method, args])), "\U0001f600")
        with self.assertRaisesRegex(ExecutionError, "declaring class"):
            self.m.call(entry, [j.env, text, j.class_handle(builder), method, args])

    def test_bounded_operations_and_digest_reset(self):
        value = self.jni.object("java/math/BigInteger", value=42)
        with self.assertRaises(ArtifactError):
            self.handler("java/math/BigInteger", "shiftLeft", "(I)Ljava/math/BigInteger;", [1 << 30], obj=value)
        cls = "java/security/MessageDigest"
        digest = self.handler(cls, "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;",
                              [self.jni.string("SHA-256")])
        self.handler(cls, "update", "([B)V", [self.byte_array(b"a")], obj=digest)
        out = self.handler(cls, "digest", "([B)[B", [self.byte_array(b"bc")], obj=digest)
        self.assertEqual(self.jni.get(out)["value"], hashlib.sha256(b"abc").digest())
        out = self.handler(cls, "digest", "()[B", obj=digest)
        self.assertEqual(self.jni.get(out)["value"], hashlib.sha256(b"").digest())


class WorkspaceApkVfsTests(unittest.TestCase):
    def test_create_populates_apk_libraries_directories_and_manifest_metadata(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-apk-vfs-") as temp:
            root = Path(temp)
            base = root / "demo.apk"
            main_raw = elf_image(soname="libmain.so")[0]
            extra_raw = elf_image(soname="libextra.so")[0]
            with zipfile.ZipFile(base, "w") as archive:
                archive.writestr("lib/arm64-v8a/libmain.so", main_raw)
                archive.writestr("lib/arm64-v8a/libextra.so", extra_raw)
                archive.writestr("AndroidManifest.xml", build_axml())
                archive.writestr("assets/a", b"asset")
            work = root / "work"
            doc = create(work, apk=base, library="libmain.so", package_name="com.example")
            paths = {row["path"] for row in doc["vfs_files"]}
            self.assertIn("/data/app/com.example/base.apk", paths)
            self.assertIn("/data/app/com.example/lib/arm64/libmain.so", paths)
            self.assertIn("/data/app/com.example/lib/arm64/libextra.so", paths)
            self.assertEqual(doc["apk_metadata"]["package"], "com.example")
            self.assertEqual(doc["apk_metadata"]["version_code"], 42)
            self.assertEqual(doc["apk_metadata"]["metadata"]["mtguard_appkey"], "test-app-key")
            self.assertEqual(doc["apk_metadata"]["source_dir"], "/data/app/com.example/base.apk")
            manifest = json.loads((work / "workspace.json").read_text(encoding="utf-8"))
            self.assertIn("/data/data/com.example/files", manifest["environment"]["directories"])
            self.assertIn("/data/app/com.example/lib/arm64", manifest["environment"]["directories"])
            _, android, _ = Workspace(work).build()
            self.assertEqual(bytes(android.files["/data/app/com.example/lib/arm64/libextra.so"]["content"]),
                             extra_raw)
            self.assertIn("/data/data/com.example/files", android.directories)
            self.assertIn("/data/data/com.example/cache", android.directories)
            self.assertEqual(android.env["apk_metadata"]["version_name"], "1.2.3")
            manifest["apk_metadata"]["version_code"] = "bad"
            (work / "workspace.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ArtifactError, "version_code"):
                Workspace(work)

    def test_apk_without_manifest_gets_minimal_metadata(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-apk-no-manifest-") as temp:
            root = Path(temp)
            base = root / "plain.apk"
            with zipfile.ZipFile(base, "w") as archive:
                archive.writestr("lib/arm64-v8a/libmain.so", elf_image(soname="libmain.so")[0])
            work = root / "work"
            doc = create(work, apk=base, library="libmain.so", package_name="com.plain")
            self.assertEqual(doc["apk_metadata"]["package"], "com.plain")
            self.assertEqual(doc["apk_metadata"]["metadata"], {})
            self.assertIsNone(doc["apk_metadata"]["version_code"])
            _, android, _ = Workspace(work).build()
            self.assertIn("/data/app/com.plain/lib/arm64/libmain.so", android.files)
