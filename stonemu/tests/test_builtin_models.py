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
from .java_calls import call_java, method_id, table_call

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
    def test_manifest_preserves_activity_alias_launcher_and_permissions(self):
        launcher = ("intent-filter", [("priority", 10)], [
            ("action", [("name", "android.intent.action.MAIN")], []),
            ("category", [("name", "android.intent.category.LAUNCHER")], []),
        ])
        activity = ("activity", [("name", ".Main"), ("enabled", True)], [
            ("meta-data", [("name", "key"), ("value", "activity")], [])])
        alias = ("activity-alias", [("name", ".Launcher"), ("targetActivity", ".Main"), ("exported", True)],
                 [launcher])
        permission = ("uses-permission", [("name", "android.permission.INTERNET")], [])
        parsed = parse_axml(build_axml(("manifest", [("package", "demo")],
                                      [permission, ("application", [], [activity, alias])])))
        main, entry = parsed["activities"]
        self.assertEqual(main["metadata"], {"key": "activity"})
        self.assertEqual(entry["kind"], "activity-alias")
        self.assertEqual(entry["attributes"]["targetActivity"], ".Main")
        self.assertEqual(entry["intent_filters"], [{"attributes": {"priority": 10},
                          "actions": ["android.intent.action.MAIN"],
                          "categories": ["android.intent.category.LAUNCHER"], "data": []}])
        self.assertEqual(parsed["permissions"], [{"kind": "uses-permission", "attributes": dict(permission[1])}])
        self.assertEqual(parsed["metadata"], {})

    def test_manifest_preserves_provider_attributes_and_scoped_metadata(self):
        tags = [("name", ".Init"), ("authorities", "demo.init"), ("initOrder", 7), ("exported", False)]
        child = ("meta-data", [("name", "key"), ("value", "provider")], [])
        base = ("meta-data", [("name", "key"), ("value", "application")], [])
        app = ("application", [], [base, ("provider", tags, [child])])
        result = parse_axml(build_axml(("manifest", [("package", "demo"), ("split", "feature")], [app])))
        self.assertEqual(result["split"], "feature")
        self.assertEqual(result["metadata"], {"key": "application"})
        self.assertEqual(result["providers"], [{"attributes": dict(tags), "metadata": {"key": "provider"}}])

    def test_manifest_preserves_remote_service_definitions(self):
        from stonemu.runtime.components import services

        remote = ("service", [("name", ".Remote"), ("process", ":worker"), ("exported", False)], [
            ("intent-filter", [], [("action", [("name", "demo.BIND")], [])]),
            ("meta-data", [("name", "marker"), ("value", 42)], []),
        ])
        manifest = parse_axml(build_axml(("manifest", [("package", "demo")], [("application", [], [remote])])))
        service = services(manifest, [manifest])["demo.Remote"]
        self.assertEqual(service.process, "demo:worker")
        self.assertFalse(service.attributes["exported"])
        self.assertEqual(service.metadata, {"marker": 42})
        self.assertEqual(service.filters[0]["actions"], ["demo.BIND"])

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
            "cpus": 4,
            "network_info": {"type": 1, "type_name": "wifi", "connected": True},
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

    def call_java(self, cls, name, desc, args=(), *, obj=None):
        return call_java(self.jni, cls, name, desc, args, obj=obj)

    def read_field(self, cls, name, desc, *, obj=None):
        owner = self.jni.class_handle(cls)
        prefix = "GetStatic" if obj is None else "Get"
        member = name.encode() + b"\0"
        data = self.m.alloc(member + desc.encode() + b"\0")
        try:
            field = table_call(self.jni, prefix + "FieldID", owner, data, data + len(member))
            kind = "Int" if desc == "I" else "Object"
            return table_call(self.jni, prefix + kind + "Field", owner if obj is None else obj, field)
        finally:
            self.m.free(data)

    def byte_array(self, raw):
        array = table_call(self.jni, "NewByteArray", len(raw))
        data = self.m.alloc(raw)
        try:
            table_call(self.jni, "SetByteArrayRegion", array, 0, len(raw), data)
            return array
        finally:
            self.m.free(data)

    def test_build_properties_clock_uuid_and_package_metadata(self):
        jni = self.jni
        string = "Ljava/lang/String;"
        self.assertEqual(jni.text(self.read_field("android/os/Build", "MODEL", string)), "Pixel")
        self.assertEqual(self.read_field("android/os/Build$VERSION", "SDK_INT", "I"), 33)
        self.assertEqual(jni.text(self.read_field("android/os/Build$VERSION", "RELEASE", string)), "13")
        key = jni.string("ro.product.model")
        self.assertEqual(jni.text(self.call_java("android/os/SystemProperties", "get",
                                                 "(Ljava/lang/String;)Ljava/lang/String;", [key])), "Pixel")
        self.assertEqual(jni.text(self.call_java("java/lang/System", "getProperty",
                                                 "(Ljava/lang/String;)Ljava/lang/String;",
                                                 [jni.string("os.arch")])), "aarch64")
        context = jni.named_object("context")
        self.assertEqual(jni.text(self.call_java("android/content/Context", "getPackageName",
                                                 "()Ljava/lang/String;", obj=context)), "com.example")
        app_info = self.call_java("android/content/Context", "getApplicationInfo",
                                  "()Landroid/content/pm/ApplicationInfo;", obj=context)
        app = "android/content/pm/ApplicationInfo"
        self.assertEqual(jni.text(self.read_field(app, "dataDir", string, obj=app_info)), "/data/data/com.example")
        self.assertEqual(jni.text(self.read_field(app, "nativeLibraryDir", string, obj=app_info)),
                         "/data/app/com.example/lib/arm64")
        bundle = self.read_field(app, "metaData", "Landroid/os/Bundle;", obj=app_info)
        self.assertEqual(jni.text(self.call_java("android/os/Bundle", "getString",
                                                 "(Ljava/lang/String;)Ljava/lang/String;",
                                                 [jni.string("mtguard_appkey")], obj=bundle)),
                         "test-app-key")
        pm = self.call_java("android/content/Context", "getPackageManager",
                            "()Landroid/content/pm/PackageManager;", obj=context)
        package_info = self.call_java("android/content/pm/PackageManager", "getPackageInfo",
                                      "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
                                      [jni.string("com.example"), 0], obj=pm)
        package = "android/content/pm/PackageInfo"
        self.assertEqual(self.read_field(package, "versionCode", "I", obj=package_info), 42)
        self.assertEqual(jni.text(self.read_field(package, "versionName", string, obj=package_info)), "1.2.3")
        self.assertEqual(self.read_field(app, "minSdkVersion", "I", obj=app_info), 24)
        self.assertEqual(self.read_field(app, "targetSdkVersion", "I", obj=app_info), 33)
        first = self.call_java("java/lang/System", "currentTimeMillis", "()J")
        second = self.call_java("java/lang/System", "currentTimeMillis", "()J")
        self.assertEqual(second, first + 1)
        one = self.call_java("java/util/UUID", "randomUUID", "()Ljava/util/UUID;")
        two = self.call_java("java/util/UUID", "randomUUID", "()Ljava/util/UUID;")
        self.assertNotEqual(jni.text(self.call_java("java/util/UUID", "toString",
                                                    "()Ljava/lang/String;", obj=one)),
                            jni.text(self.call_java("java/util/UUID", "toString",
                                                    "()Ljava/lang/String;", obj=two)))

    def test_string_base64_file_bundle_and_class_loader(self):
        jni = self.jni
        encoded = self.call_java("android/util/Base64", "encodeToString",
                                 "([BI)Ljava/lang/String;", [self.byte_array(b"abc"), 2])
        self.assertEqual(jni.text(encoded), "YWJj")
        wrapped = self.call_java("android/util/Base64", "encodeToString",
                                 "([BI)Ljava/lang/String;", [self.byte_array(b"abc"), 0])
        self.assertEqual(jni.text(wrapped), "YWJj\n")
        decoded = self.call_java("android/util/Base64", "decode", "(Ljava/lang/String;I)[B",
                                 [jni.string("YWJj\n"), 2])
        self.assertEqual(bytes(jni.get(decoded)["value"]), b"abc")
        text = jni.string("你好")
        raw = self.call_java("java/lang/String", "getBytes", "()[B", obj=text)
        self.assertEqual(bytes(jni.get(raw)["value"]), "你好".encode("utf-8"))
        string_obj = jni.object("java/lang/String")
        self.call_java("java/lang/String", "<init>", "([BLjava/lang/String;)V",
                       [raw, jni.string("UTF-8")], obj=string_obj)
        self.assertEqual(jni.text(string_obj), "你好")
        number = self.call_java("java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", [7])
        formatted = self.call_java("java/lang/String", "format",
                                   "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;",
                                   [jni.string("%s=%d"), jni.object_array([jni.string("x"), number])])
        self.assertEqual(jni.text(formatted), "x=7")
        path = jni.string("/data/app/com.example/lib/arm64/libextra.so")
        file = jni.object("java/io/File")
        self.call_java("java/io/File", "<init>", "(Ljava/lang/String;)V", [path], obj=file)
        self.assertEqual(self.call_java("java/io/File", "exists", "()Z", obj=file), 1)
        self.assertEqual(self.call_java("java/io/File", "isFile", "()Z", obj=file), 1)
        self.assertEqual(self.call_java("java/io/File", "length", "()J", obj=file), 8)
        listing = self.call_java("java/io/File", "listFiles", "()[Ljava/io/File;", obj=file)
        self.assertEqual(listing, 0)
        directory = jni.object("java/io/File")
        self.call_java("java/io/File", "<init>", "(Ljava/lang/String;)V",
                       [jni.string("/data/app/com.example/lib/arm64")], obj=directory)
        children = self.call_java("java/io/File", "listFiles", "()[Ljava/io/File;",
                                  obj=directory)
        self.assertEqual(len(jni.get(children)["value"]), 1)
        new_dir = jni.object("java/io/File")
        self.call_java("java/io/File", "<init>", "(Ljava/lang/String;)V",
                       [jni.string("/data/data/com.example/files/new/sub")], obj=new_dir)
        self.assertEqual(self.call_java("java/io/File", "mkdirs", "()Z", obj=new_dir), 1)
        self.assertIn("/data/data/com.example/files/new/sub", self.android.directories)
        loader = jni.object("dalvik/system/DexClassLoader")
        self.call_java("dalvik/system/DexClassLoader", "<init>",
                       "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
                       [jni.string("/x"), jni.string("/opt"), 0, jni.named_object("loader")],
                       obj=loader)
        self.assertEqual(jni.get(loader)["model"], "class_loader")

    def test_bigint_message_digest_and_explicit_model_override(self):
        jni = self.jni
        value = jni.object("java/math/BigInteger", value=123456789)
        text = self.call_java("java/math/BigInteger", "toString", "(I)Ljava/lang/String;",
                              [16], obj=value)
        self.assertEqual(jni.text(text), "75bcd15")
        digest = self.call_java("java/security/MessageDigest", "getInstance",
                                "(Ljava/lang/String;)Ljava/security/MessageDigest;",
                                [jni.string("SHA-256")])
        out = self.call_java("java/security/MessageDigest", "digest", "([B)[B",
                             [self.byte_array(b"abc")], obj=digest)
        self.assertEqual(bytes(jni.get(out)["value"]), hashlib.sha256(b"abc").digest())
        m2 = Machine()
        jni2 = Jni(m2, single_thread=True)
        jni2.load_model({"schema": 1, "source": "override test", "objects": {}, "methods": [{
            "class": "java/io/File", "name": "exists", "signature": "()Z", "static": False,
            "action": {"kind": "constant", "value": 0}}]})
        android = Android(m2, {"directories": ["/exists"]})
        install_builtin_models(m2, android, jni2)
        file = jni2.object("java/io/File")
        call_java(jni2, "java/io/File", "<init>", "(Ljava/lang/String;)V", [jni2.string("/exists")], obj=file)
        self.assertTrue(call_java(jni2, "java/io/File", "isDirectory", "()Z", obj=file))
        self.assertEqual(call_java(jni2, "java/io/File", "exists", "()Z", obj=file), 0)

    def test_cli_accepts_builtin_models_flag(self):
        args = parser().parse_args(["boot", "work", "--jni", "--builtin-models"])
        self.assertTrue(args.builtin_models)

    def test_builder_and_nonvirtual_utf16_calls(self):
        j = self.jni
        builder = "java/lang/StringBuilder"
        obj = j.object(builder)
        self.call_java(builder, "<init>", "(I)V", [20], obj=obj)
        text = j.string("a\U0001f600z")
        self.call_java(builder, "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", [text], obj=obj)
        self.assertEqual(self.call_java(builder, "length", "()I", obj=obj), 4)
        cls, method = method_id(j, "java/lang/String", "substring", "(II)Ljava/lang/String;")
        args = self.m.alloc(struct.pack("<QQ", 1, 3))
        self.assertEqual(j.text(table_call(j, "CallNonvirtualObjectMethodA", text, cls, method, args)), "\U0001f600")
        with self.assertRaisesRegex(ExecutionError, "declaring class"):
            table_call(j, "CallNonvirtualObjectMethodA", text, j.class_handle(builder), method, args)

    def test_bounded_operations_and_digest_reset(self):
        value = self.jni.object("java/math/BigInteger", value=42)
        with self.assertRaisesRegex(ExecutionError, "ArtifactError: BigInteger shift budget"):
            self.call_java("java/math/BigInteger", "shiftLeft", "(I)Ljava/math/BigInteger;", [1 << 30], obj=value)
        cls = "java/security/MessageDigest"
        digest = self.call_java(cls, "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;",
                                [self.jni.string("SHA-256")])
        self.call_java(cls, "update", "([B)V", [self.byte_array(b"a")], obj=digest)
        out = self.call_java(cls, "digest", "([B)[B", [self.byte_array(b"bc")], obj=digest)
        self.assertEqual(self.jni.get(out)["value"], hashlib.sha256(b"abc").digest())
        out = self.call_java(cls, "digest", "()[B", obj=digest)
        self.assertEqual(self.jni.get(out)["value"], hashlib.sha256(b"").digest())

    def test_android_ui_ipc_and_system_services_models(self):
        jni = self.jni
        context = jni.named_object("context")
        empty = jni.string("")
        nonempty = jni.string("x")
        self.assertEqual(self.call_java("android/text/TextUtils", "isEmpty",
                                        "(Ljava/lang/CharSequence;)Z", [0]), 1)
        self.assertEqual(self.call_java("android/text/TextUtils", "isEmpty",
                                        "(Ljava/lang/CharSequence;)Z", [empty]), 1)
        self.assertEqual(self.call_java("android/text/TextUtils", "isEmpty",
                                        "(Ljava/lang/CharSequence;)Z", [nonempty]), 0)

        sparse = jni.object("android/util/SparseArray")
        self.call_java("android/util/SparseArray", "<init>", "()V", obj=sparse)
        self.call_java("android/util/SparseArray", "put", "(ILjava/lang/Object;)V",
                       [7, nonempty], obj=sparse)
        self.assertEqual(self.call_java("android/util/SparseArray", "size", "()I", obj=sparse), 1)
        self.assertEqual(self.call_java("android/util/SparseArray", "get",
                                        "(I)Ljava/lang/Object;", [7], obj=sparse), nonempty)
        self.assertEqual(self.call_java("android/util/SparseArray", "keyAt", "(I)I", [0], obj=sparse), 7)
        self.call_java("android/util/SparseArray", "remove", "(I)V", [7], obj=sparse)
        self.assertEqual(self.call_java("android/util/SparseArray", "size", "()I", obj=sparse), 0)

        component = jni.object("android/content/ComponentName")
        self.call_java("android/content/ComponentName", "<init>",
                       "(Ljava/lang/String;Ljava/lang/String;)V",
                       [jni.string("com.example"), jni.string("com.example.Main")], obj=component)
        self.assertEqual(jni.text(self.call_java("android/content/ComponentName", "getPackageName",
                                                 "()Ljava/lang/String;", obj=component)), "com.example")
        self.assertEqual(jni.text(self.call_java("android/content/ComponentName", "getClassName",
                                                 "()Ljava/lang/String;", obj=component)), "com.example.Main")

        intent = jni.object("android/content/Intent")
        self.call_java("android/content/Intent", "<init>", "(Ljava/lang/String;)V",
                       [jni.string("com.example.ACTION")], obj=intent)
        self.assertEqual(jni.text(self.call_java("android/content/Intent", "getAction",
                                                 "()Ljava/lang/String;", obj=intent)),
                         "com.example.ACTION")
        self.call_java("android/content/Intent", "putExtra",
                       "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
                       [jni.string("k"), jni.string("v")], obj=intent)
        self.call_java("android/content/Intent", "putExtra",
                       "(Ljava/lang/String;I)Landroid/content/Intent;",
                       [jni.string("n"), 3], obj=intent)
        self.call_java("android/content/Intent", "addFlags", "(I)Landroid/content/Intent;",
                       [0x10000000], obj=intent)
        self.assertEqual(jni.text(self.call_java("android/content/Intent", "getStringExtra",
                                                 "(Ljava/lang/String;)Ljava/lang/String;",
                                                 [jni.string("k")], obj=intent)), "v")
        self.assertEqual(self.call_java("android/content/Intent", "getIntExtra",
                                        "(Ljava/lang/String;I)I", [jni.string("n"), 0], obj=intent), 3)
        self.assertEqual(self.call_java("android/content/Intent", "getFlags", "()I", obj=intent),
                         0x10000000)
        self.call_java("android/content/Intent", "setClass",
                       "(Landroid/content/Context;Ljava/lang/Class;)Landroid/content/Intent;",
                       [context, jni.class_handle("android/app/Activity")], obj=intent)
        component2 = self.call_java("android/content/Intent", "getComponent",
                                    "()Landroid/content/ComponentName;", obj=intent)
        self.assertEqual(jni.text(self.call_java("android/content/ComponentName", "getClassName",
                                                 "()Ljava/lang/String;", obj=component2)),
                         "android.app.Activity")

        activity = jni.object("android/app/Activity")
        self.call_java("android/app/Activity", "<init>", "()V", obj=activity)
        self.assertEqual(jni.text(self.call_java("android/app/Activity", "getPackageName",
                                                 "()Ljava/lang/String;", obj=activity)), "com.example")
        manager = self.call_java("android/app/Activity", "getFragmentManager",
                                 "()Landroid/app/FragmentManager;", obj=activity)
        fragment = jni.object("android/app/Fragment")
        self.call_java("android/app/Fragment", "<init>", "()V", obj=fragment)
        self.call_java("android/app/Fragment", "setRetainInstance", "(Z)V", [True], obj=fragment)
        self.assertEqual(self.call_java("android/app/Fragment", "getRetainInstance", "()Z",
                                        obj=fragment), 1)
        tx = self.call_java("android/app/FragmentManager", "beginTransaction",
                            "()Landroid/app/FragmentTransaction;", obj=manager)
        self.call_java("android/app/FragmentTransaction", "add",
                       "(Landroid/app/Fragment;Ljava/lang/String;)Landroid/app/FragmentTransaction;",
                       [fragment, jni.string("tag")], obj=tx)
        self.call_java("android/app/FragmentTransaction", "commitNow", "()V", obj=tx)
        self.assertEqual(self.call_java("android/app/FragmentManager", "findFragmentByTag",
                                        "(Ljava/lang/String;)Landroid/app/Fragment;",
                                        [jni.string("tag")], obj=manager), fragment)

        ran = []
        runnable = jni.object("test/Runnable")
        jni.register("test/Runnable", "run", "()V", lambda obj, args: ran.append(obj) or None)
        self.call_java("android/app/Activity", "runOnUiThread", "(Ljava/lang/Runnable;)V",
                       [runnable], obj=activity)
        self.assertEqual(ran, [runnable])
        self.call_java("android/app/Activity", "startActivity", "(Landroid/content/Intent;)V",
                       [intent], obj=activity)
        self.assertIn(intent, self.state["started_activities"])

        pm = self.call_java("android/content/Context", "getPackageManager",
                            "()Landroid/content/pm/PackageManager;", obj=context)
        activities = self.call_java("android/content/pm/PackageManager", "queryIntentActivities",
                                    "(Landroid/content/Intent;I)Ljava/util/List;",
                                    [intent, 65536], obj=pm)
        self.assertEqual(self.call_java("java/util/List", "size", "()I", obj=activities), 0)
        self.assertEqual(self.call_java("java/lang/reflect/Proxy", "isProxyClass", "(Ljava/lang/Class;)Z",
                                        [jni.class_handle("java/lang/String")]), 0)
        self.assertEqual(self.call_java("java/lang/reflect/Proxy", "isProxyClass", "(Ljava/lang/Class;)Z",
                                        [jni.class_handle("com/sun/proxy/$Proxy0")]), 1)

        manager2 = self.call_java("android/content/Context", "getSystemService",
                                  "(Ljava/lang/String;)Ljava/lang/Object;",
                                  [jni.string("connectivity")], obj=context)
        info = self.call_java("android/net/ConnectivityManager", "getActiveNetworkInfo",
                              "()Landroid/net/NetworkInfo;", obj=manager2)
        self.assertEqual(self.call_java("android/net/NetworkInfo", "isAvailable", "()Z", obj=info), 1)
        self.assertEqual(jni.text(self.call_java("android/net/NetworkInfo", "getTypeName",
                                                 "()Ljava/lang/String;", obj=info)), "wifi")

        runtime = self.call_java("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")
        self.assertEqual(self.call_java("java/lang/Runtime", "availableProcessors", "()I",
                                        obj=runtime), 4)
        main_looper = self.call_java("android/os/Looper", "getMainLooper", "()Landroid/os/Looper;")
        self.assertTrue(main_looper)
        self.assertEqual(self.call_java("android/os/Looper", "myLooper", "()Landroid/os/Looper;"), main_looper)
        thread = jni.object("android/os/HandlerThread")
        self.call_java("android/os/HandlerThread", "<init>", "(Ljava/lang/String;)V",
                       [jni.string("dfp")], obj=thread)
        self.call_java("android/os/HandlerThread", "start", "()V", obj=thread)
        self.assertEqual(self.call_java("android/os/HandlerThread", "isAlive", "()Z", obj=thread), 1)
        self.assertTrue(self.call_java("android/os/HandlerThread", "getLooper",
                                       "()Landroid/os/Looper;", obj=thread))
        self.assertEqual(self.call_java("android/os/HandlerThread", "quit", "()Z", obj=thread), 1)

    def test_shared_preferences_vfs_persistence_and_hierarchy_fallback(self):
        jni = self.jni
        context = jni.named_object("context")
        prefs = self.call_java("android/content/Context", "getSharedPreferences",
                               "(Ljava/lang/String;I)Landroid/content/SharedPreferences;",
                               [jni.string("dfp"), 0], obj=context)
        editor = self.call_java("android/content/SharedPreferences", "edit",
                                "()Landroid/content/SharedPreferences$Editor;", obj=prefs)
        self.call_java("android/content/SharedPreferences$Editor", "putString",
                       "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;",
                       [jni.string("id"), jni.string("abc")], obj=editor)
        self.call_java("android/content/SharedPreferences$Editor", "putInt",
                       "(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;",
                       [jni.string("n"), 9], obj=editor)
        self.call_java("android/content/SharedPreferences$Editor", "commit", "()Z", obj=editor)
        again = self.call_java("android/content/Context", "getSharedPreferences",
                               "(Ljava/lang/String;I)Landroid/content/SharedPreferences;",
                               [jni.string("dfp"), 0], obj=context)
        self.assertEqual(again, prefs)
        self.assertEqual(jni.text(self.call_java("android/content/SharedPreferences", "getString",
                                                 "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                                                 [jni.string("id"), 0], obj=again)), "abc")
        self.assertEqual(self.call_java("android/content/SharedPreferences", "getInt",
                                        "(Ljava/lang/String;I)I", [jni.string("n"), 0], obj=again), 9)
        path = "/data/data/com.example/shared_prefs/dfp.xml"
        record = self.android.vfs.lookup(path)
        self.assertIsNotNone(record)
        from xml.etree import ElementTree as ET
        root = ET.fromstring(record["content"])
        self.assertEqual(root.find("string[@name='id']").text, "abc")
        self.assertEqual(root.find("int[@name='n']").get("value"), "9")

        machine = Machine()
        jni2 = Jni(machine, single_thread=True)
        android2 = Android(machine, {})
        install_builtin_models(machine, android2, jni2, options={
            "class_hierarchy": {"test/MyActivity": ["android/app/Activity"]}})
        activity = jni2.object("test/MyActivity")
        self.assertTrue(table_call(jni2, "IsInstanceOf", activity, jni2.class_handle("android/content/Context")))
        package = call_java(jni2, "test/MyActivity", "getPackageName", "()Ljava/lang/String;", obj=activity)
        self.assertEqual(jni2.text(package), "stonemu")
        cls, method = method_id(jni2, "test/MyActivity", "hashCode", "()I")
        value = table_call(jni2, "CallNonvirtualIntMethodA", activity, cls, method, 0)
        self.assertEqual(value, activity & 0x7FFFFFFF)

    def test_system_clock_bundle_typed_values_and_handler_cache_invalidation(self):
        jni = self.jni
        nanos_before = self.call_java("android/os/SystemClock", "elapsedRealtimeNanos", "()J")
        millis_before = self.call_java("android/os/SystemClock", "uptimeMillis", "()J")
        self.assertEqual(self.call_java("android/os/SystemClock", "elapsedRealtime", "()J"),
                         millis_before)
        self.call_java("android/os/SystemClock", "sleep", "(J)V", [2500])
        self.assertEqual(self.call_java("android/os/SystemClock", "uptimeMillis", "()J"),
                         millis_before + 2500)
        self.assertGreaterEqual(self.call_java("android/os/SystemClock",
                                               "elapsedRealtimeNanos", "()J"), nanos_before + 2500 * 1_000_000)

        bundle = jni.object("android/os/Bundle")
        self.call_java("android/os/Bundle", "putString",
                       "(Ljava/lang/String;Ljava/lang/String;)V",
                       [jni.string("s"), jni.string("v")], obj=bundle)
        self.call_java("android/os/Bundle", "putInt", "(Ljava/lang/String;I)V",
                       [jni.string("i"), 7], obj=bundle)
        self.call_java("android/os/Bundle", "putLong", "(Ljava/lang/String;J)V",
                       [jni.string("l"), 1234567890123], obj=bundle)
        self.call_java("android/os/Bundle", "putBoolean", "(Ljava/lang/String;Z)V",
                       [jni.string("b"), 1], obj=bundle)
        raw = self.byte_array(b"xyz")
        self.call_java("android/os/Bundle", "putByteArray", "(Ljava/lang/String;[B)V",
                       [jni.string("bytes"), raw], obj=bundle)
        self.assertEqual(self.call_java("android/os/Bundle", "size", "()I", obj=bundle), 5)
        self.assertEqual(self.call_java("android/os/Bundle", "isEmpty", "()Z", obj=bundle), 0)
        self.assertEqual(self.call_java("android/os/Bundle", "getInt", "(Ljava/lang/String;I)I",
                                        [jni.string("i"), 0], obj=bundle), 7)
        self.assertEqual(self.call_java("android/os/Bundle", "getLong", "(Ljava/lang/String;J)J",
                                        [jni.string("l"), 0], obj=bundle), 1234567890123)
        self.assertEqual(self.call_java("android/os/Bundle", "getBoolean", "(Ljava/lang/String;)Z",
                                        [jni.string("b")], obj=bundle), 1)
        got_bytes = self.call_java("android/os/Bundle", "getByteArray", "(Ljava/lang/String;)[B",
                                   [jni.string("bytes")], obj=bundle)
        self.assertEqual(bytes(jni.get(got_bytes)["value"]), b"xyz")
        self.call_java("android/os/Bundle", "remove", "(Ljava/lang/String;)V",
                       [jni.string("s")], obj=bundle)
        self.assertEqual(self.call_java("android/os/Bundle", "size", "()I", obj=bundle), 4)

        # Resolution cache must be invalidated when a new inherited handler is registered.
        jni.class_hierarchy["test/Child"] = ("android/content/Context",)
        child = jni.object("test/Child")
        with self.assertRaisesRegex(ExecutionError, "Unsupported: Java method not supplied"):
            self.call_java("test/Child", "testOnlyMethod", "()I", obj=child)
        jni.register("android/content/Context", "testOnlyMethod", "()I", lambda obj, args: 1)
        self.assertEqual(self.call_java("test/Child", "testOnlyMethod", "()I", obj=child), 1)

    def test_sensor_manager_option_driven_sensors(self):
        machine = Machine()
        jni = Jni(machine, single_thread=True)
        android = Android(machine, {})
        install_builtin_models(machine, android, jni, options={
            "sensors": [
                {"type": 1, "name": "Accel", "vendor": "Acme", "version": 3,
                 "max_range": 39.2, "resolution": 0.1, "power": 0.25, "min_delay": 1000},
                {"type": 4, "name": "Gyro", "vendor": "Acme"},
            ],
        })
        context = jni.object("android/content/Context")
        manager = call_java(jni, "android/content/Context", "getSystemService",
                            "(Ljava/lang/String;)Ljava/lang/Object;", [jni.string("sensor")], obj=context)
        sm, cls = "android/hardware/SensorManager", "android/hardware/Sensor"
        sensor = call_java(jni, sm, "getDefaultSensor", "(I)Landroid/hardware/Sensor;", [1], obj=manager)
        self.assertTrue(sensor)
        name = call_java(jni, cls, "getName", "()Ljava/lang/String;", obj=sensor)
        vendor = call_java(jni, cls, "getVendor", "()Ljava/lang/String;", obj=sensor)
        self.assertEqual(jni.text(name), "Accel")
        self.assertEqual(jni.text(vendor), "Acme")
        self.assertEqual(call_java(jni, cls, "getType", "()I", obj=sensor), 1)
        self.assertAlmostEqual(call_java(jni, cls, "getMaxRange", "()F", obj=sensor), 39.2, places=4)
        self.assertEqual(call_java(jni, sm, "getDefaultSensor", "(I)Landroid/hardware/Sensor;",
                                   [99], obj=manager), 0)
        sensors = call_java(jni, sm, "getSensorList", "(I)Ljava/util/List;", [-1], obj=manager)
        self.assertEqual(call_java(jni, "java/util/List", "size", "()I", obj=sensors), 2)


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
