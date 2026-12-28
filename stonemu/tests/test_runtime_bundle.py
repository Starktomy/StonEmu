import json
from pathlib import Path
import shutil
import tempfile
import unittest

from stonemu.errors import ArtifactError
from stonemu.io import digest, load_json
from stonemu.runtime import ANDROID_API33_SDK, library_path, library_paths, load_manifest, verify_bundle

EXPECTED = {"libc.so", "libm.so", "libdl.so", "ld-android.so", "libz.so", "libc++.so", "liblog.so",
            "libEGL.so", "libGLESv2.so", "libGLESv3.so", "libnativewindow.so", "libvulkan.so",
            "libsqlite.so", "libandroid.so", "libactivitymanager_aidl.so", "libutils.so"}


class RuntimeBundleTests(unittest.TestCase):
    def test_bundle_manifest_and_hashes(self):
        document = verify_bundle()
        self.assertEqual(document["api_level"], 33)
        self.assertEqual(document["abi"], "arm64-v8a")
        self.assertEqual({item["soname"] for item in document["libraries"]}, EXPECTED)
        self.assertTrue(all(row.get("auto_load", True) for row in document["libraries"]))
        paths = library_paths()
        self.assertEqual(set(paths), EXPECTED)
        for soname, path in paths.items():
            self.assertTrue(path.is_file(), soname)
            self.assertEqual(path.name, soname)
            self.assertEqual(path.parent, ANDROID_API33_SDK / "lib64")
        libc = next(item for item in document["libraries"] if item["soname"] == "libc.so")
        self.assertEqual(libc["sha256"], "551d916a4f38136a4e356b1012301be9e814336d48518aa7a655c001832e68a0")
        self.assertEqual(library_path("libc.so").name, "libc.so")

    def test_system_font_resources_are_pinned(self):
        document = verify_bundle()
        rows = {row["file"]: row for row in document.get("system_fonts", [])}
        self.assertIn("system/etc/fonts.xml", rows)
        self.assertIn("system/fonts/Roboto-Regular.ttf", rows)
        self.assertIn("system/fonts/NotoSansCJK-Regular.ttc", rows)
        self.assertGreaterEqual(len(rows), 16)
        xml = (ANDROID_API33_SDK / "system/etc/fonts.xml").read_bytes()
        self.assertIn(b'<family name="sans-serif">', xml)
        self.assertIn(b'<family lang="zh-Hans">', xml)
        self.assertIn(b"NotoSansCJK-Regular.ttc", xml)
        self.assertEqual(xml and rows["system/etc/fonts.xml"]["size"], len(xml))
        roboto = (ANDROID_API33_SDK / "system/fonts/Roboto-Regular.ttf").read_bytes()
        cjk = (ANDROID_API33_SDK / "system/fonts/NotoSansCJK-Regular.ttc").read_bytes()
        self.assertEqual(roboto[:4], b"\x00\x01\x00\x00")
        self.assertEqual(cjk[:4], b"ttcf")
        self.assertEqual(len(cjk), rows["system/fonts/NotoSansCJK-Regular.ttc"]["size"])

    def test_unknown_library_is_rejected(self):
        with self.assertRaises(ArtifactError):
            library_path("libmissing.so")

    def test_manifest_validation_rejects_bad_shape(self):
        with self.assertRaises(ArtifactError):
            load_manifest("does-not-exist.json")

    def test_sdk_resource_integrity_and_schema(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "sdk33"
            shutil.copytree(ANDROID_API33_SDK, root)
            path = root / "manifest.json"
            doc = load_manifest(path)
            profile = load_json(root / "platform.json")
            profile.pop("runtime_library_patches")
            for field, raw in (("platform", json.dumps(profile).encode()), ("build_properties", b"invalid")):
                with self.subTest(field=field):
                    resource = root / doc[field]["file"]
                    original = resource.read_bytes()
                    resource.write_bytes(raw)
                    with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
                        verify_bundle(path)
                    bad_doc = dict(doc, **{field: dict(doc[field], sha256=digest(raw), size=len(raw))})
                    path.write_text(json.dumps(bad_doc))
                    with self.assertRaisesRegex(ArtifactError, "invalid"):
                        verify_bundle(path)
                    resource.write_bytes(original)
                    path.write_text(json.dumps(doc))
            doc["libraries"][0]["file"] = "../libc.so"
            path.write_text(json.dumps(doc))
            with self.assertRaisesRegex(ArtifactError, "unsafe"):
                load_manifest(path)


if __name__ == "__main__":
    unittest.main()
