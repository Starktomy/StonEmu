import unittest

from stonemu.errors import ArtifactError
from stonemu.runtime import library_path, library_paths, load_manifest, verify_bundle

EXPECTED = {"libc.so", "libm.so", "libdl.so", "ld-android.so", "libz.so", "libc++.so", "liblog.so"}


class RuntimeBundleTests(unittest.TestCase):
    def test_bundle_manifest_and_hashes(self):
        document = verify_bundle()
        self.assertEqual(document["api_level"], 33)
        self.assertEqual(document["abi"], "arm64-v8a")
        self.assertEqual({item["soname"] for item in document["libraries"]}, EXPECTED)
        paths = library_paths()
        self.assertEqual(set(paths), EXPECTED)
        for soname, path in paths.items():
            self.assertTrue(path.is_file(), soname)
            self.assertEqual(path.name, soname)
        libc = next(item for item in document["libraries"] if item["soname"] == "libc.so")
        self.assertEqual(libc["sha256"], "551d916a4f38136a4e356b1012301be9e814336d48518aa7a655c001832e68a0")
        self.assertEqual(library_path("libc.so").name, "libc.so")

    def test_unknown_library_is_rejected(self):
        with self.assertRaises(ArtifactError):
            library_path("libmissing.so")

    def test_manifest_validation_rejects_bad_shape(self):
        with self.assertRaises(ArtifactError):
            load_manifest("does-not-exist.json")


if __name__ == "__main__":
    unittest.main()
