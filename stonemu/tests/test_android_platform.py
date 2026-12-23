import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from stonemu.batch import timer_period
from stonemu.errors import ArtifactError
from stonemu.io import digest, load_json
from stonemu.runtime import ANDROID_API33_SDK, library_path, library_paths
from stonemu.workspace import Workspace, create
from .fixtures import elf_image


class AndroidPlatformTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="stonemu-sdk-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "main.so"
        self.work = self.root / "work"

    def test_boot_real_libraries_without_adapter_or_environment(self):
        raw, at = elf_image(needed=["liblog.so", "libz.so", "libapp.so"],
                            imports=["malloc", "free", "__system_property_get", "dlopen",
                                     "android_get_device_api_level"])
        self.source.write_bytes(raw)
        doc = create(self.work, self.source)
        self.assertEqual(doc["runtime"]["auto_dependencies"], list(library_paths()))
        with timer_period(sys.platform == "win32"):
            machine, android, loader = Workspace(self.work).build()
            self.assertEqual([dep["needed"] for dep in loader.missing_dependencies], ["libapp.so"])
            loader.initialize("primary")
            self.assertTrue(all(image.initialized for image in loader.images.values()))
            self.assertTrue(loader.initialization_reports)
            self.assertEqual(loader.resolve("malloc")[1], "libc.so")
            self.assertEqual(loader.resolve("free")[1], "android-model")
            got = loader.images["primary"].base + at["got"]
            pointer = machine.call(machine.rq(got), [32])
            machine.write(pointer, b"test")
            self.assertEqual(machine.read(pointer, 4), b"test")
            machine.call(machine.rq(got + 8), [pointer])
            out = machine.alloc(96)
            size = machine.call(machine.rq(got + 16), [machine.alloc(b"ro.build.version.sdk\0"), out])
            self.assertEqual((size, machine.read(out, 3)), (2, b"33\0"))
            self.assertTrue(machine.call(machine.rq(got + 24), [machine.alloc(b"libz.so\0"), 2]))
            self.assertEqual(loader.resolve("android_get_device_api_level")[1], "libc.so")
            self.assertEqual(machine.call(machine.rq(got + 32)), 33)
        for name, path in library_paths().items():
            self.assertEqual(android.files["/system/lib64/" + name]["content"], path.read_bytes())

    def test_bionic_property_area_and_iana_timezone(self):
        raw, at = elf_image(needed=["libc.so"], imports=["localtime_r"])
        self.source.write_bytes(raw)
        create(self.work, self.source)
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work).build(
                environment={"properties": {"persist.sys.timezone": "Asia/Shanghai"}})
            loader.initialize("primary")
            out = m.alloc(128)
            # Enter the actual bionic export to exercise the serialized property context.
            get = loader.images["libc.so"].address("__system_property_get")
            self.assertEqual(m.call(get, [m.alloc(b"persist.sys.timezone\0"), out]), 13)
            self.assertEqual(m.cstr(out), b"Asia/Shanghai")
            t = m.alloc(struct.pack("<q", 1704067200))
            self.assertEqual(m.call(m.rq(loader.images["primary"].base + at["got"]), [t, out]), out)
            self.assertEqual(struct.unpack("<6i", m.read(out, 24)), (0, 0, 8, 1, 0, 124))
            self.assertEqual(android._open("/system/usr/share/zoneinfo/tzdata", 2), -1)
        (self.work / "apex/com.android.tzdata/etc/tz/tzdata").write_bytes(b"bad")
        with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
            Workspace(self.work)

    def test_explicit_soname_precedes_sdk_and_its_dependencies_are_resolved(self):
        self.source.write_bytes(elf_image(needed=["libc.so"], imports=["custom"])[0])
        renamed = self.root / "custom.so"
        renamed.write_bytes(elf_image(soname="libc.so", needed=["libdl.so"], export="custom")[0])
        doc = create(self.work, self.source, dependencies=[renamed])
        self.assertEqual([row["key"] for row in doc["images"]],
                         ["primary", "custom.so", "libdl.so", "ld-android.so"])
        workspace = Workspace(self.work)
        self.assertNotIn("libc.so", workspace.platform["libraries"])
        self.assertEqual(workspace.platform["runtime_library_patches"], [])
        _, android, loader = workspace.build()
        self.assertEqual(loader.resolve("custom")[1], "custom.so")
        self.assertNotIn("free", android.runtime_import_overrides)
        self.assertNotIn("/system/lib64/libc.so", android.files)
        self.assertEqual(loader.missing_dependencies, [])

    def test_check_only_needed_files_and_replay_without_installed_sdk(self):
        sdk = self.root / "sdk33"
        shutil.copytree(ANDROID_API33_SDK, sdk, ignore=shutil.ignore_patterns("libc.so"))
        self.source.write_bytes(elf_image(needed=["libdl.so"])[0])
        with patch("stonemu.runtime.platform.ANDROID_API33_MANIFEST", sdk / "manifest.json"):
            doc = create(self.work, self.source)
            self.assertEqual(doc["runtime"]["auto_dependencies"], ["libdl.so", "ld-android.so"])
            (sdk / "lib64/libdl.so").write_bytes(b"invalid")
            with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
                create(self.root / "invalid", self.source)
            self.assertFalse((self.root / "invalid").exists())
            self.source.write_bytes(elf_image(needed=["libc.so"])[0])
            with self.assertRaisesRegex(ArtifactError, "missing.*libc.so"):
                create(self.root / "missing", self.source)
        with patch("stonemu.runtime.platform.ANDROID_API33_MANIFEST", self.root / "absent"):
            _, android, loader = Workspace(self.work).build()
            self.assertFalse(loader.missing_dependencies)
            self.assertIn("/system/lib64/libdl.so", android.files)
        (self.work / "runtime.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
            Workspace(self.work)

    def test_platform_settings_and_explicit_vfs_precedence(self):
        self.source.write_bytes(elf_image(needed=["libdl.so"])[0])
        custom = self.root / "lib.txt"
        custom.write_bytes(b"explicit")
        create(self.work, self.source, vfs_files=[("/system/lib64/libdl.so", custom)])
        work = Workspace(self.work)
        _, android, _ = work.build(environment={
            "single_thread": False, "properties": {"ro.build.version.release": "test"},
            "directories": ["/data/app"], "clocks_ns": {"1": 42}, "auxv": {"6": 8192}})
        self.assertFalse(android.env["single_thread"])
        self.assertEqual((android.clocks[1], android.clocks[7]), (42, 0))
        self.assertEqual((android.auxv[6], android.auxv[17]), (8192, 100))
        self.assertTrue({"/dev", "/proc", "/system/lib64", "/data/app"} <= android.directories)
        self.assertEqual(android.props["ro.build.version.sdk"], "33")
        self.assertEqual(android.missing_property, "error")
        self.assertIn(b"ro.build.version.release=test\n", android.files["/system/build.prop"]["content"])
        self.assertEqual(android.files["/system/lib64/libdl.so"]["content"], b"explicit")
        _, android, _ = work.build(environment={"files": {"/system/build.prop": {"text": "custom"}}})
        self.assertEqual(android.files["/system/build.prop"]["content"], b"custom")
        self.assertEqual(android.props["ro.build.version.release"], "13")

    def test_explicit_bundled_libc_deduplicates_legacy_patches_and_rejects_conflicts(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        libc = self.root / "renamed.so"
        shutil.copyfile(library_path("libc.so"), libc)
        patches = load_json(ANDROID_API33_SDK / "platform.json")["runtime_library_patches"]
        adapter = self.root / "adapter.json"
        doc = {"schema": 1, "elf_sha256": digest(self.source.read_bytes()), "runtime_library_patches": patches}
        adapter.write_text(json.dumps(doc))
        result = create(self.work, self.source, dependencies=[libc], adapter=adapter)
        self.assertEqual(result["runtime"]["auto_dependencies"], ["libdl.so", "ld-android.so"])
        with timer_period(sys.platform == "win32"):
            machine, _, _ = Workspace(self.work).build()
        applied = [row for row in machine.substitutions if row["kind"] == "runtime-code-patch"]
        self.assertEqual([len(row["replacements"]) for row in applied], [24])
        patches[0]["replacements"][0]["replacement"] = "1f2003d5"
        adapter.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ArtifactError, "conflicts with platform patch"):
            create(self.root / "conflict", self.source, adapter=adapter)

    def test_opt_out_and_legacy_workspaces(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        with patch("stonemu.runtime.platform.ANDROID_API33_MANIFEST", self.root / "absent"):
            doc = create(self.work, self.source, runtime="none")
            self.assertFalse((self.work / "runtime.json").exists())
            self.assertEqual(doc.pop("runtime"), {"name": "none"})
            (self.work / "workspace.json").write_text(json.dumps(doc))
            work = Workspace(self.work)
            self.assertIsNone(work.platform)
            _, android, loader = work.build()
            self.assertFalse(android.env["single_thread"])
            self.assertNotIn("/system/build.prop", android.files)
            self.assertEqual(loader.missing_dependencies[0]["needed"], "libc.so")
