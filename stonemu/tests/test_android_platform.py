import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from stonemu.batch import timer_period
from stonemu.errors import ArtifactError, Unsupported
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
        self.assertEqual(doc["runtime"]["auto_dependencies"],
                         ["libc.so", "libm.so", "libdl.so", "ld-android.so", "libz.so", "libc++.so", "liblog.so"])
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
        for name in doc["runtime"]["auto_dependencies"]:
            path = library_paths()[name]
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

    def test_long_read_only_property_through_bionic_callbacks(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(self.work, self.source)
        key = "ro.build.version.known_codenames"
        text = ",".join(f"Release{version}" for version in range(33))
        legacy = b"Must use __system_property_read_callback() to read"
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work).build(environment={"properties": {key: text}})
            loader.initialize("primary")
            libc = loader.images["libc.so"]
            name = m.alloc(key.encode() + b"\0")
            output = m.alloc(b"\xff" * 96)
            callback = 0x100000
            m.map(callback, 4096, 5, "property-callback")
            m.write(callback, struct.pack("<3I", 0xA9000801, 0xB9001003, 0xD65F03C0), force=True)
            for resolve in (libc.address, android.resolve):
                pi = m.call(resolve("__system_property_find"), [name])
                self.assertNotEqual(pi, 0)
                m.call(resolve("__system_property_read_callback"), [pi, callback, output])
                name_ptr, value_ptr, serial = struct.unpack("<QQI", m.read(output, 20))
                self.assertEqual(m.cstr(name_ptr), key.encode())
                self.assertEqual(m.cstr(value_ptr), text.encode())
                self.assertEqual(serial, len(legacy) << 24 | (1 << 16))
                m.write(output, b"\xff" * 96)
                self.assertEqual(m.call(resolve("__system_property_get"), [name, output]), len(legacy))
                self.assertEqual(m.cstr(output), legacy)
                self.assertEqual(m.read(output + len(legacy) + 1, 1), b"\xff")

    def test_bionic_ld_environ_initializes_native_environ_and_getenv(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(self.work, self.source)
        work = Workspace(self.work)
        with timer_period(sys.platform == "win32"):
            for pairs in ({}, {"BOOTCLASSPATH": "/apex/com.android.art/javalib/core-oj.jar",
                               "ANDROID_DATA": "/data"}):
                m, _, loader = work.build(environment={"environ": pairs})
                loader.initialize("primary")
                libc = loader.images["libc.so"]
                envp = m.rq(libc.address("environ"))
                self.assertNotEqual(envp, 0)
                for index, (key, value) in enumerate(sorted(pairs.items())):
                    self.assertEqual(m.cstr(m.rq(envp + index * 8)), f"{key}={value}".encode())
                    result = m.call(libc.address("getenv"), [m.alloc(key.encode() + b"\0")])
                    self.assertEqual(m.cstr(result), value.encode())
                self.assertEqual(m.rq(envp + len(pairs) * 8), 0)
                self.assertEqual(m.call(libc.address("getenv"), [m.alloc(b"MISSING\0")]), 0)

    def test_bionic_get_nprocs_counts_synthetic_cpu_directories(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(self.work, self.source)
        with timer_period(sys.platform == "win32"):
            for cpus in (1, 3):
                m, android, loader = Workspace(self.work).build(environment={"cpus": cpus})
                loader.initialize("primary")
                libc = loader.images["libc.so"]
                self.assertEqual(m.call(libc.address("get_nprocs_conf"), []), cpus)
                self.assertEqual(m.call(libc.address("get_nprocs"), []), cpus)

    def test_bionic_getpriority_converts_kernel_range_and_errno(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(self.work, self.source)
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work).build()
            loader.initialize("primary")
            libc = loader.images["libc.so"]
            get, set_ = libc.address("getpriority"), libc.address("setpriority")
            self.assertEqual(m.call(get, [0, 0]), 0)
            self.assertEqual(m.call(set_, [0, 0, 12]), 0)
            self.assertEqual(m.call(get, [0, android.pid]), 12)
            self.assertEqual(m.call(set_, [0, 0, -10]) & 0xFFFFFFFF, 0xFFFFFFFF)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 13)
            self.assertEqual(m.call(get, [0, 0]), 12)
            param = m.alloc(b"\x01" * 4)
            self.assertEqual(m.call(libc.address("sched_getscheduler"), [0]), 0)
            self.assertEqual(m.call(libc.address("sched_getparam"), [android.pid, param]), 0)
            self.assertEqual(m.read(param, 4), bytes(4))
            self.assertEqual(m.call(libc.address("sched_setscheduler"), [0, 3, param]), 0)
            self.assertEqual(m.call(libc.address("sched_getscheduler"), [android.pid]), 3)
            self.assertEqual(m.call(libc.address("sched_getscheduler"), [-1]) & 0xffffffff, 0xffffffff)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 22)

    def test_bionic_uname_and_getcwd_report_guest_environment(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(self.work, self.source)
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work).build(environment={"kernel_release": "5.15.180-test"})
            loader.initialize("primary")
            uname = loader.images["libc.so"].address("uname")
            out = m.alloc(b"\xaa" * 400)
            self.assertEqual(m.call(uname, [out]), 0)
            self.assertEqual([m.cstr(out + 65 * i) for i in range(6)],
                             [b"Linux", b"localhost", b"5.15.180-test", b"#1 SMP PREEMPT", b"aarch64", b"(none)"])
            self.assertEqual(m.read(out + 390, 10), b"\xaa" * 10)
            self.assertEqual(m.call(uname, [0]) & 0xffffffff, 0xffffffff)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 14)
            getcwd = loader.images["libc.so"].address("getcwd")
            self.assertEqual(m.call(getcwd, [out, 400]), out)
            self.assertEqual(m.cstr(out), b"/")
            self.assertEqual(m.call(getcwd, [out, 1]), 0)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 34)

    def test_libandroid_uses_bundled_native_system_libraries(self):
        raw, at = elf_image(needed=["libandroid.so"], imports=["ALooper_prepare"])
        self.source.write_bytes(raw)
        doc = create(self.work, self.source)
        auto = doc["runtime"]["auto_dependencies"]
        self.assertTrue({"libandroid.so", "libutils.so", "libactivitymanager_aidl.so"} <= set(auto))
        self.assertTrue({"libsensor.so", "libgui.so", "libinput.so", "libandroid_runtime.so"} <= set(auto))
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(self.work, strict_elf=True).build()
            loader.initialize("primary")
        self.assertTrue(all(image.initialized for image in loader.images.values()))
        self.assertGreater(len(loader.initialization_reports), len(loader.images))
        self.assertEqual(len(android.data_symbol_models), 0)
        self.assertNotIn("_ZN7android12IUidObserver10descriptorE", android.data_symbol_models)
        got = loader.images["primary"].base + at["got"]
        looper_prepare = loader.images["libandroid.so"].address("ALooper_prepare")
        self.assertEqual(m.rq(got), looper_prepare)
        self.assertNotIn("ALooper_prepare", android.runtime_import_overrides)
        self.assertEqual(loader.resolve("ALooper_prepare"), (looper_prepare, "libandroid.so"))
        looper = m.call(m.rq(got), [1])
        self.assertTrue(looper)
        handle = m.call(android.resolve("dlopen"), [m.alloc(b"libandroid.so\0"), 2])
        self.assertTrue(handle)
        addr = m.call(android.resolve("dlsym"), [handle, m.alloc(b"ALooper_prepare\0")])
        self.assertEqual(addr, m.rq(got))
        for symbol in ("ASensorManager_getSensorList", "AChoreographer_postVsyncCallback"):
            self.assertEqual(m.call(android.resolve("dlsym"), [handle, m.alloc(symbol.encode() + b"\0")]),
                             loader.images["libandroid.so"].address(symbol))
        self.assertEqual(loader.images["libandroid.so"].references, 1)
        self.assertEqual(len(loader.images), len(auto) + 1)

    def test_libandroid_platform_models_do_not_apply_to_another_build(self):
        self.source.write_bytes(elf_image(needed=["libandroid.so"])[0])
        other = self.root / "libandroid.so"
        raw, _ = elf_image(soname="libandroid.so", imports=["xmlFree"], export="ALooper_prepare")
        changed = bytearray(raw)
        struct.pack_into("<B", changed, 0x1A00 + 24 + 4, 0x11)  # STB_GLOBAL | STT_OBJECT
        other.write_bytes(changed)
        create(self.work, self.source, dependencies=[other])
        work = Workspace(self.work)
        self.assertNotIn("libandroid.so", work.platform["overrides"])
        self.assertFalse(work.platform["environment"]["data_symbol_models"])
        with self.assertRaisesRegex(Unsupported, "data symbol: xmlFree"):
            work.build()

    def test_activity_manager_loads_utils_only_when_needed(self):
        self.source.write_bytes(elf_image(needed=["libactivitymanager_aidl.so"])[0])
        doc = create(self.work, self.source)
        auto = doc["runtime"]["auto_dependencies"]
        self.assertIn("libactivitymanager_aidl.so", auto)
        self.assertIn("libutils.so", auto)
        self.assertNotIn("libandroid.so", auto)
        with timer_period(sys.platform == "win32"):
            _, _, loader = Workspace(self.work).build()
            loader.initialize("primary")
            self.assertEqual(loader.resolve("_ZN7android15ActivityManagerC1Ev")[1], "libactivitymanager_aidl.so")
            self.assertEqual(loader.resolve("_ZN7android8String16C1ERKS0_")[1], "libutils.so")

    def test_explicit_libandroid_uses_native_dependencies_without_placeholders(self):
        source = self.root / "main-libandroid.so"
        source.write_bytes(elf_image(needed=["libandroid.so"], imports=["ALooper_prepare"])[0])
        work = self.root / "work-libandroid"
        renamed = self.root / "explicit.so"
        shutil.copyfile(library_path("libandroid.so"), renamed)
        doc = create(work, source, dependencies=[renamed])
        self.assertIn("explicit.so", [row["key"] for row in doc["images"]])
        with timer_period(sys.platform == "win32"):
            machine, android, loader = Workspace(work).build()
            self.assertIn("explicit.so", loader.images)
            loader.initialize("primary")
            self.assertTrue(loader.images["explicit.so"].initialized)
            self.assertEqual(loader.resolve("_ZN7android12IUidObserver10descriptorE")[1],
                             "libactivitymanager_aidl.so")
        modeled = [item for item in machine.substitutions if item["kind"] == "data-symbol-model"]
        self.assertEqual(modeled, [])
        self.assertEqual(android.data_symbol_models, {})
        self.assertFalse(any(item["needed"] == "libhwui.so" for item in loader.missing_dependencies))
        self.assertNotIn("ALooper_prepare", android.runtime_import_overrides)
        self.assertEqual(loader.resolve("ALooper_prepare")[1], "explicit.so")

    def test_bundled_ndk_graphics_and_sqlite_libraries_load(self):
        for target in ("libEGL.so", "libGLESv2.so", "libGLESv3.so", "libnativewindow.so",
                       "libvulkan.so", "libsqlite.so"):
            with self.subTest(target=target), timer_period(sys.platform == "win32"):
                source = self.root / ("main-" + target + ".so")
                source.write_bytes(elf_image(needed=[target])[0])
                work = self.root / ("work-" + target)
                doc = create(work, source)
                self.assertIn(target, [row["key"] for row in doc["images"]])
                machine, android, loader = Workspace(work).build()
                loader.initialize("primary")
                self.assertTrue(loader.images[target].initialized)
                if target == "libsqlite.so":
                    version = machine.call(loader.images[target].address("sqlite3_libversion"))
                    self.assertEqual(machine.cstr(version), b"3.32.2")
                self.assertIn(target, loader.images)
                self.assertEqual(android.files["/system/lib64/" + target]["content"],
                                 library_path(target).read_bytes())
                self.assertNotIn(target, [row["needed"] for row in loader.missing_dependencies])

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
        self.assertEqual(android.props["ro.arch"], "arm64-v8a")
        self.assertEqual(android.props["ro.product.cpu.abi"], "arm64-v8a")
        self.assertEqual(android.missing_property, "empty")
        self.assertIn(b"ro.build.version.release=test\n", android.files["/system/build.prop"]["content"])
        self.assertEqual(android.files["/system/lib64/libdl.so"]["content"], b"explicit")
        _, android, _ = work.build(environment={"files": {"/system/build.prop": {"text": "custom"}}})
        self.assertEqual(android.files["/system/build.prop"]["content"], b"custom")
        self.assertEqual(android.props["ro.build.version.release"], "13")

    def test_platform_system_fonts_are_hash_bound_and_mounted(self):
        self.source.write_bytes(elf_image(needed=["libdl.so"])[0])
        create(self.work, self.source)
        runtime = load_json(self.work / "runtime.json")
        rows = runtime["system_fonts"]
        self.assertEqual(rows[0]["guest_path"], "/system/etc/fonts.xml")
        paths = {row["guest_path"] for row in rows}
        self.assertIn("/system/fonts/Roboto-Regular.ttf", paths)
        self.assertIn("/system/fonts/NotoSansCJK-Regular.ttc", paths)
        with timer_period(sys.platform == "win32"):
            _, android, _ = Workspace(self.work).build()
        for row in rows:
            record = android.files[row["guest_path"]]
            self.assertTrue(record.get("readonly"))
            self.assertEqual(record["content"], (ANDROID_API33_SDK / row["file"]).read_bytes())
        (self.work / "system/fonts/Roboto-Regular.ttf").write_bytes(b"modified")
        with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
            Workspace(self.work)

    def test_explicit_bundled_libc_deduplicates_legacy_patches_and_rejects_conflicts(self):
        self.source.write_bytes(elf_image(needed=["libc.so"])[0])
        libc = self.root / "renamed.so"
        shutil.copyfile(library_path("libc.so"), libc)
        patches = [row for row in load_json(ANDROID_API33_SDK / "platform.json")["runtime_library_patches"]
                   if row["soname"] == "libc.so"]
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
