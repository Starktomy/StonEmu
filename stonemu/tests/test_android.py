import struct
import unittest
import zlib
from pathlib import Path

from unicorn import arm64_const as a

from stonemu.android.formatting import Arguments, render
from stonemu.android.jni import JNI, Jni, modified_utf8, decode_modified, signature
from stonemu.android.runtime import Android
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine, PAGE
from stonemu.core.elf import Elf
from stonemu.errors import ArtifactError, ExecutionError, Unsupported
from stonemu.io import load_json
from .fixtures import elf_image

MASK = (1 << 64) - 1


class AndroidTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.android = Android(self.m, {"wall_time_ns": 1234567890, "properties": {"test": "hello"},
            "files": {"/fixture": {"text": "hello"}}, "auxv": {"16": 0}, "single_thread": True})

    def call(self, name, *args, **kwargs):
        pointer = self.android.resolve(name)
        self.assertIsNotNone(pointer)
        return self.m.call(pointer, args, **kwargs)

    def test_memory_and_bounded_strings(self):
        p = self.m.alloc(b"abc\0")
        q = self.call("malloc", 64)
        self.call("strcpy", q, p)
        self.assertEqual(self.m.cstr(q), b"abc")
        self.assertEqual(self.call("strcmp", p, q), 0)
        self.assertEqual(self.call("strncmp", 0, 0, 0), 0)
        self.m.map(0x100000, 4096, 3, "boundary")
        self.m.write(0x100FFC, b"abcd")
        self.call("strncpy", q, 0x100FFC, 4)
        self.assertEqual(self.m.read(q, 4), b"abcd")
        with self.assertRaisesRegex(ExecutionError, "size limit"):
            self.call("memcmp", p, p, 1 << 40)
        with self.assertRaisesRegex(ExecutionError, "fortify"):
            self.call("__memcpy_chk", q, p, 4, 3)

    def test_properties_clock_and_auxv(self):
        output = self.m.alloc(128)
        self.assertEqual(self.call("__system_property_get", self.m.alloc(b"test\0"), output), 5)
        self.assertEqual(self.m.cstr(output), b"hello")
        self.assertEqual(self.call("getauxval", 16), 0)
        with self.assertRaisesRegex(ExecutionError, "auxv key not supplied"):
            self.call("getauxval", 1)
        missing = self.m.alloc(b"missing\0")
        with self.assertRaisesRegex(ExecutionError, "property not supplied"):
            self.call("__system_property_get", missing, output)
        self.call("clock_gettime", 0, output)
        self.assertEqual(struct.unpack("<qq", self.m.read(output, 16)), (1, 234567890))
        with self.assertRaisesRegex(ExecutionError, "clock value not supplied"):
            self.call("clock_gettime", 1, output)
        self.call("gettimeofday", output, 0)
        self.assertEqual(struct.unpack("<qq", self.m.read(output, 16)), (1, 234567))
        timezone = self.m.alloc(b"\xff" * 8)
        self.call("gettimeofday", output, timezone)
        self.assertEqual(struct.unpack("<qq", self.m.read(output, 16)), (1, 234567))
        self.assertEqual(self.m.read(timezone, 8), bytes(8))
        self.assertTrue(self.m.last_report["substitutions"])
        m = Machine()
        android = Android(m, {"missing_property": "empty"})
        out = m.alloc(8)
        self.assertEqual(m.call(android.resolve("__system_property_get"), [m.alloc(b"missing\0"), out]), 0)
        self.assertEqual(m.read(out, 1), b"\0")
        self.assertTrue(any(item["kind"] == "property-missing" for item in m.last_report["substitutions"]))
        with self.assertRaises(ArtifactError):
            Android(Machine(), {"missing_property": "ignore"})

    def test_linker_application_target_sdk_uses_guest_int(self):
        get = "__loader_android_get_application_target_sdk_version"
        set_ = "__loader_android_set_application_target_sdk_version"
        self.assertEqual(self.call(get), 33)
        self.call(set_, 0x100000021)
        self.assertEqual(self.call(get), 33)
        self.call(set_, 28)
        self.assertEqual(self.call(get), 28)
        shared = self.call("__loader_shared_globals")
        hook, recorded = 0x100000, self.m.alloc(4)
        self.m.map(hook, PAGE, 5, "sdk-version-hook")
        self.m.write(hook, struct.pack("<IIIQ", 0x58000061, 0xB9000020, 0xD65F03C0, recorded), force=True)
        self.m.wq(shared + 0x628, hook)
        self.call(set_, 0)
        self.assertEqual(self.call(get), 33)
        self.assertEqual(struct.unpack("<I", self.m.read(recorded, 4)), (33,))

    def test_explicit_wall_time_boundary_preserves_monotonic_clock(self):
        m = Machine()
        android = Android(m, {"wall_time_ns": 1797785816000000000, "clocks_ns": {"1": 123456789000}})
        timeval = m.alloc(16)
        timespec = m.alloc(16)
        self.assertEqual(m.call(android.resolve("gettimeofday"), [timeval, 0]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(timeval, 16)), (1797785816, 0))
        self.assertEqual(android.set_wall_time_ns(1797785817000000000, source="test boundary"),
                         1797785817000000000)
        self.assertEqual(m.substitutions[-1]["kind"], "wall-time-boundary")
        self.assertEqual(m.substitutions[-1]["previous_ns"], 1797785816000000000)
        self.assertEqual(m.substitutions[-1]["wall_time_ns"], 1797785817000000000)
        self.assertEqual(m.call(android.resolve("gettimeofday"), [timeval, 0]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(timeval, 16)), (1797785817, 0))
        self.assertEqual(m.call(android.resolve("time"), [0]), 1797785817)
        self.assertEqual(m.call(android.resolve("clock_gettime"), [0, timespec]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(timespec, 16)), (1797785817, 0))
        self.assertEqual(m.call(android.resolve("clock_gettime"), [1, timespec]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(timespec, 16)), (123, 456789000))
        with self.assertRaises(ArtifactError):
            android.set_wall_time_ns(-1)
        with self.assertRaises(ArtifactError):
            android.set_wall_time_ns(1 << 63)
        with self.assertRaises(ArtifactError):
            android.set_wall_time_ns(True)

    def test_vfs_read_write_stat(self):
        path = self.m.alloc(b"/fixture\0")
        output = self.m.alloc(128)
        fd = self.call("open", path, 2)
        self.assertEqual(self.call("read", fd, output, 20), 5)
        self.assertEqual(self.m.read(output, 5), b"hello")
        self.call("write", fd, self.m.alloc(b"!"), 1)
        self.call("stat", path, output)
        self.assertEqual(struct.unpack("<q", self.m.read(output + 48, 8))[0], 6)
        self.call("unlink", path)
        self.assertEqual(self.call("fstat", fd, output), 0)
        self.call("close", fd)
        self.assertEqual(self.call("read", fd, output, 1), MASK)
        self.assertEqual(self.call("open", self.m.alloc(b"/not-supplied\0"), 0), MASK)

    def test_vfs_configured_inode_stat_identity(self):
        m = Machine()
        android = Android(m, {"directories": ["/data", "/data/state"],
            "files": {"/data/state/entry": {"text": "value"}},
            "inodes": {"/data/state": 28072, "/data/state/entry": 12345}})

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        def ptr(text):
            return m.alloc(text.encode() + b"\0")
        at = 0xFFFFFF9C
        statbuf = m.alloc(128)
        path = ptr("/data/state")
        self.assertEqual(raw(79, at, path, statbuf, 0), 0)
        self.assertEqual(struct.unpack("<Q", m.read(statbuf + 8, 8))[0], 28072)
        fd = raw(56, at, path, 0x4000)
        self.assertGreaterEqual(fd, 10)
        self.assertEqual(raw(80, fd, statbuf), 0)
        self.assertEqual(struct.unpack("<Q", m.read(statbuf + 8, 8))[0], 28072)
        self.assertEqual(raw(57, fd), 0)
        file_path = ptr("/data/state/entry")
        self.assertEqual(raw(79, at, file_path, statbuf, 0), 0)
        self.assertEqual(struct.unpack("<Q", m.read(statbuf + 8, 8))[0], 12345)
        fd = raw(56, at, file_path, 0)
        self.assertEqual(raw(80, fd, statbuf), 0)
        self.assertEqual(struct.unpack("<Q", m.read(statbuf + 8, 8))[0], 12345)
        self.assertEqual(raw(57, fd), 0)
        self.assertEqual(raw(38, at, file_path, at, ptr("/data/state/renamed")), 0)
        self.assertEqual(raw(79, at, ptr("/data/state/renamed"), statbuf, 0), 0)
        self.assertEqual(struct.unpack("<Q", m.read(statbuf + 8, 8))[0], 12345)
        for bad in ({"relative": 1}, {"/bad/../path": 1}, {"/zero": 0}):
            with self.assertRaises(ArtifactError):
                Android(Machine(), {"inodes": bad})

    def test_vfs_directory_descriptors(self):
        m = Machine()
        android = Android(m, {"wall_time_ns": 1700000000123456789,
            "directories": ["/dir", "/dir/sub"],
            "files": {"/dir/a.txt": {"text": "hello"}, "/dir/z.bin": {"hex": "00"}}})

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        def ptr(text):
            return m.alloc(text.encode() + b"\0")
        at = 0xFFFFFF9C
        fd = raw(56, at, ptr("/dir"), 0x4000)
        self.assertGreaterEqual(fd, 10)
        self.assertEqual(raw(56, at, ptr("/dir/a.txt"), 0x4000), -20)
        self.assertEqual(raw(56, at, ptr("/missing"), 0x4000), -2)
        self.assertEqual(raw(56, at, ptr("/dir"), 0x4002), -21)
        self.assertEqual(raw(63, fd, m.alloc(8), 8), -21)
        self.assertEqual(raw(64, fd, m.alloc(8), 0), -21)
        statbuf = m.alloc(128)
        self.assertEqual(raw(80, fd, statbuf), 0)
        self.assertEqual(struct.unpack("<I", m.read(statbuf + 16, 4))[0] & 0o170000, 0o040000)
        buf = m.alloc(4096)
        self.assertEqual(raw(61, fd, buf, 16), -22)  # Buffer smaller than one dirent64.

        def entries():
            count = raw(61, fd, buf, 4096)
            if count <= 0:
                return count, []
            data, pos, rows = m.read(buf, count), 0, []
            while pos < len(data):
                ino, off, reclen, kind = struct.unpack_from("<QqHB", data, pos)
                self.assertGreaterEqual(reclen, 24)
                rows.append((data[pos + 19:pos + reclen].split(b"\0", 1)[0].decode(), kind))
                pos += reclen
            self.assertEqual(pos, len(data))
            return count, rows
        count, rows = entries()
        self.assertGreater(count, 0)
        self.assertEqual(rows, [(".", 4), ("..", 4), ("a.txt", 8), ("sub", 4), ("z.bin", 8)])
        self.assertEqual(entries(), (0, []))
        self.assertEqual(raw(62, fd, 0, 0), 0)  # SEEK_SET rewind for rewinddir.
        self.assertEqual(entries()[1], rows)
        self.assertEqual(raw(62, fd, 1, 0), -22)
        self.assertEqual(raw(57, fd), 0)
        self.assertEqual(raw(61, fd, buf, 4096), -9)

    def test_vfs_mkdir_rename_unlink_and_fchmod(self):
        m = Machine()
        android = Android(m, {"directories": ["/data", "/data/app"]})

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        def ptr(text):
            return m.alloc(text.encode() + b"\0")
        at = 0xFFFFFF9C
        self.assertEqual(raw(34, at, ptr("/data/app/new"), 0o755), 0)
        self.assertEqual(raw(34, at, ptr("/data/app/new"), 0o755), -17)
        self.assertEqual(raw(34, at, ptr("/missing/child"), 0o755), -2)
        fd = raw(56, at, ptr("/data/app/new/f"), 0x42)
        self.assertGreaterEqual(fd, 10)
        self.assertEqual(raw(64, fd, ptr("x"), 2), 2)
        self.assertEqual(raw(57, fd), 0)
        statbuf = m.alloc(128)
        self.assertEqual(raw(79, at, ptr("/data/app/new/f"), statbuf, 0), 0)
        self.assertEqual(struct.unpack("<I", m.read(statbuf + 16, 4))[0] & 0o170000, 0o100000)
        self.assertEqual(raw(53, at, ptr("/data/app/new/f"), 0o640, 0), 0)
        self.assertEqual(raw(79, at, ptr("/data/app/new/f"), statbuf, 0), 0)
        self.assertEqual(struct.unpack("<I", m.read(statbuf + 16, 4))[0] & 0o7777, 0o640)
        self.assertEqual(raw(53, at, ptr("/data/app/new/missing"), 0o640, 0), -2)
        self.assertEqual(raw(38, at, ptr("/data/app/new/f"), at, ptr("/data/app/new/g")), 0)
        self.assertEqual(raw(79, at, ptr("/data/app/new/f"), statbuf, 0), -2)
        self.assertEqual(raw(79, at, ptr("/data/app/new/g"), statbuf, 0), 0)
        self.assertEqual(raw(34, at, ptr("/data/app/new/sub"), 0o755), 0)
        self.assertEqual(raw(38, at, ptr("/data/app/new"), at, ptr("/data/app/moved")), 0)
        self.assertEqual(raw(79, at, ptr("/data/app/moved/g"), statbuf, 0), 0)
        self.assertEqual(raw(35, at, ptr("/data/app/moved/g"), 0x200), -20)
        self.assertEqual(raw(35, at, ptr("/data/app/moved"), 0), -21)
        self.assertEqual(raw(35, at, ptr("/data/app/moved"), 0x200), -39)
        self.assertEqual(raw(35, at, ptr("/data/app/moved/g"), 0), 0)
        self.assertEqual(raw(35, at, ptr("/data/app/moved/sub"), 0x200), 0)
        self.assertEqual(raw(35, at, ptr("/data/app/moved"), 0x200), 0)
        self.assertEqual(raw(79, at, ptr("/data/app/moved"), statbuf, 0), -2)

    def test_deferred_thread_boundary(self):
        m = self.m
        m.map(0x100000, 4096, 5, "thread.fixture")
        m.write(0x100000, bytes.fromhex("c0035fd6"), force=True)
        out, arg = m.alloc(8), m.alloc(b"arg")
        self.assertEqual(self.call("pthread_create", out, 0, 0x100000, arg), 0)
        handle = m.rq(out)
        self.assertTrue(m.contains(handle, 16))
        self.assertEqual(self.android.deferred_threads, [{"handle": handle, "start_routine": 0x100000,
            "arg": arg, "attr": 0, "executed": False}])
        events = [event for event in m.events if event["kind"] == "deferred-thread"]
        self.assertEqual(len(events), 1)
        self.assertIn("serially deferred", events[0]["scheduling"])
        with self.assertRaisesRegex(ExecutionError, "not executable"):
            self.call("pthread_create", out, 0, 0x100002, arg)
        self.assertIsNone(Android(Machine(), {}).resolve("pthread_create"))

    def test_strtol_and_formats(self):
        end = self.m.alloc(8)
        for text, base, want, consumed in ((b"  -123tail", 10, -123, 6), (b"0x10z", 0, 16, 4),
                                          (b"0x", 0, 0, 1), (b"abc", 10, 0, 0),
                                          (b"9999999999999999999999", 10, (1 << 63) - 1, 22)):
            p = self.m.alloc(text + b"\0")
            with self.subTest(text=text):
                self.assertEqual(self.call("strtol", p, end, base), want & MASK)
                self.assertEqual(self.m.rq(end) - p, consumed)
        output = self.m.alloc(128)
        fmt = self.m.alloc(b"%#08x %.3s %ld\0")
        count = self.call("snprintf", output, 128, fmt, 42, self.m.alloc(b"abcdef\0"), MASK - 1)
        self.assertEqual(self.m.cstr(output), b"0x00002a abc -2")
        self.assertEqual(count, 15)
        count = self.call("snprintf", output, 4, self.m.alloc(b"abcdef\0"))
        self.assertEqual(count, 6)
        self.assertEqual(self.m.cstr(output), b"abc")
        with self.assertRaisesRegex(ExecutionError, "printf"):
            self.call("snprintf", output, 128, self.m.alloc(b"%n\0"), output)

    def test_aarch64_va_list_fp_and_writeback(self):
        output = self.m.alloc(128)
        gr = self.m.alloc(struct.pack("<Q", 17))
        vr = self.m.alloc(struct.pack("<dQ", 1.25, 0))
        stack = self.m.alloc(struct.pack("<Q", 99))
        va = self.m.alloc(struct.pack("<QQQii", stack, gr + 8, vr + 16, -8, -16))
        count = self.call("vsnprintf", output, 128, self.m.alloc(b"%g:%d:%llu\0"), va)
        self.assertEqual(self.m.cstr(output), b"1.25:17:99")
        self.assertEqual(count, 10)
        self.assertEqual(struct.unpack("<QQQii", self.m.read(va, 32)), (stack + 8, gr + 8, vr + 16, 0, 0))

    def test_raw_syscall_boundary_models(self):
        m = self.m

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return self.android.syscall(m)

        missing = m.alloc(b"/dev/__properties__\0")
        stat = m.alloc(128)
        self.assertEqual(raw(79, 0xFFFFFF9C, missing, stat, 0), -2)
        present = m.alloc(b"/fixture\0")
        self.assertEqual(raw(79, 0xFFFFFF9C, present, stat, 0), 0)
        self.assertEqual(struct.unpack("<q", m.read(stat + 48, 8))[0], 5)
        self.assertEqual(raw(79, 0xFFFFFF9C, present, 0, 0), -14)
        self.assertEqual(raw(48, 0xFFFFFF9C, missing, 0, 0), -2)
        self.assertEqual(raw(48, 0xFFFFFF9C, present, 4, 0), 0)
        mask = m.alloc(8)
        self.assertEqual(raw(123, 0, 8, mask), 8)
        self.assertEqual(m.rq(mask), 1)
        buffer_ptr = m.alloc(16)
        self.assertEqual(raw(278, buffer_ptr, 16, 0), 16)
        self.assertEqual(len(m.read(buffer_ptr, 16)), 16)
        word = m.alloc(struct.pack("<I", 2))
        self.assertEqual(raw(98, word, 0, 1), -11)
        self.assertEqual(raw(98, word, 1, 10), 0)
        with self.assertRaisesRegex(Unsupported, "futex wait"):
            raw(98, word, 0, 2)
        self.assertEqual(raw(222, 0, 0x2000, 0, 0x4022, 0xFFFFFFFFFFFFFFFF), m.mmap_next - 0x2000)
        reserved = m.mmap_next - 0x2000
        self.assertEqual(raw(226, reserved, 0x2000, 3), 0)
        self.assertTrue(m.contains(reserved, 0x2000, 3))
        self.assertEqual(raw(215, reserved, 0x1000), 0)
        self.assertFalse(m.contains(reserved, PAGE))
        self.assertEqual(raw(226, 0x100000, PAGE, 3), -12)

    def test_rlimit_syscall_model(self):
        m = Machine()
        android = Android(m, {"rlimits": {"7": [1024, 4096]}})
        buffer = m.alloc(16)

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        self.assertEqual(raw(163, 7, buffer), 0)
        self.assertEqual(struct.unpack("<QQ", m.read(buffer, 16)), (1024, 4096))
        m.write(buffer, struct.pack("<QQ", 2048, 4096))
        self.assertEqual(raw(164, 7, buffer), 0)
        self.assertEqual(raw(163, 7, buffer), 0)
        self.assertEqual(struct.unpack("<QQ", m.read(buffer, 16)), (2048, 4096))
        with self.assertRaisesRegex(Unsupported, "rlimit resource"):
            raw(163, 3, buffer)
        with self.assertRaises(ArtifactError):
            Android(m, {"rlimits": {"7": [4096, 1024]}})

    def test_setpriority_honors_rlimit_nice(self):
        def raw(android, *args):
            m = android.m
            m.set_reg(8, 140)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        limited = Android(Machine(), {"uid": 10000, "rlimits": {}})
        denied = raw(limited, 0, 0, -2)
        self.assertEqual(denied, -13)
        allowed = Android(Machine(), {"uid": 10000, "rlimits": {"13": [40, 40]}})
        self.assertEqual(raw(allowed, 0, 0, -2), 0)
        self.assertEqual(allowed._priorities[allowed.pid], -2)
        self.assertEqual(raw(allowed, 0, 0, 10), 0)
        self.assertEqual(raw(allowed, 0, 0, -20), 0)
        self.assertEqual(raw(allowed, 0, 0, -21), 0)
        self.assertEqual(allowed._priorities[allowed.pid], -20)
        self.assertEqual(raw(allowed, 0, 0, 20), 0)
        self.assertEqual(allowed._priorities[allowed.pid], 19)
        tight = Android(Machine(), {"uid": 10000, "rlimits": {"13": [30, 30]}})
        self.assertEqual(raw(tight, 0, 0, -10), 0)
        self.assertEqual(raw(tight, 0, 0, -11), -13)
        self.assertEqual(tight._priorities[tight.pid], -10)

    def test_auxv_shared_globals_and_loader_overrides(self):
        m = Machine()
        android = Android(m, {"auxv": {"16": 0, "26": 0}, "runtime_import_overrides": ["malloc"]})
        loader = Loader(m, android)
        android.loader = loader
        globals_ptr = m.call(android.resolve("__loader_shared_globals"))
        vector = m.rq(globals_ptr + 0x418)
        pairs = {}
        while True:
            key, value = struct.unpack("<QQ", m.read(vector, 16))
            if key == 0:
                break
            pairs[key] = value
            vector += 16
        self.assertEqual(pairs[16], 0)
        self.assertEqual(pairs[26], 0)
        self.assertTrue(m.contains(pairs[25], 16))
        self.assertEqual([m.rq(globals_ptr + off) for off in (0x450, 0x458, 0x468, 0x470)], [0x3050, 8, 0, 0x48])
        self.assertTrue(any(item["kind"] == "auxv-AT_RANDOM" for item in m.substitutions))
        raw, at = elf_image(imports=["malloc"], export="other")
        loader.add("caller", Elf(raw), 0x10000000)
        loader.relocate()
        stub = m.rq(0x10000000 + at["got"])
        self.assertEqual(loader.bindings[0]["resolution"], "runtime-first-override")
        heap = m.call(stub, [32])
        self.assertTrue(m.contains(heap, 32, 3))
        with self.assertRaises(ArtifactError):
            Android(m, {"runtime_import_overrides": ["not_a_real_model"]})

    def test_dlsym_handle_respects_runtime_import_overrides(self):
        m = Machine()
        android = Android(m, {"properties": {"test": "hello"},
                               "runtime_import_overrides": ["__system_property_get"]})
        loader = Loader(m, android)
        android.loader = loader
        raw, _ = elf_image(export="__system_property_get", soname="libc.so")
        image = loader.add("fixture", Elf(raw), 0x10000000)
        loader.relocate()
        dlopen = android.resolve("dlopen")
        handle = m.call(dlopen, [m.alloc(b"/system/lib64/libc.so\0"), 2])
        self.assertEqual(handle, 0x10000)
        dlsym = android.resolve("dlsym")
        resolved = m.call(dlsym, [handle, m.alloc(b"__system_property_get\0")])
        self.assertEqual(resolved, android.resolve("__system_property_get"))
        self.assertNotEqual(resolved, image.address("__system_property_get"))
        out = m.alloc(32)
        self.assertEqual(m.call(resolved, [m.alloc(b"test\0"), out]), 5)
        self.assertEqual(m.cstr(out), b"hello")

    def test_dlopen_missing_is_null_and_dlerror(self):
        m = Machine()
        android = Android(m)
        loader = Loader(m, android)
        android.loader = loader
        name = m.alloc(b"missing_fixture.so\0")
        dlopen = android.resolve("dlopen")
        self.assertEqual(m.call(dlopen, [name, 2]), 0)
        self.assertIn("dlopen-missing", [item["kind"] for item in m.substitutions])
        dlerror = android.resolve("dlerror")
        error_ptr = m.call(dlerror)
        self.assertIn(b"missing_fixture.so", m.cstr(error_ptr))
        self.assertEqual(m.call(dlerror), 0)
        dlsym = android.resolve("dlsym")
        symbol = m.alloc(b"missing_symbol\0")
        self.assertEqual(m.call(dlsym, [0xD1FF, symbol]), 0)
        self.assertEqual(m.last_report["substitutions"][-1]["kind"], "dlsym-missing")
        error_ptr = m.call(dlerror)
        self.assertIn(b"missing_symbol", m.cstr(error_ptr))

    def test_model_library_handles_and_symbols(self):
        m = Machine()
        android = Android(m, {"model_libraries": {
            "libandroid.so": ["ALooper_prepare", "ALooper_acquire"],
            "libfixture.so": ["ALooper_release"],
        }})
        self.assertIn("ALooper_prepare", android.runtime_import_overrides)
        loader = Loader(m, android)
        android.loader = loader
        dlopen = android.resolve("dlopen")
        handle = m.call(dlopen, [m.alloc(b"/system/lib64/libandroid.so\0"), 2])
        self.assertEqual(handle, 0xD200)
        other = m.call(dlopen, [m.alloc(b"libfixture.so\0"), 2])
        self.assertEqual(other, 0xD201)
        dlsym = android.resolve("dlsym")
        resolved = m.call(dlsym, [handle, m.alloc(b"ALooper_prepare\0")])
        self.assertEqual(resolved, android.resolve("ALooper_prepare"))
        self.assertEqual(m.call(dlsym, [handle, m.alloc(b"ALooper_release\0")]), 0)
        self.assertEqual(m.substitutions[-1]["kind"], "dlsym-missing")
        self.assertEqual(m.call(dlsym, [0, m.alloc(b"ALooper_release\0")]),
                         android.resolve("ALooper_release"))
        dlclose = android.resolve("dlclose")
        self.assertEqual(m.call(dlclose, [handle]), 0)
        self.assertFalse(m.substitutions[-1]["unloaded"])
        self.assertEqual(m.call(dlopen, [m.alloc(b"libmissing.so\0"), 2]), 0)
        self.assertEqual(m.substitutions[-1]["kind"], "dlopen-missing")
        for bad in (["libandroid.so"], {"a/b.so": ["ALooper_prepare"]},
                    {"libandroid.so": []}, {"libandroid.so": "ALooper_prepare"},
                    {"libandroid.so": ["not_a_modeled_symbol"]},
                    {"libandroid.so": ["ALooper_prepare", "ALooper_prepare"]}):
            with self.subTest(bad=bad), self.assertRaises(ArtifactError):
                Android(Machine(), {"model_libraries": bad})

    def test_libandroid_looper_and_sensor_models(self):
        m = Machine()
        android = Android(m)
        for name in ("ALooper_prepare", "ALooper_acquire", "ALooper_release", "ALooper_pollOnce",
                     "ASensorManager_getInstance", "ASensorManager_getDefaultSensor",
                     "ASensorManager_createEventQueue", "ASensorManager_destroyEventQueue",
                     "ASensorEventQueue_enableSensor", "ASensorEventQueue_disableSensor",
                     "ASensorEventQueue_setEventRate", "ASensorEventQueue_getEvents"):
            with self.subTest(name=name):
                self.assertIsNotNone(android.resolve(name))
        # ALooper/ASensor are explicit boundary models, not Android SensorService state.
        looper = m.call(android.resolve("ALooper_prepare"), [0])
        self.assertNotEqual(looper, 0)
        self.assertTrue(m.contains(looper, 16))
        self.assertEqual(m.call(android.resolve("ALooper_prepare"), [0]), looper)
        self.assertEqual(m.call(android.resolve("ALooper_acquire"), [looper]), 0)
        self.assertEqual(m.call(android.resolve("ALooper_release"), [looper]), 0)
        self.assertEqual(m.call(android.resolve("ALooper_pollOnce"), [0, 0, 0, 0]), MASK - 2)
        manager = m.call(android.resolve("ASensorManager_getInstance"))
        self.assertNotEqual(manager, 0)
        self.assertEqual(m.call(android.resolve("ASensorManager_getInstance")), manager)
        self.assertEqual(m.call(android.resolve("ASensorManager_getDefaultSensor"), [manager, 1]), 0)
        queue = m.call(android.resolve("ASensorManager_createEventQueue"), [manager, looper, 0, 0, 0])
        self.assertNotEqual(queue, 0)
        self.assertEqual(m.call(android.resolve("ASensorManager_destroyEventQueue"), [manager, queue]), 0)
        for name in ("ASensorEventQueue_enableSensor", "ASensorEventQueue_disableSensor",
                     "ASensorEventQueue_setEventRate"):
            self.assertEqual(m.call(android.resolve(name), [queue, 0, 1000]), (-22) & MASK)
        self.assertEqual(m.call(android.resolve("ASensorEventQueue_getEvents"), [queue, 0, 0]), (-22) & MASK)

    def test_loader_services_and_prctl_models(self):
        m = Machine()
        overrides = ["__loader_shared_globals", "__loader_dlopen", "__loader_dlsym", "__loader_dlvsym",
                     "__loader_dlerror", "__loader_dlclose", "__loader_dladdr", "__loader_dl_iterate_phdr",
                     "__loader_cfi_fail"]
        android = Android(m, {"runtime_import_overrides": overrides})
        loader = Loader(m, android)
        android.loader = loader
        image = loader.add("fixture", Elf(elf_image(export="add_one")[0], "test.so"), 0x10000000)
        loader.relocate()
        dlopen = android.resolve("__loader_dlopen")
        handle = m.call(dlopen, [m.alloc(b"test.so\0"), 0, 0])
        self.assertEqual(handle, 0x10000)
        dlsym = android.resolve("__loader_dlsym")
        self.assertEqual(m.call(dlsym, [handle, m.alloc(b"add_one\0"), 0]), image.address("add_one"))
        self.assertEqual(m.call(dlsym, [handle, m.alloc(b"missing\0"), 0]), 0)
        dlerror = android.resolve("__loader_dlerror")
        error_ptr = m.call(dlerror)
        self.assertIn(b"missing", m.cstr(error_ptr))
        self.assertEqual(m.call(dlerror), 0)
        info = m.alloc(32)
        dladdr = android.resolve("__loader_dladdr")
        target = image.address("add_one")
        self.assertEqual(m.call(dladdr, [target, info]), 1)
        fname, base, sname, saddr = struct.unpack("<QQQQ", m.read(info, 32))
        self.assertEqual((m.cstr(fname), base, m.cstr(sname), saddr),
                         (b"test.so", 0x10000000, b"add_one", target))
        self.assertEqual(m.substitutions[-1]["kind"], "dladdr")
        self.assertEqual(m.call(dladdr, [0x20000000, info]), 0)
        self.assertEqual(m.read(info, 32), bytes(32))
        dlclose = android.resolve("__loader_dlclose")
        self.assertEqual(m.call(dlclose, [handle]), 0)
        self.assertEqual(m.call(dlclose, [0x1234]), MASK)
        self.assertEqual(struct.unpack("<i", m.read(android.errno, 4))[0], 22)
        with self.assertRaisesRegex(ExecutionError, "callback is not executable"):
            m.call(android.resolve("__loader_dl_iterate_phdr"), [0, 0])

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)
        name = m.alloc(b"worker\0")
        self.assertEqual(raw(167, 15, name), 0)  # PR_SET_NAME
        out = m.alloc(16)
        self.assertEqual(raw(167, 16, out), 0)  # PR_GET_NAME
        self.assertEqual(m.read(out, 16), b"worker" + bytes(10))
        vma_name = m.alloc(b"target-vma\0")
        self.assertEqual(raw(167, 0x53564D41, 0, 0x100000, 0x1000, vma_name), 0)
        self.assertEqual(m.substitutions[-1]["name"], "target-vma")
        with self.assertRaisesRegex(Unsupported, "prctl option"):
            raw(167, 0x1234)

    def test_large_vfs_file_lseek_past_16m_bound(self):
        m = Machine()
        android = Android(m)
        size = 16 * 1024 * 1024 + 4096
        android.add_file("/big.apk", bytearray(size))

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)
        fd = raw(56, 0xFFFFFF9C, m.alloc(b"/big.apk\0"), 0)
        self.assertGreaterEqual(fd, 10)
        self.assertEqual(raw(62, fd, (1 << 64) - 22, 2), size - 22)
        self.assertEqual(raw(62, fd, size + 1, 0), -22)

    def test_fcntl_flock_ftruncate_and_nofollow(self):
        m = self.m

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return self.android.syscall(m)
        path = m.alloc(b"/wfile\0")
        fd = raw(56, 0xFFFFFF9C, path, 0x242)
        self.assertGreaterEqual(fd, 10)
        data = m.alloc(b"abcde")
        self.assertEqual(raw(64, fd, data, 5), 5)
        opened = raw(56, 0xFFFFFF9C, path, 2 | 0x20000)  # O_RDWR | O_NOFOLLOW
        self.assertGreaterEqual(opened, 10)
        self.assertEqual(raw(25, opened, 1), 0)
        self.assertEqual(raw(25, opened, 2, 1), 0)
        self.assertEqual(raw(25, opened, 1), 1)
        self.assertEqual(raw(25, opened, 2, 2), -22)
        self.assertEqual(raw(25, opened, 3) & 3, 2)
        self.assertEqual(raw(25, opened, 4, 0x400), 0)
        self.assertTrue(raw(25, opened, 3) & 0x400)
        self.assertEqual(raw(25, opened, 4, 8), -22)
        self.assertEqual(raw(25, opened, 6, 0), 0)
        self.assertEqual(m.substitutions[-1]["kind"], "fcntl-lock")
        flock = m.alloc(struct.pack("<hh4xqqi4x", 1, 0, 0, 0, 0))
        self.assertEqual(raw(25, opened, 5, flock), 0)
        self.assertEqual(struct.unpack_from("<h", m.read(flock, 2))[0], 2)
        self.assertEqual(m.substitutions[-1]["kind"], "fcntl-lock")
        self.assertEqual(raw(25, opened, 5, 0), -14)
        bad_flock = m.alloc(struct.pack("<hh4xqqi4x", 3, 0, 0, 0, 0))
        self.assertEqual(raw(25, opened, 5, bad_flock), -22)
        self.assertEqual(raw(32, opened, 2), 0)
        self.assertEqual(raw(32, opened, 3), -22)
        self.assertEqual(raw(46, opened, 2), 0)
        self.assertEqual(bytes(self.android.files["/wfile"]["content"]), b"ab")
        self.assertEqual(raw(46, opened, 4), 0)
        self.assertEqual(bytes(self.android.files["/wfile"]["content"]), b"ab\0\0")
        readonly = raw(56, 0xFFFFFF9C, path, 0)
        self.assertEqual(raw(46, readonly, 1), -22)

    def test_explicit_mmap_layout_environment(self):
        machine = Machine()
        Android(machine, {"mmap": {"base": 0x300000000000, "limit": 0x400000000000,
                                   "source": "synthetic layout fixture"}})
        self.assertEqual(machine.mmap_next, 0x300000000000)
        self.assertEqual(machine.mmap_limit, 0x400000000000)
        address = machine.mmap_anonymous(0x2000, 3, label="layout-test")
        self.assertEqual(address, 0x300000000000)
        self.assertEqual(machine.mmap_next, 0x300000002000)
        for bad in (
            "layout",
            {},
            {"base": 0x300000000001, "limit": 0x400000000000},
            {"base": 0x400000000000, "limit": 0x400000000000},
            {"base": 0x600000000000},
            {"base": 0x300000000000, "extra": 1},
            {"base": 0x300000000000, "source": ""},
            {"base": 0x300000000000, "source": 1},
        ):
            with self.assertRaises(ArtifactError):
                Android(Machine(), {"mmap": bad})

    def test_pipe2_syscall_model(self):
        m = self.m
        android = self.android

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        pipefd = m.alloc(8)
        self.assertEqual(raw(59, pipefd, 0x80000), 0)  # O_CLOEXEC only: blocking ends.
        read_fd, write_fd = struct.unpack("<ii", m.read(pipefd, 8))
        self.assertGreaterEqual(read_fd, 10)
        self.assertEqual(write_fd, read_fd + 1)
        self.assertTrue(any(s["kind"] == "pipe2-modeled" for s in m.substitutions))
        self.assertEqual(raw(25, read_fd, 1), 1)  # F_GETFD: O_CLOEXEC
        self.assertEqual(raw(62, read_fd, 0, 0), -29)  # ESPIPE
        self.assertEqual(raw(64, read_fd, m.alloc(b"x"), 1), -9)
        self.assertEqual(raw(63, write_fd, m.alloc(1), 1), -9)
        statbuf = m.alloc(128)
        self.assertEqual(raw(80, read_fd, statbuf), 0)
        self.assertEqual(struct.unpack("<I", m.read(statbuf + 16, 4))[0] & 0o170000, 0o010000)
        self.assertEqual(raw(64, write_fd, m.alloc(b"abcde"), 5), 5)
        out = m.alloc(8)
        self.assertEqual(raw(63, read_fd, out, 3), 3)
        self.assertEqual(m.read(out, 3), b"abc")
        self.assertEqual(raw(63, read_fd, out, 8), 2)
        self.assertEqual(m.read(out, 2), b"de")
        with self.assertRaisesRegex(Unsupported, "blocking pipe read"):
            raw(63, read_fd, out, 8)
        self.assertEqual(raw(57, write_fd), 0)
        self.assertEqual(raw(63, read_fd, out, 8), 0)  # write end closed: EOF
        self.assertEqual(raw(57, read_fd), 0)

        self.assertEqual(raw(59, pipefd, 0x800), 0)
        read_fd, write_fd = struct.unpack("<ii", m.read(pipefd, 8))
        self.assertTrue(raw(25, read_fd, 3) & 0x800)  # F_GETFL: O_NONBLOCK
        self.assertTrue(raw(25, write_fd, 3) & 1)  # O_WRONLY
        self.assertEqual(raw(63, read_fd, out, 1), -11)  # EAGAIN on empty nonblocking pipe
        self.assertEqual(raw(59, pipefd, 0x10), -22)
        self.assertEqual(raw(59, 0, 0), -14)
        self.assertEqual(raw(64, write_fd, m.alloc(b"z"), 1), 1)
        self.assertEqual(raw(25, read_fd, 4, 0), 0)  # F_SETFL clear O_NONBLOCK
        self.assertEqual(raw(63, read_fd, out, 1), 1)
        self.assertEqual(m.read(out, 1), b"z")
        self.assertEqual(raw(57, read_fd), 0)
        self.assertEqual(raw(64, write_fd, m.alloc(b"q"), 1), -32)  # EPIPE when read end closed
        self.assertEqual(raw(57, write_fd), 0)

    def test_dup_and_dup3_syscalls_share_open_description(self):
        m = self.m

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return self.android.syscall(m)

        pipefd = m.alloc(8)
        self.assertEqual(raw(59, pipefd, 0), 0)
        read_fd, write_fd = struct.unpack("<ii", m.read(pipefd, 8))
        self.assertEqual(raw(23, 9999), -9)
        dup_fd = raw(23, read_fd)
        self.assertGreaterEqual(dup_fd, 10)
        self.assertEqual(raw(64, write_fd, m.alloc(b"abcdef"), 6), 6)
        out = m.alloc(2)
        self.assertEqual(raw(63, dup_fd, out, 2), 2)
        self.assertEqual(m.read(out, 2), b"ab")
        self.assertEqual(raw(63, read_fd, out, 2), 2)  # shared open description offset
        self.assertEqual(m.read(out, 2), b"cd")
        self.assertEqual(raw(24, read_fd, read_fd, 0), -22)
        self.assertEqual(raw(24, 9999, 78, 0), -9)
        self.assertEqual(raw(24, read_fd, 77, 0), 77)
        self.assertEqual(raw(63, 77, out, 2), 2)
        self.assertEqual(m.read(out, 2), b"ef")
        fcntl_fd = raw(25, read_fd, 0, 0)
        cloexec_fd = raw(25, read_fd, 1030, 0)
        self.assertGreaterEqual(fcntl_fd, 10)
        self.assertGreater(cloexec_fd, fcntl_fd)
        self.assertEqual(raw(57, cloexec_fd), 0)
        self.assertEqual(raw(57, write_fd), 0)
        self.assertEqual(raw(63, dup_fd, out, 2), 0)  # write end closed: EOF
        self.assertEqual(raw(63, fcntl_fd, out, 2), 0)
        self.assertEqual(raw(57, read_fd), 0)
        self.assertEqual(raw(57, 77), 0)
        self.assertEqual(raw(24, 9999, 78, 0x100000), -9)
        self.assertEqual(raw(25, dup_fd, 1), 0)
        self.assertEqual(raw(24, dup_fd, 78, 0x80000), 78)
        self.assertEqual(raw(25, 78, 1), 1)
        self.assertEqual(raw(25, dup_fd, 1), 0)
        self.assertEqual(raw(59, pipefd, 0x80800), 0)
        reader, writer = struct.unpack("<ii", m.read(pipefd, 8))
        second = raw(23, writer)
        self.assertEqual(raw(25, second, 1), 0)
        self.assertEqual(raw(25, writer, 1), 1)
        self.assertEqual(raw(57, writer), 0)
        self.assertEqual(raw(63, reader, out, 2), -11)
        self.assertEqual(raw(24, reader, second, 0), second)
        self.assertEqual(raw(63, reader, out, 2), 0)
        self.assertEqual(raw(24, reader, -1, 0), -9)

    def test_example_environment_override_names_are_modeled(self):
        env = load_json(Path(__file__).resolve().parents[1] / "examples" / "environment.synthetic.json")
        android = Android(Machine(), env)
        for name in env["runtime_import_overrides"]:
            with self.subTest(name=name):
                self.assertIsNotNone(android.resolve(name))

    def test_svc_and_missing_syscall(self):
        self.m.map(0x100000, 4096, 5, "synthetic.svc")
        self.m.write(0x100000, bytes.fromhex("010000d4c0035fd6"), force=True)
        self.assertEqual(self.m.call(0x100000, registers={a.UC_ARM64_REG_X8: 172}), 1000)
        with self.assertRaisesRegex(ExecutionError, "unmodeled syscall"):
            self.m.call(0x100000, registers={a.UC_ARM64_REG_X8: 9999})

    def test_zlib_stream(self):
        raw = b"hello world" * 31
        compressed = zlib.compress(raw) + b"trailing"
        stream = self.m.alloc(112)
        output = self.m.alloc(1024)
        incoming = self.m.alloc(compressed)
        self.m.wq(stream, incoming)
        self.m.write(stream + 8, struct.pack("<I", len(compressed)))
        self.m.wq(stream + 24, output)
        self.m.write(stream + 32, struct.pack("<I", 1024))
        self.assertEqual(self.call("inflateInit_", stream, self.m.alloc(b"1.2.13\0"), 112), 0)
        self.assertEqual(self.call("inflate", stream, 0), 1)
        self.assertEqual(self.m.read(output, len(raw)), raw)
        self.assertEqual(self.m.rq(stream + 16), len(compressed) - 8)
        self.assertEqual(self.call("inflateEnd", stream), 0)

    def test_explicit_import_constant(self):
        other = Android(self.m, {"imports": {"custom": {"kind": "constant", "value": 37, "source": "synthetic fixture"}}})
        self.assertEqual(self.m.call(other.resolve("custom")), 37)
        self.assertEqual(self.m.substitutions[-1]["kind"], "import-constant")

    def test_clock_step_advances_monotonic_clock_deterministically(self):
        m = Machine()
        android = Android(m, {"clocks_ns": {"1": 1000, "5": 1000}, "clock_step_ns": 500})
        out = m.alloc(16)
        self.assertEqual(m.call(android.resolve("clock_gettime"), [1, out]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(out, 16)), (0, 1000))
        self.assertEqual(m.call(android.resolve("clock_gettime"), [1, out]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(out, 16)), (0, 1500))
        self.assertEqual(m.call(android.resolve("clock_gettime"), [1, out]), 0)
        self.assertEqual(struct.unpack("<qq", m.read(out, 16)), (0, 2000))
        self.assertEqual(m.call(android.resolve("clock_gettime"), [5, out]), 0)
        self.assertEqual(android.clocks[5], 1000)  # CLOCK_REALTIME_COARSE
        self.assertEqual([item["kind"] for item in m.substitutions].count("clock-advance"), 1)
        for bad in (-1, 1_000_000_001, True, 1.5, "x"):
            with self.assertRaises(ArtifactError):
                Android(Machine(), {"clock_step_ns": bad})

    def test_socketpair_preserves_seqpacket_boundaries_and_bidirectionality(self):
        m = Machine()
        android = Android(m)

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        output = m.alloc(8)
        self.assertEqual(raw(199, 1, 5, 0, output), 0)
        first, second = struct.unpack("<ii", m.read(output, 8))
        self.assertTrue(all(android.fds[fd].get("duplex") for fd in (first, second)))
        self.assertEqual(raw(208, first, 1, 7, 0, 4), 0)

        one = m.alloc(b"one")
        two = m.alloc(b"two")
        target = m.alloc(8)
        self.assertEqual(raw(206, first, one, 3, 0, 0, 0), 3)
        self.assertEqual(raw(206, first, two, 3, 0, 0, 0), 3)
        self.assertEqual(raw(207, second, target, 8, 0, 0, 0), 3)
        self.assertEqual(m.read(target, 3), b"one")
        self.assertEqual(raw(207, second, target, 8, 0, 0, 0), 3)
        self.assertEqual(m.read(target, 3), b"two")
        self.assertEqual(raw(206, second, one, 3, 0, 0, 0), 3)
        self.assertEqual(raw(207, first, target, 8, 0, 0, 0), 3)
        self.assertEqual(m.read(target, 3), b"one")

    def test_stream_socketpair_and_fcntl_status_flags(self):
        m = Machine()
        android = Android(m)

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        output = m.alloc(8)
        self.assertEqual(raw(199, 1, 1 | 0x80000, 0, output), 0)
        first, second = struct.unpack("<ii", m.read(output, 8))
        self.assertEqual(android.fds[first]["type"], 1)
        self.assertEqual(android.fds[first]["flags"], 0)
        self.assertEqual(raw(25, first, 4, 0x802), 0)
        self.assertEqual(raw(25, first, 3) & 0x803, 0x800)
        self.assertEqual(raw(25, first, 4, 0x10000), -22)
        one, two = m.alloc(b"one"), m.alloc(b"two")
        target = m.alloc(16)
        self.assertEqual(raw(206, first, one, 3, 0, 0, 0), 3)
        self.assertEqual(raw(206, first, two, 3, 0, 0, 0), 3)
        self.assertEqual(raw(207, second, target, 16, 0, 0, 0), 6)
        self.assertEqual(m.read(target, 6), b"onetwo")
        self.assertEqual(raw(199, 1, 3, 0, output), -97)

    def test_offline_network_sendto_fails_deterministically(self):
        m = Machine()
        android = Android(m, {"allowed_socket_domains": [2], "offline_network": True})

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        fd = raw(198, 2, 1, 0)
        self.assertGreaterEqual(fd, 10)
        buffer = m.alloc(b"payload")
        address = m.alloc(bytes(16))
        self.assertEqual(raw(206, fd, buffer, 7, 0, address, 16), -101)
        self.assertTrue(any(item["kind"] == "sendto-offline" for item in m.substitutions))
        strict = Machine()
        strict_android = Android(strict, {"allowed_socket_domains": [2]})
        strict.set_reg(8, 198)
        strict.set_reg(0, 2); strict.set_reg(1, 1); strict.set_reg(2, 0)
        fd = strict_android.syscall(strict)
        strict.set_reg(8, 206)
        strict.set_reg(0, fd); strict.set_reg(1, buffer); strict.set_reg(2, 7)
        strict.set_reg(4, address); strict.set_reg(5, 16)
        with self.assertRaisesRegex(Unsupported, "sendto with destination"):
            strict_android.syscall(strict)
        with self.assertRaises(ArtifactError):
            Android(Machine(), {"offline_network": "yes"})

    def test_deferred_thread_join_and_detach_execute_start_routine(self):
        m = self.m
        m.map(0x100000, PAGE, 5, "thread.fixture")
        m.write(0x100000, bytes.fromhex("40058052c0035fd6"), force=True)  # mov w0,#42; ret
        out, retval = m.alloc(8), m.alloc(8)
        self.assertEqual(self.call("pthread_create", out, 0, 0x100000, 0x1234), 0)
        handle = m.rq(out)
        self.assertEqual(self.call("pthread_join", handle, retval), 0)
        self.assertEqual(m.rq(retval), 42)
        self.assertTrue(self.android.deferred_threads[0]["executed"])
        runs = [event for event in m.events if event["kind"] == "deferred-thread-run"]
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["trigger"], "pthread_join")
        self.assertEqual(self.call("pthread_join", handle, retval), 3)
        self.assertEqual(self.call("pthread_join", 0xDEAD, retval), 3)
        self.assertEqual(self.call("pthread_detach", 0xBEEF), 3)
        second = m.alloc(8)
        before = m.stub_next
        self.assertEqual(self.call("pthread_create", second, 0, 0x100000, 0), 0)
        self.assertEqual(self.call("pthread_detach", m.rq(second)), 0)
        self.assertTrue(self.android.deferred_threads[1]["executed"])
        self.assertEqual(self.call("pthread_join", m.rq(second), retval), 3)
        self.assertEqual(m.stub_next, before)

    def test_deferred_thread_self_join_is_a_deadlock_error(self):
        m = self.m
        out, retval = m.alloc(8), m.alloc(8)
        join = self.android.resolve("pthread_join")
        def worker(machine):
            machine.set_reg(0, machine.rq(machine.reg(0)))
            machine.set_reg(1, 0)
            machine.tail_call(join)
        self.assertEqual(self.call("pthread_create", out, 0, m.stub("self-join", worker), out), 0)
        self.assertEqual(self.call("pthread_join", m.rq(out), retval), 0)
        self.assertEqual(m.rq(retval), 35)
        self.assertFalse(self.android._thread_calls)

    def test_data_symbol_models_allocate_zero_placeholders(self):
        m = Machine()
        android = Android(m, {"data_symbol_models": {
            "sym_a": {"size": 8, "image": "libx.so", "provider": "liby.so", "source": "synthetic data model"}}})
        address = android.data_symbol("sym_a", "libx.so")
        self.assertEqual(m.read(address, 8), bytes(8))
        self.assertEqual(android.data_symbol("sym_a", "libx.so"), address)
        self.assertIsNone(android.data_symbol("sym_a", "other.so"))
        self.assertIsNone(android.data_symbol("sym_a"))
        self.assertEqual([item["kind"] for item in m.substitutions].count("data-symbol-model"), 1)
        for bad in ({"sym": {}}, {"sym": {"size": 0}}, {"sym": {"size": 1 << 21}},
                    {"": {"size": 1}}, {"sym": {"size": 1, "image": 2}}, {"sym": {"size": 1, "extra": "x"}}):
            with self.subTest(bad=str(bad)), self.assertRaises(ArtifactError):
                Android(Machine(), {"data_symbol_models": bad})

    def test_guarded_free_delegates_mmap_pointers_and_ignores_boundary(self):
        m = Machine()
        android = Android(m, {"runtime_import_overrides": ["free"]})
        loader = Loader(m, android)
        android.loader = loader
        raw, _ = elf_image(export="free", code=bytes.fromhex("a0098052c0035fd6"))  # mov w0,#77; ret
        loader.add("lib", Elf(raw, "libc.so"), 0x10000000)
        loader.relocate()
        free_stub = android.resolve("free")
        pointer = m.mmap_anonymous(PAGE, 3)
        self.assertEqual(m.call(free_stub, [pointer]), 77)
        boundary = m.alloc_boundary(b"owned\0", "fixture:boundary")
        self.assertEqual(m.call(free_stub, [boundary]), boundary)
        self.assertEqual(m.events[-1]["kind"], "boundary-free-ignored")
        with self.assertRaisesRegex(ExecutionError, "outside mmap reservations"):
            m.call(free_stub, [0x1234])


class JniTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.jni = Jni(self.m, single_thread=True)

    def call(self, name, *args):
        from stonemu.android.jni import JNI
        return self.m.call(self.m.rq(self.jni.table + JNI[name] * 8), [self.jni.env, *args])

    def test_modified_utf8_and_utf16(self):
        text = "a\0中文😀"
        self.assertEqual(decode_modified(modified_utf8(text)), text)
        handle = self.call("NewStringUTF", self.m.alloc(modified_utf8(text) + b"\0"))
        self.assertEqual(self.jni.text(handle), text)
        self.assertEqual(self.call("GetStringLength", handle), 6)
        pointer = self.call("GetStringUTFChars", handle, 0)
        self.assertEqual(self.m.cstr(pointer), modified_utf8(text))
        self.call("ReleaseStringUTFChars", handle, pointer)
        with self.assertRaisesRegex(ExecutionError, "mismatched"):
            self.call("ReleaseStringUTFChars", handle, pointer)

    def test_unknown_java_method_is_not_zero(self):
        cls = self.jni.class_handle("test/Class")
        method = self.call("GetStaticMethodID", cls, self.m.alloc(b"missing\0"), self.m.alloc(b"()I\0"))
        with self.assertRaisesRegex(ExecutionError, "Java method not supplied"):
            self.call("CallStaticIntMethod", cls, method)
        self.assertFalse(self.m.last_report["ok"])

    def test_standard_hashmap(self):
        cls = self.jni.class_handle("java/util/HashMap")
        method = self.jni.method("java/util/HashMap", "<init>", "()V")
        obj = self.call("NewObject", cls, method)
        put = self.jni.method("java/util/HashMap", "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;")
        get = self.jni.method("java/util/HashMap", "get", "(Ljava/lang/Object;)Ljava/lang/Object;")
        first, second = self.jni.string("key"), self.jni.string("value")
        self.assertEqual(self.call("CallObjectMethod", obj, put, first, second), 0)
        self.assertEqual(self.call("CallObjectMethod", obj, get, self.jni.string("key")), second)

    def test_primitive_array_copy_and_bounds(self):
        array = self.call("NewByteArray", 5)
        pointer = self.m.alloc(b"abcde")
        self.call("SetByteArrayRegion", array, 0, 5, pointer)
        result = self.call("GetByteArrayElements", array, 0)
        self.assertEqual(self.m.read(result, 5), b"abcde")
        self.m.write(result, b"xyz")
        self.call("ReleaseByteArrayElements", array, result, 0)
        self.call("GetByteArrayRegion", array, 0, 5, pointer)
        self.assertEqual(self.m.read(pointer, 5), b"xyzde")
        with self.assertRaisesRegex(ExecutionError, "out of bounds"):
            self.call("GetByteArrayRegion", array, 1, 5, pointer)

    def test_critical_arrays_strings_direct_buffers_and_weak_refs(self):
        array = self.call("NewIntArray", 3)
        source = self.m.alloc(struct.pack("<3i", 7, -8, 9))
        self.call("SetIntArrayRegion", array, 0, 3, source)
        is_copy = self.m.alloc(1)
        critical = self.call("GetPrimitiveArrayCritical", array, is_copy)
        self.assertEqual(self.m.read(is_copy, 1), b"\1")
        self.assertEqual(struct.unpack("<3i", self.m.read(critical, 12)), (7, -8, 9))
        self.m.write(critical, struct.pack("<i", 55))
        self.call("ReleasePrimitiveArrayCritical", array, critical, 0)
        out = self.m.alloc(12)
        self.call("GetIntArrayRegion", array, 0, 3, out)
        self.assertEqual(struct.unpack("<3i", self.m.read(out, 12)), (55, -8, 9))
        text = self.jni.string("xy")
        copy_flag = self.m.alloc(1)
        chars = self.call("GetStringCritical", text, copy_flag)
        self.assertEqual(self.m.read(copy_flag, 1), b"\1")
        self.assertEqual(self.m.read(chars, 6), "xy\0".encode("utf-16-le"))
        self.call("ReleaseStringCritical", text, chars)
        memory = self.m.alloc(b"A" * 16)
        buffer = self.call("NewDirectByteBuffer", memory, 16)
        self.assertEqual(self.call("GetDirectBufferAddress", buffer), memory)
        self.assertEqual(self.call("GetDirectBufferCapacity", buffer), 16)
        plain = self.jni.string("not direct")
        self.assertEqual(self.call("GetDirectBufferAddress", plain), 0)
        self.assertEqual(self.call("GetDirectBufferCapacity", plain), MASK)
        self.assertEqual(self.call("GetObjectRefType", plain), 1)
        self.assertEqual(self.call("GetObjectRefType", 0), 0)
        for kind, expected in (("LocalRef", 1), ("GlobalRef", 2), ("WeakGlobalRef", 3)):
            alias = self.call("New" + kind, plain)
            self.assertEqual(self.call("GetObjectRefType", alias), expected)
            self.assertEqual(self.call("IsSameObject", plain, alias), 1)
            self.assertEqual(self.call("Delete" + kind, alias), 0)
            self.assertEqual(self.call("GetObjectRefType", alias), 0)
            self.assertEqual(self.jni.text(plain), "not direct")
        with self.assertRaisesRegex(ExecutionError, "not mapped"):
            self.call("NewDirectByteBuffer", 0, 16)

    def test_critical_copy_pairing_commit_and_abort(self):
        text = self.jni.string("test")
        data = self.call("GetStringCritical", text, 0)
        with self.assertRaisesRegex(ExecutionError, "mismatched"):
            self.call("ReleaseStringChars", text, data)
        self.call("ReleaseStringCritical", text, data)
        array = self.call("NewByteArray", 1)
        data = self.call("GetPrimitiveArrayCritical", array, 0)
        with self.assertRaisesRegex(ExecutionError, "mismatched"):
            self.call("ReleaseByteArrayElements", array, data, 0)
        self.m.write(data, b"A")
        self.call("ReleasePrimitiveArrayCritical", array, data, 1)
        self.m.write(data, b"B")
        self.call("ReleasePrimitiveArrayCritical", array, data, 2)
        self.assertEqual(self.jni.get(array)["value"], b"A")
        self.assertNotIn(data, self.jni.buffers)

    def test_vm_getenv_and_native_registration(self):
        output = self.m.alloc(8)
        entry = self.m.rq(self.jni.vm_table + 6 * 8)
        self.assertEqual(self.m.call(entry, [self.jni.vm, output, 0x10006]), 0)
        self.assertEqual(self.m.rq(output), self.jni.env)
        self.assertEqual(self.m.call(entry, [self.jni.vm, output, 0x10001]), 0)
        self.assertEqual(self.m.rq(output), self.jni.env)
        self.assertEqual(self.m.call(entry, [self.jni.vm, output, 0x10003]), MASK - 2)
        self.assertEqual(self.m.rq(output), 0)
        cls = self.jni.class_handle("test/Class")
        target = self.m.stub("fixture.native", lambda m: 7)
        record = self.m.alloc(struct.pack("<QQQ", self.m.alloc(b"probe\0"), self.m.alloc(b"()I\0"), target))
        self.assertEqual(self.call("RegisterNatives", cls, record, 1), 0)
        self.assertEqual(self.jni.natives[("test/Class", "probe", "()I")], target)

    def test_is_assignable_from(self):
        first = self.jni.class_handle("test/A")
        second = self.jni.class_handle("test/B")
        root = self.jni.class_handle("java/lang/Object")
        self.assertEqual(self.call("IsAssignableFrom", first, first), 1)
        self.assertEqual(self.call("IsAssignableFrom", first, root), 1)
        with self.assertRaisesRegex(ExecutionError, "class hierarchy"):
            self.call("IsAssignableFrom", first, second)

    def test_class_hierarchy_and_array_assignability(self):
        doc = {"schema": 1, "source": "synthetic class hierarchy",
               "class_hierarchy": {
                   "test/Sub": ["test/Base", "test/Iface"],
                   "test/Base": ["java/lang/Object"],
                   "test/Iface": ["java/lang/Object"],
               }, "methods": []}
        self.jni.load_model(doc)
        base = self.jni.class_handle("test/Base")
        sub = self.jni.class_handle("test/Sub")
        iface = self.jni.class_handle("test/Iface")
        other = self.jni.class_handle("test/Other")
        self.assertEqual(self.call("IsAssignableFrom", sub, base), 1)
        self.assertEqual(self.call("IsAssignableFrom", sub, iface), 1)
        self.assertEqual(self.call("IsAssignableFrom", base, sub), 0)
        self.assertEqual(self.call("IsAssignableFrom", sub, other), 0)
        obj = self.jni.object("test/Sub")
        self.assertEqual(self.call("IsInstanceOf", obj, base), 1)
        self.assertEqual(self.call("IsInstanceOf", obj, iface), 1)
        self.assertEqual(self.call("IsInstanceOf", obj, other), 0)
        self.assertEqual(self.call("IsInstanceOf", 0, other), 1)
        sub_array = self.jni.object("[Ltest/Sub;", [])
        self.assertEqual(self.call("IsInstanceOf", sub_array, self.jni.class_handle("[Ltest/Base;")), 1)
        self.assertEqual(self.call("IsInstanceOf", sub_array, self.jni.class_handle("[Ljava/lang/Object;")), 1)
        self.assertEqual(self.call("IsInstanceOf", self.jni.object_array([]),
                                   self.jni.class_handle("[Ltest/Base;")), 0)
        self.assertEqual(self.call("IsAssignableFrom", self.jni.class_handle("java/lang/Object"), sub), 0)
        matrix = self.call("NewObjectArray", 1, self.jni.class_handle("[Ltest/Sub;"), sub_array)
        self.assertEqual(self.call("GetObjectArrayElement", matrix, 0), sub_array)
        self.assertEqual(self.call("IsInstanceOf", matrix, self.jni.class_handle("[[Ltest/Base;")), 1)
        self.assertTrue(self.jni.is_assignable("[[I", "[Ljava/lang/Object;"))
        self.assertFalse(self.jni.is_assignable("[[I", "[[J"))
        with self.assertRaisesRegex(ExecutionError, "class hierarchy"):
            self.call("IsAssignableFrom", other, base)
        for invalid in ({"a/B": ["a/B"]}, {"a/A": ["a/B"], "a/B": ["a/A"]}, {"a/A": []},
                        {"a/A": "a/B"}, {"a/A": [{}]}):
            with self.subTest(hierarchy=invalid), self.assertRaises(ArtifactError):
                self.jni.load_model({"schema": 1, "source": "bad hierarchy", "class_hierarchy": invalid})
        deep = {f"test/C{i}": [f"test/C{i + 1}"] for i in range(4096)}
        self.jni.load_model({"schema": 1, "source": "deep hierarchy", "class_hierarchy": deep})
        self.assertTrue(self.jni.is_assignable("test/C0", "test/C4096"))

    def test_jvalue_float_and_double_return_register(self):
        cls = self.jni.class_handle("test/Class")
        self.jni.register("test/Class", "scale", "(F)D", lambda obj, args: args[0] * 2, static=True)
        method = self.jni.method("test/Class", "scale", "(F)D", static=True)
        values = self.m.alloc(struct.pack("<fI", 1.25, 0))
        self.call("CallStaticDoubleMethodA", cls, method, values)
        bits = self.m.uc.reg_read(a.UC_ARM64_REG_D0)
        self.assertEqual(struct.unpack("<d", struct.pack("<Q", bits))[0], 2.5)
        entry = self.m.rq(self.jni.table + JNI["CallStaticDoubleMethod"] * 8)
        promoted = struct.unpack("<Q", struct.pack("<d", 1.25))[0]
        self.m.call(entry, [self.jni.env, cls, method], registers={a.UC_ARM64_REG_D0: promoted})
        bits = self.m.uc.reg_read(a.UC_ARM64_REG_D0)
        self.assertEqual(struct.unpack("<d", struct.pack("<Q", bits))[0], 2.5)
        with self.assertRaisesRegex(ExecutionError, "return type"):
            self.call("CallStaticIntMethodA", cls, method, values)

    def test_direct_jni_arguments_beyond_register_banks(self):
        from stonemu.android.jni import JNI
        entry = self.m.rq(self.jni.table + JNI["CallStaticVoidMethod"] * 8)
        seen = []
        cls = self.jni.class_handle("test/Stack")
        self.jni.register("test/Stack", "ints", "(IIIIIIIIII)V",
                          lambda obj, args: seen.append(args), static=True)
        int_mid = self.jni.method("test/Stack", "ints", "(IIIIIIIIII)V", static=True)
        values = list(range(1, 11))
        self.call("CallStaticVoidMethod", cls, int_mid, *values)
        self.assertEqual(seen[-1], values)

        self.jni.register("test/Stack", "mixed", "(IIIIIIIIID)V",
                          lambda obj, args: seen.append(args), static=True)
        mixed_mid = self.jni.method("test/Stack", "mixed", "(IIIIIIIIID)V", static=True)
        self.m.call(entry, [self.jni.env, cls, mixed_mid, *range(1, 10)],
                    registers={a.UC_ARM64_REG_D0: struct.unpack("<Q", struct.pack("<d", 2.5))[0]})
        self.assertEqual(seen[-1], list(range(1, 10)) + [2.5])

        self.jni.register("test/Stack", "doubles", "(DDDDDDDDDD)V",
                          lambda obj, args: seen.append(args), static=True)
        double_mid = self.jni.method("test/Stack", "doubles", "(DDDDDDDDDD)V", static=True)
        sp = self.m.stack + self.m.stack_size - 0x10000
        self.m.write(sp, struct.pack("<dd", 9.5, 10.5))
        registers = {getattr(a, "UC_ARM64_REG_D" + str(i)):
                     struct.unpack("<Q", struct.pack("<d", i + 1.5))[0] for i in range(8)}
        self.m.call(entry, [self.jni.env, cls, double_mid], registers=registers)
        self.assertEqual(seen[-1], [i + 1.5 for i in range(8)] + [9.5, 10.5])

    def test_declarative_java_model_and_symbolic_classloader(self):
        doc = {
            "schema": 1, "source": "synthetic declarative boundary",
            "objects": {"loader": {"class": "java/lang/ClassLoader", "model": "class_loader"}},
            "methods": [{
                "class": "com/example/Plugin", "name": "getLoader",
                "signature": "()Ljava/lang/ClassLoader;", "static": True,
                "action": {"kind": "return_object", "object": "loader"}}]}
        self.jni.load_model(doc)
        cls = self.call("FindClass", self.m.alloc(b"com/example/Plugin\0"))
        mid = self.call("GetStaticMethodID", cls, self.m.alloc(b"getLoader\0"),
                        self.m.alloc(b"()Ljava/lang/ClassLoader;\0"))
        loader = self.call("CallStaticObjectMethod", cls, mid)
        self.assertEqual(loader, self.jni.named_object("loader"))
        self.assertEqual(self.call("CallStaticObjectMethod", cls, mid), loader)
        cl_cls = self.call("FindClass", self.m.alloc(b"java/lang/ClassLoader\0"))
        load_mid = self.call("GetMethodID", cl_cls, self.m.alloc(b"loadClass\0"),
                             self.m.alloc(b"(Ljava/lang/String;)Ljava/lang/Class;\0"))
        loaded = self.call("CallObjectMethod", loader, load_mid, self.jni.string("com.example.Target"))
        self.assertEqual(self.jni.get(loaded, "java/lang/Class")["value"], "com/example/Target")
        self.assertIn("java-classloader", [item["kind"] for item in self.m.substitutions])
        with self.assertRaises(ArtifactError):
            self.jni.load_model({"schema": 1, "source": "bad", "methods": [{
                "class": "x", "name": "y", "signature": "()V", "static": True,
                "action": {"kind": "return_object", "object": "missing"}}]})

    def test_conditional_java_model_dispatch(self):
        doc = {
            "schema": 1, "source": "synthetic conditional actions",
            "methods": [
                {"class": "test/Cap", "name": "cmd", "signature": "(I)Ljava/lang/String;", "static": True,
                 "when": [{"index": 0, "equals": 135}], "action": {"kind": "string", "value": "token"}},
                {"class": "test/Cap", "name": "cmd", "signature": "(I)Ljava/lang/String;", "static": True,
                 "when": [{"index": 0, "in": [122, 123]}], "action": {"kind": "string", "value": "name"}},
                {"class": "test/Cap", "name": "cmd", "signature": "(I)Ljava/lang/String;", "static": True,
                 "action": {"kind": "string", "value": "default"}},
                {"class": "test/Cap", "name": "lookup", "signature": "(I)I", "static": True,
                 "when": [{"index": 0, "equals": -1}], "action": {"kind": "constant", "value": 9}},
                {"class": "test/Cap", "name": "lookup", "signature": "(I)I", "static": True,
                 "when": [{"index": 0, "equals": 1}], "action": {"kind": "constant", "value": 11}},
                {"class": "test/Read", "name": "sp", "signature": "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                 "static": True, "when": [{"index": 0, "equals": "LOCAL"}, {"index": 1, "equals": "hash"}],
                 "action": {"kind": "string", "value": "utdid"}},
                {"class": "test/Read", "name": "sp", "signature": "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                 "static": True, "action": {"kind": "parameter", "index": 1}},
                {"class": "test/Read", "name": "strict", "signature": "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                 "static": True, "when": [{"index": 0, "equals": "LOCAL"}],
                 "action": {"kind": "string", "value": "fixed"}}]}
        self.jni.load_model(doc)
        cls = self.jni.class_handle("test/Cap")
        cmd = self.jni.method("test/Cap", "cmd", "(I)Ljava/lang/String;", static=True)
        for argument, expected in ((135, "token"), (122, "name"), (123, "name"), (7, "default")):
            self.assertEqual(self.jni.text(self.call("CallStaticObjectMethod", cls, cmd, argument)), expected)
        lookup = self.jni.method("test/Cap", "lookup", "(I)I", static=True)
        self.assertEqual(self.call("CallStaticIntMethod", cls, lookup, 0xFFFFFFFF), 9)
        self.assertEqual(self.call("CallStaticIntMethod", cls, lookup, 1), 11)
        read_cls = self.jni.class_handle("test/Read")
        sp = self.jni.method("test/Read", "sp", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", static=True)
        result = self.call("CallStaticObjectMethod", read_cls, sp, self.jni.string("LOCAL"), self.jni.string("hash"))
        self.assertEqual(self.jni.text(result), "utdid")
        own = self.jni.string("caller-default")
        self.assertEqual(self.call("CallStaticObjectMethod", read_cls, sp, self.jni.string("LOCAL"), own), own)
        self.assertEqual(self.call("CallStaticObjectMethod", read_cls, sp, self.jni.string("LOCAL"), 0), 0)
        strict = self.jni.method("test/Read", "strict", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", static=True)
        with self.assertRaisesRegex(ExecutionError, "no matching condition"):
            self.call("CallStaticObjectMethod", read_cls, strict, self.jni.string("OTHER"), self.jni.string("other"))
        bad = {"schema": 1, "source": "bad parameter index", "methods": [{
            "class": "x", "name": "y", "signature": "(I)I", "static": True,
            "action": {"kind": "parameter", "index": 1}}]}
        with self.assertRaises(ArtifactError):
            self.jni.load_model(bad)
        bad = {"schema": 1, "source": "bad condition", "methods": [{
            "class": "x", "name": "y", "signature": "(Ljava/lang/Object;)V", "static": True,
            "when": [{"index": 0, "equals": 1}], "action": {"kind": "constant", "value": 0}}]}
        with self.assertRaises(ArtifactError):
            self.jni.load_model(bad)

    def test_thread_stacktrace_and_java_call_arguments(self):
        thread_cls = self.call("FindClass", self.m.alloc(b"java/lang/Thread\0"))
        current = self.jni.method("java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", static=True)
        thread = self.call("CallStaticObjectMethod", thread_cls, current)
        name = self.jni.method("java/lang/Thread", "getName", "()Ljava/lang/String;")
        self.assertEqual(self.jni.text(self.call("CallObjectMethod", thread, name)), "main")
        set_name = self.jni.method("java/lang/Thread", "setName", "(Ljava/lang/String;)V")
        self.call("CallVoidMethod", thread, set_name, self.jni.string("worker"))
        self.assertEqual(self.jni.text(self.call("CallObjectMethod", thread, name)), "worker")
        get_id = self.jni.method("java/lang/Thread", "getId", "()J")
        self.assertEqual(self.call("CallLongMethod", thread, get_id), 1)
        priority = self.jni.method("java/lang/Thread", "getPriority", "()I")
        self.assertEqual(self.call("CallIntMethod", thread, priority), 5)
        stack_mid = self.jni.method("java/lang/Thread", "getStackTrace", "()[Ljava/lang/StackTraceElement;")
        stack = self.call("CallObjectMethod", thread, stack_mid)
        self.assertEqual(self.call("GetArrayLength", stack), 1)
        element = self.call("GetObjectArrayElement", stack, 0)
        for method_name, desc, expected in (
                ("getFileName", "()Ljava/lang/String;", "NativeEntry.java"),
                ("getClassName", "()Ljava/lang/String;", "synthetic/NativeEntry"),
                ("getMethodName", "()Ljava/lang/String;", "invoke")):
            mid = self.jni.method("java/lang/StackTraceElement", method_name, desc)
            self.assertEqual(self.jni.text(self.call("CallObjectMethod", element, mid)), expected)
        line_mid = self.jni.method("java/lang/StackTraceElement", "getLineNumber", "()I")
        self.assertEqual(self.call("CallIntMethod", element, line_mid) & 0xFFFFFFFF, -2 & 0xFFFFFFFF)
        self.jni.register("test/Args", "take", "(ILjava/lang/String;)Ljava/lang/String;",
                          lambda obj, args: args[1], static=True)
        args_cls = self.call("FindClass", self.m.alloc(b"test/Args\0"))
        args_mid = self.jni.method("test/Args", "take", "(ILjava/lang/String;)Ljava/lang/String;", static=True)
        text = self.jni.string("hello")
        self.assertEqual(self.call("CallStaticObjectMethod", args_cls, args_mid, 3, text), text)
        event = [row for row in self.m.events if row.get("kind") == "java-call"][-1]
        self.assertEqual(event["arguments"], [3, {"class": "java/lang/String", "text": "hello"}])

    def test_java_model_stack_trace_configuration(self):
        self.jni.load_model({
            "schema": 1, "source": "custom stack frame",
            "stack_trace": {"class": "test/Native", "method": "call", "file": "Native.java", "line": 42},
            "objects": {}, "methods": [],
        })
        thread_cls = self.call("FindClass", self.m.alloc(b"java/lang/Thread\0"))
        current = self.jni.method("java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", static=True)
        thread = self.call("CallStaticObjectMethod", thread_cls, current)
        stack_mid = self.jni.method("java/lang/Thread", "getStackTrace", "()[Ljava/lang/StackTraceElement;")
        stack = self.call("CallObjectMethod", thread, stack_mid)
        element = self.call("GetObjectArrayElement", stack, 0)
        for method_name, desc, expected in (
                ("getFileName", "()Ljava/lang/String;", "Native.java"),
                ("getClassName", "()Ljava/lang/String;", "test/Native"),
                ("getMethodName", "()Ljava/lang/String;", "call")):
            mid = self.jni.method("java/lang/StackTraceElement", method_name, desc)
            self.assertEqual(self.jni.text(self.call("CallObjectMethod", element, mid)), expected)
        line_mid = self.jni.method("java/lang/StackTraceElement", "getLineNumber", "()I")
        self.assertEqual(self.call("CallIntMethod", element, line_mid), 42)
        for bad in (
            {"schema": 1, "source": "bad", "stack_trace": {"class": "x", "method": "y"}, "methods": []},
            {"schema": 1, "source": "bad", "stack_trace": {"class": "x", "method": "y", "file": "z", "line": True}, "methods": []},
            {"schema": 1, "source": "bad", "stack_trace": {"class": "x", "method": "y", "file": "z", "extra": 1}, "methods": []},
        ):
            with self.assertRaises(ArtifactError):
                self.jni.load_model(bad)

    def test_java_model_actions_fields_and_store(self):
        doc = {
            "schema": 1, "source": "synthetic actions",
            "objects": {
                "fixture": {"class": "test/Thing", "fields": {
                    "name": {"type": "string", "value": "alpha"}, "count": 7,
                    "child": {"type": "object", "object": "nested"}}},
                "nested": {"class": "test/Nested"}},
            "methods": [
                {"class": "test/Api", "name": "fixed", "signature": "()Ljava/lang/String;", "static": True,
                 "action": {"kind": "string", "value": "literal"}},
                {"class": "test/Api", "name": "number", "signature": "()I", "static": True,
                 "action": {"kind": "constant", "value": 37}},
                {"class": "test/Api", "name": "flag", "signature": "()Z", "static": True,
                 "action": {"kind": "constant", "value": True}},
                {"class": "test/Api", "name": "thing", "signature": "()Ltest/Thing;", "static": True,
                 "action": {"kind": "return_object", "object": "fixture"}},
                {"class": "test/Thing", "name": "getName", "signature": "()Ljava/lang/String;", "static": False,
                 "action": {"kind": "field", "name": "name"}},
                {"class": "test/Thing", "name": "getCount", "signature": "()I", "static": False,
                 "action": {"kind": "field", "name": "count"}},
                {"class": "test/Err", "name": "<init>", "signature": "(Ljava/lang/String;I)V", "static": False,
                 "action": {"kind": "store_fields", "fields": {"message": 0, "code": 1}}}]}
        self.jni.load_model(doc)
        api = self.jni.class_handle("test/Api")
        fixed = self.call("GetStaticMethodID", api, self.m.alloc(b"fixed\0"), self.m.alloc(b"()Ljava/lang/String;\0"))
        self.assertEqual(self.jni.text(self.call("CallStaticObjectMethod", api, fixed)), "literal")
        number = self.call("GetStaticMethodID", api, self.m.alloc(b"number\0"), self.m.alloc(b"()I\0"))
        self.assertEqual(self.call("CallStaticIntMethod", api, number), 37)
        flag = self.call("GetStaticMethodID", api, self.m.alloc(b"flag\0"), self.m.alloc(b"()Z\0"))
        self.assertEqual(self.call("CallStaticBooleanMethod", api, flag), 1)
        thing_mid = self.call("GetStaticMethodID", api, self.m.alloc(b"thing\0"), self.m.alloc(b"()Ltest/Thing;\0"))
        thing = self.call("CallStaticObjectMethod", api, thing_mid)
        self.assertEqual(thing, self.jni.named_object("fixture"))
        thing_cls = self.jni.class_handle("test/Thing")
        name_mid = self.call("GetMethodID", thing_cls, self.m.alloc(b"getName\0"), self.m.alloc(b"()Ljava/lang/String;\0"))
        self.assertEqual(self.jni.text(self.call("CallObjectMethod", thing, name_mid)), "alpha")
        count_mid = self.call("GetMethodID", thing_cls, self.m.alloc(b"getCount\0"), self.m.alloc(b"()I\0"))
        self.assertEqual(self.call("CallIntMethod", thing, count_mid), 7)
        self.assertEqual(self.jni.get(thing)["fields"]["child"], self.jni.named_object("nested"))
        err_cls = self.jni.class_handle("test/Err")
        err = self.call("AllocObject", err_cls)
        init_mid = self.call("GetMethodID", err_cls, self.m.alloc(b"<init>\0"), self.m.alloc(b"(Ljava/lang/String;I)V\0"))
        self.assertEqual(self.call("CallVoidMethod", err, init_mid, self.jni.string("x"), 5), 0)
        fields = self.jni.get(err)["fields"]
        self.assertEqual(self.jni.text(fields["message"]), "x")
        self.assertEqual(fields["code"], 5)

    def test_java_model_bytes_action_and_object_array_field(self):
        doc = {
            "schema": 1, "source": "synthetic bytes and object-array boundary",
            "objects": {
                "leaf": {"class": "test/Leaf"},
                "holder": {"class": "test/Holder", "fields": {
                    "items": {"type": "object_array", "objects": ["leaf"]},
                    "raw": {"type": "bytes", "value": "00ff10"}}}},
            "methods": [
                {"class": "test/Api", "name": "digest", "signature": "()[B", "static": True,
                 "action": {"kind": "bytes", "value": "01020304"}},
                {"class": "test/Api", "name": "holder", "signature": "()Ltest/Holder;", "static": True,
                 "action": {"kind": "return_object", "object": "holder"}}]}
        self.jni.load_model(doc)
        api = self.jni.class_handle("test/Api")
        mid = self.call("GetStaticMethodID", api, self.m.alloc(b"digest\0"), self.m.alloc(b"()[B\0"))
        array = self.call("CallStaticObjectMethod", api, mid)
        self.assertEqual(self.call("GetArrayLength", array), 4)
        out = self.m.alloc(4)
        self.call("GetByteArrayRegion", array, 0, 4, out)
        self.assertEqual(self.m.read(out, 4), b"\x01\x02\x03\x04")
        holder_mid = self.call("GetStaticMethodID", api, self.m.alloc(b"holder\0"), self.m.alloc(b"()Ltest/Holder;\0"))
        holder = self.call("CallStaticObjectMethod", api, holder_mid)
        cls = self.jni.class_handle("test/Holder")
        items_fid = self.call("GetFieldID", cls, self.m.alloc(b"items\0"), self.m.alloc(b"[Ljava/lang/Object;\0"))
        items = self.call("GetObjectField", holder, items_fid)
        self.assertEqual(self.call("GetArrayLength", items), 1)
        self.assertEqual(self.call("GetObjectArrayElement", items, 0), self.jni.named_object("leaf"))
        raw_fid = self.call("GetFieldID", cls, self.m.alloc(b"raw\0"), self.m.alloc(b"[B\0"))
        raw = self.call("GetObjectField", holder, raw_fid)
        self.call("GetByteArrayRegion", raw, 0, 3, out)
        self.assertEqual(self.m.read(out, 3), b"\x00\xff\x10")
        for bad in ({"kind": "bytes", "value": "0"}, {"kind": "bytes", "value": "zz"},
                    {"kind": "bytes", "value": 7}):
            invalid = {"schema": 1, "source": "bad bytes", "methods": [
                {"class": "test/Api", "name": "bad", "signature": "()[B", "static": True, "action": bad}]}
            with self.subTest(action=bad), self.assertRaises(ArtifactError):
                self.jni.load_model(invalid)

    def test_java_model_float_integer_arrays_and_when_conditions(self):
        doc = {
            "schema": 1, "source": "synthetic extended Java model",
            "objects": {
                "holder": {"class": "test/Holder", "fields": {
                    "ratio": {"type": "float", "value": 1.5},
                    "scale": {"type": "double", "value": 2.25},
                    "ints": {"type": "int_array", "values": [-1, 2, 3]},
                    "longs": {"type": "long_array", "values": [1, 4294967296]}}}},
            "static_fields": [
                {"class": "test/Api", "name": "SF", "signature": "D",
                 "value": {"type": "double", "value": 3.5}},
                {"class": "test/Api", "name": "IF", "signature": "[I",
                 "value": {"type": "int_array", "values": [9, 8]}}],
            "methods": [
                {"class": "test/Api", "name": "holder", "signature": "()Ltest/Holder;", "static": True,
                 "action": {"kind": "return_object", "object": "holder"}},
                {"class": "test/Api", "name": "ints", "signature": "()[I", "static": True,
                 "action": {"kind": "int_array", "values": [4, -5]}},
                {"class": "test/Api", "name": "floatCond", "signature": "(F)I", "static": True,
                 "when": [{"index": 0, "equals": 1.5}],
                 "action": {"kind": "constant", "value": 11}},
                {"class": "test/Api", "name": "floatCond", "signature": "(F)I", "static": True,
                 "action": {"kind": "constant", "value": 22}},
                {"class": "test/Api", "name": "doubleCond", "signature": "(D)I", "static": True,
                 "when": [{"index": 0, "in": [2.5, 3.5]}],
                 "action": {"kind": "constant", "value": 33}},
                {"class": "test/Api", "name": "doubleCond", "signature": "(D)I", "static": True,
                 "action": {"kind": "constant", "value": 44}}]}
        self.jni.load_model(doc)
        api = self.jni.class_handle("test/Api")
        holder_mid = self.call("GetStaticMethodID", api, self.m.alloc(b"holder\0"),
                               self.m.alloc(b"()Ltest/Holder;\0"))
        holder = self.call("CallStaticObjectMethod", api, holder_mid)
        hcls = self.jni.class_handle("test/Holder")

        def field_id(name, desc):
            return self.call("GetFieldID", hcls, self.m.alloc(name.encode() + b"\0"),
                             self.m.alloc(desc.encode() + b"\0"))

        self.call("GetFloatField", holder, field_id("ratio", "F"))
        self.assertEqual(struct.unpack("<f", struct.pack("<I", self.m.uc.reg_read(a.UC_ARM64_REG_S0) & 0xFFFFFFFF))[0], 1.5)
        self.call("GetDoubleField", holder, field_id("scale", "D"))
        self.assertEqual(struct.unpack("<d", struct.pack("<Q", self.m.uc.reg_read(a.UC_ARM64_REG_D0) & MASK))[0], 2.25)
        ints = self.call("GetObjectField", holder, field_id("ints", "[I"))
        self.assertEqual(self.call("GetArrayLength", ints), 3)
        out = self.m.alloc(16)
        self.call("GetIntArrayRegion", ints, 0, 3, out)
        self.assertEqual(struct.unpack("<3i", self.m.read(out, 12)), (-1, 2, 3))
        longs = self.call("GetObjectField", holder, field_id("longs", "[J"))
        self.assertEqual(self.call("GetArrayLength", longs), 2)
        self.call("GetLongArrayRegion", longs, 0, 2, out)
        self.assertEqual(struct.unpack("<2q", self.m.read(out, 16)), (1, 4294967296))
        sf = self.call("GetStaticFieldID", api, self.m.alloc(b"SF\0"), self.m.alloc(b"D\0"))
        self.call("GetStaticDoubleField", api, sf)
        self.assertEqual(struct.unpack("<d", struct.pack("<Q", self.m.uc.reg_read(a.UC_ARM64_REG_D0) & MASK))[0], 3.5)
        entry = self.m.rq(self.jni.table + JNI["SetStaticDoubleField"] * 8)
        self.m.call(entry, [self.jni.env, api, sf],
                    registers={a.UC_ARM64_REG_D0: struct.unpack("<Q", struct.pack("<d", 6.25))[0]})
        self.call("GetStaticDoubleField", api, sf)
        self.assertEqual(struct.unpack("<d", struct.pack("<Q", self.m.uc.reg_read(a.UC_ARM64_REG_D0) & MASK))[0], 6.25)
        static_ints = self.call("GetStaticFieldID", api, self.m.alloc(b"IF\0"), self.m.alloc(b"[I\0"))
        static_array = self.call("GetStaticObjectField", api, static_ints)
        self.call("GetIntArrayRegion", static_array, 0, 2, out)
        self.assertEqual(struct.unpack("<2i", self.m.read(out, 8)), (9, 8))
        ints_mid = self.call("GetStaticMethodID", api, self.m.alloc(b"ints\0"), self.m.alloc(b"()[I\0"))
        action_array = self.call("CallStaticObjectMethod", api, ints_mid)
        self.assertEqual(self.call("GetArrayLength", action_array), 2)
        self.call("GetIntArrayRegion", action_array, 0, 2, out)
        self.assertEqual(struct.unpack("<2i", self.m.read(out, 8)), (4, -5))
        float_mid = self.call("GetStaticMethodID", api, self.m.alloc(b"floatCond\0"), self.m.alloc(b"(F)I\0"))
        for value, expected in ((1.5, 11), (2.0, 22)):
            jvalue = self.m.alloc(struct.pack("<fI", value, 0))
            self.assertEqual(self.call("CallStaticIntMethodA", api, float_mid, jvalue), expected)
        double_mid = self.call("GetStaticMethodID", api, self.m.alloc(b"doubleCond\0"), self.m.alloc(b"(D)I\0"))
        for value, expected in ((2.5, 33), (3.5, 33), (1.25, 44)):
            jvalue = self.m.alloc(struct.pack("<d", value))
            self.assertEqual(self.call("CallStaticIntMethodA", api, double_mid, jvalue), expected)
        for bad in (
                {"schema": 1, "source": "bad", "objects": {"x": {"class": "x", "fields": {"f": {"type": "float", "value": float("inf")}}}}},
                {"schema": 1, "source": "bad", "objects": {"x": {"class": "x", "fields": {"f": {"type": "double", "value": "1"}}}}},
                {"schema": 1, "source": "bad", "objects": {"x": {"class": "x", "fields": {"a": {"type": "int_array", "values": [1 << 31]}}}}},
                {"schema": 1, "source": "bad", "methods": [{"class": "a", "name": "b", "signature": "()[I", "static": True,
                                                             "action": {"kind": "int_array", "values": ["1"]}}]}):
            with self.subTest(model=str(bad)[:60]), self.assertRaises(ArtifactError):
                self.jni.load_model(bad)

    def test_model_rejects_descriptor_mismatches_and_unrepresentable_values(self):
        spec = {"schema": 1, "source": "invalid input"}
        for value in ({"type": "object", "object": []}, {"type": "double", "value": 10**400},
                      {"type": "int_array", "values": [1]}):
            with self.assertRaises(ArtifactError):
                self.jni.load_model(dict(spec, static_fields=[{"class": "test/Class", "name": "bad",
                                                                "signature": "D", "value": value}]))
        with self.assertRaisesRegex(ArtifactError, "descriptor"):
            self.jni.load_model(dict(spec, methods=[{"class": "test/Class", "name": "bad", "static": True,
                                                      "signature": "()[I", "action": {"kind": "long_array",
                                                                                      "values": [1]}}]))
        with self.assertRaises(ArtifactError):
            self.jni.encode_argument("D", 10**400)

    def test_jni_exception_boundaries(self):
        cls = self.jni.class_handle("java/lang/IllegalStateException")
        message = self.m.alloc(modified_utf8("bad\0message") + b"\0")
        self.assertEqual(self.call("ThrowNew", cls, message), 0)
        self.assertEqual(self.call("ExceptionCheck"), 1)
        handle = self.call("ExceptionOccurred")
        described = self.jni.describe_handle(handle)
        self.assertEqual(described["class"], "java/lang/IllegalStateException")
        self.assertEqual(described["value"], "bad\0message")
        self.assertIn("java-exception", [event["kind"] for event in self.m.events])
        self.call("ExceptionClear")
        self.assertEqual(self.call("ExceptionCheck"), 0)
        self.assertEqual(self.call("ExceptionOccurred"), 0)
        custom = self.jni.object("test/Err", value=None)
        self.jni.objects[custom]["fields"]["code"] = 9
        self.assertEqual(self.call("Throw", custom), 0)
        self.assertEqual(self.jni.describe_handle(self.call("ExceptionOccurred"))["fields"]["code"], 9)
        self.call("ExceptionClear")
        with self.assertRaisesRegex(ExecutionError, "null exception"):
            self.call("Throw", 0)

    def test_jni_instance_and_static_fields(self):
        obj = self.jni.object("test/Box")
        cls = self.jni.class_handle("test/Box")
        count = self.call("GetFieldID", cls, self.m.alloc(b"count\0"), self.m.alloc(b"I\0"))
        self.call("SetIntField", obj, count, 0xFFFFFFFF)
        self.assertEqual(self.jni.get(obj)["fields"]["count"], -1)
        self.assertEqual(self.call("GetIntField", obj, count), 0xFFFFFFFF)
        flag = self.call("GetFieldID", cls, self.m.alloc(b"flag\0"), self.m.alloc(b"Z\0"))
        self.call("SetBooleanField", obj, flag, 3)
        self.assertEqual(self.call("GetBooleanField", obj, flag), 1)
        message = self.call("GetFieldID", cls, self.m.alloc(b"message\0"), self.m.alloc(b"Ljava/lang/String;\0"))
        text = self.jni.string("hello")
        self.call("SetObjectField", obj, message, text)
        self.assertEqual(self.call("GetObjectField", obj, message), text)
        with self.assertRaisesRegex(ExecutionError, "invalid JNI handle"):
            self.call("SetObjectField", obj, message, 0x1234)
        other = self.jni.object("test/Box")
        trace = self.call("GetStaticFieldID", cls, self.m.alloc(b"trace\0"), self.m.alloc(b"Z\0"))
        self.assertEqual(self.call("GetStaticBooleanField", cls, trace), 0)
        self.call("SetStaticBooleanField", cls, trace, 1)
        self.assertEqual(self.call("GetStaticBooleanField", cls, trace), 1)
        self.assertEqual(self.jni.get(other)["fields"], {})

    def test_descriptors(self):
        self.assertEqual(signature("([I[[Ljava/lang/String;FD)J"), (["[I", "[[Ljava/lang/String;", "F", "D"], "J"))
        for invalid in ("", "V", "(V)V", "([V)V", "(L;)V", "(I", "()Vbad"):
            with self.subTest(value=invalid), self.assertRaises(ArtifactError):
                signature(invalid)


class NativeCallTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.jni = Jni(self.m, single_thread=True)
        self.jni.load_model({"schema": 1, "source": "synthetic native call fixtures",
                             "objects": {"obj": {"class": "test/Obj"}}, "methods": []})

    def test_call_native_arguments_return_and_exception(self):
        captured, jni = {}, self.jni
        def sum_impl(m):
            captured["x2"], captured["x3"] = m.reg(2), m.reg(3)
            captured["array"] = list(jni.get(m.reg(3), "[Ljava/lang/Object;")["value"])
            return jni.string("native-result")
        native = self.m.stub("test.native.sum", sum_impl, provenance="synthetic native test")
        jni.natives[("test/Native", "sum", "(I[Ljava/lang/Object;)Ljava/lang/Object;")] = native
        result = jni.call_native("test/Native", "sum", "(I[Ljava/lang/Object;)Ljava/lang/Object;",
            [7, {"array": [{"string": "x"}, {"boxed": {"type": "I", "value": 5}},
                           {"object": "obj"}, None]}], max_instructions=1000)
        self.assertTrue(result["ok"])
        self.assertEqual(captured["x2"], 7)
        items = captured["array"]
        self.assertEqual([jni.text(items[0]), jni.get(items[1])["class"], jni.get(items[1])["value"],
                          items[2], items[3]],
                         ["x", "java/lang/Integer", 5, jni.named_object("obj"), 0])
        self.assertEqual(result["arguments"][0], 7)
        self.assertEqual(result["arguments"][1]["length"], 4)
        self.assertEqual(result["return_value"]["class"], "java/lang/String")
        self.assertEqual(result["return_value"]["text"], "native-result")
        self.assertIsNone(result["pending_exception"])
        self.assertEqual(result["machine_report"]["entry"], hex(native))

        def fp_impl(m):
            bits = m.uc.reg_read(a.UC_ARM64_REG_S0) & 0xFFFFFFFF
            captured["f"] = struct.unpack("<f", struct.pack("<I", bits))[0]
            dbits = m.uc.reg_read(a.UC_ARM64_REG_D1) & MASK
            captured["d"] = struct.unpack("<d", struct.pack("<Q", dbits))[0]
            captured["x1"] = m.reg(1)
            m.uc.reg_write(a.UC_ARM64_REG_D0, int.from_bytes(struct.pack("<d", captured["f"] + captured["d"]), "little"))
        fp = self.m.stub("test.native.mix", fp_impl, provenance="synthetic native test")
        jni.natives[("test/Native", "mix", "(FD)D")] = fp
        result = jni.call_native("test/Native", "mix", "(FD)D", [1.5, 2.25],
                                 target={"object": "obj"}, max_instructions=1000)
        self.assertEqual((captured["f"], captured["d"]), (1.5, 2.25))
        self.assertEqual(captured["x1"], jni.named_object("obj"))
        self.assertEqual(result["return_value"], 3.75)

        def boom(m):
            jni.pending_exception = jni.object("test/Failure", value="boom")
        jni.natives[("test/Native", "boom", "()V")] = self.m.stub(
            "test.native.boom", boom, provenance="synthetic native test")
        result = jni.call_native("test/Native", "boom", "()V", [], max_instructions=1000)
        self.assertIsNone(result["return_value"])
        self.assertEqual(result["pending_exception"]["value"], "boom")

    def test_call_native_stack_arguments(self):
        captured = {}

        def many_impl(m):
            sp = m.uc.reg_read(a.UC_ARM64_REG_SP)
            captured["regs"] = [m.reg(index) for index in range(2, 8)]
            captured["stack"] = [m.rq(sp + index * 8) for index in range(4)]
            return m.reg(2)
        native = self.m.stub("test.native.many", many_impl, provenance="synthetic native stack test")
        self.jni.natives[("test/Native", "many", "(IIIIIIIIII)I")] = native
        result = self.jni.call_native("test/Native", "many", "(IIIIIIIIII)I",
                                      list(range(1, 11)), max_instructions=1000)
        self.assertTrue(result["ok"])
        self.assertEqual(captured["regs"], [1, 2, 3, 4, 5, 6])
        self.assertEqual(captured["stack"], [7, 8, 9, 10])
        self.assertEqual(result["return_value"], 1)

    def test_call_native_strict_argument_validation(self):
        self.m.stub("test.native.none", lambda m: 0, provenance="synthetic native test")
        jni = self.jni
        jni.natives[("test/Native", "id", "(I)I")] = self.m.stub(
            "test.native.id", lambda m: m.reg(2), provenance="synthetic native test")
        with self.assertRaisesRegex(ExecutionError, "not registered"):
            jni.call_native("test/Native", "missing", "()V", [])
        with self.assertRaises(ArtifactError):
            jni.call_native("test/Native", "id", "(I)I", [])
        with self.assertRaises(ArtifactError):
            jni.call_native("test/Native", "id", "(I)I", ["x"])
        for descriptor, spec in (("Z", 2), ("B", 128), ("C", -1), ("S", 40000), ("I", 1 << 31),
                                 ("J", 1 << 63), ("F", "x"), ("D", float("inf"))):
            with self.subTest(descriptor=descriptor), self.assertRaises(ArtifactError):
                jni.encode_argument(descriptor, spec)
        for spec in (42, {"bogus": 1}, {"string": 5}, {"object": "missing"}, {"class": "bad name"},
                     {"boxed": {"type": "Q", "value": 1}}, {"array": "x"},
                     {"array": [{"array": [{"array": [{"array": [{"array": [None]}]}]}]}]},
                     {"string": "x" * (1024 * 1024 + 1)}):
            with self.subTest(spec=str(spec)[:40]), self.assertRaises((ArtifactError, ExecutionError)):
                jni.encode_argument("Ljava/lang/Object;", spec)
        self.assertEqual(jni.call_native("test/Native", "id", "(I)I", [41])["return_value"], 41)
        raw_native = self.m.stub("test.native.bytes", lambda m: m.reg(2), provenance="synthetic bytes arg")
        jni.natives[("test/Native", "bytes", "([B)[B")] = raw_native
        bytes_result = jni.call_native("test/Native", "bytes", "([B)[B", [{"bytes": "00ff10"}])
        self.assertEqual(jni.objects[jni.encode_argument("[B", {"bytes": "00ff10"})]["value"], bytearray(b"\x00\xff\x10"))
        self.assertEqual(bytes_result["arguments"][0], bytes_result["return_value"])
        self.assertEqual(bytes_result["return_value"]["class"], "[B")

    def test_external_entropy_stream_boundaries(self):
        m = Machine()
        android = Android(m, {"entropy": {"source": "synthetic entropy fixture", "rules": [
            {"op": "random", "lr": hex(0x1234), "values": [101, 202]},
            {"op": "rand", "values": [303]},
            {"op": "arc4random_buf", "values": ["01ff", "aabb"]},
            {"op": "getrandom", "values": ["aabbcc"]},
            {"op": "srandom", "values": [7], "source": "synthetic seed rule"},
        ]}})
        for name in ("random", "rand", "arc4random_buf", "srandom"):
            self.assertIn(name, android.runtime_import_overrides)
        m.set_reg(30, 0x1234)
        self.assertEqual(android._entropy_scalar("random", m), 101)
        self.assertEqual(m.substitutions[-1]["kind"], "entropy-stream")
        self.assertEqual(m.substitutions[-1]["op"], "random")
        self.assertEqual(m.substitutions[-1]["lr"], "0x1234")
        self.assertEqual(m.substitutions[-1]["value"], "0x65")
        self.assertEqual(m.substitutions[-1]["source"], "synthetic entropy fixture")
        self.assertEqual(android._entropy_scalar("random", m), 202)
        with self.assertRaisesRegex(ExecutionError, "entropy stream exhausted"):
            android._entropy_scalar("random", m)
        m.set_reg(30, 0x5678)
        self.assertEqual(android._entropy_scalar("rand", m), 303)
        # lr-scoped rules only apply at their declared caller site; other sites use the default deterministic RNG.
        m2 = Machine()
        android2 = Android(m2, {"entropy": {"source": "site-scoped fixture", "rules": [
            {"op": "random", "lr": "0x99", "values": [5]}]}})
        m2.set_reg(30, 0x100)
        default_random = android2._entropy_scalar("random", m2)
        self.assertNotEqual(default_random, 5)
        m2.set_reg(30, 0x99)
        self.assertEqual(android2._entropy_scalar("random", m2), 5)
        m3 = Machine()
        android3 = Android(m3, {"entropy": {"source": "skip fixture", "rules": [
            {"op": "random", "lr": "0x77", "skip": 1, "values": [9]}]}})
        m3.set_reg(30, 0x77)
        self.assertNotEqual(android3._entropy_scalar("random", m3), 9)
        self.assertEqual(m3.substitutions[-1]["kind"], "entropy-stream-skip")
        self.assertEqual(m3.substitutions[-1]["remaining_skip"], 0)
        self.assertEqual(android3._entropy_scalar("random", m3), 9)
        self.assertEqual(m3.substitutions[-1]["kind"], "entropy-stream")
        buffer = m.alloc(2)
        self.assertEqual(m.call(android.resolve("arc4random_buf"), [buffer, 2]), buffer)
        self.assertEqual(m.read(buffer, 2), b"\x01\xff")
        self.assertEqual(m.substitutions[-1]["op"], "arc4random_buf")
        self.assertEqual(m.substitutions[-1]["hex"], "01ff")
        out = m.alloc(3)

        def raw(number, *args):
            m.set_reg(8, number)
            for index in range(6):
                m.set_reg(index, args[index] if index < len(args) else 0)
            return android.syscall(m)

        self.assertEqual(raw(278, out, 3, 0), 3)
        self.assertEqual(m.read(out, 3), b"\xaa\xbb\xcc")
        self.assertEqual([row["op"] for row in m.substitutions if row["kind"] == "entropy-stream"][-2:],
                         ["arc4random_buf", "getrandom"])
        self.assertEqual(m.call(android.resolve("srandom"), [7]), 7)
        self.assertEqual([row["op"] for row in m.substitutions if row["kind"] == "entropy-stream"][-1], "srandom")
        with self.assertRaisesRegex(ExecutionError, "size mismatch"):
            m.call(android.resolve("arc4random_buf"), [buffer, 1])
        for bad in (
                {"rules": []},
                {"source": "x", "rules": [{"op": "unknown", "values": [1]}]},
                {"source": "x", "rules": [{"op": "random", "values": [1]}, {"op": "random", "values": [2]}]},
                {"source": "x", "rules": [{"op": "random", "values": [1 << 31]}]},
                {"source": "x", "rules": [{"op": "arc4random_buf", "values": ["0"]}]},
                {"source": "x", "rules": [{"op": "getrandom", "values": []}]},
                {"source": "x", "rules": [{"op": "random", "values": [1], "unknown": 0}]}):
            with self.subTest(bad=bad), self.assertRaises(ArtifactError):
                Android(Machine(), {"entropy": bad})

    def test_entropy_unmatched_calls_delegate_to_loaded_provider(self):
        m = Machine()
        android = Android(m, {"entropy": {"source": "delegation fixture", "rules": [
            {"op": "random", "lr": hex(m.sentinel), "skip": 1, "values": [7]}]}})
        raw, at = elf_image(export="random", code=bytes.fromhex("40058052c0035fd6"))
        loader = Loader(m, android)
        loader.add("provider", Elf(raw, "provider.so"), 0x10000000)
        android.loader = loader
        random = android.resolve("random")
        self.assertEqual(m.call(random), 42)
        kinds = [row["kind"] for row in m.substitutions]
        self.assertIn("entropy-stream-skip", kinds)
        self.assertIn("entropy-delegate", kinds)
        self.assertEqual(m.call(random), 7)
        self.assertEqual(m.substitutions[-1]["kind"], "entropy-stream")
        self.assertEqual(m.substitutions[-1]["value"], "0x7")

    def test_dispatch_listener_dynamic_wrapper_env_cell_and_exception_scope(self):
        m, jni = self.m, self.jni
        seen = []
        listener = jni.add_dispatch_listener(lambda instance, name: seen.append((instance is jni, name)))
        original = jni.dispatch
        calls = []

        def wrapped(name):
            calls.append(name)
            return original(name)

        jni.dispatch = wrapped
        stub = m.rq(jni.table + 4 * 8)  # GetVersion slot
        self.assertEqual(m.call(stub, registers={a.UC_ARM64_REG_X0: jni.env}), 0x10006)
        self.assertEqual(calls, ["GetVersion"])
        self.assertEqual(seen, [(True, "GetVersion")])
        jni.remove_dispatch_listener(listener)
        jni.dispatch = original
        cell = jni.new_env_cell()
        self.assertNotEqual(cell, jni.env)
        self.assertEqual(m.call(stub, registers={a.UC_ARM64_REG_X0: cell}), 0x10006)
        with self.assertRaisesRegex(ExecutionError, "JNIEnv pointer"):
            m.call(stub, registers={a.UC_ARM64_REG_X0: 0x1234})
        handle = jni.object("java/lang/RuntimeException", value="x")
        jni.pending_exception = handle
        self.assertEqual(jni.clear_exception(), handle)
        self.assertEqual(jni.pending_exception, 0)
        jni.pending_exception = handle
        with jni.exception_scope():
            self.assertEqual(jni.clear_exception(), handle)
            jni.pending_exception = 123
        self.assertEqual(jni.pending_exception, handle)
        with self.assertRaises(ArtifactError):
            jni.add_dispatch_listener(None)

    def test_deferred_thread_explicit_run_stack_tls_and_env(self):
        m = Machine()
        android = Android(m, {"single_thread": True})
        jni = Jni(m, single_thread=True)
        android.jni = jni
        m.map(0x100000, PAGE, 5, "thread.fixture")
        m.write(0x100000, bytes.fromhex("40d03bd5c0035fd6"), force=True)  # mrs x0,tpidr_el0; ret
        out, retval = m.alloc(8), m.alloc(8)
        self.assertEqual(m.call(android.resolve("pthread_create"), [out, 0, 0x100000, 0]), 0)
        handle = m.rq(out)
        main_tp = m.thread_pointer()
        results = android.run_deferred_threads(m)
        self.assertEqual(len(results), 1)
        thread_tp = int(results[0]["return_value"], 16)
        self.assertNotEqual(thread_tp, main_tp)
        self.assertEqual(m.thread_pointer(), main_tp)
        self.assertTrue(m.contains(thread_tp, 8))
        events = [event for event in m.events if event["kind"] == "deferred-thread-run"]
        self.assertEqual(events[-1]["trigger"], "explicit")
        self.assertEqual(len([r for r in m.regions if r.label.startswith("deferred-thread.stack@")]), 1)
        self.assertEqual(len([r for r in m.regions if r.label.startswith("deferred-thread.tls@")]), 1)
        self.assertEqual(m.call(android.resolve("pthread_join"), [handle, retval]), 0)
        self.assertFalse(m.contains(thread_tp, 8))
        self.assertEqual(m.rq(retval), thread_tp)
        self.assertEqual(m.call(android.resolve("pthread_join"), [handle, retval]), 3)

    def test_deferred_thread_worker_sees_independent_env_and_restores_caller(self):
        m = Machine()
        android = Android(m, {"single_thread": True})
        jni = Jni(m, single_thread=True)
        android.jni = jni
        main_tp = m.thread_pointer()
        seen = {}

        def worker(machine):
            seen["tp"] = machine.thread_pointer()
            seen["env"] = jni.current_env()
            seen["stack"] = jni.thread_env_stack[-1] if jni.thread_env_stack else None
            seen["tid"] = android._active_tid
            seen["pid"] = android.pid
            for number in (172, 178):
                machine.set_reg(8, number)
                seen[number] = android.syscall(machine)
            return 77

        start = m.stub("thread.worker", worker)
        out, retval = m.alloc(8), m.alloc(8)
        self.assertEqual(m.call(android.resolve("pthread_create"), [out, 0, start, 0]), 0)
        handle = m.rq(out)
        self.assertEqual(m.call(android.resolve("pthread_join"), [handle, retval]), 0)
        self.assertEqual(m.rq(retval), 77)
        self.assertNotEqual(seen["tp"], main_tp)
        self.assertIsNotNone(seen["env"])
        self.assertNotEqual(seen["env"], jni.env)
        self.assertEqual(seen["env"], seen["stack"])
        self.assertNotEqual(seen["tid"], seen["pid"])
        self.assertEqual(seen[172], seen["pid"])
        self.assertEqual(seen[178], seen["tid"])
        self.assertEqual(m.thread_pointer(), main_tp)
        self.assertEqual(jni.thread_env_stack, [])
        self.assertNotIn(seen["env"], jni.envs)
        for bad in ({"thread_stack_size": 100}, {"thread_stack_size": 8192},
                    {"thread_timeout": 0}, {"thread_instructions": 0}):
            with self.subTest(bad=bad), self.assertRaises(ArtifactError):
                Android(Machine(), bad)
