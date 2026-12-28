import struct
import unittest

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.android.runtime import Android
from stonemu.core.machine import Machine, PAGE, MASK64
from stonemu.errors import Unsupported


AT_FDCWD = 0xFFFFFF9C


class RawAndroid:
    def __init__(self, environment=None, *, threaded=False):
        self.m = Machine()
        env = dict(environment or {})
        if threaded:
            env.update(native_threads=True, single_thread=False,
                       clocks_ns={"1": 0, "4": 0, "6": 0, "7": 0})
        self.a = Android(self.m, env)
        self.code = None
        if threaded:
            self.code = 0x100000
            self.m.map(self.code, PAGE, 5, "caps-svc")
            self.m.write(self.code, bytes.fromhex("010000d4c0035fd6"), force=True)

    def __call__(self, number, *args):
        args = tuple(args) + (0,) * (6 - len(args))
        if self.code is not None:
            value = self.m.call(self.code, args, registers={UC_ARM64_REG_X8: number},
                                timeout=5, max_instructions=20_000_000)
            return value - (1 << 64) if value >= (1 << 63) else value
        self.m.set_reg(8, number)
        for index, value in enumerate(args):
            self.m.set_reg(index, value & MASK64)
        return self.a.syscall(self.m)


class KernelCapabilityTests(unittest.TestCase):
    def test_memfd_pwrite_seals_statx_and_shared_mapping(self):
        raw = RawAndroid({"files": {"/data/p": {"text": "abcdef"}},
                          "directories": ["/data"], "inodes": {"/data/p": 777}})
        m, a = raw.m, raw.a
        name = m.alloc(b"memfd-test\0")
        fd = raw(279, name, 1 | 2)
        self.assertGreaterEqual(fd, 10)
        self.assertEqual(a.fds.flags(fd), 1)
        self.assertEqual(a.fds[fd]["path"], "/memfd:memfd-test (deleted)")
        self.assertEqual(raw(64, fd, m.alloc(b"abcdef"), 6), 6)
        self.assertEqual(raw(68, fd, m.alloc(b"XY"), 2, 2), 2)
        self.assertEqual(raw(62, fd, 0, 0), 0)
        out = m.alloc(16)
        self.assertEqual(raw(63, fd, out, 6), 6)
        self.assertEqual(m.read(out, 6), b"abXYef")
        self.assertEqual(raw(68, fd, m.alloc(b"!!"), 2, 0xFFFFFFFFFFFFFFFF), -22)
        self.assertEqual(raw(46, fd, 12), 0)
        stat = m.alloc(128)
        self.assertEqual(raw(80, fd, stat), 0)
        self.assertEqual(struct.unpack_from("<Q", m.read(stat, 128), 48)[0], 12)
        self.assertEqual(struct.unpack_from("<I", m.read(stat, 128), 16)[0] & 0o170000, 0o100000)

        statx = m.alloc(256)
        self.assertEqual(raw(291, fd, m.alloc(b"\0"), 0x1000, 0, statx), 0)
        data = m.read(statx, 256)
        self.assertEqual(struct.unpack_from("<I", data, 0)[0] & 0x7ff, 0x7ff)
        self.assertEqual(struct.unpack_from("<I", data, 4)[0], 4096)
        self.assertEqual(struct.unpack_from("<H", data, 28)[0] & 0o170000, 0o100000)
        self.assertEqual(struct.unpack_from("<Q", data, 40)[0], 12)
        self.assertGreaterEqual(struct.unpack_from("<Q", data, 32)[0], 0x100000)
        self.assertEqual(raw(25, fd, 1034, 0), 0)
        self.assertEqual(raw(25, fd, 1033, 8 | 2), 0)
        self.assertEqual(raw(25, fd, 1034, 0), 8 | 2)
        self.assertEqual(raw(64, fd, m.alloc(b"x"), 1), -1)
        self.assertEqual(raw(68, fd, m.alloc(b"x"), 1, 0), -1)
        self.assertEqual(raw(46, fd, 4), -1)
        self.assertEqual(raw(46, fd, 20), 0)
        self.assertEqual(raw(25, fd, 1033, 0x100), -22)

        raw(46, fd, 4096) if False else None
        no_seal = raw(279, m.alloc(b"noseal\0"), 0)
        self.assertGreaterEqual(no_seal, 10)
        self.assertEqual(a.fds.flags(no_seal), 0)
        self.assertEqual(raw(25, no_seal, 1033, 8), -1)
        self.assertEqual(raw(25, no_seal, 1034, 0), 0)
        self.assertEqual(raw(279, m.alloc(b"bad\0"), 4), -22)
        self.assertEqual(raw(279, m.alloc(b"x" * 250 + b"\0"), 0), -22)
        self.assertEqual(raw(279, 0, 0), -14)

        mapped_fd = raw(279, m.alloc(b"map\0"), 2)
        self.assertEqual(raw(46, mapped_fd, PAGE), 0)
        address = raw(222, 0, PAGE, 3, 1, mapped_fd, 0)
        self.assertGreater(address, 0)
        m.write(address, b"mapped-memfd")
        self.assertEqual(raw(227, address, PAGE, 4), 0)
        self.assertEqual(raw(62, mapped_fd, 0, 0), 0)
        self.assertEqual(raw(63, mapped_fd, out, 12), 12)
        self.assertEqual(m.read(out, 12), b"mapped-memfd")
        self.assertEqual(raw(25, mapped_fd, 1033, 8), 0)
        self.assertEqual(raw(64, mapped_fd, out, 1), -1)

        vfs_fd = raw(56, AT_FDCWD, m.alloc(b"/data/p\0"), 2)
        self.assertEqual(raw(68, vfs_fd, m.alloc(b"XY"), 2, 2), 2)
        self.assertEqual(raw(62, vfs_fd, 0, 0), 0)
        self.assertEqual(raw(63, vfs_fd, out, 6), 6)
        self.assertEqual(m.read(out, 6), b"abXYef")
        pipe_fds = m.alloc(8)
        self.assertEqual(raw(59, pipe_fds, 0), 0)
        read_fd, write_fd = struct.unpack("<ii", m.read(pipe_fds, 8))
        self.assertEqual(raw(68, write_fd, out, 1, 0), -29)
        self.assertEqual(raw(25, vfs_fd, 1034, 0), -22)
        self.assertEqual(raw(25, vfs_fd, 1033, 8), -22)

    def test_statx_path_relative_and_empty_path(self):
        raw = RawAndroid({"files": {"/data/t": {"text": "hello"},
                                    "/data/link": {"text": "target"}},
                          "directories": ["/data"], "inodes": {"/data/t": 1234, "/data": 77}})
        m = raw.m
        out = m.alloc(256)
        self.assertEqual(raw(291, AT_FDCWD, m.alloc(b"/data/t\0"), 0, 0, out), 0)
        data = m.read(out, 256)
        self.assertEqual(struct.unpack_from("<Q", data, 32)[0], 1234)
        self.assertEqual(struct.unpack_from("<Q", data, 40)[0], 5)
        self.assertEqual(struct.unpack_from("<H", data, 28)[0] & 0o170000, 0o100000)
        self.assertEqual(raw(291, AT_FDCWD, m.alloc(b"/data\0"), 0, 0, out), 0)
        self.assertEqual(struct.unpack_from("<H", m.read(out, 30), 28)[0] & 0o170000, 0o040000)
        directory_fd = raw(56, AT_FDCWD, m.alloc(b"/data\0"), 0x4000 | 0x80000)
        self.assertGreaterEqual(directory_fd, 10)
        self.assertEqual(raw(291, directory_fd, m.alloc(b"t\0"), 0, 0, out), 0)
        self.assertEqual(struct.unpack_from("<Q", m.read(out, 48), 32)[0], 1234)
        file_fd = raw(56, AT_FDCWD, m.alloc(b"/data/t\0"), 0 | 0x80000)
        self.assertEqual(raw(291, file_fd, m.alloc(b"\0"), 0x1000, 0, out), 0)
        self.assertEqual(struct.unpack_from("<Q", m.read(out, 48), 40)[0], 5)
        self.assertEqual(raw(291, AT_FDCWD, m.alloc(b"/missing\0"), 0, 0, out), -2)
        self.assertEqual(raw(291, AT_FDCWD, m.alloc(b"\0"), 0, 0, out), -2)
        self.assertEqual(raw(291, AT_FDCWD, m.alloc(b"/data/t\0"), 0x80000000, 0, out), -22)
        self.assertEqual(raw(291, AT_FDCWD, m.alloc(b"/data/t\0"), 0, 0, 0), -14)
        self.assertEqual(raw(291, 999, m.alloc(b"t\0"), 0, 0, out), -9)
        self.assertEqual(raw(291, file_fd, m.alloc(b"x\0"), 0, 0, out), -20)

    def test_vfs_read_only_directory_open_and_getdents(self):
        raw = RawAndroid({"files": {"/d/f": {"text": "x"}}})
        m = raw.m
        directory = raw(56, AT_FDCWD, m.alloc(b"/d\0"), 0x80000)
        self.assertGreaterEqual(directory, 10)
        buffer = m.alloc(4096)
        self.assertEqual(raw(63, directory, buffer, 16), -21)
        self.assertGreater(raw(61, directory, buffer, 4096), 0)
        self.assertEqual(raw(57, directory), 0)
        self.assertEqual(raw(56, AT_FDCWD, m.alloc(b"/d\0"), 1), -21)
        self.assertEqual(raw(56, AT_FDCWD, m.alloc(b"/d\0"), 0x40), -21)
        self.assertEqual(raw(56, AT_FDCWD, m.alloc(b"/missing\0"), 0x4000), -2)
        self.assertEqual(raw(56, AT_FDCWD, m.alloc(b"/d/f\0"), 0x4000), -20)

    def test_fchmod_updates_open_vfs_inode_mode(self):
        raw = RawAndroid({"files": {"/data/p": {"text": "abc"}}})
        m = raw.m
        fd = raw(56, AT_FDCWD, m.alloc(b"/data/p\0"), 2)
        self.assertGreaterEqual(fd, 10)
        self.assertEqual(raw(52, fd, 0o660), 0)
        stat = m.alloc(128)
        self.assertEqual(raw(79, AT_FDCWD, m.alloc(b"/data/p\0"), stat, 0), 0)
        self.assertEqual(struct.unpack_from("<I", m.read(stat + 16, 4))[0] & 0o7777, 0o660)
        self.assertEqual(raw(52, fd, 0o1000 | 0o640), 0)
        self.assertEqual(raw(79, AT_FDCWD, m.alloc(b"/data/p\0"), stat, 0), 0)
        self.assertEqual(struct.unpack_from("<I", m.read(stat + 16, 4))[0] & 0o7777, 0o1640)
        self.assertEqual(raw(52, 999, 0o600), -9)
        path_fd = raw(56, AT_FDCWD, m.alloc(b"/data/p\0"), 0x200000)
        self.assertEqual(raw(52, path_fd, 0o600), -9)

    def test_process_clone_is_reported_as_unavailable(self):
        raw = RawAndroid(threaded=True)
        self.assertEqual(raw(220, 0x4111, 0, 0, 0, 0, 0), -38)
        self.assertTrue(any(item["kind"] == "clone-process-unavailable"
                            for item in raw.m.substitutions))

    def test_pselect6_pipe_invalid_fd_and_virtual_timeout(self):
        raw = RawAndroid()
        m, a = raw.m, raw.a
        pipes = m.alloc(8)
        self.assertEqual(raw(59, pipes, 0x80000), 0)
        read_fd, write_fd = struct.unpack("<ii", m.read(pipes, 8))
        words = (write_fd // 64) + 2
        rset = m.alloc(words * 8)
        zero_time = m.alloc(struct.pack("<qq", 0, 0))
        self.assertEqual(raw(72, write_fd + 1, rset, 0, 0, zero_time, 0), 0)
        self.assertEqual(m.read(rset, words * 8), bytes(words * 8))
        self.assertEqual(raw(64, write_fd, m.alloc(b"x"), 1), 1)
        m.write(rset + (read_fd // 64) * 8,
                struct.pack("<Q", 1 << (read_fd % 64)))
        self.assertEqual(raw(72, read_fd + 1, rset, 0, 0, zero_time, 0), 1)
        self.assertEqual(struct.unpack_from("<Q", m.read(rset, words * 8),
                                            (read_fd // 64) * 8)[0], 1 << (read_fd % 64))
        bad = m.alloc(words * 8)
        m.write(bad, struct.pack("<Q", 1 << 63))
        self.assertEqual(raw(72, 64, bad, 0, 0, zero_time, 0), -9)
        bad_time = m.alloc(struct.pack("<qq", -1, 0))
        self.assertEqual(raw(72, read_fd + 1, rset, 0, 0, bad_time, 0), -22)
        with self.assertRaisesRegex(Unsupported, "pselect6"):
            raw(72, 0, 0, 0, 0, 0, m.alloc(16))
        self.assertEqual(raw(72, 0, 0, 0, 0, zero_time, 0), 0)

        threaded = RawAndroid(threaded=True)
        tm, ta = threaded.m, threaded.a
        timeout = tm.alloc(struct.pack("<qq", 0, 20_000_000))
        start = ta.clocks[1]
        self.assertEqual(threaded(72, 0, 0, 0, 0, timeout, 0), 0)
        self.assertEqual(ta.clocks[1] - start, 20_000_000)

    def test_close_range_and_clock_getres(self):
        raw = RawAndroid({"files": {"/a": {"text": "a"}, "/b": {"text": "b"},
                                    "/c": {"text": "c"}}})
        m, a = raw.m, raw.a
        fds = [raw(56, AT_FDCWD, m.alloc(path), 0) for path in
               (b"/a\0", b"/b\0", b"/c\0")]
        self.assertTrue(all(fd >= 10 for fd in fds))
        self.assertEqual(raw(436, fds[0], fds[1], 4), 0)
        self.assertEqual(a.fds.flags(fds[0]), 1)
        self.assertEqual(a.fds.flags(fds[1]), 1)
        self.assertIn(fds[2], a.fds)
        self.assertEqual(raw(436, fds[0], fds[1], 0), 0)
        self.assertNotIn(fds[0], a.fds)
        self.assertNotIn(fds[1], a.fds)
        self.assertIn(fds[2], a.fds)
        self.assertEqual(raw(436, 5, 1, 0), -22)
        self.assertEqual(raw(436, 0, 10, 8), -22)
        res = m.alloc(16)
        self.assertEqual(raw(114, 1, res), 0)
        self.assertEqual(struct.unpack("<qq", m.read(res, 16)), (0, 1))
        self.assertEqual(raw(114, 1, 0), 0)
        self.assertEqual(raw(406, 7, res), 0)
        self.assertEqual(raw(114, 16, res), -22)
        self.assertEqual(raw(114, 1, 0x100000000), -14)


if __name__ == "__main__":
    unittest.main()
