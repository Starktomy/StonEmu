import struct
import tempfile
from pathlib import Path
import unittest

from stonemu.workspace import create, Workspace
from stonemu.snapshot import RuntimeCheckpoint
from .fixtures import elf_image


class PlatformIOTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        so = root / "demo.so"
        so.write_bytes(elf_image()[0])
        create(root / "work", so)
        self.work = Workspace(root / "work")
        self.m, self.a, self.loader = self.work.build(environment={
            "process_name": "demo", "cpus": 2, "uid": 1010, "pid": 42, "clocks_ns": {"7": 2000000000}})
        self.buf = self.m.alloc(16384)

    def raw(self, nr, *args):
        self.m.set_reg(8, nr)
        for i in range(6):
            self.m.set_reg(i, args[i] if i < len(args) else 0)
        return self.a.syscall(self.m)

    def read(self, path):
        fd = self.a._open(path, 0)
        self.assertGreaterEqual(fd, 0, path)
        n = self.raw(63, fd, self.buf, 16384)
        self.assertGreaterEqual(n, 0)
        self.raw(57, fd)
        return self.m.read(self.buf, n)

    def test_proc_guest_state(self):
        self.assertEqual(self.read("/proc/self/cmdline"), b"demo\0")
        self.assertIn(b"Uid:\t1010", self.read("/proc/42/status"))
        self.assertEqual(len(self.read("/proc/self/stat").split()), 52)
        self.assertEqual(self.read("/proc/uptime"), b"2.00 4.00\n")
        self.assertIn(b"cpu1 ", self.read("/proc/stat"))
        self.assertEqual(self.read("/sys/devices/system/cpu/online"), b"0-1\n")
        self.assertIn(b"MemFree:", self.read("/proc/meminfo"))
        self.assertEqual(self.read("/proc/cpuinfo").count(b"processor"), 2)
        self.raw(167, 15, self.m.alloc(b"worker\0"))
        self.assertEqual(self.read("/proc/self/task/42/comm"), b"worker\n")
        old = self.a._open("/proc/self/maps", 0)
        base = self.m.mmap_anonymous(4096, 3)
        label = f"{base:012x}-".encode()
        self.assertNotIn(label, self.a.fds[old]["file"]["content"])
        self.assertIn(label, self.read("/proc/self/maps"))
        self.assertIn(b"[stack]", self.read("/proc/self/maps"))
        self.m.unmap(base, 4096)
        self.assertNotIn(label, self.read("/proc/self/maps"))
        self.a.add_file("/proc/self/maps", b"explicit")
        self.assertEqual(self.read("/proc/self/maps"), b"explicit")

    def test_devices_and_links(self):
        fd = self.a._open("/dev/zero", 2)
        self.assertEqual(self.raw(64, fd, self.buf, 11), 11)
        self.assertEqual(self.raw(63, fd, self.buf, 23), 23)
        self.assertEqual(self.m.read(self.buf, 23), bytes(23))
        self.assertEqual(self.raw(80, fd, self.buf), 0)
        self.assertEqual(struct.unpack("<I", self.m.read(self.buf + 16, 4))[0], 0o020666)
        link = self.m.alloc(f"/proc/self/fd/{fd}\0".encode())
        self.assertEqual(self.raw(78, -100, link, self.buf, 64), 9)
        self.assertEqual(self.m.read(self.buf, 9), b"/dev/zero")
        self.assertIn((str(fd), 10), self.a._directory_entries("/proc/self/fd"))
        self.assertEqual(self.raw(57, fd), 0)
        self.assertEqual(self.raw(78, -100, link, self.buf, 64), -2)
        self.assertEqual(self.read("/dev/null"), b"")
        self.assertEqual(self.a.vfs.readlink("/proc/self/exe"), "/system/bin/app_process64")

    def test_reproducible_device_entropy(self):
        start = RuntimeCheckpoint(self.loader)
        data = self.read("/dev/urandom")
        self.assertNotEqual(data, bytes(len(data)))
        start.restore()
        self.assertEqual(self.read("/dev/random"), data)
        self.assertIs(self.a.vfs.resolver.proc.android, self.a)
