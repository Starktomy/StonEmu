import struct
import sys
import tempfile
from pathlib import Path
import unittest

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.workspace import create, Workspace
from stonemu.batch import timer_period
from stonemu.core.machine import MASK64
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

    def test_file_sync_through_arm64_syscalls(self):
        m, android = self.m, self.a
        svc = 0x100000
        m.map(svc, 4096, 5, "svc")
        m.write(svc, bytes.fromhex("010000d4c0035fd6"), force=True)

        def syscall(number, *args):
            return m.call(svc, args, registers={UC_ARM64_REG_X8: number})

        android.add_file("/data/sync", bytes(4096))
        name = m.alloc(b"/data/sync\0")
        fd = syscall(56, -100, name, 2)
        view = syscall(222, 0, 4096, 3, 1, fd, 0)
        for number, value in ((82, b"first"), (83, b"final")):
            m.write(view, value)
            self.assertEqual(syscall(number, fd), 0)
            self.assertEqual(android.files["/data/sync"]["content"][:5], value)
        path = syscall(56, -100, name, 0x200000)
        self.assertEqual(syscall(82, path), (-9) & MASK64)
        self.assertEqual(syscall(83, 9999), (-9) & MASK64)
        event = syscall(19, 0, 0)
        self.assertEqual(syscall(82, event), (-22) & MASK64)

    def test_proc_guest_state(self):
        self.assertEqual(self.read("/proc/self/cmdline"), b"demo\0")
        self.assertIn(b"Uid:\t1010", self.read("/proc/42/status"))
        self.assertEqual(len(self.read("/proc/self/stat").split()), 52)
        self.assertEqual(self.read("/proc/uptime"), b"2.00 4.00\n")
        self.assertIn(b"cpu1 ", self.read("/proc/stat"))
        self.assertEqual(self.read("/sys/devices/system/cpu/online"), b"0-1\n")
        children = dict(self.a.vfs.list_children("/sys/devices/system/cpu"))
        self.assertTrue(children.get("cpu0"))
        self.assertTrue(children.get("cpu1"))
        self.assertNotIn("cpu2", children)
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

    def test_process_vm_iovecs_copy_same_process_memory(self):
        m, pid = self.m, self.a.pid
        def vectors(*pairs):
            return m.alloc(b"".join(struct.pack("<QQ", base, size) for base, size in pairs))

        first, second = m.alloc(b"alpha"), m.alloc(b"beta")
        output = m.alloc(b"\0" * 9)
        local = vectors((output, 9))
        remote = vectors((first, 5), (second, 4))
        self.assertEqual(self.raw(270, pid, local, 1, remote, 2, 0), 9)
        self.assertEqual(m.read(output, 9), b"alphabeta")
        self.assertEqual(self.raw(270, pid, local, 1, remote, 2, 1), -22)
        self.assertEqual(self.raw(270, pid + 1, local, 1, remote, 2, 0), -3)
        self.assertEqual(self.raw(270, pid, local, 1025, remote, 2, 0), -22)
        self.assertEqual(self.raw(270, pid, local, 0, remote, 2, 0), 0)
        self.assertEqual(self.raw(270, pid, 0, 1, remote, 2, 0), -14)
        bad = vectors((0xDEADBEEF, 5))
        self.assertEqual(self.raw(270, pid, local, 1, bad, 1, 0), -14)

        left, right = m.alloc(b"hi"), m.alloc(b"world")
        target = m.alloc(b"\0" * 7)
        source = vectors((left, 2), (right, 5))
        destination = vectors((target, 7))
        self.assertEqual(self.raw(271, pid, source, 2, destination, 1, 0), 7)
        self.assertEqual(m.read(target, 7), b"hiworld")

        partial = m.alloc(b"\0" * 16)
        partial_local = vectors((partial, 16))
        partial_remote = vectors((first, 5), (0xDEADBEEF, 4))
        self.assertEqual(self.raw(270, pid, partial_local, 1, partial_remote, 2, 0), 5)
        self.assertEqual(m.read(partial, 5), b"alpha")

    def test_large_vfs_file_write_and_truncate(self):
        path = self.m.alloc(b"/large-vfs-file\0")
        fd = self.raw(56, -100, path, 0x242)
        self.assertGreaterEqual(fd, 10)
        size = 16 * 1024 * 1024 + 4096
        self.assertEqual(self.raw(46, fd, size), 0)
        self.assertEqual(self.raw(46, fd, 512 * 1024 * 1024 + 1), -27)
        self.assertEqual(self.raw(62, fd, size, 0), size)
        self.assertEqual(self.raw(64, fd, self.m.alloc(b"tail"), 4), 4)
        self.assertEqual(self.raw(62, fd, 0, 2), size + 4)
        self.assertEqual(self.raw(57, fd), 0)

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
        self.assertEqual(self.raw(78, -100, link, 0, 64), -14)
        self.assertIn((str(fd), 10), self.a._directory_entries("/proc/self/fd"))
        self.assertEqual(self.raw(57, fd), 0)
        self.assertEqual(self.raw(78, -100, link, self.buf, 64), -2)
        self.assertEqual(self.read("/dev/null"), b"")
        self.assertEqual(self.a.vfs.readlink("/proc/self/exe"), "/system/bin/app_process64")
        exe = self.m.alloc(b"/proc/self/exe\0")
        self.assertEqual(self.raw(79, -100, exe, self.buf, 0x100), 0)
        self.assertEqual(struct.unpack("<I", self.m.read(self.buf + 16, 4))[0], 0o120777)

    def test_guest_mounts_and_statfs(self):
        m, _, _ = self.work.build(environment={
            "mounts": {"/data": "ext4", "/data/media": "tmpfs"},
            "files": {"/data/state": {"text": "fixture"}},
        })
        svc = 0x100000
        m.map(svc, 4096, 5, "svc")
        m.write(svc, bytes.fromhex("010000d4c0035fd6"), force=True)
        buf = m.alloc(128)

        def syscall(number, *args):
            return m.call(svc, args, registers={UC_ARM64_REG_X8: number})

        def path(value):
            return m.alloc(value.encode() + b"\0")

        def statfs(name):
            return syscall(43, path(name), buf)

        for name, magic in (("/data/state", 0xEF53), ("/data/media", 0x01021994),
                            ("/sys/fs/selinux", 0x62656572), ("/proc/self/mountinfo", 0x9FA0)):
            self.assertEqual(statfs(name), 0)
            self.assertEqual(m.rq(buf), magic)
        self.assertEqual(statfs("/data/media/.."), 0)
        self.assertEqual(m.rq(buf), 0xEF53)
        self.assertEqual(m.rq(buf + 80), 0x20)  # Kernel ST_VALID before the libc wrapper clears it.
        self.assertEqual(statfs("/data/missing/.."), (-2) & MASK64)
        self.assertEqual(statfs("/data/state/"), (-20) & MASK64)
        self.assertEqual(statfs("/" + "a" * 4095), (-36) & MASK64)
        self.assertEqual(statfs(""), (-2) & MASK64)
        self.assertEqual(syscall(43, 0, buf), (-14) & MASK64)
        self.assertEqual(syscall(43, path("/data"), svc), (-14) & MASK64)
        fd = syscall(56, -100, path("/data/state"), 0)
        self.assertLess(fd, 100)
        self.assertEqual(syscall(35, -100, path("/data/state"), 0), 0)
        self.assertEqual(syscall(44, fd, buf), 0)
        self.assertEqual(m.rq(buf), 0xEF53)
        self.assertEqual(statfs(f"/proc/self/fd/{fd}"), 0)
        self.assertEqual(m.rq(buf), 0xEF53)
        self.assertEqual(syscall(57, fd), 0)
        self.assertEqual(syscall(44, fd, buf), (-9) & MASK64)
        fd = syscall(56, -100, path("/proc/self/mountinfo"), 0)
        table = m.alloc(4096)
        count = syscall(63, fd, table, 4096)
        self.assertLess(count, 4096)
        self.assertIn(b" / /data rw - ext4 none rw\n", m.read(table, count))
        self.assertIn(b" / /data/media rw - tmpfs none rw\n", m.read(table, count))

    def test_bionic_statfs_layout_and_errno(self):
        source = self.work.root.parent / "libc-user.so"
        source.write_bytes(elf_image(needed=["libc.so"])[0])
        work = source.parent / "mounts"
        create(work, source)
        with timer_period(sys.platform == "win32"):
            m, android, loader = Workspace(work).build()
            loader.initialize("primary")
            libc = loader.images["libc.so"]
            path = m.alloc(b"/sys/fs/selinux\0")
            out = m.alloc(b"\xaa" * 128)
            for name in ("statfs", "statfs64"):
                self.assertEqual(m.call(libc.address(name), [path, out]), 0)
                self.assertEqual(struct.unpack("<15Q", m.read(out, 120)),
                                 (0x62656572, 4096, 0, 0, 0, 0, 0, 0, 255, 4096, 0, 0, 0, 0, 0))
                self.assertEqual(m.read(out + 120, 8), b"\xaa" * 8)
            fd = m.call(libc.address("open"), [path, 0x4000])
            self.assertLess(fd, 100)
            for name in ("fstatfs", "fstatfs64"):
                self.assertEqual(m.call(libc.address(name), [fd, out]), 0)
                self.assertEqual(m.rq(out), 0x62656572)
            self.assertEqual(m.call(libc.address("statfs"), [path, 0]), MASK64)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 14)
            self.assertEqual(m.call(libc.address("fstatfs"), [-1, out]), MASK64)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 9)

    def test_guest_path_descriptor_supports_metadata_and_duplication(self):
        m = self.m
        svc = 0x100000
        m.map(svc, 4096, 5, "svc")
        m.write(svc, bytes.fromhex("010000d4c0035fd6"), force=True)

        def call(number, *args):
            return m.call(svc, args, registers={UC_ARM64_REG_X8: number})

        path = m.alloc(b"/system/build.prop\0")
        fd = call(56, -100, path, 0x280242)  # O_PATH | O_CLOEXEC; ignore O_RDWR/O_CREAT/O_TRUNC
        self.assertLess(fd, 100)
        self.assertEqual(call(25, fd, 1), 1)
        self.assertEqual(call(25, fd, 3), 0x200000)
        self.assertEqual(call(80, fd, self.buf), 0)
        self.assertGreater(m.rq(self.buf + 48), 0)
        self.assertEqual(call(44, fd, self.buf), 0)
        self.assertEqual(call(63, fd, self.buf, 1), (-9) & MASK64)
        self.assertEqual(call(222, 0, 4096, 1, 2, fd, 0), (-9) & MASK64)
        dup = call(23, fd)
        self.assertLess(dup, 100)
        self.assertEqual(call(25, dup, 1), 0)
        self.assertEqual(call(57, fd), 0)
        self.assertEqual(call(80, dup, self.buf), 0)
        self.assertEqual(call(32, dup, 8), (-9) & MASK64)
        regular = call(56, -100, path, 0)
        self.assertLess(regular, 100)
        self.assertEqual(call(32, regular, 2), 0)
        self.assertEqual(call(32, regular, 8), 0)
        fd = call(56, -100, m.alloc(b"/proc/self\0"), 0x220000)
        self.assertLess(fd, 100)
        self.assertEqual(call(80, fd, self.buf), 0)
        self.assertEqual(int.from_bytes(m.read(self.buf + 16, 4), "little") & 0o170000, 0o120000)

    def test_generated_resource_protection(self):
        path = self.m.alloc(b"/system/build.prop\0")
        self.assertEqual(self.raw(48, -100, path, 2, 0), -13)
        self.assertEqual(self.raw(35, -100, path, 0), -30)
        self.assertEqual(self.raw(53, -100, path, 0o666, 0), -30)
        self.assertEqual(self.raw(38, -100, path, -100, self.m.alloc(b"/tmp\0")), -30)
        self.assertFalse(self.a.vfs.unlink("/system/build.prop"))
        self.assertIn(b"ro.build.version.sdk=33", self.read("/system/build.prop"))

    def test_reproducible_device_entropy(self):
        start = RuntimeCheckpoint(self.loader)
        data = self.read("/dev/urandom")
        self.assertNotEqual(data, bytes(len(data)))
        start.restore()
        self.assertEqual(self.read("/dev/random"), data)
        self.assertIs(self.a.vfs.resolver.proc.android, self.a)

    def test_ashmem_shared_writes_snapshot_close_and_unmap(self):
        fd = self.a._open("/dev/ashmem", 2)
        self.assertEqual(self.raw(29, fd, 0x41007701, self.m.alloc(b"demo\0")), 0)
        self.assertEqual(self.raw(29, fd, 0x81007702, self.buf), 0)
        self.assertEqual(self.m.cstr(self.buf), b"demo")
        self.assertEqual(self.raw(29, fd, 0x40087703, 8192), 0)
        self.assertEqual(self.raw(29, fd, 0x7704), 8192)
        self.assertEqual(self.raw(29, fd, 0x40087705, 3), 0)
        self.assertEqual(self.raw(29, fd, 0x40087705, 7), -22)
        self.assertEqual(self.raw(222, 0, 4096, 5, 1, fd, 0), -13)
        base = self.raw(222, 0, 8192, 3, 1, fd, 0)
        other = self.raw(222, 0, 4096, 3, 1, fd, 4096)
        self.assertGreater(base, 0)
        self.assertGreater(other, base)
        self.assertEqual(self.raw(29, fd, 0x40087703, 4096), -22)
        pin = self.m.alloc(struct.pack("<II", 0, 4096))
        self.assertEqual(self.raw(29, fd, 0x40087708, pin), 0)
        self.assertEqual(self.raw(29, fd, 0x7709, pin), 0)
        self.assertEqual(self.raw(29, fd, 0x40087707, pin), 0)
        self.assertEqual(self.raw(29, fd, 0x7709, pin), 1)
        self.m.map(0x100000, 4096, 5, "store-load")
        self.m.write(0x100000, bytes.fromhex("010000f9400040f9c0035fd6"), force=True)
        self.assertEqual(self.m.call(0x100000, [base + 4096, 123, other]), 123)
        checkpoint = RuntimeCheckpoint(self.loader)
        for n in (234, 345):
            self.assertEqual(self.raw(57, fd), 0)
            self.assertEqual(self.m.call(0x100000, [other, n, base + 4096]), n)
            self.assertEqual(self.raw(215, base, 8192), 0)
            self.assertEqual(self.m.rq(other), n)
            checkpoint.restore()
            self.assertEqual(self.m.rq(other), 123)
            self.assertEqual(self.m.rq(base + 4096), 123)

    def test_real_liblog_to_offline_logd(self):
        so = self.work.root.parent / "demo.so"
        raw, at = elf_image(needed=["liblog.so"], imports=["__android_log_write"])
        so.write_bytes(raw)
        work = so.parent / "log"
        create(work, so)
        with timer_period(sys.platform == "win32"):
            m, a, loader = Workspace(work).build()
            loader.initialize("primary")
            self.assertEqual(loader.resolve("__android_log_write")[1], "liblog.so")
            self.assertEqual(m.call(m.rq(loader.images["primary"].base + at["got"]),
                                    [4, m.alloc(b"Test\0"), m.alloc(b"private-payload\0")]), 1)
        row = a.logcat.records[-1]
        self.assertEqual((row["priority"], row["tag"], row["message"]), (4, "Test", "private-payload"))
        self.assertNotIn("private-payload", repr(m.events))

    def test_log_device_and_socket_isolation(self):
        fd = self.a._open("/dev/log/main", 1)
        data = b"\x04demo\0record\0"
        self.assertEqual(self.raw(64, fd, self.m.alloc(data), len(data)), len(data))
        self.assertEqual(self.a.logcat.records[-1]["message"], "record")
        self.assertEqual(self.raw(198, 2, 2, 0), -13)
        sock = self.raw(198, 1, 2, 0)
        dest = b"\1\0/dev/socket/other\0"
        self.assertEqual(self.raw(203, sock, self.m.alloc(dest), len(dest)), -13)
        self.assertEqual(self.raw(64, sock, self.m.alloc(data), len(data)), -89)

    def test_socket_options_via_aarch64_syscall(self):
        m = self.m
        svc = 0x100000
        m.map(svc, 4096, 5, "svc")
        m.write(svc, bytes.fromhex("010000d4c0035fd6"), force=True)

        def syscall(number, *args):
            return m.call(svc, args, registers={UC_ARM64_REG_X8: number})

        sock = syscall(198, 1, 2 | 0x80000, 0)
        self.assertLess(sock, 100)
        file = syscall(56, -100, m.alloc(b"/dev/null\0"), 0)
        self.assertLess(file, 100)
        length = m.alloc(4)
        for option, value in ((3, 2), (4, 0), (38, 0), (39, 1)):
            m.write(length, struct.pack("<i", 8))
            m.write(self.buf, b"\xff" * 8)
            self.assertEqual(syscall(209, sock, 1, option, self.buf, length), 0)
            self.assertEqual(m.read(self.buf, 8), struct.pack("<I", value) + b"\xff" * 4)
            self.assertEqual(m.read(length, 4), struct.pack("<i", 4))
        m.write(length, struct.pack("<i", 2))
        m.write(self.buf, b"\xff" * 4)
        self.assertEqual(syscall(209, sock, 1, 3, self.buf, length), 0)
        self.assertEqual(m.read(self.buf, 4), b"\x02\0\xff\xff")
        self.assertEqual(syscall(209, file, 1, 3, self.buf, length), (-88) & MASK64)
        self.assertEqual(syscall(209, -1, 1, 3, self.buf, length), (-9) & MASK64)
        self.assertEqual(syscall(209, sock, 1, 99, self.buf, length), (-92) & MASK64)
        self.assertEqual(syscall(209, sock, 1, 3, 0, length), (-14) & MASK64)
        self.assertEqual(syscall(209, sock, 1, 3, self.buf, 0), (-14) & MASK64)
        m.write(length, struct.pack("<i", -1))
        self.assertEqual(syscall(209, sock, 1, 3, self.buf, length), (-22) & MASK64)
