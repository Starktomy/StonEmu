import threading
import time
import unittest

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.android.runtime import Android
from stonemu.core.machine import Machine, MASK64
from stonemu.kernel.native_core import NativeKernelCore


class NativeKernelCoreTests(unittest.TestCase):
    def test_svc_pair_fault_does_not_publish_half_created_descriptors(self):
        machine = Machine()
        android = Android(machine)
        code = 0x100000
        machine.map(code, 4096, 5, "pair-svc")
        machine.write(code, bytes.fromhex("010000d4c0035fd6"), force=True)
        before = android.next_fd, android.fds.keys()
        for number, args in ((59, [code, 0]), (199, [1, 5, 0, code])):
            self.assertEqual(machine.call(code, args, registers={UC_ARM64_REG_X8: number}), -14 & MASK64)
            self.assertEqual((android.next_fd, android.fds.keys()), before)

    def test_guest_and_libc_use_the_same_kernel_with_distinct_errno_abis(self):
        machine = Machine()
        android = Android(machine)
        code = 0x100000
        machine.map(code, 4096, 5, "kernel-svc")
        machine.write(code, bytes.fromhex("010000d4c0035fd6"), force=True)
        self.assertEqual(machine.call(code, [0, 1], registers={UC_ARM64_REG_X8: 17}), -34 & MASK64)
        self.assertEqual(machine.call(android.resolve("syscall"), [17, 0, 1]), MASK64)
        self.assertEqual(int.from_bytes(machine.read(android.errno, 4), "little"), 34)
        self.assertEqual(android.kernel.stats()[17], 2)
        self.assertEqual(Android(Machine()).kernel.stats(), {})

    @classmethod
    def setUpClass(cls):
        cls.core = NativeKernelCore()

    @classmethod
    def tearDownClass(cls):
        cls.core.close()

    def test_fd_page_and_epoll_lifetimes(self):
        core = self.core
        fd = core.fd_open(7, 3)
        duplicate = core.fd_dup(fd)
        self.assertGreaterEqual(fd, 3)
        self.assertNotEqual(fd, duplicate)
        self.assertEqual(core.fd_kind(duplicate), 7)
        self.assertEqual(core.fd_flags(duplicate), 3)
        self.assertEqual(core.fd_set_offset(fd, 99), 0)
        self.assertEqual(core.fd_offset(duplicate), 99)
        self.assertEqual(core.fd_close(fd), 0)
        self.assertEqual(core.fd_close(duplicate), 0)
        self.assertEqual(core.fd_close(duplicate), -9)

        page = core.page_alloc(32)
        self.assertTrue(page)
        self.assertEqual(core.page_write(page, 8, b"stonemu"), 7)
        self.assertEqual(core.page_read(page, 8, 7), (7, b"stonemu"))
        self.assertEqual(core.page_retain(page), 0)
        self.assertEqual(core.page_release(page), 0)
        self.assertEqual(core.page_release(page), 0)
        self.assertEqual(core.page_refs(page), -2)

        self.assertEqual(core.epoll_ctl(1, 17, 1, 0xABCD), 0)
        self.assertEqual(core.epoll_ready(17, 1), 0)
        self.assertEqual(core.epoll_wait(4), (1, [(17, 1, 0xABCD)]))

    def test_futex_wait_wake(self):
        core = self.core
        core.futex_store(0x55, 1)
        result = []

        def wait():
            result.append(core.futex_wait(0x55, 1, 2000))

        thread = threading.Thread(target=wait)
        thread.start()
        limit = time.monotonic() + 1
        while not core.futex_wake(0x55):
            self.assertLess(time.monotonic(), limit)
            time.sleep(0.001)
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, [0])
