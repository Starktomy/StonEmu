import threading
import time
import unittest

from stonemu.kernel.native_core import KernelCoreUnavailable, NativeKernelCore


class NativeKernelCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.core = NativeKernelCore()
        except KernelCoreUnavailable as error:
            raise unittest.SkipTest(str(error))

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
        time.sleep(0.02)
        core.futex_store(0x55, 2)
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, [0])
