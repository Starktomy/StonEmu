"""Regression tests for dispatch, resource accounting, and private machine state."""
import unittest
from unittest.mock import patch


from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.core.backend import UnicornBackend
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ExecutionError


class ExecutionTests(unittest.TestCase):
    def test_event_budget_cannot_increase_machine_limit(self):
        m = Machine(max_events=2)
        m.event("before")
        stub = m.stub("stub", lambda machine: machine.event("too-many"))
        for _ in range(2):
            with self.assertRaisesRegex(ExecutionError, "event budget"):
                m.call(stub, event_budget=10)
            self.assertEqual(m.max_events, 2)
            self.assertEqual([item["kind"] for item in m.events], ["before", "import"])

    def test_batch_flush_on_execution_and_error(self):
        backend = UnicornBackend()
        m = Machine(backend=backend)
        m.map(0x100000, PAGE, 5, "code")
        with patch.object(backend, "flush_tb", wraps=backend.flush_tb) as flush:
            Jni(m)
            self.assertEqual(flush.call_count, 1)
            with self.assertRaisesRegex(ValueError, "setup"):
                with m.batch_updates():
                    m.write(0x100000, bytes.fromhex("00040091c0035fd6"), force=True)
                    m.flush()
                    self.assertEqual(flush.call_count, 1)
                    self.assertEqual(m.call(0x100000, [4]), 5)
                    self.assertEqual(flush.call_count, 2)
                    m.write(0x100000, bytes.fromhex("00080091"), force=True)
                    raise ValueError("setup")
            self.assertEqual(flush.call_count, 3)
            self.assertEqual(m.call(0x100000, [4]), 6)

    def test_sparse_protection_uses_intervals_and_preserves_contents(self):
        m = Machine()
        base = m.reserve(1 << 40, "test")
        m.protect(base + PAGE, 2 * PAGE, 3)
        m.protect(base + 4 * PAGE, PAGE, 3)
        m.wq(base + PAGE, 42)
        with self.assertRaisesRegex(ExecutionError, "budget"):
            m.protect(base, 1 << 40, 3)
        self.assertFalse(m.contains(base))
        m.protect(base, 1 << 40, 0)
        self.assertFalse(m.contains(base + PAGE, 8, 1))
        self.assertFalse(m.contains(base + 3 * PAGE))
        m.protect(base, 5 * PAGE, 3)
        self.assertTrue(m.contains(base, 5 * PAGE, 3))
        self.assertEqual(m.rq(base + PAGE), 42)
        self.assertEqual(m.rq(base + 3 * PAGE), 0)
        self.assertEqual(len([r for r in m.regions if r.label == "test"]), 1)
        m.unmap(base + PAGE, PAGE)
        self.assertFalse(m.contains(base, 2 * PAGE))
        self.assertFalse(m.contains(base + PAGE))

    def test_mixed_permissions_and_executable_overlap(self):
        m = Machine()
        m.map(0x100000, PAGE, 3, "a")
        m.map(0x101000, PAGE, 5, "b")
        with patch.object(m.backend, "flush_tb", wraps=m.backend.flush_tb) as flush:
            m.write(0x100ff8, b"abcdefgh")
            self.assertFalse(flush.called)
            with self.assertRaises(ExecutionError):
                m.write(0x100ffc, bytes(8))
            m.write(0x100ffc, bytes(8), force=True)
            flush.assert_called_once()
        self.assertTrue(m.contains(0x100ffc, 8, 1))
        self.assertFalse(m.contains(0x100ffc, 8, 4))


class FileIsolationTests(unittest.TestCase):
    def test_shared_bytes_detach_on_write_or_truncation(self):
        data = bytes(range(256))
        a, b = Android(Machine()), Android(Machine())
        for android in (a, b):
            android.add_file("/test", data)
            self.assertIs(android.files["/test"]["content"], data)
        fd = a._open("/test", 2)
        second = a._open("/test", 0)
        with self.assertRaises(ExecutionError):
            a._write(fd, 0, 4)
        self.assertIs(a.files["/test"]["content"], data)
        self.assertEqual(a._write(fd, a.m.alloc(b"abcdef"), 6), 6)
        self.assertEqual(a.fds[second]["file"]["content"][:6], b"abcdef")
        self.assertEqual(b.files["/test"]["content"], data)
        b._open("/test", 0x202)
        self.assertEqual(b.files["/test"]["content"], b"")
        self.assertEqual(data, bytes(range(256)))

    def test_shared_mmap_detaches_only_on_changes(self):
        m = Machine()
        android = Android(m)
        data = b"x" * PAGE
        android.add_file("/test", data)
        fd = android._open("/test", 2)
        for i, value in enumerate([0, PAGE, 3, 1, fd, 0]):
            m.set_reg(i, value)
        m.set_reg(8, 222)
        base = android.syscall(m)
        self.assertGreater(base, 0)
        android._sync_file_mmaps()
        self.assertIs(android.files["/test"]["content"], data)
        m.write(base, b"hello")
        android._close(fd)
        self.assertEqual(android.files["/test"]["content"][:5], b"hello")
        self.assertEqual(data[:5], b"xxxxx")
