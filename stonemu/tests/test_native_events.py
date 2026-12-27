"""Host worker ownership. Obtain the worker's descriptors through ARM64 SVC."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.android.runtime import Android
from stonemu.core.machine import Machine
from stonemu.errors import ExecutionError
from stonemu.runtime.native_events import NativeInputPool, NativeVsyncPool, NativeVsyncProducer, STOP
from stonemu.runtime.services import SystemServices


class NativePoolTests(unittest.TestCase):
    def producer(self, pid):
        m = Machine()
        android = Android(m, {"pid": pid})
        m.map(0x100000, 4096, 5, "pool-svc")
        m.write(0x100000, bytes.fromhex("010000d4c0035fd6"), force=True)
        pair = m.alloc(8)
        self.assertEqual(m.call(0x100000, (1, 5, 0, pair), registers={UC_ARM64_REG_X8: 199}), 0)
        left, right = struct.unpack("<ii", m.read(pair, 8))
        return NativeVsyncProducer(m, android, 0, m.alloc(32), android.fds[left], android.fds[right])

    def test_issued_worker_is_closed_with_its_process_only(self):
        first, second = self.producer(1000), self.producer(2000)
        pool = NativeVsyncPool([first, second])
        self.assertIs(pool.take(second.android), second)
        self.assertFalse(first.stopped)
        pool.close(second.android)
        pool.close(second.android)
        self.assertEqual(second.machine.read(second.control + STOP, 4), struct.pack("<I", 1))
        self.assertFalse(second.android.fds)
        self.assertIs(pool.take(first.android), first)
        self.assertEqual(len(first.android.fds), 2)
        pool.close()
        self.assertFalse(first.android.fds)

    def test_input_setup_failure_releases_vsync_before_publication(self):
        worker = self.producer(1000)
        services = SystemServices.__new__(SystemServices)
        services.windows = SimpleNamespace(input_pools={})
        services.vsync_pools, services.input_pools = {}, {}
        with patch.object(NativeVsyncPool, "create", return_value=NativeVsyncPool([worker])), \
                patch.object(NativeInputPool, "create", side_effect=ExecutionError("input init failed")):
            with self.assertRaisesRegex(ExecutionError, "input init failed"):
                services._events_for(worker.android)
        self.assertTrue(worker.stopped)
        self.assertFalse(worker.android.fds)
        self.assertFalse(services.vsync_pools or services.input_pools or services.windows.input_pools)
