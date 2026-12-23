"""Regression tests for dispatch, resource accounting, and private machine state."""
import unittest
from unittest.mock import patch


from stonemu.android.jni import Jni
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
