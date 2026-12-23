"""Regression tests for dispatch, resource accounting, and private machine state."""
import ctypes
import sys
import struct
import unittest
from unittest.mock import patch, Mock

from unicorn import arm64_const as arm

from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.batch import timer_period
from stonemu.core.backend import UnicornBackend
from stonemu.core.elf import Elf
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ExecutionError
from stonemu.vm.module import Module
from stonemu.vm.runner import Vm
from .fixtures import elf_image, module_image


def make_vm(num, steps, mode="auto", full_trace=True):
    # 64 bytes per handler. Increment vreg 8 and dispatch through x23.
    nop = 0xd503201f
    normal = struct.pack("<16I", 0x91000400, 0xf9002320, *([nop] * 8),
                         0x78410ea2, 0xf8627ae3, 0xd61f0060, nop, nop, nop)
    # Restore VPC to the VM return slot and return to the native sentinel.
    final = struct.pack("<3I", 0xf9403f35, 0x910042b5, 0xd65f03c0).ljust(64, b"\0")
    code = normal * (num - 1) + final
    raw = bytearray(elf_image()[0])
    # Add an executable PT_LOAD to the test ELF.
    struct.pack_into("<H", raw, 56, 4)
    struct.pack_into("<IIQQQQQQ", raw, 232, 1, 5, len(raw), 0x10000, 0x10000,
                     len(code), len(code), PAGE)
    raw.extend(code)
    m = Machine()
    img = Loader(m).add("vm", Elf(bytes(raw)), 0x10000000)
    adapter = {"elf_sha256": img.elf.sha256, "native": {}, "vm": {
        "registers": {"vpc": 21, "vregs": 25, "frame": 24, "dispatch": 23,
                      "context": 27, "module_context": 26},
        "sentinel_opcode": 1023, "argument_vreg": 8, "result_vreg": 8, "stack_vreg": 14,
        "return_vreg": 15, "return_bias": 16, "call_stride": 16}}
    meta = {"schema": 1, "elf_sha256": img.elf.sha256, "vpc_register": "x21", "handlers": {
        str(i + 1): {"rva": 0x10000 + i * 64, "bytes": code[i * 64:(i + 1) * 64].hex()}
        for i in range(num)}}
    dump = bytearray(module_image(expanded=True)[:0x180])
    for i in range(steps - 1):
        dump.extend(struct.pack("<H14x", 1 + i % (num - 1)))
    dump.extend(struct.pack("<H14x", num))
    return Vm(m, img, Module(dump), meta, adapter, data_base=0, probe_mode=mode, full_trace=full_trace)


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

    def test_timer_released_after_exception(self):
        dll = Mock()
        dll.timeBeginPeriod.return_value = dll.timeEndPeriod.return_value = 0
        with patch.object(sys, "platform", "win32"), patch.object(sys, "getwindowsversion", create=True) as version, \
                patch.object(ctypes, "WinDLL", return_value=dll, create=True):
            version.return_value.build = 26100
            with self.assertRaises(ValueError):
                with timer_period():
                    raise ValueError()
            dll.timeBeginPeriod.assert_called_once_with(1)
            dll.timeEndPeriod.assert_called_once_with(1)
            dll.timeBeginPeriod.return_value = 1
            with self.assertWarns(RuntimeWarning), timer_period():
                pass
            self.assertEqual(dll.timeEndPeriod.call_count, 1)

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

    def test_grouped_probes_with_overlap_redirect_and_removal(self):
        for trace in (False, True):
            m = Machine(trace=trace)
            base = 0x100000
            m.map(base, PAGE, 5, "code")
            m.write(base, bytes.fromhex("0004009100040091c0035fd6"), force=True)
            seen = []

            def first(machine, address):
                seen.append("first")

            def group(machine, address):
                seen.append(address)

            def redirect(machine, address):
                seen.append("redirect")
                machine.backend.reg_write(arm.UC_ARM64_REG_PC, machine.sentinel)

            m.add_probe(base, first)
            m.debugger.add_group([base, base + 8], group, mode="range")
            m.add_probe(base + 4, redirect)
            m.add_probe(base + 4, first)
            self.assertEqual(m.call(base), 1)
            self.assertEqual(seen, ["first", base, "redirect"])
            seen.clear()
            m.remove_probe(base + 4, redirect)
            m.remove_probe(base + 4, first)
            self.assertEqual(m.call(base), 2)
            self.assertEqual(seen, ["first", base, base + 8])
            m.remove_probe(base, first)
            m.remove_probe(base, group)
            m.remove_probe(base + 8, group)
            self.assertFalse(m.debugger.range_hooks)
            self.assertFalse(m.address_hooks)

    def test_dense_and_sparse_vm_modes_produce_identical_reports(self):
        for n in (2, 300):
            ref = make_vm(n, 601, "point")
            self.assertEqual(ref.call(0x180), 600)
            self.assertEqual(len(ref.trace), 601)
            for mode in ("auto", "range"):
                vm = make_vm(n, 601, mode, full_trace=False)
                self.assertEqual(bool(vm.m.debugger.range_hooks), mode == "range" or n == 300)
                for _ in range(2):
                    self.assertEqual(vm.call(0x180), 600)
                    self.assertEqual(len(vm.trace), 64)
                    self.assertEqual(vm.m.last_report, ref.m.last_report)

    def test_recent_only_keeps_vm_budget(self):
        vm = make_vm(2, 100001, full_trace=False)
        with self.assertRaisesRegex(ExecutionError, "VM trace budget"):
            vm.call(0x180, max_instructions=2_000_000)
        self.assertEqual(vm.m.last_report["vm"]["instructions"], 100001)
        self.assertEqual(len(vm.trace), 64)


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
