from pathlib import Path
import struct
import tempfile
import unittest

from unicorn import arm64_const as a

from stonemu.vm.handlers import import_table
from stonemu.vm.module import Module
from stonemu.vm.runner import Vm
from stonemu.core.elf import Elf
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine
from stonemu.errors import ArtifactError, ExecutionError, Unsupported
from stonemu.io import write_json
from .fixtures import elf_image, module_image


class VmTests(unittest.TestCase):
    def setup_vm(self):
        raw, at = elf_image()
        self.m = Machine()
        loader = Loader(self.m)
        image = loader.add("fixture", Elf(raw), 0x10000000)
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            source = Path(temp) / "handler.json"
            write_json(source, {"1": {"handler": at["entry"], "ops": ["add x0, x0, #1", "ret"]}})
            handlers = import_table(source, image.elf)
        self.adapter = {"elf_sha256": image.elf.sha256, "native": {}, "vm": {
            "registers": {"vpc": 21, "vregs": 25, "frame": 24, "dispatch": 23, "context": 27, "module_context": 26},
            "sentinel_opcode": 1023, "argument_vreg": 8, "result_vreg": 8, "stack_vreg": 14,
            "return_vreg": 15, "return_bias": 16, "call_stride": 16}}
        self.module = Module(module_image(expanded=True))
        self.vm = Vm(self.m, image, self.module, handlers, self.adapter, data_base=0)

    def test_unknown_opcode_and_vm_trace(self):
        self.setup_vm()
        def finish(vm, offset, opcode):
            vm.wv(8, 42)
            vm.m.set_reg(21, vm.return_slot)
            vm.m.uc.reg_write(a.UC_ARM64_REG_PC, vm.m.sentinel)
            return True
        self.vm.on_instruction = finish
        self.assertEqual(self.vm.call(0x180), 42)
        self.assertEqual(self.m.last_report["vm"]["instructions"], 1)
        self.vm.write(self.vm.base + 0x180, b"\xfe\xff")
        with self.assertRaisesRegex(Unsupported, "unknown opcode"):
            self.vm.call(0x180)
        with self.assertRaisesRegex(ExecutionError, "counter outside"):
            self.vm.call(0x80)

    def test_native_ret_is_not_vm_return(self):
        self.setup_vm()
        with self.assertRaisesRegex(ExecutionError, "without reaching the VM return"):
            self.vm.call(0x180)
        self.assertFalse(self.m.last_report["ok"])

    def test_missing_helper_indirect_and_data_boundary(self):
        self.setup_vm()
        helper = self.m.stub("synthetic.helper", lambda m: self.vm._helper(m, 0))
        with self.assertRaisesRegex(ExecutionError, "VM helper .* missing"):
            self.m.call(helper, [0, 0, 123])
        indirect = self.m.stub("synthetic.indirect", lambda m: self.vm._indirect(m, 0))
        with self.assertRaisesRegex(ExecutionError, "indirect target"):
            self.m.call(indirect, [0, 0, 123])
        data = self.m.stub("synthetic.data", lambda m: self.vm._data(m, 0))
        with self.assertRaisesRegex(ExecutionError, "DATA lookup outside"):
            self.m.call(data, [0, 0, 100000])
