"""Execute the target ELF's original ARM64 handlers, not a Python opcode clone."""
from __future__ import annotations

from collections import deque
import struct

from unicorn import arm64_const as a

from ..core.machine import PAGE
from ..errors import ArtifactError, ExecutionError, Unsupported
from ..io import integer
from .handlers import verify_table
from .module import Module


class Vm:
    def __init__(self, machine, image, module: Module, handlers, adapter, *, data_base,
                 allow_fp_bookkeeping=False, module_base=0x2000000000, probe_mode="auto", full_trace=True):
        self.m, self.image, self.module, self.adapter = machine, image, module, adapter
        if adapter.get("elf_sha256") != image.elf.sha256:
            raise ArtifactError("VM adapter ELF mismatch")
        self.rows = verify_table(handlers, image.elf)
        if any(r.label == "vm.module" for r in machine.regions):
            raise ArtifactError("one VM module per machine; use separate machines and explicit cross-module providers")
        self.config = adapter["vm"]
        if handlers.get("vpc_register") != "x" + str(self.config["registers"]["vpc"]):
            raise ArtifactError("handler metadata VPC register does not match adapter")
        opcodes = [integer(key, "opcode", maximum=65535) for key in self.rows]
        if len(set(opcodes)) != len(opcodes):
            raise ArtifactError("duplicate VM opcode")
        if self.config["sentinel_opcode"] in opcodes:
            raise ArtifactError("VM sentinel opcode collides with target opcode table")
        self.base = module_base
        self.data_base = integer(data_base, "module DATA file offset")
        if self.data_base >= len(module.data):
            raise ArtifactError("module DATA base outside dump")
        machine.map(module_base, (len(module.data) + PAGE - 1) & -PAGE, 3, "vm.module")
        machine.write(module_base, module.data)
        self.vregs = machine.alloc(256 * 8)
        self.frame = machine.alloc(0x10000)
        self.context = machine.alloc(0x1000)
        self.module_context = machine.alloc(0x1000)
        self.vm_calls, self.helpers = {}, {}
        self.indirect = None
        self.on_instruction = None
        self.full_trace = full_trace
        self.trace = [] if full_trace else deque(maxlen=64)
        self.instructions = 0
        self.data_model_reported = False
        self.handler_ops = {}
        self.entries = {}
        dispatch = bytearray(65536 * 8)
        for opcode, row in zip(opcodes, self.rows.values()):
            address = image.base + integer(row["rva"])
            self.entries[opcode] = address
            struct.pack_into("<Q", dispatch, opcode * 8, address)
            self.handler_ops.setdefault(address, set()).add(opcode)
        # VM return dispatch reads this opcode; native call termination remains
        # Machine.sentinel and is not overwritten with VM bytes.
        struct.pack_into("<Q", dispatch, self.config["sentinel_opcode"] * 8, machine.sentinel)
        self.dispatch = machine.alloc(dispatch)
        self.stack = machine.alloc(4 * 1024 * 1024)
        self.return_slot = machine.alloc(32)
        machine.write(self.return_slot, struct.pack("<H", self.config["sentinel_opcode"]))
        with machine.batch_updates():
            machine.debugger.add_group(self.handler_ops, self._handler, mode=probe_mode)
            self._install_boundaries(machine, image, adapter, allow_fp_bookkeeping)
        self.allow_fp_bookkeeping = allow_fp_bookkeeping

    def _install_boundaries(self, machine, image, adapter, allow_fp_bookkeeping):
        natives = adapter.get("native", {})
        for name, callback in (("vm_data_lookup", self._data), ("vm_helper", self._helper), ("vm_indirect", self._indirect)):
            if name in natives:
                machine.add_probe(image.base + integer(natives[name]["rva"]), callback)
        if allow_fp_bookkeeping:
            for record in self.config.get("fp_bookkeeping_noops", []):
                machine.add_probe(image.base + integer(record["rva"]), self._skip_fp)
            machine.substitute("vm-fp-bookkeeping", equivalence="integer probes only; full VM equivalence unverified")

    def read(self, address, size):
        return self.m.read(address, size)

    def write(self, address, data):
        return self.m.write(address, data)

    def rq(self, address):
        return self.m.rq(address)

    def wq(self, address, value):
        return self.m.wq(address, value)

    def alloc(self, data):
        return self.m.alloc(data)

    def cstr(self, address, limit=1024 * 1024):
        return self.m.cstr(address, limit)

    def v(self, index):
        if not 0 <= index < 256:
            raise ArtifactError("VM register outside 0..255")
        return self.m.rq(self.vregs + index * 8)

    def wv(self, index, value):
        if not 0 <= index < 256:
            raise ArtifactError("VM register outside 0..255")
        self.m.wq(self.vregs + index * 8, value)

    def _return_native(self):
        self.m.backend.reg_write(a.UC_ARM64_REG_PC, self.m.reg(30))

    def _skip_fp(self, machine, address):
        machine.event("vm-fp-bookkeeping-bypass", rva=hex(address - self.image.base))
        self._return_native()

    def _data(self, machine, address):
        if not self.data_model_reported:
            machine.substitute("vm-DATA-lookup", source="explicit adapter and DATA file offset", file_offset=hex(self.data_base))
            self.data_model_reported = True
        displacement = machine.reg(2) & 0xFFFFFFFF
        if self.data_base + displacement >= len(self.module.data):
            raise ExecutionError("VM DATA lookup outside supplied module")
        machine.set_reg(0, self.base + self.data_base + displacement)
        self._return_native()

    def _arguments(self):
        first = self.config["argument_vreg"]
        if not 0 <= first <= 250:
            raise ArtifactError("VM arguments outside vreg file")
        return list(struct.unpack("<6Q", self.m.read(self.vregs + first * 8, 48)))

    def _helper(self, machine, address):
        key = machine.reg(2)
        machine.event("vm-helper", helper=hex(key), vpc=hex(self.offset()))
        if key not in self.helpers:
            raise Unsupported(f"VM helper {key:#x} missing at module+{self.offset():#x}")
        machine.substitute("vm-helper", helper=hex(key), vpc=hex(self.offset()))
        result = self.helpers[key](self, self._arguments())
        if result is not None:
            self.wv(self.config["result_vreg"], result)
        machine.set_reg(0, 0)
        self._return_native()

    def _indirect(self, machine, address):
        target = machine.reg(2)
        if self.indirect is None:
            raise Unsupported(f"VM indirect target {target:#x} not supplied")
        machine.substitute("vm-indirect", target=hex(target), vpc=hex(self.offset()))
        result = self.indirect(self, target, self._arguments())
        if result is not None:
            self.wv(self.config["result_vreg"], result)
        machine.set_reg(0, 0)
        self._return_native()

    def offset(self):
        return self.m.reg(self.config["registers"]["vpc"]) - self.base

    def _next(self, offset):
        opcode = self._opcode(offset)
        self.m.set_reg(self.config["registers"]["vpc"], self.base + offset)
        self.m.backend.reg_write(a.UC_ARM64_REG_PC, self.entries[opcode])

    def _opcode(self, offset):
        if not self.module.header + self.module.total <= offset <= len(self.module.data) - 16 or offset % 16:
            raise ExecutionError("VM program counter outside/alignment mismatch")
        opcode, = struct.unpack("<H", self.m.read(self.base + offset, 2))
        if opcode not in self.entries:
            raise Unsupported(f"unknown opcode {opcode:#x}; no old-version fallback")
        return opcode

    def _handler(self, machine, address):
        vpc = machine.reg(self.config["registers"]["vpc"])
        if vpc == self.return_slot:
            machine.backend.reg_write(a.UC_ARM64_REG_PC, machine.sentinel)
            return
        offset = vpc - self.base
        opcode = self._opcode(offset)
        if opcode not in self.handler_ops[address]:
            return  # Shared native tail, not a fresh VM dispatch.
        self.instructions += 1
        self.trace.append({"offset": hex(offset), "opcode": hex(opcode)} if self.full_trace else (offset, opcode))
        if self.instructions > 100000:
            raise ExecutionError("VM trace budget exceeded")
        if self.on_instruction is not None and self.on_instruction(self, offset, opcode):
            return
        if opcode in self.config.get("vm_call_opcodes", []):
            displacement, = struct.unpack("<q", machine.read(self.base + offset + self.config["call_displacement_offset"], 8))
            target = offset + displacement * self.config["call_stride"]
            if target in self.vm_calls:
                if opcode == self.config.get("merged_call_opcode"):
                    fields = self.config["merged_call_or"]
                    raw = machine.read(self.base + offset, self.config["call_instruction_bytes"])
                    self.wv(raw[fields["destination_byte"]], self.v(raw[fields["left_byte"]]) | self.v(raw[fields["right_byte"]]))
                machine.substitute("vm-call", target=hex(target), vpc=hex(offset))
                result = self.vm_calls[target](self, self._arguments())
                if result is not None:
                    self.wv(self.config["result_vreg"], result)
                self._next(offset + self.config["call_instruction_bytes"])

    def call(self, offset, args=(), *, timeout=30, max_instructions=1_000_000):
        if len(args) > 6:
            raise ArtifactError("this VM adapter exposes six observed argument vregs")
        opcode = self._opcode(offset)
        self.m.write(self.vregs, bytes(256 * 8))
        self.wv(self.config["stack_vreg"], self.stack + 2 * 1024 * 1024)
        self.wv(self.config["return_vreg"], self.return_slot - self.config["return_bias"])
        for index, value in enumerate(args):
            self.wv(self.config["argument_vreg"] + index, value)
        values = {"vpc": self.base + offset, "vregs": self.vregs, "frame": self.frame,
                  "dispatch": self.dispatch, "context": self.context, "module_context": self.module_context}
        registers = {getattr(a, "UC_ARM64_REG_X" + str(number)): values[name]
                     for name, number in self.config["registers"].items()}
        self.trace.clear()
        self.instructions = 0
        try:
            self.m.call(self.entries[opcode],
                         timeout=timeout, max_instructions=max_instructions, registers=registers)
            if self.m.reg(self.config["registers"]["vpc"]) != self.return_slot:
                message = "native handler returned without reaching the VM return slot"
                self.m.last_report.update(ok=False, returned=False, error=message)
                raise ExecutionError(message, self.m.last_report)
        finally:
            if self.m.last_report is not None:
                recent = self.trace[-64:] if self.full_trace else [
                    {"offset": hex(pc), "opcode": hex(op)} for pc, op in self.trace]
                self.m.last_report["vm"] = {"module_sha256": self.module.sha256,
                    "entry_file_offset": hex(offset), "data_base_file_offset": hex(self.data_base),
                    "instructions": self.instructions, "recent": recent,
                    "fp_bookkeeping_bypassed": self.allow_fp_bookkeeping,
                    "full_vm_equivalence": False}
        return self.v(self.config["result_vreg"])
