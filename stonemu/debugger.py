"""Built-in probe-based Debugger implementation."""
from __future__ import annotations

import unicorn as u
from unicorn import arm64_const as arm64

from .errors import ArtifactError
from .interfaces import Debugger


class ProbeDebugger(Debugger):
    """Bounded address-probe registry using backend code hooks."""

    def __init__(self):
        self.machine = None
        self.probes = {}
        self.address_hooks = {}

    def attach(self, machine):
        self.machine = machine

    def detach(self):
        machine = self.machine
        if machine is not None:
            for handle in tuple(self.address_hooks.values()):
                machine.backend.hook_del(handle)
        self.address_hooks.clear()
        self.probes.clear()
        self.machine = None

    def _watch(self, address):
        machine = self.machine
        if machine.trace or address in self.address_hooks:
            return
        def hook(_uc, pc, _size, _user):
            machine._dispatch_address(pc)
        self.address_hooks[address] = machine.backend.hook_add(u.UC_HOOK_CODE, hook, begin=address, end=address)

    def add_probe(self, address, callback):
        machine = self.machine
        if machine is None:
            raise ArtifactError("debugger is not attached")
        if not machine.contains(address, 4, 4):
            raise ArtifactError("probe target is not executable")
        self.probes.setdefault(address, []).append(callback)
        self._watch(address)
        machine.flush()

    def remove_probe(self, address, callback):
        machine = self.machine
        if machine is None:
            raise ArtifactError("debugger is not attached")
        self.probes[address].remove(callback)
        if not self.probes[address]:
            del self.probes[address]
            handle = self.address_hooks.pop(address, None)
            if handle is not None:
                machine.backend.hook_del(handle)
        machine.flush()

    def dispatch(self, address):
        machine = self.machine
        for callback in tuple(self.probes.get(address, ())):
            callback(machine, address)
            if machine.failure or machine.backend.reg_read(arm64.UC_ARM64_REG_PC) != address:
                return False
        return True
