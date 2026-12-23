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
        self.range_hooks = {}

    def attach(self, machine):
        self.machine = machine

    def detach(self):
        machine = self.machine
        if machine is not None:
            for handle in (*self.address_hooks.values(), *self.range_hooks.values()):
                machine.backend.hook_del(handle)
            machine.flush()
        self.address_hooks.clear()
        self.range_hooks.clear()
        self.probes.clear()
        self.machine = None

    def _watch(self, address):
        machine = self.machine
        if (machine.trace or address in self.address_hooks
                or any(lo <= address <= hi for lo, hi in self.range_hooks)):
            return
        def hook(_uc, pc, _size, _user):
            machine._dispatch_address(pc)
        self.address_hooks[address] = machine.backend.hook_add(u.UC_HOOK_CODE, hook, begin=address, end=address)

    def restore_probes(self, probes, spans):
        machine = self.machine
        self.detach()
        self.attach(machine)
        self.probes.update(probes)
        machine.probes = self.probes
        machine.address_hooks = self.address_hooks
        for lo, hi in spans:
            self._watch_range(lo, hi)
        for address in probes:
            self._watch(address)
        machine.flush()

    def _watch_range(self, lo, hi):
        machine = self.machine
        if machine.trace:
            return
        # A PC must be dispatched exactly once, including any existing runtime probes.
        for span in tuple(self.range_hooks):
            if lo <= span[1] and span[0] <= hi:
                lo, hi = min(lo, span[0]), max(hi, span[1])
                machine.backend.hook_del(self.range_hooks.pop(span))
        for pc in tuple(self.address_hooks):
            if lo <= pc <= hi:
                machine.backend.hook_del(self.address_hooks.pop(pc))

        def hook(_uc, pc, _size, _user):
            if pc in self.probes:
                machine._dispatch_address(pc)

        self.range_hooks[lo, hi] = machine.backend.hook_add(u.UC_HOOK_CODE, hook, begin=lo, end=hi)

    def add_group(self, addresses, callback, *, mode="auto"):
        """Group dense VM entry points. Sparse regions keep exact address hooks."""
        machine = self.machine
        if machine is None or mode not in ("auto", "point", "range"):
            raise ArtifactError("invalid debugger or probe mode")
        addresses = sorted(set(addresses))
        if not addresses or any(not machine.contains(pc, 4, 4) for pc in addresses):
            raise ArtifactError("probe target is not executable")
        if mode == "range":
            self._watch_range(addresses[0], addresses[-1])
        elif mode == "auto":
            # Heuristic for Unicorn 2.1.4. Avoid instrumenting gaps between functions.
            start = 0
            for end in range(1, len(addresses) + 1):
                if end < len(addresses) and addresses[end] - addresses[end - 1] <= 256:
                    continue
                count = end - start
                if count >= 256 and addresses[end - 1] - addresses[start] <= 128 * (count - 1):
                    self._watch_range(addresses[start], addresses[end - 1])
                start = end
        for pc in addresses:
            self.probes.setdefault(pc, []).append(callback)
            self._watch(pc)
        machine.flush()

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
            for lo, hi in tuple(self.range_hooks):
                if lo <= address <= hi and not any(lo <= pc <= hi for pc in self.probes):
                    machine.backend.hook_del(self.range_hooks.pop((lo, hi)))
        machine.flush()

    def dispatch(self, address):
        machine = self.machine
        for callback in tuple(self.probes.get(address, ())):
            callback(machine, address)
            if machine.failure or machine.backend.reg_read(arm64.UC_ARM64_REG_PC) != address:
                return False
        return True
