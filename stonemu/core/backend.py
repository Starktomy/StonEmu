"""Unicorn implementation of the Backend contract."""
from __future__ import annotations

import unicorn as u

from ..interfaces import Backend


class UnicornBackend(Backend):
    name = "unicorn"

    def __init__(self):
        self.raw = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)

    def reg_read(self, register):
        return self.raw.reg_read(register)

    def reg_write(self, register, value):
        self.raw.reg_write(register, value)

    def reg_write_batch(self, values):
        self.raw.reg_write_batch(values)

    def mem_map(self, address, size, permissions):
        self.raw.mem_map(address, size, permissions)

    def mem_map_shared(self, address, size, permissions, data, offset):
        import ctypes
        if not isinstance(data, bytearray) or offset < 0 or offset + size > len(data):
            raise ValueError("shared mapping outside backing allocation")
        # Machine keeps the fixed-size buffer alive until the last alias is unmapped.
        ptr = ctypes.addressof(ctypes.c_ubyte.from_buffer(data, offset))
        self.raw.mem_map_ptr(address, size, permissions, ptr)

    def mem_unmap(self, address, size):
        self.raw.mem_unmap(address, size)

    def mem_protect(self, address, size, permissions):
        self.raw.mem_protect(address, size, permissions)

    def mem_read(self, address, size):
        return bytes(self.raw.mem_read(address, size))

    def mem_write(self, address, data):
        self.raw.mem_write(address, data)

    def emu_start(self, begin, until, *, timeout, count):
        self.raw.emu_start(begin, until, timeout=timeout, count=count)

    def timed_out(self):
        return bool(self.raw.query(u.UC_QUERY_TIMEOUT))

    def emu_stop(self):
        self.raw.emu_stop()

    def context_save(self):
        return self.raw.context_save()

    def context_restore(self, context):
        self.raw.context_restore(context)

    def flush_tb(self):
        self.raw.ctl_flush_tb()

    def hook_add(self, kind, callback, *, begin=1, end=0):
        return self.raw.hook_add(kind, callback, begin=begin, end=end)

    def hook_del(self, handle):
        self.raw.hook_del(handle)

    def close(self):
        close = getattr(self.raw, "close", None)
        if close is not None:
            close()

    def capabilities(self):
        return frozenset({"execute", "memory", "registers", "hooks", "context", "unicorn"})
