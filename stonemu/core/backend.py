"""Unicorn implementation of the Backend contract."""
from __future__ import annotations

import ctypes
import mmap

import unicorn as u

from ..interfaces import Backend
from ..kernel.host import kernel


class UnicornBackend(Backend):
    name = "unicorn"

    def __init__(self):
        self.raw = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
        self._private = []

    def reg_read(self, register):
        return self.raw.reg_read(register)

    def reg_write(self, register, value):
        self.raw.reg_write(register, value)

    def reg_write_batch(self, values):
        self.raw.reg_write_batch(values)

    def mem_map(self, address, size, permissions):
        self.raw.mem_map(address, size, permissions)

    def mem_map_shared(self, address, size, permissions, data, offset):
        if isinstance(data, kernel.Pages):
            self.raw.mem_map_ptr(address, size, permissions, data.pointer(offset, size))
            return
        if not isinstance(data, bytearray) or offset < 0 or offset + size > len(data):
            raise ValueError("shared mapping outside backing allocation")
        # Machine keeps the fixed-size buffer alive until the last alias is unmapped.
        ptr = ctypes.addressof(ctypes.c_ubyte.from_buffer(data, offset))
        self.raw.mem_map_ptr(address, size, permissions, ptr)

    def private_views(self, address, size):
        """Pin the private backing of an entire range for a move or rollback."""
        if not self._private or not size:
            return ()
        end = address + size
        views = []
        for start, stop, buf, offset in self._private:
            left, right = max(start, address), min(stop, end)
            if left < right:
                views.append((left - address, right - left, buf, offset + left - start))
        return views if sum(v[1] for v in views) == size else ()

    def mem_map_private(self, address, size, permissions, views=()):
        # These anonymous host buffers are backend-owned, never file-backed or
        # included in the guest's shared aliases. Bound retention after splitting.
        mapped = []
        try:
            def install(pos, count, buf, offset):
                addr = address + pos
                ptr = ctypes.addressof(ctypes.c_ubyte.from_buffer(buf, offset))
                self.raw.mem_map_ptr(addr, count, permissions, ptr)
                mapped.append((addr, addr + count, buf, offset))

            for view in views:
                install(*view)
            chunk = 2 << 20
            for pos in range(sum(v[1] for v in views), size, chunk):
                count = min(chunk, size - pos)
                install(pos, count, mmap.mmap(-1, count), 0)
        except Exception as error:
            for start, stop, buf, offset in mapped:
                self.raw.mem_unmap(start, stop - start)
            if isinstance(error, OSError):
                raise MemoryError("cannot allocate anonymous backing") from error
            raise
        self._private.extend(mapped)

    def mem_unmap(self, address, size):
        self.raw.mem_unmap(address, size)
        if not self._private:
            return
        kept = []
        end = address + size
        for start, stop, buf, offset in self._private:
            if address >= stop or end <= start:
                kept.append((start, stop, buf, offset))
                continue
            if start < address:
                kept.append((start, address, buf, offset))
            if end < stop:
                kept.append((end, stop, buf, offset + end - start))
        self._private = kept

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
