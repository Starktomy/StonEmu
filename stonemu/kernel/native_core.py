"""ctypes boundary for the optional Rust kernel core.

The adapter exposes only fixed-width integers and byte buffers.  Python stays
the source of truth until a subsystem is explicitly migrated to this core.
Build the library with ``cargo build --release`` in
``stonemu/native/kernel_core`` or set ``STONEMU_KERNEL_CORE`` to its path.
"""

from __future__ import annotations

import ctypes
import os
import platform
from pathlib import Path


class KernelCoreUnavailable(RuntimeError):
    """Raised when the Rust kernel core has not been built for this host."""


class KernelEvent(ctypes.Structure):
    _fields_ = [
        ("fd", ctypes.c_int32),
        ("events", ctypes.c_uint32),
        ("data", ctypes.c_uint64),
    ]


def _library_names():
    system = platform.system().lower()
    if system == "windows":
        return ("stonemu_kernel_core.dll", "libstonemu_kernel_core.dll")
    if system == "darwin":
        return ("libstonemu_kernel_core.dylib", "stonemu_kernel_core.dylib")
    return ("libstonemu_kernel_core.so", "stonemu_kernel_core.so")


def _library_candidates(explicit=None):
    if explicit:
        yield Path(explicit)
    configured = os.environ.get("STONEMU_KERNEL_CORE")
    if configured:
        yield Path(configured)
    root = Path(__file__).resolve().parents[1]
    crate = root / "native" / "kernel_core"
    for profile in ("release", "debug"):
        for name in _library_names():
            yield crate / "target" / profile / name


def _load_library(explicit=None):
    for candidate in _library_candidates(explicit):
        if candidate.is_file():
            loader = ctypes.WinDLL if platform.system().lower() == "windows" else ctypes.CDLL
            return loader(str(candidate))
    locations = ", ".join(str(path) for path in _library_candidates(explicit))
    raise KernelCoreUnavailable("Rust kernel core library was not found. Tried " + locations)


class NativeKernelCore:
    """Own one Rust core instance and translate its C ABI into Python values."""

    def __init__(self, library=None):
        self._lib = _load_library(library)
        self._configure_abi()
        if self._lib.stonemu_kernel_core_abi_version() != 1:
            raise KernelCoreUnavailable("unsupported Rust kernel core ABI version")
        self._core = self._lib.stonemu_kernel_core_create()
        if not self._core:
            raise KernelCoreUnavailable("Rust kernel core allocation failed")

    def _configure_abi(self):
        lib = self._lib
        lib.stonemu_kernel_core_abi_version.argtypes = []
        lib.stonemu_kernel_core_abi_version.restype = ctypes.c_uint32
        lib.stonemu_kernel_core_create.argtypes = []
        lib.stonemu_kernel_core_create.restype = ctypes.c_void_p
        lib.stonemu_kernel_core_destroy.argtypes = [ctypes.c_void_p]
        lib.stonemu_kernel_core_destroy.restype = None

        def signature(name, args, result):
            function = getattr(lib, name)
            function.argtypes = [ctypes.c_void_p, *args]
            function.restype = result

        signature("stonemu_kernel_fd_open", [ctypes.c_uint32, ctypes.c_uint32], ctypes.c_int32)
        signature("stonemu_kernel_fd_dup", [ctypes.c_int32], ctypes.c_int32)
        signature("stonemu_kernel_fd_close", [ctypes.c_int32], ctypes.c_int32)
        signature("stonemu_kernel_fd_get_offset", [ctypes.c_int32], ctypes.c_int64)
        signature("stonemu_kernel_fd_set_offset", [ctypes.c_int32, ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_fd_get_kind", [ctypes.c_int32], ctypes.c_int32)
        signature("stonemu_kernel_fd_get_flags", [ctypes.c_int32], ctypes.c_int32)
        signature("stonemu_kernel_page_alloc", [ctypes.c_size_t], ctypes.c_uint64)
        signature("stonemu_kernel_page_retain", [ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_page_release", [ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_page_refs", [ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_page_len", [ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_page_write", [ctypes.c_uint64, ctypes.c_size_t,
                                                 ctypes.c_void_p, ctypes.c_size_t], ctypes.c_int32)
        signature("stonemu_kernel_page_read", [ctypes.c_uint64, ctypes.c_size_t,
                                                ctypes.c_void_p, ctypes.c_size_t], ctypes.c_int32)
        signature("stonemu_kernel_futex_store", [ctypes.c_uint64, ctypes.c_uint32], ctypes.c_int32)
        signature("stonemu_kernel_futex_wait", [ctypes.c_uint64, ctypes.c_uint32,
                                                 ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_futex_wake", [ctypes.c_uint64, ctypes.c_uint32], ctypes.c_uint32)
        signature("stonemu_kernel_epoll_ctl", [ctypes.c_uint32, ctypes.c_int32,
                                                ctypes.c_uint32, ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_epoll_ready", [ctypes.c_int32, ctypes.c_uint32], ctypes.c_int32)
        signature("stonemu_kernel_epoll_wait", [ctypes.POINTER(KernelEvent), ctypes.c_size_t,
                                                 ctypes.c_uint64], ctypes.c_int32)
        signature("stonemu_kernel_epoll_pending", [], ctypes.c_int32)

    def _ensure(self):
        if not self._core:
            raise RuntimeError("Rust kernel core is closed")

    def close(self):
        if self._core:
            self._lib.stonemu_kernel_core_destroy(self._core)
            self._core = None

    def __enter__(self):
        self._ensure()
        return self

    def __exit__(self, _type, _value, _traceback):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def fd_open(self, kind, flags=0):
        self._ensure()
        return self._lib.stonemu_kernel_fd_open(self._core, kind, flags)

    def fd_dup(self, fd):
        self._ensure()
        return self._lib.stonemu_kernel_fd_dup(self._core, fd)

    def fd_close(self, fd):
        self._ensure()
        return self._lib.stonemu_kernel_fd_close(self._core, fd)

    def fd_offset(self, fd):
        self._ensure()
        return self._lib.stonemu_kernel_fd_get_offset(self._core, fd)

    def fd_set_offset(self, fd, offset):
        self._ensure()
        return self._lib.stonemu_kernel_fd_set_offset(self._core, fd, offset)

    def fd_kind(self, fd):
        self._ensure()
        return self._lib.stonemu_kernel_fd_get_kind(self._core, fd)

    def fd_flags(self, fd):
        self._ensure()
        return self._lib.stonemu_kernel_fd_get_flags(self._core, fd)

    def page_alloc(self, size):
        self._ensure()
        return self._lib.stonemu_kernel_page_alloc(self._core, size)

    def page_retain(self, page):
        self._ensure()
        return self._lib.stonemu_kernel_page_retain(self._core, page)

    def page_release(self, page):
        self._ensure()
        return self._lib.stonemu_kernel_page_release(self._core, page)

    def page_refs(self, page):
        self._ensure()
        return self._lib.stonemu_kernel_page_refs(self._core, page)

    def page_write(self, page, offset, data):
        self._ensure()
        data = bytes(data)
        buffer = ctypes.create_string_buffer(data) if data else None
        pointer = ctypes.cast(buffer, ctypes.c_void_p) if buffer is not None else None
        return self._lib.stonemu_kernel_page_write(self._core, page, offset, pointer, len(data))

    def page_read(self, page, offset, size):
        self._ensure()
        buffer = ctypes.create_string_buffer(size)
        result = self._lib.stonemu_kernel_page_read(self._core, page, offset, buffer, size)
        return result, buffer.raw[:max(result, 0)]

    def futex_store(self, key, value):
        self._ensure()
        return self._lib.stonemu_kernel_futex_store(self._core, key, value)

    def futex_wait(self, key, expected, timeout_ms=0xFFFFFFFFFFFFFFFF):
        self._ensure()
        return self._lib.stonemu_kernel_futex_wait(self._core, key, expected, timeout_ms)

    def futex_wake(self, key, count=1):
        self._ensure()
        return self._lib.stonemu_kernel_futex_wake(self._core, key, count)

    def epoll_ctl(self, operation, fd, events, data=0):
        self._ensure()
        return self._lib.stonemu_kernel_epoll_ctl(self._core, operation, fd, events, data)

    def epoll_ready(self, fd, events):
        self._ensure()
        return self._lib.stonemu_kernel_epoll_ready(self._core, fd, events)

    def epoll_wait(self, max_events, timeout_ms=0):
        self._ensure()
        output = (KernelEvent * max_events)()
        result = self._lib.stonemu_kernel_epoll_wait(self._core, output, max_events, timeout_ms)
        if result < 0:
            return result, []
        return result, [(output[index].fd, output[index].events, output[index].data)
                        for index in range(result)]

    def epoll_pending(self):
        self._ensure()
        return self._lib.stonemu_kernel_epoll_pending(self._core)


__all__ = ["KernelCoreUnavailable", "KernelEvent", "NativeKernelCore"]
