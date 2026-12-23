"""Stable extension contracts for StonEMU components.

These abstract interfaces keep the emulator core independent from a particular
Unicorn backend, host/file provider, Java boundary, syscall dispatcher, build
profile, or debugger implementation.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Mapping


class Backend(ABC):
    """CPU, address-space and execution backend used by Machine."""

    name = "backend"

    @abstractmethod
    def reg_read(self, register: int) -> int:
        raise NotImplementedError

    @abstractmethod
    def reg_write(self, register: int, value: int) -> None:
        raise NotImplementedError

    def reg_write_batch(self, values):
        for register, value in values:
            self.reg_write(register, value)

    @abstractmethod
    def mem_map(self, address: int, size: int, permissions: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def mem_unmap(self, address: int, size: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def mem_protect(self, address: int, size: int, permissions: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def mem_read(self, address: int, size: int) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def mem_write(self, address: int, data: bytes) -> None:
        raise NotImplementedError

    @abstractmethod
    def emu_start(self, begin: int, until: int, *, timeout: int, count: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def emu_stop(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def context_save(self) -> int:
        raise NotImplementedError

    @abstractmethod
    def context_restore(self, context: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def flush_tb(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def hook_add(self, kind: int, callback, *, begin: int = 0, end: int = 0) -> int:
        raise NotImplementedError

    @abstractmethod
    def hook_del(self, handle: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        raise NotImplementedError

    def capabilities(self) -> frozenset[str]:
        return frozenset({"execute", "memory", "registers", "hooks", "context"})


class VFSProvider(ABC):
    """Virtual filesystem contract used by Android syscall/file models."""

    @abstractmethod
    def add_file(self, path: str, content, *, mtime=None, mode=0o100644, inode=None) -> None:
        raise NotImplementedError

    @abstractmethod
    def exists(self, path: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def is_file(self, path: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def is_dir(self, path: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def stat_info(self, path: str) -> dict[str, Any] | None:
        raise NotImplementedError

    @abstractmethod
    def list_children(self, path: str) -> list[tuple[str, bool]]:
        raise NotImplementedError

    @abstractmethod
    def mkdir(self, path: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def unlink(self, path: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def rename(self, old_path: str, new_path: str) -> bool:
        raise NotImplementedError


class JavaBridge(ABC):
    """Declarative Java/JNI boundary contract."""

    mode = "strict"

    @abstractmethod
    def load_model(self, document: Mapping[str, Any]) -> None:
        raise NotImplementedError

    @abstractmethod
    def register(self, cls: str, name: str, descriptor: str, function, *, static: bool = False) -> None:
        raise NotImplementedError

    @abstractmethod
    def call_native(self, class_name: str, method: str, descriptor: str, args=(),
                    *, target=None, timeout=10, max_instructions=1_000_000):
        raise NotImplementedError

    @abstractmethod
    def describe_handle(self, handle: int, depth: int = 0):
        raise NotImplementedError

    @abstractmethod
    def string(self, text: str):
        raise NotImplementedError

    @abstractmethod
    def text(self, handle: int) -> str:
        raise NotImplementedError

    @abstractmethod
    def class_handle(self, name: str):
        raise NotImplementedError


class SyscallHandler(ABC):
    """Guest syscall dispatch contract."""

    @abstractmethod
    def handle(self, machine, explicit: bool = False) -> int:
        raise NotImplementedError


class Profile(ABC):
    """Hash-bound build/profile contract."""

    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @property
    @abstractmethod
    def elf_sha256(self) -> str:
        raise NotImplementedError

    @property
    @abstractmethod
    def document(self) -> Mapping[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def validate(self, elf) -> None:
        raise NotImplementedError


class Debugger(ABC):
    """Probe and instrumentation attachment contract."""

    @abstractmethod
    def attach(self, machine) -> None:
        raise NotImplementedError

    @abstractmethod
    def detach(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def add_probe(self, address: int, callback) -> None:
        raise NotImplementedError

    @abstractmethod
    def remove_probe(self, address: int, callback) -> None:
        raise NotImplementedError

    @abstractmethod
    def dispatch(self, address: int) -> bool:
        """Run probes for address; return False when execution should stop dispatching."""
        raise NotImplementedError
