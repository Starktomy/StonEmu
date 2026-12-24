"""Guest-only fallback for dynamic files. Explicit VFS records take precedence."""
import posixpath

from .procfs import ProcFS
from .ashmem import new_area
from .logcat import LOG_DEVICES, LOGD
from ..kernel.binder import BINDER_PATH


class AndroidResolver:
    devices = {"/dev/null": 3, "/dev/zero": 5, "/dev/random": 8, "/dev/urandom": 9, "/dev/ashmem": 0,
               **{name: 32 + channel for name, channel in LOG_DEVICES.items()}}

    def __init__(self, android, *, native_binder=False):
        self.proc = ProcFS(android)
        if native_binder:
            self.devices = {**self.devices, BINDER_PATH: 0}
        android.directories.update(("/dev", "/dev/log", "/dev/socket", "/sys/fs", "/sys/fs/selinux"))
        for path, fs in (("/dev", "tmpfs"), ("/proc", "proc"), ("/sys", "sysfs")):
            android.vfs.mounts.setdefault(path, fs)

    def link(self, path):
        return self.proc.link(path)

    def children(self, directory):
        entries = {posixpath.basename(p) for p in self.proc.nodes | self.devices.keys() | {LOGD}
                   if posixpath.dirname(p) == directory}
        if directory.startswith("/proc/") and directory.endswith("/fd"):
            entries.update(str(fd) for fd in self.proc.android.fds)
        return entries

    def resolve(self, path):
        a = self.proc.android
        record = {"content": b"", "mtime": a.now // 10**9, "inode": a.inodes.get(path, 0)}
        if path == LOGD:
            return dict(record, mode=0o140222, socket=True)
        if path == "/dev/ashmem":
            return dict(record, mode=0o020666, device=path, ashmem=new_area(), rdev=0x0a00)
        if path == BINDER_PATH and path in self.devices:
            return dict(record, mode=0o020666, device=path, binder=True, rdev=0x0a00)
        if path in self.devices:
            return dict(record, mode=0o020666, device=path, rdev=0x100 + self.devices[path])
        entry = self.proc.fd(path)
        if entry and "file" in entry:
            return entry["file"]
        if path in self.proc.nodes:
            return dict(record, mode=0o100444, content=self.proc.read(path), readonly=True)

    @staticmethod
    def read_device(android, path, size):
        if path == "/dev/null" or path in LOG_DEVICES:
            return b""
        if path == "/dev/zero":
            return bytes(size)
        data = android._entropy_buffer("getrandom", android.m, size)
        return android.rng.randbytes(size) if data is None else data
