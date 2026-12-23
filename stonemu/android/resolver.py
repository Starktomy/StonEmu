"""Guest-only fallback for dynamic files. Explicit VFS records take precedence."""
import posixpath

from .procfs import ProcFS


class AndroidResolver:
    devices = {"/dev/null": 3, "/dev/zero": 5, "/dev/random": 8, "/dev/urandom": 9}

    def __init__(self, android):
        self.proc = ProcFS(android)

    def link(self, path):
        return self.proc.link(path)

    def children(self, directory):
        entries = {posixpath.basename(p) for p in self.proc.nodes | self.devices.keys()
                   if posixpath.dirname(p) == directory}
        if directory.startswith("/proc/") and directory.endswith("/fd"):
            entries.update(str(fd) for fd in self.proc.android.fds)
        return entries

    def resolve(self, path):
        a = self.proc.android
        record = {"content": b"", "mtime": a.now // 10**9, "inode": a.inodes.get(path, 0)}
        if path in self.devices:
            return dict(record, mode=0o020666, device=path, rdev=0x100 + self.devices[path])
        entry = self.proc.fd(path)
        if entry and "file" in entry:
            return entry["file"]
        if path in self.proc.nodes:
            return dict(record, mode=0o100444, content=self.proc.read(path), readonly=True)

    @staticmethod
    def read_device(android, path, size):
        if path == "/dev/null":
            return b""
        if path == "/dev/zero":
            return bytes(size)
        data = android._entropy_buffer("getrandom", android.m, size)
        return android.rng.randbytes(size) if data is None else data
