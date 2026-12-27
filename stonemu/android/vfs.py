"""In-memory implementation of the VFSProvider contract."""
from __future__ import annotations

import posixpath

from ..errors import ArtifactError
from ..interfaces import VFSProvider
from ..io import integer
from ..kernel.host import kernel


O_PATH = 0x200000


class MemoryVFS(VFSProvider):
    def __init__(self, *, now=0):
        self.now = now
        self.files = kernel.Files()
        self.directories = kernel.Directories()
        self.mounts = {"/": "ramfs"}
        self.inodes = {}
        self.resolver = None

    def lookup(self, path):
        if path in self.files:
            return self.files[path]
        if self.resolver and path not in self.directories:
            return self.resolver.resolve(path)

    def readlink(self, path):
        if self.resolver and path not in self.files:
            return self.resolver.link(path)

    def add_system_file(self, path, data):
        if path not in self.files:
            self.add_file(path, data, mode=0o100444)
            self.files[path].update(uid=0, gid=0, readonly=True)

    def protected(self, path):
        if path in self.mounts:
            return True
        if path in self.files:
            return self.files[path].get("readonly", False)
        if self.resolver and (path in self.resolver.devices or path in self.resolver.proc.nodes
                              or path == "/proc" or path.startswith("/proc/")
                              or path == "/dev/socket/logdw"):
            return True
        if path in self.directories:
            return any(f.startswith(path + "/") and record.get("readonly") for f, record in self.files.items())
        return False

    def add_file(self, path, content, *, mtime=None, mode=0o100644, inode=None):
        if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
            raise ArtifactError("VFS file path must be a bounded absolute string")
        if posixpath.normpath(path) != path or path == "/":
            raise ArtifactError("VFS file path must be normalized absolute: " + path)
        if not isinstance(content, (bytes, bytearray)):
            raise ArtifactError("VFS file content must be bytes")
        if len(content) > 512 * 1024 * 1024:
            raise ArtifactError("VFS file budget exceeded")
        if type(mode) is not int or not 0 <= mode <= 0o7777 + 0o170000:
            raise ArtifactError("VFS file mode out of range")
        if mtime is None:
            mtime = self.now // 10**9
        if type(mtime) is not int:
            raise ArtifactError("VFS file mtime must be an integer")
        if inode is None:
            inode = self.inodes.get(path, 0)
        else:
            inode = integer(inode, "VFS inode", maximum=(1 << 63) - 1)
            if inode == 0:
                raise ArtifactError("VFS inode must be positive")
            self.inodes[path] = inode
        current = posixpath.dirname(path)
        while current not in self.directories:
            self.directories.add(current)
            if current == "/":
                break
            current = posixpath.dirname(current)
        self.files[path] = {"content": bytes(content), "mtime": mtime, "mode": mode, "inode": inode}

    @staticmethod
    def writable_content(record):
        """Detach the immutable workspace bytes while keeping all open descriptors aliased."""
        data = record["content"]
        if isinstance(data, bytes):
            data = record["content"] = bytearray(data)
        return data

    def exists(self, path):
        return self.is_dir(path) or self.is_file(path)

    def is_file(self, path):
        return self.lookup(path) is not None

    def is_dir(self, path):
        return path in self.directories

    def stat_info(self, path):
        record = self.lookup(path)
        if record is not None:
            return {"kind": "file", "size": len(record["content"]), "mode": record["mode"],
                    "mtime": record["mtime"], "inode": record.get("inode", self.inodes.get(path, 0))}
        if path in self.directories:
            return {"kind": "dir", "size": 0, "mode": 0o040755,
                    "mtime": self.now // 10**9, "inode": self.inodes.get(path, 0)}
        return None

    def list_children(self, path):
        if path not in self.directories:
            return []
        children = {name for name, _ in self.files.children(self.directories, path)}
        if self.resolver:
            children.update(posixpath.join(path, name) for name in self.resolver.children(path))
        return [(posixpath.basename(name), name in self.directories) for name in sorted(children)]

    def mkdir(self, path):
        return self.files.mkdir(self.directories, path) == 0

    def unlink(self, path):
        return not self.protected(path) and self.files.unlink(self.directories, path, path in self.directories) == 0

    def rename(self, old_path, new_path):
        if self.protected(old_path) or self.protected(new_path):
            return False
        return self.files.rename(self.directories, self.inodes, old_path, new_path) == 0
