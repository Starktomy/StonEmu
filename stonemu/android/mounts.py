"""Guest filesystem metadata and the Linux AArch64 statfs ABI."""
import posixpath

from ..errors import ArtifactError
from ..kernel.host import kernel


FILESYSTEM_TYPES = {
    "ramfs": 0x858458F6, "tmpfs": 0x01021994, "proc": 0x9FA0, "sysfs": 0x62656572,
    "ext4": 0xEF53, "erofs": 0xE0F5E1E2, "selinuxfs": 0xF97CFF8C,
    "pipefs": 0x50495045, "sockfs": 0x534F434B,
}
def configure(vfs, mounts):
    """Add mount points to the in-memory VFS during environment construction."""
    if not isinstance(mounts, dict) or len(mounts) > 128:
        raise ArtifactError("mounts must be a bounded guest path to filesystem type map")
    for path, fs in mounts.items():
        if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                or len(path) > 4095 or "\0" in path or posixpath.normpath(path) != path):
            raise ArtifactError("mount point must be a normalized absolute guest path")
        if not isinstance(fs, str) or fs not in FILESYSTEM_TYPES or fs in ("pipefs", "sockfs"):
            raise ArtifactError("unsupported guest mount filesystem: " + repr(fs))
        current = path
        while current not in vfs.directories:
            if current in vfs.files:
                raise ArtifactError("mount point is underneath a guest file: " + current)
            vfs.directories.add(current)
            current = posixpath.dirname(current)
        vfs.mounts[path] = fs


def statfs(android, pathname, pointer):
    return kernel.statfs(android, pathname, pointer)


def fstatfs(android, fd, pointer):
    return kernel.fstatfs(android, fd, pointer)


def _escape(path):
    return path.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011").replace("\n", "\\012")


def proc_mounts(vfs, info):
    ids = {path: index for index, path in enumerate(sorted(vfs.mounts), 1)}
    records = []
    for path, index in ids.items():
        fs = vfs.mounts[path]
        if not info:
            records.append(f"none {_escape(path)} {fs} rw 0 0\n")
            continue
        parent = posixpath.dirname(path)
        while parent not in ids:
            parent = posixpath.dirname(parent)
        parent_id = ids[parent] if path != "/" else 0
        records.append(f"{index} {parent_id} 0:{index} / {_escape(path)} rw - {fs} none rw\n")
    return "".join(records).encode()
