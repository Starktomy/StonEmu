"""Guest filesystem metadata and the Linux AArch64 statfs ABI."""
from collections import deque
import posixpath
import struct

from ..errors import ArtifactError, ExecutionError
from ..core.machine import PAGE


FILESYSTEM_TYPES = {
    "ramfs": 0x858458F6, "tmpfs": 0x01021994, "proc": 0x9FA0, "sysfs": 0x62656572,
    "ext4": 0xEF53, "erofs": 0xE0F5E1E2, "selinuxfs": 0xF97CFF8C,
    "pipefs": 0x50495045, "sockfs": 0x534F434B,
}
STATFS = struct.Struct("<7Q2i7Q")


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


def filesystem(vfs, path):
    while path not in vfs.mounts:
        path = posixpath.dirname(path)
    return vfs.mounts[path]


def fd_filesystem(vfs, record):
    if "pipe" in record:
        return "pipefs"
    if record.get("socket"):
        return "sockfs"
    return filesystem(vfs, record["path"])


def _write_statfs(machine, pointer, fs):
    if not machine.contains(pointer, STATFS.size, 2):
        return -14  # EFAULT
    # The VFS has no block allocator or backing disk. The allocator counters
    # and fsid are zero. ST_VALID marks the f_flags field as supported.
    machine.write(pointer, STATFS.pack(FILESYSTEM_TYPES[fs], PAGE, 0, 0, 0, 0, 0,
                                      0, 0, 255, PAGE, 0x20, 0, 0, 0, 0))
    return 0


def statfs(android, pathname, pointer):
    m, vfs = android.m, android.vfs
    try:
        raw = m.strn(pathname, 4096)
    except ExecutionError:
        return -14
    if len(raw) == 4096:
        return -36  # ENAMETOOLONG
    if not raw:
        return -2  # ENOENT

    # The guest has a fixed cwd of /. Walk before normalizing so regular
    # files, missing ancestors and trailing slashes get Linux path errors.
    components = deque(raw.decode("utf-8", errors="surrogateescape").split("/"))
    current = "/"
    links = 0
    while components:
        part = components.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            current = posixpath.dirname(current)
            continue
        if len(part.encode("utf-8", errors="surrogateescape")) > 255:
            return -36
        path = posixpath.join(current, part)
        target = vfs.readlink(path)
        if target is not None:
            if not components and vfs.resolver:
                record = vfs.resolver.proc.fd(path)
                if record is not None:
                    return _write_statfs(m, pointer, fd_filesystem(vfs, record))
            links += 1
            if links > 40:
                return -40  # ELOOP
            if target.startswith("/"):
                current = "/"
            components.extendleft(reversed(target.split("/")))
            continue
        if not vfs.is_dir(path):
            if not vfs.is_file(path):
                return -2
            if components:
                return -20  # ENOTDIR
        current = path
    return _write_statfs(m, pointer, filesystem(vfs, current))


def fstatfs(android, fd, pointer):
    record = android.fds.get(fd & 0xFFFFFFFF)
    if record is None:
        return -9  # EBADF
    return _write_statfs(android.m, pointer, fd_filesystem(android.vfs, record))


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
