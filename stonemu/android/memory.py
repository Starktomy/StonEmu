"""AArch64 mapping operations for the Android 13 guest."""
from ..core.machine import MASK64, PAGE
from ..errors import ExecutionError, Unsupported
from . import ashmem
from .vfs import O_PATH


MREMAP_MAYMOVE = 1
MREMAP_FIXED = 2
MREMAP_DONTUNMAP = 4
MAX_LENGTH = 1 << 40
ADDRESS_MASK = (1 << 56) - 1
# Linux 5.15 UAPI values, including advice which depends on kernel configuration.
MADVISE_VALUES = frozenset((*range(5), *range(8, 24), 100, 101))


def _page_size(length):
    return (length + PAGE - 1) & -PAGE


def _file_cache(android, file):
    """Use a fixed-size buffer. Never resize memory exposed through mem_map_ptr."""
    m = android.m
    cache = file.get("mapped")
    size = _page_size(len(file["content"]))
    if file.get("binder_shared") and not file.get("readonly"):
        # A transferred open file can be mmap'ed by two Unicorn engines. Keep
        # its backing stable while either engine is using mem_map_ptr.
        size = max(size, 16 * 1024 * 1024)
    if cache is not None and len(cache) >= size:
        return cache
    buffers = {id(buf): len(buf) for _, _, buf, _ in m.shared_views if buf is not cache}
    if size + sum(buffers.values()) > m.max_memory:
        raise ExecutionError("shared file backing budget exceeded")
    data = bytearray(size)
    data[:len(file["content"])] = file["content"]
    if cache is not None:
        data[:len(cache)] = cache
        m.replace_shared_buffer(cache, data)
    file["mapped"] = data
    return data


def prepare_binder_file(android, record):
    file = record.get("file", {})
    if ("ashmem" in file or "pipe" in record or "eventfd" in record or
            file.get("mode", 0) & 0o170000 != 0o100000 or file.get("binder_shared")):
        return
    file["binder_shared"] = True
    if file.get("mapped") is not None:
        try:
            _file_cache(android, file)
        except ExecutionError:
            file.pop("binder_shared", None)
            raise


def write_cache(file, offset, data):
    cache = file.get("mapped")
    if cache is not None and offset < len(cache):
        count = min(len(data), len(cache) - offset)
        cache[offset:offset + count] = data[:count]


def trim_cache(file, length):
    cache = file.get("mapped")
    if cache is not None:
        for start in range(length, len(cache), 1 << 20):
            count = min(1 << 20, len(cache) - start)
            cache[start:start + count] = bytes(count)


def read_file(file, offset, length):
    limit = min(len(file["content"]), offset + length)
    cache = file.get("mapped")
    if cache is None or offset >= len(cache):
        return file["content"][offset:limit]
    return cache[offset:limit] + file["content"][len(cache):limit]


def _change_file_views(android, start, end, prot=None):
    """Remove or reprotect an interval without losing either residual file offset."""
    rows = []
    for row in android.file_mmaps:
        base = row["address"]
        stop = base + row["size"]
        if stop <= start or end <= base or prot == row["prot"]:
            rows.append(row)
            continue
        for left, right, bits in ((base, min(start, stop), row["prot"]),
                                  (max(base, start), min(stop, end), prot),
                                  (max(base, end), stop, row["prot"])):
            if left >= right or bits is None:
                continue
            delta = left - base
            rows.append(dict(row, address=left, size=right - left, offset=row["offset"] + delta,
                             length=min(right - left, row["length"] - delta), prot=bits,
                             writable=row["writable"] or bool(bits & 2)))
    if prot is None:
        active = {id(data) for _, _, data, _ in android.m.shared_views}
        for row in android.file_mmaps:
            file = row["file"]
            cache = file.get("mapped")
            if not row["shared"] or cache is None or id(cache) in active:
                continue
            domain = android.binder_domain
            if file.get("binder_shared") and domain is not None and any(
                    data is cache for process in domain.processes for _, _, data, _ in process.android.m.shared_views):
                continue
            file.pop("mapped", None)
    android.file_mmaps = rows


def munmap(android, address, length, *_):
    m = android.m
    address &= ADDRESS_MASK
    size = _page_size(length)
    end = address + size
    if address % PAGE or not length or address < m.mmap_min or end > m.mmap_limit:
        return -22
    spans = [(address, end)]
    if m._reservation(address, size) is None:
        # Ignore already released holes but never unmap a module or harness allocation.
        if any(m._reservation(r.address, r.size) is None for r in m.mapped_spans(address, size)):
            return -22
        spans = [(max(address, r["address"]), min(end, r["address"] + r["size"]))
                 for r in m.reservations if r["address"] < end and address < r["address"] + r["size"]]
    android._sync_file_mmaps(start=address, end=end)
    for start, stop in spans:
        m.unmap(start, stop - start)
    _change_file_views(android, address, end)
    return 0


def mremap(android, address, old_length, new_length, flags, target, *_):
    # Android common 5.15 strips an arm64 tag only from the source pointer.
    result = _remap(android, address & ADDRESS_MASK, old_length, new_length, flags, target)
    android.m.substitute("mremap", address=hex(address), old_length=hex(old_length),
                         new_length=hex(new_length), flags=hex(flags), target=hex(target),
                         result=hex(result))
    return result


def _remap(android, address, old_length, new_length, flags, target):
    m = android.m
    fixed = bool(flags & MREMAP_FIXED)
    keep = bool(flags & MREMAP_DONTUNMAP)
    may_move = bool(flags & MREMAP_MAYMOVE)
    if (flags & ~(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) or
            ((fixed or keep) and not may_move) or (keep and old_length != new_length) or
            address % PAGE or not new_length or
            max(old_length, new_length) > MASK64 - (PAGE - 1)):
        return -22
    old_size, new_size = _page_size(old_length), _page_size(new_length)
    if fixed and (target % PAGE or target + new_size > 1 << 56 or
                  (address < target + new_size and target < address + (old_size or PAGE))):
        return -22
    if new_size > MAX_LENGTH:
        return -12
    item = m._reservation(address, old_size or 1)
    if item is None:
        return -14
    if not old_size and (not may_move or not item.get("shared")):
        return -22
    if new_size <= old_size and not (fixed or keep):
        if new_size < old_size:
            error = munmap(android, address + new_size, old_size - new_size)
            if error:
                return error
        return address
    checked = min(old_size or PAGE, new_size)
    spans = list(m.mapped_spans(address, checked))
    permissions = {r.permissions for r in spans}
    if sum(r.size for r in spans) < checked:
        permissions.add(0)
    if len(permissions) != 1:
        return -14
    prot = permissions.pop()
    shared = initial = None
    store = item.get("store")
    kind = item["backing"]
    try:
        if store is not None:
            offset = item["offset"] + address - item["address"]
            length = len(store["content"]) if kind == "vfs" else len(store["data"])
            if offset + new_size > _page_size(length):
                return -95  # SIGBUS beyond the backing allocation is not simulated.
            if item["shared"]:
                shared = (_file_cache(android, store) if kind == "vfs" else store["data"], offset)
            else:
                def initial(dst, pos, count):
                    for i in range(0, count, 1 << 20):
                        start, n = offset + pos + i, min(count - i, 1 << 20)
                        data = (read_file(store, start, n) if kind == "vfs"
                                else store["data"][start:start + n])
                        m.backend.mem_write(dst + i, bytes(data).ljust(n, b"\0"))
        if fixed:
            dest = m._reservation(target, new_size)
            if not dest and not m._range_free(target, new_size):
                return -12
            if dest and dest["backing"] == "vfs":
                android._sync_file_mmaps(start=target, end=target + new_size)
        elif (old_size and not keep and address + old_size == item["address"] + item["size"]
              and m._range_free(address + old_size, new_size - old_size, minimum=m.mmap_min)):
            target = address
        elif may_move:
            target = m.find_mmap_space(new_size)
        else:
            return -12
        if kind == "vfs" and old_size:
            android._sync_file_mmaps(start=address, end=address + old_size)
        m.remap(address, old_size, target, new_size, prot, keep=keep,
                shared=shared, initial=initial)
        if fixed:
            _change_file_views(android, target, target + new_size)
        if kind == "vfs":
            if old_size and not keep:
                _change_file_views(android, address, address + old_size)
            android.file_mmaps.append(dict(address=target, length=min(new_size, length - offset),
                size=new_size, path=item["path"], offset=offset, fd=item["fd"], prot=prot,
                shared=item["shared"], writable=bool(prot & 2), file=store))
        return target
    except (ExecutionError, MemoryError):
        return -12


def mmap(android, address, length, prot, flags, fd, offset):
    m = android.m
    address &= ADDRESS_MASK
    if not length or length > MAX_LENGTH or prot & ~7 or offset % PAGE:
        return -22
    size = _page_size(length)
    fixed = bool(flags & 0x10)
    if fixed and (not address or address % PAGE):
        return -22
    if flags & 0x20:  # MAP_ANONYMOUS ignores fd.
        if offset:
            return -22
        if flags & ~(0x2 | 0x20 | 0x10 | 0x4000) or not flags & 2:
            raise Unsupported(f"anonymous mmap flags {flags:#x} not modeled")
        if fixed:
            if m._reservation(address, size) is None:
                raise Unsupported(f"MAP_FIXED outside a modeled reservation: {address:#x}+{size:#x}")
            android._sync_file_mmaps(start=address, end=address + size)
        try:
            base = m.mmap_fixed(address, size, prot) if fixed else m.mmap_anonymous(size, prot, hint=address)
        except ExecutionError:
            return -12
        if fixed:
            _change_file_views(android, address, address + size)
        m.substitute("mmap-fixed-anonymous" if fixed else "mmap-anonymous",
                     address=hex(base), length=hex(size), prot=prot, flags=hex(flags), committed=bool(prot))
        return base

    record = android.fds.get(fd)
    if (not record or record.get("directory") or record.get("socket")
            or "file" not in record or record.get("flags", 0) & O_PATH):
        return -9
    file = record["file"]
    if "binder" in record:
        return record["binder"].mmap(address, size, prot, flags, offset)
    if "ashmem" in file:
        return ashmem.mmap(android, file["ashmem"], length, prot, flags, offset)
    if flags & ~(3 | 0x10):
        raise Unsupported(f"VFS mmap flags {flags:#x} not modeled")
    kind = flags & 3
    if kind not in (1, 2):
        return -22
    shared = kind == 1
    mode = record["flags"] & 3
    may_write = not shared or (mode == 2 and not file.get("readonly"))
    if mode == 1 or (prot & 2 and not may_write):
        return -13
    path = record.get("path")
    if offset + size > _page_size(len(file["content"])):
        return -22
    if size > 512 * 1024 * 1024:
        return -12
    if fixed and m._reservation(address, size) is None:
        return -12
    android._sync_file_mmaps(path=path)
    if fixed:
        android._sync_file_mmaps(start=address, end=address + size)

    def populate(base):
        available = min(size, len(file["content"]) - offset)
        for pos in range(0, available, 1 << 20):
            count = min(available - pos, 1 << 20)
            m.write(base + pos, read_file(file, offset + pos, count), force=True)

    try:
        if shared and not hasattr(m.backend, "mem_map_shared"):
            return -95
        cache = _file_cache(android, file) if shared else None
        options = dict(label="vfs-mmap:" + (path or "?"), backing="vfs", max_prot=7 if may_write else 5,
                       shared=cache, offset=offset, populate=None if shared else populate)
        base = (m.mmap_fixed(address, size, prot, **options) if fixed
                else m.mmap_new(size, prot, hint=address, **options))
    except (ExecutionError, MemoryError):
        if shared and not any(row["shared"] and row["file"] is file for row in android.file_mmaps):
            file.pop("mapped", None)
        return -12
    if fixed:
        _change_file_views(android, address, address + size)
    m._reservation(base, size).update(store=file, offset=offset, shared=shared, fd=fd, path=path)
    android.file_mmaps.append({"address": base, "length": length, "size": size,
                               "path": path, "offset": offset, "fd": fd, "prot": prot,
                               "shared": shared, "writable": bool(prot & 2), "file": file})
    m.substitute("vfs-mmap-file", path=path, length=hex(length), prot=prot,
                 flags=hex(flags), shared=shared, offset=offset)
    return base


def mprotect(android, address, length, prot, *_):
    m = android.m
    address &= ADDRESS_MASK
    if address % PAGE or prot & ~7:
        return -22
    if not length:
        return 0
    size = _page_size(length)
    end = address + size
    if end > MASK64:
        return -12
    item = m._reservation(address, size)
    if item:
        if prot & ~item.get("max_prot", 7):
            return -13
    elif any(prot & ~r.get("max_prot", 7) and r["address"] < end and
             address < r["address"] + r["size"] for r in m.reservations):
        return -13
    try:
        m.protect(address, size, prot)
    except ExecutionError:
        return -12
    if android.file_mmaps:
        _change_file_views(android, address, end, prot)
    return 0


def msync(android, address, length, flags, *_):
    address &= ADDRESS_MASK
    if address % PAGE or flags & ~7 or flags & 5 == 5:
        return -22
    end = address + _page_size(length)
    if end > MASK64:
        return -12
    if flags & 4:  # MS_SYNC. The offline VFS has no asynchronous I/O or locked pages.
        android._sync_file_mmaps(start=address, end=end)
    while address < end:
        item = android.m._reservation(address, 1)
        if item is None:
            return -12
        address = item["address"] + item["size"]
    return 0


def madvise(android, address, length, advice, *_):
    m = android.m
    address &= ADDRESS_MASK
    advice &= 0xFFFFFFFF
    if advice not in MADVISE_VALUES or address % PAGE or length > MAX_LENGTH:
        return -22
    if not length:
        return 0
    size = _page_size(length)
    item = m._reservation(address, size)
    if item is None:
        return -12
    if advice in (4, 8) and item["backing"] != "anonymous":
        return -95
    if advice == 4:  # MADV_DONTNEED
        m.discard_pages(address, size)
        m.substitute("madvise-dontneed", address=hex(address), length=hex(size))
    elif advice == 8:  # MADV_FREE can retain content until memory pressure.
        m.substitute("madvise-free-retained", address=hex(address), length=hex(size))
    elif advice in (0, 1, 2, 3):  # NORMAL, RANDOM, SEQUENTIAL, WILLNEED
        m.substitute("madvise-hint", advice=advice, address=hex(address), length=hex(size))
    elif advice in (18, 19):  # MADV_WIPEONFORK and MADV_KEEPONFORK
        wipe = advice == 18
        if wipe and item["backing"] != "anonymous":
            return -22
        if wipe != item.get("wipe_on_fork", False):
            if address != item["address"] or size != item["size"]:
                m._release_reservation(address, size)
                item = dict(item, address=address, size=size)
                m.reservations.append(item)
            item["wipe_on_fork"] = wipe
        m.substitute("madvise-wipe-on-fork", address=hex(address), length=hex(size), enabled=wipe)
    else:
        raise Unsupported(f"madvise advice {advice} not modeled")
    return 0


SYSCALLS = {215: munmap, 216: mremap, 222: mmap, 226: mprotect, 227: msync, 233: madvise}
