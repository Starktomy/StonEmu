"""AArch64 mapping operations for the Android 13 guest."""
from ..core.machine import PAGE
from ..kernel.host import kernel
from ..errors import ExecutionError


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
    data = kernel.Pages(size)
    data[:len(file["content"])] = file["content"]
    if cache is not None:
        data[:len(cache)] = cache[:]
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


read_file = kernel.read_file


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


def _commit_remap(android, item, address, old_size, target, new_size, prot, fixed, keep):
    """Apply a Rust-validated move and rebind the corresponding Unicorn aliases."""
    m = android.m
    shared = initial = None
    store = item.get("store")
    kind = item["backing"]
    try:
        if store is not None:
            offset = item["offset"] + address - item["address"]
            length = len(store["content"]) if kind == "vfs" else len(store["data"])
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
            if dest and dest["backing"] == "vfs":
                android._sync_file_mmaps(start=target, end=target + new_size)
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


def _commit_file_map(android, address, length, prot, flags, fd, offset, record, may_write):
    """Populate a validated file mapping and bind its aliases to Unicorn."""
    m, file, path = android.m, record["file"], record.get("path")
    size = _page_size(length)
    shared, fixed = flags & 3 == 1, bool(flags & 0x10)
    android._sync_file_mmaps(path=path)
    if fixed:
        android._sync_file_mmaps(start=address, end=address + size)

    def populate(base):
        available = min(size, len(file["content"]) - offset)
        for pos in range(0, available, 1 << 20):
            count = min(available - pos, 1 << 20)
            m.write(base + pos, read_file(file, offset + pos, count), force=True)

    try:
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
