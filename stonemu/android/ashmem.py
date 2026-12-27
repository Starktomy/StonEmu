"""Single-process Android ashmem, using the arm64 Linux 5.15 UAPI."""
import struct

from ..errors import ExecutionError
from ..kernel.host import kernel

PAGE = 4096
LIMIT = 64 * 1024 * 1024


def new_area():
    return {"name": b"", "size": 0, "mask": 7, "data": None, "unpinned": []}


def ioctl(m, area, request, arg):
    if request == 0x41007701:  # SET_NAME
        if area["data"] is not None:
            return -22
        area["name"] = m.strn(arg, 256)[:255]
        return 0
    if request == 0x81007702:
        m.write(arg, (area["name"] or b"dev/ashmem") + b"\0")
        return 0
    if request == 0x40087703:  # SET_SIZE
        if area["data"] is not None or arg > LIMIT:
            return -22
        area["size"] = arg
        return 0
    if request == 0x7704:
        return area["size"]
    if request == 0x40087705:  # SET_PROT_MASK can only drop permissions
        if arg & ~area["mask"]:
            return -22
        area["mask"] = arg
        return 0
    if request == 0x7706:
        return area["mask"]
    if request in (0x40087707, 0x40087708, 0x7709):
        if area["data"] is None:
            return -22
        offset, length = struct.unpack("<II", m.read(arg, 8))
        end = offset + length if length else len(area["data"])
        if offset % PAGE or end % PAGE or end > len(area["data"]) or end <= offset:
            return -22
        pages = set(area["unpinned"])
        selected = range(offset // PAGE, end // PAGE)
        if request == 0x7709:
            return int(pages.isdisjoint(selected))
        if request == 0x40087708:
            pages.update(selected)
        else:
            pages.difference_update(selected)
        area["unpinned"] = sorted(pages)
        return 0  # no eviction in the guest model
    return -25


def mmap(android, area, length, prot, flags, offset):
    m = android.m
    size = (length + PAGE - 1) & -PAGE
    total = (area["size"] + PAGE - 1) & -PAGE
    if not total or offset % PAGE or offset + size > total or flags not in (1, 2):
        return -22
    if prot & ~area["mask"]:
        return -13
    if flags == 1 and not hasattr(m.backend, "mem_map_shared"):
        return -95
    if size + sum(r.size for r in m.regions) > m.max_memory:
        return -12
    if area["data"] is None:
        buffers = {id(data): len(data) for _, _, data, _ in m.shared_views}
        for record in android.fds.values():
            data = record.get("file", {}).get("ashmem", {}).get("data")
            if data is not None:
                buffers[id(data)] = len(data)
        if total + sum(buffers.values()) > m.max_memory:
            return -12
        area["data"] = kernel.Pages(total)
    name = area["name"].decode(errors="replace")
    try:
        label = f"ashmem:{name}@{m.find_mmap_space(size):x}"
        address = m.mmap_new(size, prot, label, backing="ashmem", max_prot=area["mask"],
                             shared=area["data"] if flags == 1 else None, offset=offset)
    except ExecutionError:
        return -12
    m._reservation(address, size).update(store=area, offset=offset, shared=flags == 1)
    if flags == 2:
        for pos in range(0, size, 1 << 20):
            n = min(size - pos, 1 << 20)
            m.write(address + pos, area["data"][offset + pos:offset + pos + n], force=True)
    m.substitute("ashmem-map", address=hex(address), length=length, shared=flags == 1)
    return address
