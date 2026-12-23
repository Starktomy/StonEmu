"""AArch64 mapping operations for the Android 13 guest."""
from ..core.machine import MASK64, PAGE
from ..errors import ExecutionError


MREMAP_MAYMOVE = 1
MREMAP_FIXED = 2
MREMAP_DONTUNMAP = 4
MAX_LENGTH = 1 << 40


def mremap(m, address, old_length, new_length, flags, target):
    # Android common 5.15 strips an arm64 tag only from the source pointer.
    address &= (1 << 56) - 1
    fixed = bool(flags & MREMAP_FIXED)
    keep = bool(flags & MREMAP_DONTUNMAP)
    may_move = bool(flags & MREMAP_MAYMOVE)
    if (flags & ~(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) or
            ((fixed or keep) and not may_move) or (keep and old_length != new_length) or
            address % PAGE or not old_length or not new_length or
            max(old_length, new_length) > MASK64 - (PAGE - 1)):
        return -22
    old_size = (old_length + PAGE - 1) & -PAGE
    new_size = (new_length + PAGE - 1) & -PAGE
    if fixed and (target % PAGE or target + new_size > 1 << 56 or
                  (address < target + new_size and target < address + old_size)):
        return -22
    if new_size > MAX_LENGTH:
        return -12
    item = m._reservation(address, old_size)
    if item is None:
        return -14
    if item["backing"] != "anonymous":
        return -95  # File and ashmem moves require preserving the backing object.
    if fixed:
        dest = m._reservation(target, new_size)
        if dest is None and target != m.mmap_next:
            return -12
        if dest and dest["backing"] != "anonymous":
            return -95

    if new_size <= old_size and not (fixed or keep):
        if new_size < old_size:
            m.unmap(address + new_size, old_size - new_size)
        return address

    # A growing/moving range must belong to one VMA. Uncommitted spans are PROT_NONE.
    spans = list(m.mapped_spans(address, min(old_size, new_size)))
    permissions = {r.permissions for r in spans}
    if sum(r.size for r in spans) < min(old_size, new_size):
        permissions.add(0)
    if len(permissions) != 1:
        return -14
    prot = permissions.pop()
    try:
        if not (fixed or keep) and address + old_size == item["address"] + item["size"]:
            if m.grow_anonymous(item, new_size - old_size, prot):
                return address
        if not may_move:
            return -12
        if not fixed:
            target = m.mmap_next
        m.move_anonymous(address, old_size, target, new_size, prot, keep=keep)
        return target
    except (ExecutionError, MemoryError):
        return -12
