"""AArch64 calls with strict memory, bounded traces and explicit substitutions."""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from bisect import bisect_right
import math
import struct

import unicorn as u
from unicorn import arm64_const as a

from ..errors import ArtifactError, ExecutionError
from ..debugger import ProbeDebugger
from .backend import UnicornBackend

PAGE = 4096
MASK64 = (1 << 64) - 1
REGISTERS = [getattr(a, "UC_ARM64_REG_X" + str(i)) for i in range(31)]
RESET_REGISTERS = tuple((reg, 0) for reg in (
    *REGISTERS, a.UC_ARM64_REG_NZCV, a.UC_ARM64_REG_FPCR, a.UC_ARM64_REG_FPSR,
    *(getattr(a, f"UC_ARM64_REG_Q{i}") for i in range(32))))


@dataclass(frozen=True)
class Region:
    address: int
    size: int
    permissions: int
    label: str


class Machine:
    def __init__(self, *, max_memory=512 * 1024 * 1024, max_events=200000, trace=False,
                 backend=None, compact_reports=False, stack_size=4 * 1024 * 1024):
        if type(stack_size) is not int or stack_size % PAGE or not 0x20000 <= stack_size <= 64 * 1024 * 1024:
            raise ArtifactError("main stack size must be page aligned and between 128 KiB and 64 MiB")
        self.backend = UnicornBackend() if backend is None else backend
        self.compact_reports = compact_reports
        self._flush_depth = 0
        self._flush_pending = False
        self._running = 0
        self.regions = []
        self.max_memory, self.max_events, self.trace = max_memory, max_events, trace
        self.events, self.substitutions = [], []
        self.event_total = 0
        self.event_overflow = {}
        self._event_budget = None
        self.recent = deque(maxlen=64)
        self._region_index = None
        self._reservation_index = None
        self.callbacks = {}
        self.debugger = ProbeDebugger()
        self.debugger.attach(self)
        self.probes = self.debugger.probes
        self.address_hooks = self.debugger.address_hooks
        self.failure = None
        self.instructions = 0
        self.last_report = None
        self.dynamic_constructors = []
        self.last_nested_report = None
        self.nested_reports = deque(maxlen=64)
        self.event_policy = {"mute_kinds": frozenset(), "aggregate_kinds": frozenset(),
                             "mute_imports": frozenset(), "aggregate_imports": frozenset()}
        self.event_aggregates = {}
        if self.trace:
            self.backend.hook_add(u.UC_HOOK_CODE, self._code)
        self.backend.hook_add(u.UC_HOOK_MEM_INVALID, self._invalid)
        self.backend.hook_add(u.UC_HOOK_INTR, self._interrupt)
        self.syscall = None
        self.scheduler = None
        # Harness addresses, not game offsets. Individual mappings may be moved.
        self.stack = 0x700000000000
        self.stack_size = stack_size
        self.active_stack = (self.stack, self.stack + self.stack_size)
        self.stub_base = 0x710000000000
        self.stub_size = 1024 * 1024
        self.stub_next = self.stub_base
        self.sentinel = self.stub_base + self.stub_size - PAGE
        self.heap = 0x720000000000
        self.heap_size = 32 * 1024 * 1024
        self.heap_next = self.heap
        self.allocations = {}
        self.free_blocks = []
        self.boundary_allocations = {}
        self.tail_target = None
        self.reservations = []
        self.shared_views = []
        self.mmap_min = 0x10000
        self.mmap_base = self.mmap_next = 0x500000000000
        self.mmap_limit = 0x600000000000
        self.tls_region = 0x730000000000
        self.tls = self.tls_region + 0x1000  # TP; bionic well-known slots live at negative/near offsets.
        self.tls_region_size = 0x10000
        self.tls_static_start = 0x3040
        self.tls_static_end = 0x6F00
        self.dtv = self.tls + 0x7000
        self.bionic_tls = self.tls + 0x40
        self.thread = self.tls + 0x9000
        self.map(self.stack, self.stack_size, 3, "harness.stack")
        self.map(self.stub_base, self.stub_size, 5, "harness.stubs")
        self.map(self.heap, self.heap_size, 3, "harness.heap")
        self.map(self.tls_region, self.tls_region_size, 3, "harness.tls")
        self.write(self.sentinel, bytes.fromhex("210020d4"), force=True)  # brk #1: return sentinel.
        self.backend.reg_write(a.UC_ARM64_REG_TPIDR_EL0, self.tls)
        # Arm64 bionic TCB/slots: TP-16 slot -2, TP-8 bionic_tls, TP+0 DTV,
        # TP+8 pthread_internal_t, TP+0x28 stack guard. Offset 768 in the
        # pthread_internal_t is errno_value (confirmed by this API 33 libc).
        self.write(self.tls - 8, struct.pack("<Q", self.bionic_tls))
        self.write(self.tls, struct.pack("<Q", self.dtv))
        self.write(self.tls + 8, struct.pack("<Q", self.thread))
        self.write(self.tls + 0x28, struct.pack("<Q", 0xF123456789ABCDEF))
        self.write(self.thread + 0x2F8, struct.pack("<Q", self.bionic_tls))
        self.configure_thread(1000)

    @property
    def uc(self):
        return self.backend.raw

    def configure_thread(self, pid):
        if type(pid) is not int or not 0 <= pid < 1 << 31:
            raise ArtifactError("thread pid must fit the bionic signed cached-pid field")
        self.write(self.thread + 0x10, struct.pack("<I", pid))
        self.write(self.thread + 0x14, struct.pack("<I", pid))

    def thread_pointer(self):
        return self.backend.reg_read(a.UC_ARM64_REG_TPIDR_EL0)

    def set_thread_pointer(self, value):
        self.backend.reg_write(a.UC_ARM64_REG_TPIDR_EL0, int(value) & MASK64)

    def allocate_thread_context(self, label="harness.thread-tls"):
        """Allocate an independent bionic TLS/pthread block for a deferred thread."""
        base = self.mmap_anonymous(self.tls_region_size, 3, label=label)
        tls = base + 0x1000
        dtv = tls + 0x7000
        bionic_tls = tls + 0x40
        thread = tls + 0x9000
        self.write(tls - 8, struct.pack("<Q", bionic_tls))
        self.write(tls, struct.pack("<Q", dtv))
        self.write(tls + 8, struct.pack("<Q", thread))
        self.write(tls + 0x28, struct.pack("<Q", 0xF123456789ABCDEF))
        self.write(thread + 0x2F8, struct.pack("<Q", bionic_tls))
        return {"base": base, "tls": tls, "dtv": dtv, "bionic_tls": bionic_tls, "thread": thread}

    def map(self, address, size, permissions, label, *, shared=None, offset=0):
        if (type(address) is not int or type(size) is not int or address < 0 or size <= 0 or
                address % PAGE or size % PAGE or address + size >= 1 << 64 or permissions & ~7):
            raise ArtifactError("invalid page mapping")
        if sum(r.size for r in self.regions) + size > self.max_memory:
            raise ArtifactError("machine memory budget exceeded")
        if any(address < r.address + r.size and r.address < address + size for r in self.regions):
            raise ArtifactError(f"overlapping mapping: {label} @{address:#x}")
        if shared is None:
            self._map_private(address, size, permissions)
        else:
            self.backend.mem_map_shared(address, size, permissions, shared, offset)
            self.shared_views.append((address, address + size, shared, offset))
        self.regions.append(Region(address, size, permissions, label))
        self._region_index = None

    def _map_private(self, address, size, permissions, views=()):
        if views or (self.mmap_min <= address < self.mmap_limit and size >= 8 << 20
                     and hasattr(self.backend, "mem_map_private")):
            try:
                self.backend.mem_map_private(address, size, permissions, views)
            except (MemoryError, u.UcError) as error:
                raise ExecutionError("private mapping allocation failed") from error
        else:
            self.backend.mem_map(address, size, permissions)

    def restore_region(self, region):
        for start, end, data, offset in self.shared_views:
            if start <= region.address and region.address + region.size <= end:
                self.backend.mem_map_shared(region.address, region.size, region.permissions,
                                            data, offset + region.address - start)
                return
        self._map_private(region.address, region.size, region.permissions)

    def replace_shared_buffer(self, old, new):
        changed = [r for r in self.regions
                   if (view := self._shared_backing(r)) and view[0] is old]
        rebound = []
        try:
            for r in changed:
                offset = self._shared_backing(r)[1]
                self.backend.mem_unmap(r.address, r.size)
                try:
                    self.backend.mem_map_shared(r.address, r.size, r.permissions, new, offset)
                except Exception:
                    self.restore_region(r)
                    raise
                rebound.append(r)
        except Exception:
            for r in rebound:
                self.backend.mem_unmap(r.address, r.size)
                self.restore_region(r)
            raise
        self.shared_views = [(start, stop, new if data is old else data, offset)
                             for start, stop, data, offset in self.shared_views]
        self.flush()

    def _remove_shared_views(self, address, end):
        remaining = []
        for start, stop, data, offset in self.shared_views:
            if start >= end or stop <= address:
                remaining.append((start, stop, data, offset))
                continue
            if start < address:
                remaining.append((start, address, data, offset))
            if stop > end:
                remaining.append((end, stop, data, offset + end - start))
        self.shared_views = remaining

    def _indexed_regions(self):
        if self._region_index is None:
            ordered = sorted(self.regions, key=lambda r: r.address)
            self._region_index = ([r.address for r in ordered], ordered)
            self._last_region = None
        return self._region_index

    def contains(self, address, size=1, permissions=0):
        if not isinstance(address, int) or not isinstance(size, int) or size < 0 or address < 0:
            return False
        if size == 0:
            return True
        end = address + size
        starts, ordered = self._indexed_regions()
        last = self._last_region
        if last is not None and last.address <= address and end <= last.address + last.size:
            return last.permissions & permissions == permissions
        index = bisect_right(starts, address) - 1
        if index < 0:
            return False
        cursor = address
        while index < len(ordered):
            region = ordered[index]
            if region.address > cursor or region.permissions & permissions != permissions:
                return False
            if cursor >= region.address + region.size:
                return False
            cursor = region.address + region.size
            if cursor >= end:
                self._last_region = region
                return True
            index += 1
        return False

    def _exec_overlaps(self, address, end):
        starts, ordered = self._indexed_regions()
        last = self._last_region
        if last is not None and last.address <= address and end <= last.address + last.size:
            return bool(last.permissions & 4)
        index = max(0, bisect_right(starts, address) - 1)
        while index < len(ordered):
            region = ordered[index]
            if region.address >= end:
                return False
            if region.address < end and region.address + region.size > address and region.permissions & 4:
                return True
            index += 1
        return False

    def _reservation(self, address, size):
        if self._reservation_index is None:
            ordered = sorted(self.reservations, key=lambda item: item["address"])
            self._reservation_index = ([item["address"] for item in ordered], ordered)
        starts, ordered = self._reservation_index
        index = bisect_right(starts, address) - 1
        if index < 0:
            return None
        item = ordered[index]
        if item["address"] <= address and address + size <= item["address"] + item["size"]:
            return item
        return None

    def _range_free(self, address, size, *, minimum=None):
        end = address + size
        return ((self.mmap_base if minimum is None else minimum) <= address and end <= self.mmap_limit and
                not any(r.address < end and address < r.address + r.size for r in self.regions) and
                not any(item["address"] < end and address < item["address"] + item["size"]
                        for item in self.reservations))

    def find_mmap_space(self, size):
        """Keep the normal replay order, then search holes when the cursor cannot fit."""
        if type(size) is not int or size <= 0 or size % PAGE:
            raise ExecutionError("reservation size must be page aligned")
        if self._range_free(self.mmap_next, size):
            return self.mmap_next
        occupied = [(r.address, r.address + r.size) for r in self.regions]
        occupied.extend((r["address"], r["address"] + r["size"]) for r in self.reservations)
        address = self.mmap_base
        for start, end in sorted(occupied):
            if start >= address + size:
                break
            address = max(address, end)
        if address + size <= self.mmap_limit:
            return address
        raise ExecutionError("mmap virtual address budget exhausted")

    def reserve(self, size, label, *, backing="anonymous", hint=0):
        if type(size) is not int or size <= 0 or size % PAGE:
            raise ExecutionError("reservation size must be page aligned")
        hint &= -PAGE
        address = hint if hint and self._range_free(hint, size, minimum=self.mmap_min) else self.find_mmap_space(size)
        self.mmap_next = max(self.mmap_next, address + size)
        item = {"address": address, "size": size, "label": label, "backing": backing}
        self.reservations.append(item)
        self._reservation_index = None
        return address

    def _release_reservation(self, address, size):
        """Drop only the specified subrange. A released hole is distinct from PROT_NONE."""
        item = self._reservation(address, size)
        if item is None:
            raise ExecutionError("unmap outside an mmap reservation")
        start, stop = item["address"], item["address"] + item["size"]
        end = address + size
        self.reservations.remove(item)
        if start < address:
            self.reservations.append(dict(item, size=address - start))
        if end < stop:
            right = dict(item, address=end, size=stop - end)
            if "offset" in right:
                right["offset"] += end - start
            self.reservations.append(right)
        self._reservation_index = None

    def mmap_anonymous(self, size, permissions, *, label="mmap", hint=0):
        return self.mmap_new(size, permissions, label, backing="anonymous", hint=hint)

    def mmap_new(self, size, permissions, label, *, backing, shared=None, offset=0, max_prot=7,
                 hint=0, populate=None):
        """Allocate a guest mapping. Only untouched anonymous PROT_NONE pages may stay sparse."""
        if max_prot & ~7 or permissions & ~max_prot:
            raise ExecutionError("invalid mmap permissions")
        cursor = self.mmap_next
        address = self.reserve(size, label, backing=backing, hint=hint)
        if max_prot != 7:
            self.reservations[-1]["max_prot"] = max_prot
        if backing == "anonymous" and not permissions:
            return address
        mapped = False
        try:
            if sum(r.size for r in self.regions) + size > self.max_memory:
                raise ExecutionError("machine memory budget exceeded by mmap commit")
            self.map(address, size, permissions, label, shared=shared, offset=offset)
            mapped = True
            if populate is not None:
                populate(address)
        except Exception:
            if mapped:
                self._clear_pages(address, size)
            self._release_reservation(address, size)
            self.mmap_next = cursor
            raise
        return address

    def mmap_fixed(self, address, size, permissions, *, label="mmap-fixed", backing="anonymous",
                   shared=None, offset=0, max_prot=7, populate=None):
        """Replace part of a reservation, restoring its mappings if installation fails."""
        if max_prot & ~7 or permissions & ~max_prot:
            raise ExecutionError("invalid mmap permissions")
        if (type(address) is not int or type(size) is not int or address <= 0 or size <= 0 or
                address % PAGE or size % PAGE or address + size >= 1 << 64):
            raise ExecutionError("invalid fixed mmap range")
        item = self._reservation(address, size)
        if item is None:
            raise ExecutionError("MAP_FIXED outside an mmap reservation")
        committed = bool(permissions) or backing != "anonymous"
        replaced = list(self.mapped_spans(address, size))
        if committed and sum(r.size for r in self.regions) - sum(r.size for r in replaced) + size > self.max_memory:
            raise ExecutionError("machine memory budget exceeded by fixed mmap")
        saved = self._save_mapped_spans(replaced)
        if replaced:
            self._clear_pages(address, size)
        mapped = False
        try:
            if committed:
                self.map(address, size, permissions, label, shared=shared, offset=offset)
                mapped = True
                if populate is not None:
                    populate(address)
        except Exception:
            if mapped:
                self._clear_pages(address, size)
            self._restore_mapped_spans(saved)
            raise
        if item["backing"] != "anonymous" or backing != "anonymous" or item.get("wipe_on_fork"):
            self._release_reservation(address, size)
            self.reservations.append(dict(address=address, size=size, label=label, backing=backing, max_prot=max_prot))
            self._reservation_index = None
        return address

    def _clear_pages(self, address, size):
        """Remove committed spans and shared views, independently of virtual reservations."""
        end = address + size
        updated, removed = [], []
        for region in self.regions:
            start, stop = region.address, region.address + region.size
            if stop <= address or start >= end:
                updated.append(region)
                continue
            first, last = max(start, address), min(stop, end)
            removed.append((first, last - first))
            if start < first:
                updated.append(Region(start, first - start, region.permissions, region.label))
            if last < stop:
                updated.append(Region(last, stop - last, region.permissions, region.label))
        for first, length in removed:
            self.backend.mem_unmap(first, length)
        self._remove_shared_views(address, end)
        self.regions = sorted(updated, key=lambda r: r.address)
        self._region_index = None
        self.flush()

    def _protect_mapped(self, address, size, permissions):
        end = address + size
        starts, ordered = self._indexed_regions()
        first = bisect_right(starts, address) - 1
        last = bisect_right(starts, end - 1)
        touched = ordered[first:last]
        changed = any(r.permissions != permissions for r in touched)
        if not changed and len(touched) == 1:
            return
        # Only the touched interval and its two neighbours can split or merge.
        lo, hi = max(0, first - 1), min(len(ordered), last + 1)
        updated = []
        for region in ordered[lo:hi]:
            start, stop = region.address, region.address + region.size
            if stop <= address or start >= end:
                updated.append(region)
                continue
            cuts = [(start, min(stop, address)), (max(start, address), min(stop, end)),
                    (max(start, end), stop)]
            for first, last in cuts:
                if first < last:
                    bits = permissions if first >= address and last <= end else region.permissions
                    updated.append(Region(first, last - first, bits, region.label))
        merged = []
        for region in updated:
            if (merged and merged[-1].address + merged[-1].size == region.address
                    and merged[-1].permissions == region.permissions and merged[-1].label == region.label
                    and self._reservation(merged[-1].address, 1) is self._reservation(region.address, 1)):
                previous = merged.pop()
                region = Region(previous.address, previous.size + region.size, region.permissions, region.label)
            merged.append(region)
        if changed:
            self.backend.mem_protect(address, size, permissions)
        ordered[lo:hi] = merged
        starts[lo:hi] = [r.address for r in merged]
        self.regions = ordered
        self._last_region = None
        # The backend enforces data permissions. Translated code only needs
        # invalidation when executable pages enter or leave the protected range.
        if changed and (permissions & 4 or any(r.permissions & 4 for r in touched)):
            self.flush()

    def protect(self, address, size, permissions):
        if (type(address) is not int or type(size) is not int or type(permissions) is not int or
                address < 0 or size <= 0 or address % PAGE or size % PAGE or
                address + size >= 1 << 64 or permissions & ~7):
            raise ExecutionError("invalid protect range")
        if self.contains(address, size):
            self._protect_mapped(address, size, permissions)
            return
        end = address + size
        reservation = self._reservation(address, size)
        if reservation is not None:
            # Plan spans before mutating the index. A sparse reservation can be terabytes.
            starts, ordered = self._indexed_regions()
            cursor, holes, mapped = address, [], []
            index = max(0, bisect_right(starts, address) - 1)
            while index < len(ordered) and ordered[index].address < end:
                region = ordered[index]
                index += 1
                stop = min(end, region.address + region.size)
                if stop <= cursor:
                    continue
                if region.address > cursor:
                    holes.append((cursor, region.address - cursor))
                    cursor = region.address
                if mapped and mapped[-1][1] == cursor:
                    mapped[-1] = (mapped[-1][0], stop)
                else:
                    mapped.append((cursor, stop))
                cursor = stop
            if cursor < end:
                holes.append((cursor, end - cursor))
            if permissions and sum(r.size for r in ordered) + sum(n for _, n in holes) > self.max_memory:
                raise ExecutionError("machine memory budget exceeded by mmap commit")
            with self.batch_updates():
                if permissions:
                    for start, length in holes:
                        self.map(start, length, permissions, reservation["label"])
                    if mapped:
                        self._protect_mapped(address, size, permissions)
                    elif permissions & 4:
                        self.flush()
                else:
                    for start, stop in mapped:
                        self._protect_mapped(start, stop - start, 0)
            return
        raise ExecutionError("protect range is not fully mapped")

    def unmap(self, address, size):
        if (type(address) is not int or type(size) is not int or address < 0 or size <= 0 or
                address % PAGE or size % PAGE or address + size >= 1 << 64):
            raise ExecutionError("invalid unmap range")
        if self._reservation(address, size) is None:
            raise ExecutionError("unmap outside an mmap reservation")
        self._clear_pages(address, size)
        self._release_reservation(address, size)

    def mapped_spans(self, address, size):
        """Committed parts of a range, clipped and sorted without walking sparse pages."""
        starts, ordered = self._indexed_regions()
        index = max(0, bisect_right(starts, address) - 1)
        end = address + size
        while index < len(ordered) and ordered[index].address < end:
            r = ordered[index]
            start, stop = max(address, r.address), min(end, r.address + r.size)
            if start < stop:
                yield Region(start, stop - start, r.permissions, r.label)
            index += 1

    def _copy_mapping(self, src, dst, size):
        for offset in range(0, size, 1 << 20):
            data = self.backend.mem_read(src + offset, min(1 << 20, size - offset))
            self.backend.mem_write(dst + offset, data)

    def _save_mapped_spans(self, spans):
        pin = getattr(self.backend, "private_views", None)
        saved = []
        for region in spans:
            view = self._shared_backing(region)
            private = pin(region.address, region.size) if pin and not view else ()
            chunks = [] if view or private else [
                self.backend.mem_read(region.address + pos, min(1 << 20, region.size - pos))
                for pos in range(0, region.size, 1 << 20)]
            saved.append((region, view, private, chunks))
        return saved

    def _restore_mapped_spans(self, saved):
        for region, view, private, chunks in saved:
            if private:
                self._map_private(region.address, region.size, region.permissions, private)
                self.regions.append(region)
                self._region_index = None
                continue
            buf, offset = view or (None, 0)
            self.map(region.address, region.size, region.permissions, region.label, shared=buf, offset=offset)
            for index, chunk in enumerate(chunks):
                self.backend.mem_write(region.address + (index << 20), chunk)

    def _move_spans(self, spans, delta, limit, shared, initial, reuse=()):
        """Install at the destination before releasing the source. Only committed spans are copied."""
        created = []
        try:
            for r in spans:
                dst = r.address + delta
                if shared is not None:
                    data, offset = shared
                    self.backend.mem_map_shared(dst, r.size, r.permissions, data, offset)
                else:
                    self._map_private(dst, r.size, r.permissions, reuse)
                created.append(Region(dst, r.size, r.permissions, r.label))
                if shared is None:
                    size = max(0, min(r.size, limit - r.address))
                    if not reuse:
                        self._copy_mapping(r.address, dst, size)
                    if initial and size < r.size:
                        initial(dst + size, size, r.size - size)
        except Exception:
            for r in created:
                self.backend.mem_unmap(r.address, r.size)
            raise
        return created

    def remap(self, address, old_size, target, new_size, permissions, *,
              keep=False, shared=None, initial=None):
        """Relocate one validated guest interval. Keep backing buffers pinned through rollback."""
        source = self._reservation(address, old_size or 1)
        inplace = address == target
        dest = None if inplace else self._reservation(target, new_size)
        end = address + old_size
        if not source or (inplace and not self._range_free(end, new_size - old_size, minimum=self.mmap_min)):
            raise ExecutionError("invalid remap range")
        if not inplace and ((not dest and not self._range_free(target, new_size))
                            or (address < target + new_size and target < end)):
            raise ExecutionError("invalid remap destination")
        old = list(self.mapped_spans(address, old_size)) if old_size else []
        replaced = list(self.mapped_spans(target, new_size)) if dest else []
        sparse = source["backing"] == "anonymous" and not permissions
        limit = address + min(old_size, new_size)
        planned = ([Region(r.address, min(r.size, limit - r.address), 0, r.label)
                    for r in old if r.address < limit] if sparse else
                   [Region(address, new_size, permissions, source["label"])])
        used = sum(r.size for r in self.regions) - sum(r.size for r in replaced)
        if not keep or sparse:
            used -= sum(r.size for r in old)
        if used + sum(r.size for r in planned) > self.max_memory:
            raise ExecutionError("machine memory budget exceeded by remap")
        if inplace:
            if not sparse:
                length = new_size - old_size
                buffer, offset = shared or (None, 0)
                self.map(end, length, permissions, source["label"], shared=buffer, offset=offset + old_size)
                try:
                    if initial:
                        initial(end, old_size, length)
                except Exception:
                    self._clear_pages(end, length)
                    raise
                if buffer is not None:
                    # Keep one continuous alias through protection merges and checkpoints.
                    base = source["address"]
                    self._remove_shared_views(base, address + new_size)
                    self.shared_views.append((base, address + new_size, buffer, source["offset"]))
            source["size"] += new_size - old_size
        else:
            # Only a populated FIXED destination needs backup. Retain shared aliases by reference.
            pin = getattr(self.backend, "private_views", None)
            reuse = ()
            if pin and not keep and not sparse and shared is None:
                reuse = pin(address, min(old_size, new_size))
            saved = self._save_mapped_spans(replaced)
            if replaced:
                self._clear_pages(target, new_size)
            try:
                created = self._move_spans(planned, target - address, limit, shared, initial, reuse)
            except Exception:
                self._restore_mapped_spans(saved)
                raise
            if old_size and (not keep or sparse):
                self._clear_pages(address, old_size)
            elif keep and old_size and shared is None:
                if initial:
                    initial(address, 0, old_size)
                else:
                    self.discard_pages(address, old_size)
            if old_size and not keep:
                self._release_reservation(address, old_size)
            if dest:
                self._release_reservation(target, new_size)
            moved = dict(source, address=target, size=new_size)
            if "offset" in moved:
                moved["offset"] += address - source["address"]
            self.reservations.append(moved)
            self.regions.extend(created)
            if shared is not None:
                self.shared_views.append((target, target + new_size, *shared))
            self._region_index = self._reservation_index = None
        self.mmap_next = max(self.mmap_next, target + new_size)
        self.flush()

    def discard_pages(self, address, size):
        """Zero anonymous pages inside an mmap reservation (MADV_DONTNEED semantics)."""
        if (type(address) is not int or type(size) is not int or address < 0 or size <= 0 or
                address % PAGE or size % PAGE or address + size >= 1 << 64):
            raise ExecutionError("invalid discard range")
        item = self._reservation(address, size)
        if item is None or item["backing"] != "anonymous":
            raise ExecutionError("discard outside an mmap reservation")
        for region in self.mapped_spans(address, size):
            for offset in range(0, region.size, 1 << 20):
                chunk = min(1 << 20, region.size - offset)
                self.write(region.address + offset, bytes(chunk), force=True)

    def read(self, address, size):
        if not self.contains(address, size, 1):
            raise ExecutionError(f"read outside readable mapping: {address:#x}+{size:#x}")
        if not size:
            return b""
        return bytes(self.backend.mem_read(address, size))

    def write(self, address, data, *, force=False):
        data = bytes(data)
        if not self.contains(address, len(data), 0 if force else 2):
            raise ExecutionError(f"write outside writable mapping: {address:#x}+{len(data):#x}")
        if not data:
            return
        self.backend.mem_write(address, data)
        if data and self._exec_overlaps(address, address + len(data)):
            self.flush()

    def rq(self, address):
        return struct.unpack("<Q", self.read(address, 8))[0]

    def wq(self, address, value):
        self.write(address, struct.pack("<Q", value & MASK64))

    def reg(self, index):
        if not 0 <= index <= 30:
            raise ArtifactError("AArch64 register index outside x0..x30")
        return self.backend.reg_read(REGISTERS[index])

    def set_reg(self, index, value):
        self.backend.reg_write(REGISTERS[index], int(value) & MASK64)

    def cstr(self, address, limit=1024 * 1024):
        if not address:
            raise ExecutionError("NULL C string")
        out = bytearray()
        while len(out) < limit:
            at = address + len(out)
            size = min(limit - len(out), PAGE - at % PAGE)
            part = self.read(at, size)
            end = part.find(b"\0")
            if end >= 0:
                return bytes(out) + part[:end]
            out += part
        raise ExecutionError("unterminated or oversized C string")

    def strn(self, address, size):
        """Read at most size bytes, stopping before a NUL or a mapping boundary."""
        if not 0 <= size <= 16 * 1024 * 1024:
            raise ExecutionError("bounded string size limit")
        out = bytearray()
        while len(out) < size:
            at = address + len(out)
            count = min(size - len(out), PAGE - at % PAGE)
            part = self.read(at, count)
            end = part.find(b"\0")
            if end >= 0:
                return bytes(out) + part[:end]
            out += part
        return bytes(out)

    def alloc(self, value):
        if isinstance(value, int) and not 0 <= value <= 16 * 1024 * 1024:
            raise ExecutionError("allocation resource limit")
        data = bytes(value) if isinstance(value, int) else bytes(value)
        if len(data) > 16 * 1024 * 1024:
            raise ExecutionError("allocation resource limit")
        n = max(16, (len(data) + 15) & ~15)
        address = None
        for i, (ptr, size) in enumerate(self.free_blocks):
            if size >= n:
                address = ptr
                del self.free_blocks[i]
                if size > n:
                    self.free_blocks.append((ptr + n, size - n))
                break
        if address is None:
            address = self.heap_next
            if n > self.heap + self.heap_size - address:
                raise ExecutionError("harness heap exhausted")
            self.heap_next += n
        self.allocations[address] = n
        self.write(address, data + bytes(n - len(data)))
        return address

    def alloc_boundary(self, value, label):
        """Allocate a declared runtime-boundary object whose guest free is audited, not fatal."""
        if not isinstance(label, str) or not label or len(label) > 128:
            raise ArtifactError("boundary allocation label must be a bounded string")
        address = self.alloc(value)
        self.boundary_allocations[address] = label
        return address

    def free(self, address):
        if not address:
            return
        if address in self.boundary_allocations:
            self.event("boundary-free-ignored", address=hex(address), label=self.boundary_allocations[address])
            return
        if address not in self.allocations:
            raise ExecutionError("free of unknown or already freed allocation")
        data = self.allocations.pop(address)
        self.free_blocks.append((address, data))

    @staticmethod
    def _name_set(values, label):
        if isinstance(values, str):
            values = (values,)
        if not isinstance(values, (tuple, list, set, frozenset)):
            raise ArtifactError(label + " must be a collection of names")
        values = tuple(values)
        if len(values) > 256 or any(not isinstance(v, str) or not v or len(v) > 128 for v in values):
            raise ArtifactError(label + " must be bounded nonempty strings")
        return frozenset(values)

    def configure_events(self, *, mute_kinds=(), aggregate_kinds=(), mute_imports=(), aggregate_imports=()):
        """Optionally suppress/aggregate noisy events while keeping event_total accounting."""
        self.event_policy = {
            "mute_kinds": self._name_set(mute_kinds, "mute_kinds"),
            "aggregate_kinds": self._name_set(aggregate_kinds, "aggregate_kinds"),
            "mute_imports": self._name_set(mute_imports, "mute_imports"),
            "aggregate_imports": self._name_set(aggregate_imports, "aggregate_imports"),
        }
        return dict(self.event_policy)

    def _event_aggregate_key(self, kind, fields):
        policy = self.event_policy
        if kind == "import":
            name = fields.get("name")
            if name in policy["mute_imports"] or name in policy["aggregate_imports"]:
                return "import:" + str(name)
        if kind in policy["mute_kinds"] or kind in policy["aggregate_kinds"]:
            return "event:" + kind
        return None

    def _event_aggregate_delta(self, start):
        return {key: count - start.get(key, 0)
                for key, count in self.event_aggregates.items()
                if count != start.get(key, 0)}

    def event(self, kind, **fields):
        if self._event_budget is not None and self.event_total >= self._event_budget:
            raise ExecutionError("event budget exceeded")
        self.event_total += 1
        aggregate = self._event_aggregate_key(kind, fields)
        if aggregate is not None:
            self.event_aggregates[aggregate] = self.event_aggregates.get(aggregate, 0) + 1
            return False
        if len(self.events) >= self.max_events:
            self.event_overflow[kind] = self.event_overflow.get(kind, 0) + 1
            return False
        self.events.append({"kind": kind, **fields})
        return True

    def substitute(self, kind, **fields):
        item = {"kind": kind, **fields}
        if self.event("substitution", model=kind, **fields):
            self.substitutions.append(item)

    def add_hook(self, kind, callback, *, begin=1, end=0, flush=True):
        """Register a backend hook and invalidate cached translations by default."""
        if not callable(callback):
            raise ArtifactError("hook callback must be callable")
        handle = self.backend.hook_add(kind, callback, begin=begin, end=end)
        if flush:
            self.flush()
        return handle

    def add_code_hook(self, callback, *, begin=1, end=0, flush=True):
        return self.add_hook(u.UC_HOOK_CODE, callback, begin=begin, end=end, flush=flush)

    def remove_hook(self, handle, *, flush=True):
        self.backend.hook_del(handle)
        if flush:
            self.flush()

    def enable_trace(self, *, max_recent=4096):
        """Enable instruction hooks/recent PCs on an existing machine with a larger ring."""
        if type(max_recent) is not int or not 1 <= max_recent <= 1_000_000:
            raise ArtifactError("max_recent must be a bounded positive integer")
        self.recent = deque(self.recent, maxlen=max_recent)
        if not self.trace:
            self.trace = True
            self.backend.hook_add(u.UC_HOOK_CODE, self._code)
            self.flush()

    def set_recent_capacity(self, max_recent):
        if type(max_recent) is not int or not 1 <= max_recent <= 1_000_000:
            raise ArtifactError("max_recent must be a bounded positive integer")
        self.recent = deque(list(self.recent)[-max_recent:], maxlen=max_recent)

    def flush(self):
        if self._flush_depth and not self._running:
            self._flush_pending = True
        else:
            self.backend.flush_tb()

    def _commit_flush(self):
        if self._flush_pending:
            self.backend.flush_tb()
            self._flush_pending = False

    @contextmanager
    def batch_updates(self):
        """Coalesce translation cache invalidations during setup, never across execution."""
        self._flush_depth += 1
        try:
            yield
        finally:
            self._flush_depth -= 1
            if not self._flush_depth:
                self._commit_flush()

    def _call_outcome(self, pc, timeout, max_instructions, *, scheduled_stop=None):
        returned = pc == self.sentinel and self.failure is None
        suspended = scheduled_stop is not None and self.failure is None
        if returned:
            reason = "return"
        elif suspended:
            reason = scheduled_stop
        elif self.failure is not None:
            reason = "event_budget" if "event budget exceeded" in self.failure else "error"
        else:
            query = getattr(self.backend, "timed_out", None)
            reason = ("timeout" if query() else "instruction_budget") if query else "execution_budget"
            self.failure = f"{reason.replace('_', ' ')} reached before return at pc={pc:#x}"
        details = {"ok": returned or suspended, "returned": returned, "stop_reason": reason,
                   "budget": {"timeout": timeout, "max_instructions": max_instructions}}
        if not returned and self.dynamic_constructors:
            details["dynamic_constructor"] = self.dynamic_constructors[-1].copy()
        return details

    def _execute(self, address, timeout, max_instructions):
        self._commit_flush()
        self._running += 1
        try:
            if self.scheduler:
                return self.scheduler.run(address, timeout, max_instructions)
            else:
                self.backend.emu_start(address, self.sentinel, timeout=max(1, int(timeout * 1_000_000)),
                                       count=max_instructions)
        finally:
            self._running -= 1

    def stub(self, name, function, *, provenance="ABI model"):
        return self.stub_table([(name, function)], provenance=provenance)[0]

    def stub_table(self, entries, *, provenance):
        """Install consecutive ABI stubs in one code write, preserving slot padding."""
        end = self.stub_next + 16 * len(entries)
        if end > self.sentinel:
            raise ExecutionError("stub pool exhausted")
        addresses = range(self.stub_next, end, 16)
        # Trace mode dispatches directly from _code. Otherwise use BRK #0.
        if not self.trace and entries:
            size = end - self.stub_next - 12
            code = bytearray(self.read(self.stub_next, size)) if size > 4 else bytearray(4)
            for offset in range(0, size, 16):
                struct.pack_into("<I", code, offset, 0xD4200000)
            self.write(self.stub_next, code, force=True)
        for address, (name, function) in zip(addresses, entries):
            self.callbacks[address] = self._stub_callback(name, function, provenance)
        self.stub_next = end
        return addresses

    @staticmethod
    def _stub_callback(name, function, provenance):
        def invoke(machine):
            machine.event("import", name=name, lr=hex(machine.reg(30)), provenance=provenance)
            machine.tail_target = None
            result = function(machine)
            target = machine.tail_target
            machine.tail_target = None
            if target is not None:
                if not isinstance(target, int) or not 0 <= target < 1 << 64:
                    raise ArtifactError("tail call target must be an unsigned 64-bit address")
                machine.backend.reg_write(a.UC_ARM64_REG_PC, target)
                return
            if result is not None:
                machine.set_reg(0, result)
            machine.backend.reg_write(a.UC_ARM64_REG_PC, machine.reg(30))

        return invoke

    def tail_call(self, address):
        """Request the active import stub to branch to address (preserving LR)."""
        if not isinstance(address, int) or not 0 <= address < 1 << 64 or address % 4:
            raise ArtifactError("tail call target must be an aligned 64-bit address")
        self.tail_target = address

    def nested_stack_pointer(self, argument_bytes=0):
        """Reserve outgoing arguments below SP, confined to the active thread stack."""
        sp = self.backend.reg_read(a.UC_ARM64_REG_SP)
        base, end = self.active_stack
        # SP already reflects any outer call frames. Leave space for a callee frame.
        nested = (sp - max(16, argument_bytes) - 0x100) & ~15
        if (sp > end or nested < base + PAGE or
                not self.contains(nested - PAGE, sp - nested + PAGE, 2)):
            raise ExecutionError("nested native call stack window exhausted")
        return nested

    def call_nested(self, address, args=(), *, timeout=10, max_instructions=1_000_000,
                    stack_pointer=None, registers=None, reset_registers=False,
                    stack_values=()):
        """Call a guest callback from inside a hook/stub while preserving caller registers."""
        if not self.contains(address, 4, 4) or address % 4:
            raise ArtifactError("call entry is not aligned executable memory")
        if not 0 < timeout <= 3600 or not 1 <= max_instructions <= 4_000_000_000:
            raise ArtifactError("invalid call execution budget")
        if len(args) + len(stack_values) > 64:
            raise ArtifactError("nested callback argument count limit")
        placed, stack = [], []
        gp = fp = 0
        for raw in args:
            # Plain integers bind general-purpose registers; explicit
            # ("x", int), ("f", float), ("d", float) tuples select the bank.
            tag, value = raw if isinstance(raw, tuple) and len(raw) == 2 else ("x", raw)
            if tag not in ("x", "f", "d"):
                raise ArtifactError("nested callback argument tag must be x, f or d")
            if tag == "x":
                if type(value) is not int or not -(1 << 64) <= value < 1 << 64:
                    raise ArtifactError("nested general argument must be a 64-bit integer")
                if gp < 8:
                    placed.append(("x", gp, value & MASK64))
                    gp += 1
                else:
                    stack.append(value & MASK64)
                continue
            try:
                if type(value) not in (int, float) or not math.isfinite(value):
                    raise ArtifactError("nested floating argument must be a finite number")
                encoded = struct.pack("<f" if tag == "f" else "<d", float(value))
            except OverflowError as error:
                raise ArtifactError("nested floating argument out of range") from error
            bits = int.from_bytes(encoded, "little")
            if fp < 8:
                placed.append((tag, fp, bits))
                fp += 1
            else:
                stack.append(bits)
        checked_registers = []
        if registers is not None:
            if not isinstance(registers, dict):
                raise ArtifactError("nested registers must be a mapping")
            for register, value in registers.items():
                if (type(register) is not int or type(value) is not int or
                        not -(1 << 64) <= value < 1 << 64):
                    raise ArtifactError("nested register writes must be 64-bit integers")
                checked_registers.append((register, value & MASK64))
        if stack_values:
            for value in stack_values:
                if type(value) is not int or not -(1 << 64) <= value < 1 << 64:
                    raise ArtifactError("nested stack values must be 64-bit integers")
                stack.append(value & MASK64)
        if stack and (stack_pointer is None or not self.contains(stack_pointer, len(stack) * 8, 2)):
            raise ArtifactError("nested callback stack arguments are not writable memory")
        if stack_pointer is None or not self.contains(stack_pointer, 16, 2) or stack_pointer % 16:
            raise ArtifactError("nested callback stack pointer is not aligned writable memory")
        if self._running:
            if self.scheduler:
                raise ExecutionError("nested host-driven calls are unavailable during native task scheduling")
            return self._call_nested_isolated(address, placed, stack, stack_pointer, timeout,
                                              max_instructions, checked_registers,
                                              reset_registers)
        if self.scheduler and self.scheduler.suspended:
            raise ExecutionError("native task scheduler is suspended inside a guest epoll wait")
        saved = self.backend.context_save()
        old_failure, old_instructions = self.failure, self.instructions
        old_report = self.last_report
        event_start = len(self.events)
        substitution_start = len(self.substitutions)
        overflow_start = dict(self.event_overflow)
        aggregate_start = dict(self.event_aggregates)
        try:
            if reset_registers:
                self.backend.reg_write_batch(RESET_REGISTERS)
            for tag, index, value in placed:
                if tag == "x":
                    self.set_reg(index, value)
                elif tag == "f":
                    self.backend.reg_write(getattr(a, "UC_ARM64_REG_S" + str(index)), value)
                else:
                    self.backend.reg_write(getattr(a, "UC_ARM64_REG_D" + str(index)), value)
            for register, value in checked_registers:
                self.backend.reg_write(register, value)
            for slot, value in enumerate(stack):
                self.wq(stack_pointer + slot * 8, value)
            self.backend.reg_write(a.UC_ARM64_REG_SP, stack_pointer)
            self.set_reg(29, stack_pointer)
            self.set_reg(30, self.sentinel)
            self.failure, self.instructions = None, 0
            try:
                self._execute(address, timeout, max_instructions)
            except Exception as error:
                if self.failure is None:
                    self.failure = (f"{type(error).__name__}: {error} at pc="
                                    f"{self.backend.reg_read(a.UC_ARM64_REG_PC):#x}")
            pc = self.backend.reg_read(a.UC_ARM64_REG_PC)
            outcome = self._call_outcome(pc, timeout, max_instructions)
            returned = outcome["returned"]
            result = self.reg(0)
            report = {**outcome, "return_value": hex(result),
                      "return_d0": hex(self.backend.reg_read(a.UC_ARM64_REG_D0)),
                      "entry": hex(address), "pc": hex(pc),
                      "instructions": self.instructions if self.trace else None,
                      "trace_enabled": self.trace,
                      "error": self.failure, "events": self.events[event_start:],
                      "substitutions": self.substitutions[substitution_start:],
                      "environment_complete": False, "recent": list(self.recent)}
            if self.event_overflow != overflow_start:
                report["events_overflow"] = {
                    kind: count - overflow_start.get(kind, 0)
                    for kind, count in self.event_overflow.items()
                    if count != overflow_start.get(kind, 0)}
            aggregates = self._event_aggregate_delta(aggregate_start)
            if aggregates:
                report["event_aggregates"] = aggregates
        finally:
            self.backend.context_restore(saved)
            self.failure, self.instructions = old_failure, old_instructions
            self.last_report = old_report
        self.last_nested_report = report
        self.nested_reports.append(report)
        if not returned:
            raise ExecutionError(report["error"], report)
        return result

    def _shared_backing(self, region):
        for start, stop, data, offset in self.shared_views:
            if start <= region.address and region.address + region.size <= stop:
                return data, offset + region.address - start
        return None

    def _clone_backend_for_nested(self):
        """Clone committed memory into a fresh Uc: Unicorn forbids nested emu_start."""
        clone = UnicornBackend()
        for region in self.regions:
            shared = self._shared_backing(region)
            if shared is not None:
                clone.mem_map_shared(region.address, region.size, region.permissions,
                                     shared[0], shared[1])
                continue
            clone.mem_map(region.address, region.size, region.permissions)
            self._copy_region(self.backend, clone, region)
        clone.reg_write(a.UC_ARM64_REG_TPIDR_EL0, self.thread_pointer())
        if self.trace:
            clone.hook_add(u.UC_HOOK_CODE, self._code)
        clone.hook_add(u.UC_HOOK_MEM_INVALID, self._invalid)
        clone.hook_add(u.UC_HOOK_INTR, self._interrupt)
        if not self.trace:
            for address in tuple(self.debugger.address_hooks):
                def probe_hook(_uc, pc, _size, _user):
                    self._dispatch_address(pc)
                clone.hook_add(u.UC_HOOK_CODE, probe_hook, begin=address, end=address)
            for lo, hi in tuple(self.debugger.range_hooks):
                def range_hook(_uc, pc, _size, _user):
                    if pc in self.debugger.probes:
                        self._dispatch_address(pc)
                clone.hook_add(u.UC_HOOK_CODE, range_hook, begin=lo, end=hi)
        return clone

    @staticmethod
    def _copy_region(source, target, region):
        # Host reads and writes also preserve contents of temporarily inaccessible pages.
        for pos in range(0, region.size, 1 << 20):
            addr = region.address + pos
            target.mem_write(addr, source.mem_read(addr, min(1 << 20, region.size - pos)))

    def _resync_nested_memory(self, clone, before_regions, before_views):
        """Reconcile backing changes, including remaps with unchanged permissions."""
        layout_changed = before_regions != self.regions or before_views is not self.shared_views
        if layout_changed:
            for region in before_regions:
                self.backend.mem_unmap(region.address, region.size)
            for region in self.regions:
                self.restore_region(region)
        for region in self.regions:
            if self._shared_backing(region) is None:
                self._copy_region(clone, self.backend, region)
        self.flush()

    def _call_nested_isolated(self, address, placed, stack, stack_pointer, timeout,
                              max_instructions, registers=(), reset_registers=False):
        if self._running >= 8:
            raise ExecutionError("nested callback depth limit")
        outer = self.backend
        before_views = self.shared_views
        before_regions = list(self.regions)
        clone = self._clone_backend_for_nested()
        old_failure, old_instructions = self.failure, self.instructions
        old_report = self.last_report
        event_start = len(self.events)
        substitution_start = len(self.substitutions)
        overflow_start = dict(self.event_overflow)
        aggregate_start = dict(self.event_aggregates)
        report = None
        returned = False
        try:
            self.backend = clone
            if reset_registers:
                clone.reg_write_batch(RESET_REGISTERS)
            for tag, index, value in placed:
                if tag == "x":
                    self.set_reg(index, value)
                elif tag == "f":
                    clone.reg_write(getattr(a, "UC_ARM64_REG_S" + str(index)), value)
                else:
                    clone.reg_write(getattr(a, "UC_ARM64_REG_D" + str(index)), value)
            for register, value in registers:
                clone.reg_write(register, value)
            for slot, value in enumerate(stack):
                self.wq(stack_pointer + slot * 8, value)
            clone.reg_write(a.UC_ARM64_REG_SP, stack_pointer)
            self.set_reg(29, stack_pointer)
            self.set_reg(30, self.sentinel)
            self.failure, self.instructions = None, 0
            try:
                self._execute(address, timeout, max_instructions)
            except Exception as error:
                if self.failure is None:
                    self.failure = (f"{type(error).__name__}: {error} at pc="
                                    f"{clone.reg_read(a.UC_ARM64_REG_PC):#x}")
            pc = clone.reg_read(a.UC_ARM64_REG_PC)
            outcome = self._call_outcome(pc, timeout, max_instructions)
            returned = outcome["returned"]
            result = self.reg(0)
            report = {**outcome, "return_value": hex(result),
                      "return_d0": hex(self.backend.reg_read(a.UC_ARM64_REG_D0)),
                      "entry": hex(address), "pc": hex(pc),
                      "instructions": self.instructions if self.trace else None,
                      "trace_enabled": self.trace,
                      "error": self.failure, "events": self.events[event_start:],
                      "substitutions": self.substitutions[substitution_start:],
                      "environment_complete": False, "recent": list(self.recent),
                      "isolated": True}
            if self.event_overflow != overflow_start:
                report["events_overflow"] = {
                    kind: count - overflow_start.get(kind, 0)
                    for kind, count in self.event_overflow.items()
                    if count != overflow_start.get(kind, 0)}
            aggregates = self._event_aggregate_delta(aggregate_start)
            if aggregates:
                report["event_aggregates"] = aggregates
            self.backend = outer
            self._resync_nested_memory(clone, before_regions, before_views)
        finally:
            self.backend = outer
            clone.close()
            self.failure, self.instructions = old_failure, old_instructions
            self.last_report = old_report
        self.last_nested_report = report
        self.nested_reports.append(report)
        if not returned:
            raise ExecutionError(report["error"], report)
        return result

    def add_probe(self, address, callback):
        self.debugger.add_probe(address, callback)

    def remove_probe(self, address, callback):
        self.debugger.remove_probe(address, callback)

    def stop(self, message):
        self.failure = message
        self.backend.emu_stop()

    def _dispatch_address(self, address):
        try:
            if address == self.sentinel:
                self.backend.emu_stop()
                return
            if not self.debugger.dispatch(address):
                return
            if address in self.callbacks:
                self.callbacks[address](self)
        except Exception as error:
            self.stop(f"{type(error).__name__}: {error}")

    def _code(self, uc, address, size, _):
        if address == self.sentinel:
            uc.emu_stop()
            return
        if self.trace:
            self.instructions += 1
            self.recent.append((address, self.reg(30)))
        self._dispatch_address(address)

    def _invalid(self, uc, access, address, size, value, _):
        self.failure = f"invalid memory access type={access} address={address:#x} size={size} pc={uc.reg_read(a.UC_ARM64_REG_PC):#x}"
        return False

    def _interrupt(self, uc, number, _):
        try:
            if number == 2 and self.syscall is not None:
                result = self.syscall(self)
                self.set_reg(0, result)
                return
            if number == 7:  # BRK: stubs or harness return sentinel, never a target fallback.
                pc = uc.reg_read(a.UC_ARM64_REG_PC)
                if pc == self.sentinel:
                    uc.emu_stop()
                    return
                callback = self.callbacks.get(pc)
                if callback is None:
                    self.stop(f"unhandled BRK at pc={pc:#x}")
                    return
                callback(self)
                return
            self.stop(f"unhandled ARM64 exception {number} pc={uc.reg_read(a.UC_ARM64_REG_PC):#x}")
        except Exception as error:
            self.stop(f"{type(error).__name__}: {error}")

    def call(self, address, args=(), *, timeout=10, max_instructions=100_000_000, registers=None,
             stack_pointer=None, event_budget=None):
        if self.scheduler and self.scheduler.suspended:
            raise ExecutionError("native task scheduler is suspended inside a guest epoll wait")
        if not self.contains(address, 4, 4) or address % 4:
            raise ArtifactError("call entry is not aligned executable memory")
        if not 0 < timeout <= 3600 or not 1 <= max_instructions <= 4_000_000_000:
            raise ArtifactError("invalid call execution budget")
        if event_budget is not None and (type(event_budget) is not int or not 1 <= event_budget <= 10_000_000):
            raise ArtifactError("invalid call event budget")
        if len(args) > 64:
            raise ArtifactError("native argument count limit")
        self.backend.reg_write_batch(RESET_REGISTERS)
        sp = self.stack + self.stack_size - 0x10000 if stack_pointer is None else stack_pointer
        if not self.contains(sp, 16, 2) or sp % 16:
            raise ArtifactError("call stack pointer is not aligned writable memory")
        self.backend.reg_write(a.UC_ARM64_REG_SP, sp)
        self.set_reg(29, sp)
        self.set_reg(30, self.sentinel)
        for index, value in enumerate(args):
            if index < 8:
                self.set_reg(index, value)
            else:
                self.wq(sp + (index - 8) * 8, value)
        for register, value in (registers or {}).items():
            self.backend.reg_write(register, value & MASK64)
        self.failure, self.instructions = None, 0
        self.recent.clear()
        event_start = len(self.events)
        overflow_start = dict(self.event_overflow)
        aggregate_start = dict(self.event_aggregates)
        old_budget = self._event_budget
        if event_budget is not None:
            self._event_budget = self.event_total + min(self.max_events - event_start, event_budget)
        scheduled_stop = None
        try:
            try:
                scheduled_stop = self._execute(address, timeout, max_instructions)
            except u.UcError as error:
                if self.failure is None:
                    self.failure = str(error)
        finally:
            self._event_budget = old_budget
        pc = self.backend.reg_read(a.UC_ARM64_REG_PC)
        outcome = self._call_outcome(pc, timeout, max_instructions, scheduled_stop=scheduled_stop)
        returned = outcome["returned"]
        report = {**outcome, "return_value": None if scheduled_stop else hex(self.reg(0)),
                  "entry": hex(address), "pc": hex(pc),
                  "instructions": self.instructions if self.trace else None,
                  "trace_enabled": self.trace,
                  "error": self.failure,
                  "events": self.events[event_start:],
                  "environment_complete": False,
                  "recent": [{"pc": hex(p), "lr": hex(lr)} for p, lr in self.recent]}
        if self.event_overflow != overflow_start:
            report["events_overflow"] = {
                kind: count - overflow_start.get(kind, 0)
                for kind, count in self.event_overflow.items()
                if count != overflow_start.get(kind, 0)}
        aggregates = self._event_aggregate_delta(aggregate_start)
        if aggregates:
            report["event_aggregates"] = aggregates
        if self.compact_reports:
            report["substitutions_end"] = len(self.substitutions)
        else:
            report["substitutions"] = list(self.substitutions)
        self.last_report = report
        if not outcome["ok"]:
            raise ExecutionError(self.failure, report)
        return self.reg(0) if returned else None
