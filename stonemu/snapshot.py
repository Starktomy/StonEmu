"""Hash-bound snapshot mapping at original addresses, with explicit pointer fixups.

No global 'looks like pointer' scan or automatic zero-filled holes. Source hashes
bind bytes to a bundle; they do not prove how the bundle was collected.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import struct

from .errors import ArtifactError
from .io import checked_bytes, child_path, digest, integer, load_json, read_bytes, write_json
from .core.machine import PAGE


class RuntimeCheckpoint:
    """Reusable in-process checkpoint of a native/JNI session between calls.

    Keeps live callback owners and the backend in place. Never serialize Python
    callables, host pointers, hook handles or CPU contexts to a workspace.
    """

    def __init__(self, loader):
        self.machine = m = loader.machine
        self._check_idle()
        runtime = loader.runtime
        owners = [m, loader, *loader.images.values()]
        if runtime is not None:
            if getattr(runtime, "binder_domain", None) is not None and runtime.binder_domain.shared:
                raise ArtifactError("checkpoint requires an independent Binder domain")
            scheduler = getattr(runtime, "scheduler", None)
            if scheduler and scheduler.suspended:
                raise ArtifactError("checkpoint requires the suspended main Looper to exit")
            if scheduler and (len(scheduler.tasks) > 1 or scheduler.failed):
                raise ArtifactError("checkpoint requires all native worker tasks to have exited")
            if getattr(runtime, "_thread_calls", None):
                raise ArtifactError("cannot checkpoint an incomplete deferred thread")
            owners.extend([runtime, runtime.vfs, runtime.jni, getattr(runtime, "runtime_hooks", None)])
            if scheduler:
                owners.append(scheduler)
            if getattr(runtime, "binder", None):
                owners.append(runtime.binder)
            if getattr(runtime, "event_loop", None):
                owners.append(runtime.event_loop)
            if getattr(runtime, "assets", None):
                owners.append(runtime.assets)
            if getattr(runtime, "linker", None):
                if runtime.linker.pending:
                    raise ArtifactError("cannot checkpoint an incomplete dynamic load")
                owners.append(runtime.linker)
        self._owners = [owner for owner in owners if owner is not None]
        # Bound methods/closures always refer to these same instances. Copy the
        # data as one graph so descriptors, shared mappings and VFS files stay aliased.
        self._shared = [*self._owners, m.backend, m.debugger, *(i.elf for i in loader.images.values())]
        if getattr(runtime, "assets", None):
            self._shared.append(runtime.assets.apk)
        elif getattr(runtime, "linker", None) and runtime.linker.packages is not None:
            self._shared.append(runtime.linker.packages)
        if loader.relocated:
            self._shared.append(loader._symbol_index)
        self._ranges = tuple(m.debugger.range_hooks)
        fields = [dict(vars(obj)) for obj in self._owners]
        fields[0].pop("address_hooks")
        self._state = self._copy(fields)
        self._cpu = m.backend.context_save()
        self._blocks = []
        chunk = 256 * 1024
        zero = bytes(chunk)
        for region in m.regions:
            for offset in range(0, region.size, chunk):
                address = region.address + offset
                data = m.backend.mem_read(address, min(chunk, region.size - offset))
                if data != zero[:len(data)]:
                    self._blocks.append((address, data))

    def _check_idle(self):
        m = self.machine
        if m._running or m._flush_depth:
            raise ArtifactError("runtime checkpoint requires an idle machine")
        if any(r.label == "vm.module" for r in m.regions):
            raise ArtifactError("capture or restore before attaching a VM module")

    def _copy(self, fields):
        return deepcopy(fields, {id(obj): obj for obj in self._shared})

    def restore(self):
        self._check_idle()
        fields = self._copy(self._state)
        m = self.machine
        # Recreate mappings even if a plan changed permissions or split regions.
        # Fresh mappings supply the zero chunks skipped at capture.
        for region in m.regions:
            m.backend.mem_unmap(region.address, region.size)
        for obj, state in zip(self._owners, fields):
            vars(obj).clear()
            vars(obj).update(state)
        for region in m.regions:
            m.restore_region(region)
        for address, data in self._blocks:
            m.backend.mem_write(address, data)
        m.backend.context_restore(self._cpu)
        with m.batch_updates():
            m.debugger.restore_probes(m.probes, self._ranges)
            m.flush()


def prepare(path, loader, *, allow_unverified=False):
    path = Path(path)
    doc = load_json(path)
    if not isinstance(doc, dict) or doc.get("schema") != 1 or doc.get("format") != "stonemu-snapshot":
        raise ArtifactError("unsupported snapshot manifest")
    if doc.get("provenance_status") != "verified-source" and not allow_unverified:
        raise ArtifactError("snapshot collection provenance is unverified; explicitly accept it for research")
    identities = doc.get("images")
    if not isinstance(identities, dict) or not identities:
        raise ArtifactError("snapshot has no ELF identities")
    for key, value in identities.items():
        if key not in loader.images or not isinstance(value, dict):
            raise ArtifactError("snapshot dependency is not loaded: " + key)
        image = loader.images[key]
        if image.elf.sha256 != value.get("sha256") or image.base != integer(value.get("base"), "snapshot image load bias"):
            raise ArtifactError("snapshot image hash/load-bias mismatch: " + key)
    rows = doc.get("regions")
    if not isinstance(rows, list) or len(rows) > 4096:
        raise ArtifactError("invalid snapshot region list")
    plans, spans = [], []
    total = 0
    for row in rows:
        if not isinstance(row, dict):
            raise ArtifactError("snapshot region must be an object")
        base = integer(row.get("base"), "snapshot address")
        size = integer(row.get("size"), "snapshot size", maximum=256 * 1024 * 1024)
        permissions = integer(row.get("permissions"), "snapshot permissions", maximum=7)
        if not size or base + size >= 1 << 64:
            raise ArtifactError("snapshot empty/overflowed region")
        if any(base < end and start < base + size for start, end in spans):
            raise ArtifactError("overlapping snapshot regions")
        spans.append((base, base + size))
        total += size
        if total > 512 * 1024 * 1024:
            raise ArtifactError("snapshot byte budget exceeded")
        data = checked_bytes(child_path(path.parent, row.get("file")), row.get("sha256"), size=size)
        overlay = row.get("overlay_image")
        if overlay is not None:
            if overlay not in identities:
                raise ArtifactError("snapshot overlay image not identified")
            image = loader.images[overlay]
            if not image.elf.contains(base - image.base, size) or not loader.machine.contains(base, size):
                raise ArtifactError("snapshot overlay outside loaded image")
            if not loader.machine.contains(base, size, permissions):
                raise ArtifactError("snapshot overlay permissions exceed loaded image")
            # Executable snapshot code is permitted but byte hashes remain explicit.
        else:
            if base % PAGE or size % PAGE:
                raise ArtifactError("new snapshot mapping must be page aligned")
            if any(base < r.address + r.size and r.address < base + size for r in loader.machine.regions):
                raise ArtifactError("snapshot mapping collides with current machine")
        changed = bytearray(data)
        fixes = row.get("fixups", [])
        if not isinstance(fixes, list) or len(fixes) > 1_000_000:
            raise ArtifactError("invalid snapshot fixup list")
        fixed_offsets = set()
        for fix in fixes:
            offset = integer(fix.get("offset"), "fixup offset")
            old, new = integer(fix.get("expected"), "fixup expected"), integer(fix.get("value"), "fixup value")
            if offset in fixed_offsets or offset % 8 or offset > size - 8 or struct.unpack_from("<Q", changed, offset)[0] != old:
                raise ArtifactError("pointer fixup expected bytes mismatch")
            fixed_offsets.add(offset)
            if not fix.get("reason"):
                raise ArtifactError("snapshot fixup needs provenance/reason")
            struct.pack_into("<Q", changed, offset, new)
        plans.append((base, size, permissions, row, bytes(changed)))
    return doc, plans


def restore(path, loader, *, allow_unverified=False):
    doc, plans = prepare(path, loader, allow_unverified=allow_unverified)
    machine = loader.machine
    extra = sum(size for _, size, _, row, _ in plans if row.get("overlay_image") is None)
    if sum(r.size for r in machine.regions) + extra > machine.max_memory:
        raise ArtifactError("snapshot exceeds memory budget")
    for base, size, permissions, row, data in plans:
        if row.get("overlay_image") is None:
            machine.map(base, size, permissions, "snapshot:" + row["file"])
        machine.write(base, data, force=True)
    machine.flush()
    machine.substitute("snapshot", provenance_status=doc.get("provenance_status"), regions=len(plans),
                       explicit_fixups=sum(len(row.get("fixups", [])) for _, _, _, row, _ in plans))
    return doc


def capture(directory, loader, regions, *, provenance):
    directory = Path(directory)
    if directory.exists():
        raise ArtifactError("snapshot destination must be new")
    if not provenance:
        raise ArtifactError("snapshot capture provenance required")
    rows, blobs = [], []
    regions = list(regions)
    for index, region in enumerate(regions):
        address, size, permissions = region.address, region.size, region.permissions
        if not size or not loader.machine.contains(address, size, permissions | 1):
            raise ArtifactError("capture region does not belong to readable machine memory")
        if any(address < r.address + r.size and r.address < address + size for r in regions[:index]):
            raise ArtifactError("duplicate/overlapping capture region")
        data = loader.machine.read(address, size)
        overlay = next((key for key, image in loader.images.items() if image.elf.contains(address - image.base, size)), None)
        if overlay is None and any(address < image.base + s.vaddr + s.memsz and image.base + s.vaddr < address + size
                                   for image in loader.images.values() for s in image.elf.loads):
            raise ArtifactError("capture ELF page padding requires an explicit segment-bounded region export")
        name = f"region-{index:04}.bin"
        row = {"base": hex(address), "size": size, "permissions": permissions,
               "file": name, "sha256": digest(data), "fixups": []}
        if overlay:
            row["overlay_image"] = overlay
        rows.append(row)
        blobs.append((name, data))
    directory.mkdir(parents=True)
    for name, data in blobs:
        with (directory / name).open("xb") as stream:
            stream.write(data)
    doc = {"schema": 1, "format": "stonemu-snapshot", "provenance_status": "emulator-capture",
           "source": provenance, "images": {key: {"sha256": image.elf.sha256, "base": hex(image.base)}
           for key, image in loader.images.items()}, "regions": rows,
           "boundary": "bytes captured from emulator, not an independently verified device snapshot"}
    write_json(directory / "manifest.json", doc)
    return doc


def convert_legacy(path, output, elf, *, image_key="primary", base=None):
    """Inventory old snapshots without silently blessing old addresses/provenance."""
    path = Path(path)
    doc = load_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("regions"), list):
        raise ArtifactError("legacy snapshot lacks regions")
    if len(doc["regions"]) > 4096:
        raise ArtifactError("legacy snapshot region count limit")
    base = integer(doc.get("base") if base is None else base, "legacy ELF base")
    rows = []
    output = Path(output)
    if output.exists():
        raise ArtifactError("legacy conversion output must be new")
    planned = []
    total = 0
    for index, row in enumerate(doc["regions"]):
        source = child_path(path.parent, row["file"])
        data = read_bytes(source)
        address, size = integer(row["base"]), integer(row["size"])
        if len(data) != size:
            raise ArtifactError("legacy region length mismatch")
        total += size
        if total > 512 * 1024 * 1024:
            raise ArtifactError("legacy snapshot byte budget")
        name = f"region-{index:04}.bin"
        planned.append((name, data))
        # Without maps permissions, default RW, never infer executable from a label.
        permissions = 3
        record = {"base": hex(address), "size": size, "permissions": permissions,
                  "file": name, "sha256": digest(data), "fixups": [], "legacy_why": row.get("why", "")}
        if elf.contains(address - base, size):
            record["overlay_image"] = image_key
        rows.append(record)
    result = {"schema": 1, "format": "stonemu-snapshot", "provenance_status": "unverified-legacy-source",
              "source": "explicit legacy conversion; bytes hashed now, collection identity not independently verified",
              "images": {image_key: {"sha256": elf.sha256, "base": hex(base)}}, "regions": rows,
              "boundary": "no old pointer rebasing/permissions silently inferred; review before restore"}
    output.mkdir(parents=True)
    for name, data in planned:
        with (output / name).open("xb") as stream:
            stream.write(data)
    write_json(output / "manifest.json", result)
    return result
