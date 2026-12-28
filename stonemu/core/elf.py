"""Bounded ELF64 little-endian AArch64 ET_DYN parser without section headers."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct

from ..errors import ArtifactError, Unsupported
from ..io import digest, read_bytes

PT_LOAD, PT_DYNAMIC, PT_TLS = 1, 2, 7
DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB = 1, 4, 5, 6
DT_RELA, DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT = 7, 8, 9, 10, 11
DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ = 12, 25, 27
DT_GNU_HASH = 0x6FFFFEF5
DT_VERSYM = 0x6FFFFFF0
DT_ANDROID_RELA, DT_ANDROID_RELASZ = 0x60000011, 0x60000012
DT_RELRSZ, DT_RELR, DT_RELRENT = 35, 36, 37
MAX_ENTRIES = 1_000_000
MAX_DYNAMIC_ENTRIES = 65536
MAX_IMAGES = 512


@dataclass(frozen=True)
class Segment:
    kind: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    align: int


@dataclass(frozen=True)
class Symbol:
    index: int
    name: str
    value: int
    size: int
    info: int
    visibility: int
    section: int

    @property
    def defined(self):
        return self.section != 0

    @property
    def weak(self):
        return self.info >> 4 == 2


@dataclass(frozen=True)
class Relocation:
    offset: int
    kind: int
    symbol: int
    addend: int | None
    source: str


class Elf:
    def __init__(self, data: bytes, name="artifact.so", *, strict_dynamic=False):
        self.data, self.name = data, name
        self.sha256 = digest(data)
        self.dynamic_overrun = None
        if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
            raise ArtifactError("need ELF64 little-endian version 1")
        header = self.unpack("<HHIQQQIHHHHHH", 16)
        typ, machine, version, self.entry, phoff, _, _, ehsize, phsize, phnum, *_ = header
        if typ != 3 or machine != 183 or version != 1:
            raise Unsupported("only AArch64 ET_DYN ELF is supported")
        if ehsize != 64 or phsize != 56 or not 1 <= phnum <= 4096:
            raise ArtifactError("invalid ELF program header geometry")
        self.slice(phoff, phsize * phnum)
        self.segments = []
        for i in range(phnum):
            kind, flags, off, va, _, filesz, memsz, align = self.unpack("<IIQQQQQQ", phoff + i * phsize)
            if filesz > memsz or va + memsz >= 1 << 64:
                raise ArtifactError("ELF segment overflow")
            # Only PT_LOAD bytes are mapped; metadata segments such as
            # PT_GNU_RELRO may describe the tail of a memory range past EOF.
            if kind == PT_LOAD:
                self.slice(off, filesz)
            if align not in (0, 1) and (align & (align - 1) or off % align != va % align):
                raise ArtifactError("invalid ELF segment alignment")
            self.segments.append(Segment(kind, flags, off, va, filesz, memsz, align))
        self.loads = [s for s in self.segments if s.kind == PT_LOAD and s.memsz]
        if not self.loads or max(s.vaddr + s.memsz for s in self.loads) - min(s.vaddr for s in self.loads) > 512 * 1024 * 1024:
            raise ArtifactError("missing or oversized LOAD span")
        self.dynamic = {}
        self.needed_offsets = []
        dynamics = [s for s in self.segments if s.kind == PT_DYNAMIC]
        if len(dynamics) > 1:
            raise ArtifactError("multiple PT_DYNAMIC segments")
        for segment in dynamics:
            if (strict_dynamic and segment.filesz % 16) or segment.filesz > MAX_DYNAMIC_ENTRIES * 16:
                raise ArtifactError("truncated PT_DYNAMIC")
            declared_end = segment.offset + segment.filesz
            # Bionic's linker iterates the dynamic array until DT_NULL without
            # trusting a short p_filesz. Stay inside the containing PT_LOAD
            # file bytes so malformed artifacts cannot scan arbitrary data.
            scan_end = declared_end
            if not strict_dynamic:
                for load in self.loads:
                    if (load.offset <= segment.offset and declared_end <= load.offset + load.filesz
                            and segment.vaddr - load.vaddr == segment.offset - load.offset):
                        scan_end = min(segment.offset + MAX_DYNAMIC_ENTRIES * 16, load.offset + load.filesz)
                        break
            for off in range(segment.offset, scan_end - 15, 16):
                tag, val = self.unpack("<qQ", off)
                if tag == 0:
                    actual_end = off + 16
                    break
                if tag == DT_NEEDED:
                    self.needed_offsets.append(val)
                elif tag in self.dynamic and self.dynamic[tag] != val:
                    raise ArtifactError("conflicting dynamic tag")
                else:
                    self.dynamic[tag] = val
            else:
                raise ArtifactError("unterminated dynamic table")
            if actual_end > declared_end:
                if self.file_offset(segment.vaddr, actual_end - segment.offset) != segment.offset:
                    raise ArtifactError("invalid PT_DYNAMIC file mapping")
                self.dynamic_overrun = {
                    "declared_filesz": segment.filesz,
                    "actual_size": actual_end - segment.offset,
                    "extra_entries": (actual_end - declared_end + 15) // 16,
                }
        self.needed = [self.string(offset) for offset in self.needed_offsets]
        self.soname = self.string(self.dynamic[14]) if 14 in self.dynamic else name
        self.relocations = self._relocations()
        self.symbols = self._symbols()
        self.versions = self._versions()

    @classmethod
    def open(cls, path, *, strict_dynamic=False):
        return cls(read_bytes(path), Path(path).name, strict_dynamic=strict_dynamic)

    def slice(self, offset, size):
        if not 0 <= offset <= len(self.data) or not 0 <= size <= len(self.data) - offset:
            raise ArtifactError(f"ELF file range outside artifact: {offset:#x}+{size:#x}")
        return self.data[offset:offset + size]

    def unpack(self, fmt, offset):
        return struct.unpack(fmt, self.slice(offset, struct.calcsize(fmt)))

    def file_offset(self, vaddr, size=1):
        if type(vaddr) is not int or type(size) is not int or vaddr < 0 or size < 0:
            raise ArtifactError("invalid ELF virtual range")
        hits = {s.offset + vaddr - s.vaddr for s in self.loads
                if s.vaddr <= vaddr and size <= s.filesz - (vaddr - s.vaddr)}
        if len(hits) != 1:
            raise ArtifactError(f"virtual address has no unique file mapping: {vaddr:#x}+{size:#x}")
        return hits.pop()

    def at(self, vaddr, size):
        return self.slice(self.file_offset(vaddr, size), size)

    def contains(self, vaddr, size=1, flags=0):
        if type(vaddr) is not int or type(size) is not int or vaddr < 0 or size < 0:
            return False
        return any(s.vaddr <= vaddr and size <= s.memsz - (vaddr - s.vaddr)
                   and s.flags & flags == flags for s in self.loads)

    def string(self, offset):
        size = self.dynamic.get(DT_STRSZ, 0)
        if not 0 <= offset < size:
            raise ArtifactError("dynamic string offset out of bounds")
        raw = self.at(self.dynamic[DT_STRTAB] + offset, min(size - offset, 65536))
        end = raw.find(b"\0")
        if end < 0:
            raise ArtifactError("unterminated ELF string")
        try:
            return raw[:end].decode("utf-8")
        except UnicodeError as error:
            raise ArtifactError("non-UTF8 dynamic string") from error

    def _relocations(self):
        out = []
        d = self.dynamic
        if any(tag in d for tag in (17, 18, 19, 0x6000000F)):
            raise Unsupported("REL/Android REL relocations are not AArch64 RELA")
        seen = set()
        for address, size, label in ((d.get(DT_RELA), d.get(DT_RELASZ, 0), "rela"),
                                     (d.get(23), d.get(2, 0), "plt")):
            if not size:
                continue
            if address is None or size % 24 or size // 24 > MAX_ENTRIES or d.get(DT_RELAENT, 24) != 24:
                raise ArtifactError("invalid RELA table")
            if label == "plt" and d.get(20, DT_RELA) != DT_RELA:
                raise Unsupported("PLT relocation format is not RELA")
            for i in range(size // 24):
                record = struct.unpack("<QQq", self.at(address + i * 24, 24))
                if record in seen:
                    continue
                seen.add(record)
                off, info, add = record
                out.append(Relocation(off, info & 0xFFFFFFFF, info >> 32, add, label))
        if DT_ANDROID_RELA in d:
            packed = self.at(d[DT_ANDROID_RELA], d.get(DT_ANDROID_RELASZ, 0))
            out.extend(android_rela(packed))
        if DT_RELR in d or 0x6FFFE000 in d:
            address = d.get(DT_RELR, d.get(0x6FFFE000))
            size = d.get(DT_RELRSZ, d.get(0x6FFFE001, 0))
            entry = d.get(DT_RELRENT, d.get(0x6FFFE003, 8))
            if entry != 8 or size % 8 or size // 8 > MAX_ENTRIES:
                raise ArtifactError("invalid RELR geometry")
            cursor = None
            for i in range(size // 8):
                word, = struct.unpack("<Q", self.at(address + i * 8, 8))
                if not word & 1:
                    if word % 8:
                        raise ArtifactError("unaligned RELR address")
                    cursor = word
                    out.append(Relocation(cursor, 1027, 0, None, "relr"))
                    cursor += 8
                else:
                    if cursor is None:
                        raise ArtifactError("RELR bitmap before address")
                    for bit in range(1, 64):
                        if word & (1 << bit):
                            out.append(Relocation(cursor + (bit - 1) * 8, 1027, 0, None, "relr"))
                    cursor += 63 * 8
        for r in out:
            width = 16 if r.kind == 1031 else 4 if r.kind in (258, 261) else 8
            if not self.contains(r.offset, width):
                raise ArtifactError("relocation target outside LOAD")
        if len(out) > MAX_ENTRIES:
            raise ArtifactError("too many relocations")
        return out

    def _symbols(self):
        d = self.dynamic
        if DT_SYMTAB not in d:
            if any(r.symbol for r in self.relocations):
                raise ArtifactError("relocations refer to missing symbols")
            return []
        if d.get(DT_SYMENT, 24) != 24:
            raise ArtifactError("invalid dynamic symbol entry size")
        count = max((r.symbol + 1 for r in self.relocations), default=1)
        if DT_HASH in d:
            _, chain_count = struct.unpack("<II", self.at(d[DT_HASH], 8))
            count = max(count, chain_count)
        if DT_GNU_HASH in d:
            addr = d[DT_GNU_HASH]
            buckets, symoff, bloom, _ = struct.unpack("<IIII", self.at(addr, 16))
            if not 1 <= bloom <= MAX_ENTRIES or buckets > MAX_ENTRIES:
                raise ArtifactError("invalid GNU hash geometry")
            count = max(count, symoff)
            bucket_addr = addr + 16 + bloom * 8
            chains = bucket_addr + buckets * 4
            walked = 0
            for i in range(buckets):
                symbol, = struct.unpack("<I", self.at(bucket_addr + i * 4, 4))
                if not symbol:
                    continue
                if symbol < symoff:
                    raise ArtifactError("GNU hash symbol before symoffset")
                while symbol < MAX_ENTRIES:
                    walked += 1
                    if walked > MAX_ENTRIES:
                        raise ArtifactError("GNU hash traversal budget")
                    value, = struct.unpack("<I", self.at(chains + (symbol - symoff) * 4, 4))
                    count = max(count, symbol + 1)
                    if value & 1:
                        break
                    symbol += 1
                else:
                    raise ArtifactError("GNU hash chain limit")
        if count > MAX_ENTRIES:
            raise ArtifactError("dynamic symbol limit")
        out = []
        for i in range(count):
            name, info, visibility, section, value, size = struct.unpack("<IBBHQQ", self.at(d[DT_SYMTAB] + i * 24, 24))
            out.append(Symbol(i, self.string(name), value, size, info, visibility & 3, section))
        return out

    def _versions(self):
        d = self.dynamic
        self.version_definitions = frozenset()
        if DT_VERSYM not in d:
            if any(tag in d for tag in (0x6FFFFFFC, 0x6FFFFFFE)):
                raise ArtifactError("ELF version tables without VERSYM")
            return [None] * len(self.symbols)
        self.version_indices = struct.unpack("<" + "H" * len(self.symbols),
                                             self.at(d[DT_VERSYM], 2 * len(self.symbols)))
        mapping = {}
        traversed = 0
        for address_tag, count_tag, definition in ((0x6FFFFFFC, 0x6FFFFFFD, True), (0x6FFFFFFE, 0x6FFFFFFF, False)):
            address = d.get(address_tag)
            count = d.get(count_tag, 0)
            if count > 65536 or count and address is None:
                raise ArtifactError("invalid ELF version table count")
            for i in range(count):
                if definition:
                    version, _, index, aux_count, _, aux, following = struct.unpack("<HHHHIII", self.at(address, 20))
                    if version != 1 or not 1 <= aux_count <= 65536:
                        raise ArtifactError("invalid VERDEF")
                    name, _ = struct.unpack("<II", self.at(address + aux, 8))
                    mapping[index] = {"name": self.string(name), "library": None, "definition": True}
                else:
                    version, aux_count, library, aux, following = struct.unpack("<HHIII", self.at(address, 16))
                    if version != 1 or not 1 <= aux_count <= 65536:
                        raise ArtifactError("invalid VERNEED")
                    cursor = address + aux
                    for j in range(aux_count):
                        traversed += 1
                        if traversed > MAX_ENTRIES:
                            raise ArtifactError("ELF version traversal budget")
                        _, _, index, name, next_aux = struct.unpack("<IHHII", self.at(cursor, 16))
                        if index & 0x7FFF in mapping:
                            raise ArtifactError("duplicate ELF version index")
                        mapping[index & 0x7FFF] = {"name": self.string(name), "library": self.string(library), "definition": False}
                        if j < aux_count - 1 and next_aux < 16:
                            raise ArtifactError("invalid VERNAUX next")
                        cursor += next_aux
                if i < count - 1 and following < (20 if definition else 16):
                    raise ArtifactError("invalid ELF version next")
                address += following
        self.version_definitions = frozenset(item["name"] for item in mapping.values() if item["definition"])
        result = []
        for value in self.version_indices:
            index = value & 0x7FFF
            if index > 1 and index not in mapping:
                raise ArtifactError("undefined ELF symbol version index")
            result.append({**mapping[index], "hidden": bool(value & 0x8000)} if index > 1 else None)
        return result

    def summary(self):
        return {"name": self.name, "sha256": self.sha256, "bytes": len(self.data),
                **({"dynamic_overrun": self.dynamic_overrun} if self.dynamic_overrun else {}),
                "soname": self.soname, "needed": self.needed, "entry_rva": hex(self.entry),
                "loads": [s.__dict__ for s in self.loads], "symbols": len(self.symbols),
                "imports": sorted({s.name for s in self.symbols if s.name and not s.defined}),
                "relocations": len(self.relocations), "init_rva": d if (d := self.dynamic.get(DT_INIT)) else None}


def android_rela(data):
    """Android APS2 signed-LEB grouped RELA (group flags per Android linker)."""
    if not data.startswith(b"APS2"):
        raise Unsupported("unknown Android packed relocation signature")
    pos = 4

    def sleb():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(data):
                raise ArtifactError("truncated APS2 LEB")
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                if byte & 64:
                    value -= 1 << (shift + 7)
                if not -(1 << 63) <= value < 1 << 63:
                    raise ArtifactError("APS2 signed long overflow")
                return value
        raise ArtifactError("APS2 overlong LEB")

    count, offset = sleb(), sleb()
    if not 0 <= count <= MAX_ENTRIES or offset < 0:
        raise ArtifactError("invalid APS2 header")
    out, addend = [], 0
    while len(out) < count:
        size, flags = sleb(), sleb()
        if not 1 <= size <= count - len(out) or flags & ~15 or flags & 4 and not flags & 8:
            raise ArtifactError("invalid APS2 group")
        delta = sleb() if flags & 2 else None
        info = sleb() if flags & 1 else None
        if flags & 8 and flags & 4:
            addend += sleb()
        elif not flags & 8:
            addend = 0
        for _ in range(size):
            offset += delta if delta is not None else sleb()
            item_info = info if info is not None else sleb()
            if flags & 8 and not flags & 4:
                addend += sleb()
            if not 0 <= offset < 1 << 64 or not 0 <= item_info < 1 << 64 or not -(1 << 63) <= addend < 1 << 63:
                raise ArtifactError("APS2 relocation overflow")
            out.append(Relocation(offset, item_info & 0xFFFFFFFF, item_info >> 32, addend, "aps2"))
    if pos != len(data):
        raise ArtifactError("trailing APS2 data")
    return out
