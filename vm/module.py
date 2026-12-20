from __future__ import annotations

from dataclasses import dataclass
import struct
import zlib

from ..errors import ArtifactError, Unsupported
from ..io import digest

MAGIC = b"\x1a\x08\x25\xb2"
MAX_MODULE = 64 * 1024 * 1024
MAX_COUNT = 100000


class Module:
    def __init__(self, data, *, header=None, template=None):
        if len(data) > MAX_MODULE:
            raise ArtifactError("VM dump size limit")
        self.data = bytes(data)
        self.sha256 = digest(self.data)
        self.header = self.data.find(MAGIC) if header is None else header
        if not 0 <= self.header <= len(data) - 64 or data[self.header:self.header + 4] != MAGIC:
            raise ArtifactError("VM header missing/truncated")
        self.words = struct.unpack_from("<16I", data, self.header)
        if self.words[1] != 0x40400 or self.words[15] != 112:
            raise Unsupported("unknown VM header revision; format adapter required")
        self.total, self.code_offset, self.tlv_offset = self.words[2], self.words[7], self.words[13]
        if not 64 <= self.total <= MAX_MODULE or self.header + self.total > len(data):
            raise ArtifactError("VM declared image exceeds artifact")
        if not 64 <= self.code_offset <= self.total:
            raise ArtifactError("VM code offset outside image")
        self.tags = {}
        self.template = template
        self.tags_complete = False
        if template is not None:
            if (self.total, self.code_offset) != (template.total, template.code_offset):
                raise ArtifactError("runtime and compact template geometry mismatch")
            self.tags = dict(template.tags)
            self.tags_complete = template.tags_complete
        elif self.tlv_offset:
            if not 64 <= self.tlv_offset < self.total:
                raise ArtifactError("VM TLV offset outside image")
            count = self.words[14]
            if not 0 < count <= 4096 or self.tlv_offset + count * 8 > self.total:
                raise ArtifactError("VM TLV count outside image")
            for offset in range(self.tlv_offset, self.tlv_offset + count * 8, 8):
                tag, value = struct.unpack("<II", self.part(offset, 8))
                if tag == value == 0:
                    break
                if tag in self.tags and self.tags[tag] != value:
                    raise ArtifactError("conflicting VM TLV tag")
                self.tags[tag] = value
            self.tags_complete = len(self.tags) == count

    def part(self, offset, size):
        if not 0 <= offset <= self.total or not 0 <= size <= self.total - offset:
            raise ArtifactError("VM table outside compact image")
        return self.data[self.header + offset:self.header + offset + size]

    def table(self, offset_tag, count_tag, width):
        if self.template is not None:
            return self.template.table(offset_tag, count_tag, width)
        offset, count = self.tags.get(offset_tag), self.tags.get(count_tag, 0)
        if not 0 <= count <= MAX_COUNT or count and offset is None:
            raise ArtifactError("VM table geometry")
        return self.part(offset, count * width) if offset is not None else b""

    def exports(self):
        raw = self.table(0x13, 0x14, 8)
        return [{"id": word >> 8, "kind": word & 255, "compact_offset": off}
                for word, off in struct.iter_unpack("<II", raw)]

    def export_offsets(self):
        raw = self.table(0x18, 0x19, 4)
        return [value[0] for value in struct.iter_unpack("<I", raw)] if raw else [item["compact_offset"] for item in self.exports()]

    def hashes(self, exports=False):
        raw = self.table(0x29 if exports else 0x27, 0x2A if exports else 0x28, 16)
        return [raw[offset:offset + 16].hex() for offset in range(0, len(raw), 16)]

    def imports(self):
        raw = self.table(0x0D, 0x0E, 8)
        return [{"helper": i, "kind": word & 255, "value": word >> 8, "aux": aux}
                for i, (word, aux) in enumerate(struct.iter_unpack("<II", raw))]

    def symbol_sections(self):
        source = self.template or self
        raw = source.table(0x22, 0x23, 16)
        out = []
        for flag, offset, size, key in struct.iter_unpack("<IIII", raw):
            if flag == 1:
                encoded = source.part(offset, size)
                decoded = bytes(byte ^ ((key + 0x53 * i) & 255) for i, byte in enumerate(encoded))
                out.append({"image_offset": offset, "bytes": decoded})
        return out

    def named_imports(self):
        result = self.imports()
        sections = self.symbol_sections()
        base = self.tags.get(9)
        for row in result:
            row["name"] = None
            if row["kind"] != 6 or base is None:
                continue
            offset = base + row["value"]
            for section in sections:
                relative = offset - section["image_offset"]
                data = section["bytes"]
                if not 0 <= relative < len(data):
                    continue
                end = data.find(b"\0", relative)
                if end >= relative:
                    try:
                        row["name"] = data[relative:end].decode("ascii")
                    except UnicodeError:
                        pass
        return result

    def expanded_candidates(self, *, enter_opcode=0x24C, probes=64):
        offsets = [off for off in self.export_offsets() if off][:probes]
        if not offsets:
            return []
        out = []
        end = min(len(self.data) - max(offsets) * 4 - 2, self.header + self.total + 0x20000)
        for base in range((self.header + self.total + 3) & ~3, max(0, end), 4):
            hits = sum(struct.unpack_from("<H", self.data, base + off * 4)[0] == enter_opcode for off in offsets)
            if hits * 2 >= len(offsets):
                out.append({"file_offset": base, "hits": hits, "probes": len(offsets)})
        return sorted(out, key=lambda row: (-row["hits"], row["file_offset"]))

    def summary(self):
        return {"sha256": self.sha256, "bytes": len(self.data), "header_file_offset": self.header,
                "compact_bytes": self.total, "code_offset": self.code_offset,
                "exports": len(self.export_offsets()), "imports": len(self.imports()),
                "format": "vm-1a0825b2-rev40400", "label": "unknown-until-explicitly-identified",
                "tables_provenance": "explicit-compact-template" if self.template else "artifact-local; runtime TLV may be erased"}


def discover(raw, *, max_candidates=20000, rejected=None):
    """Bounded extraction; identities are hashes, never old-version image lengths."""
    found, seen = [], set()
    for signature in (MAGIC,):
        cursor = 0
        while True:
            offset = raw.find(signature, cursor)
            if offset < 0:
                break
            cursor = offset + 1
            try:
                total = struct.unpack_from("<I", raw, offset + 8)[0]
                module = Module(raw[offset:offset + total])
            except Unsupported as error:
                if rejected is not None:
                    rejected.append({"source_offset": offset, "encoding": "raw", "reason": str(error)})
                continue
            except (ArtifactError, struct.error):
                continue
            if module.sha256 not in seen:
                seen.add(module.sha256)
                found.append({"source_offset": offset, "encoding": "raw", "module": module})
    candidates = 0
    for offset in range(len(raw) - 1):
        if raw[offset] & 15 != 8 or raw[offset] >> 4 > 7 or (raw[offset] * 256 + raw[offset + 1]) % 31:
            continue
        candidates += 1
        if candidates > max_candidates:
            raise ArtifactError("compressed-candidate budget exceeded")
        try:
            inflater = zlib.decompressobj()
            data = inflater.decompress(raw[offset:offset + MAX_MODULE], MAX_MODULE + 1)
            if len(data) > MAX_MODULE or not inflater.eof or not data.startswith(MAGIC):
                continue
            module = Module(data)
        except Unsupported as error:
            if rejected is not None:
                rejected.append({"source_offset": offset, "encoding": "zlib", "reason": str(error)})
            continue
        except (zlib.error, ArtifactError):
            continue
        if module.sha256 not in seen:
            seen.add(module.sha256)
            found.append({"source_offset": offset, "encoding": "zlib", "module": module})
    return found


def link(modules):
    index = {}
    for name, module in modules.items():
        hashes, offsets = module.hashes(True), module.export_offsets()
        if len(hashes) > len(offsets):
            raise ArtifactError("export hash count exceeds offsets")
        for i, key in enumerate(hashes):
            index.setdefault(key, []).append({"module": name, "export_index": i, "compact_offset": offsets[i]})
    result = {}
    for name, module in modules.items():
        result[name] = [{"helper": i, "hash": key, "candidates": index.get(key, []),
                         "status": "resolved" if len(index.get(key, [])) == 1 else "ambiguous" if key in index else "unresolved"}
                        for i, key in enumerate(module.hashes())]
    return result
