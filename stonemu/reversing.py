"""Generic, bounded AArch64/ELF reverse-engineering helpers.

These tools are independent of any specific target build. They use the
same parser and Capstone dependency as the emulator and never invent high-level
semantics that are not present in the artifact.
"""
from __future__ import annotations

import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64_const import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

from .errors import ArtifactError


def _md(*, detail=False):
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = detail
    md.skipdata = True
    return md


def _file_rva(elf, offset):
    hits = []
    for segment in elf.loads:
        if segment.offset <= offset < segment.offset + segment.filesz:
            hits.append(segment.vaddr + offset - segment.offset)
    return hits[0] if len(hits) == 1 else None


def _reg_family(ins, reg_id):
    name = ins.reg_name(reg_id)
    if not name:
        return name
    if name.startswith("w") and name[1:].isdigit():
        return "x" + name[1:]
    return name


def extract_strings(elf, *, min_length=4, max_count=2000, max_text=256):
    if type(min_length) is not int or not 1 <= min_length <= 1024:
        raise ArtifactError("string min length must be 1..1024")
    if type(max_count) is not int or not 1 <= max_count <= 100000:
        raise ArtifactError("string count limit")
    if type(max_text) is not int or not 8 <= max_text <= 4096:
        raise ArtifactError("string text limit")
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode() + rb",}")
    rows = []
    for match in pattern.finditer(elf.data):
        raw = match.group(0)
        row = {"file_offset": hex(match.start()), "length": len(raw),
               "text": raw[:max_text].decode("ascii")}
        rva = _file_rva(elf, match.start())
        if rva is not None:
            row["rva"] = hex(rva)
        if len(raw) > max_text:
            row["truncated"] = True
        rows.append(row)
        if len(rows) >= max_count:
            break
    return {"elf_sha256": elf.sha256, "count": len(rows), "strings": rows, "limit": max_count}


def native_disasm(elf, rva, count=32):
    if type(rva) is not int or rva < 0 or rva % 4:
        raise ArtifactError("disassembly address must be an aligned ELF virtual address")
    if type(count) is not int or not 1 <= count <= 10000:
        raise ArtifactError("disassembly count must be 1..10000")
    if not elf.contains(rva, 4):
        raise ArtifactError("disassembly address is not mapped in the ELF")
    segment = next(s for s in elf.loads if s.vaddr <= rva < s.vaddr + s.memsz)
    available = min(count * 4, segment.vaddr + segment.filesz - rva)
    if available < 4 or rva - segment.vaddr >= segment.filesz:
        raise ArtifactError("disassembly address has no file-backed bytes")
    raw = elf.at(rva, available)
    md = _md()
    rows = []
    for instruction in md.disasm(raw, rva):
        if instruction.address - rva >= count * 4:
            break
        rows.append({"rva": hex(instruction.address),
                     "bytes": raw[instruction.address - rva:instruction.address - rva + instruction.size].hex(),
                     "mnemonic": instruction.mnemonic, "operands": instruction.op_str})
    return {"elf_sha256": elf.sha256, "start_rva": hex(rva), "executable": bool(segment.flags & 1),
            "count": len(rows), "instructions": rows}


def xrefs(elf, target, *, maximum=512):
    if type(target) is not int or not 0 <= target < 1 << 64:
        raise ArtifactError("xref target must be an unsigned address")
    if type(maximum) is not int or not 1 <= maximum <= 4096:
        raise ArtifactError("xref maximum must be 1..4096")
    md = _md(detail=True)
    hits, seen = [], set()
    truncated = False

    def add(instruction, kind):
        nonlocal truncated
        key = (instruction.address, kind)
        if key in seen:
            return
        seen.add(key)
        hits.append({"rva": hex(instruction.address), "kind": kind,
                     "mnemonic": instruction.mnemonic, "operands": instruction.op_str})
        if len(hits) >= maximum:
            truncated = True

    for segment in elf.loads:
        if not segment.flags & 1:
            continue
        raw = elf.slice(segment.offset, segment.filesz)
        pending = {}
        for instruction in md.disasm(raw, segment.vaddr):
            if truncated:
                break
            if instruction.id == 0:
                pending.clear()
                continue
            mnemonic = instruction.mnemonic
            operands = instruction.operands
            if mnemonic == "adrp" and len(operands) >= 2 and operands[1].type == ARM64_OP_IMM:
                destination = _reg_family(instruction, operands[0].reg)
                pending[destination] = operands[1].imm
                if operands[1].imm == (target & ~0xFFF):
                    add(instruction, "adrp")
                continue
            if mnemonic in ("add", "addp") and len(operands) >= 3 and operands[0].type == ARM64_OP_REG:
                destination = _reg_family(instruction, operands[0].reg)
                source = _reg_family(instruction, operands[1].reg) if operands[1].type == ARM64_OP_REG else None
                immediate = operands[2].imm if operands[2].type == ARM64_OP_IMM else None
                if source in pending and immediate is not None:
                    value = pending[source] + immediate
                    if value == target:
                        add(instruction, "adrp-add")
                    pending[destination] = value
                else:
                    pending.pop(destination, None)
                continue
            kind_prefix = mnemonic == "bl" or mnemonic == "b" or mnemonic.startswith("b.") or mnemonic in ("cbz", "cbnz", "tbz", "tbnz")
            if kind_prefix:
                for operand in operands:
                    if operand.type == ARM64_OP_IMM and operand.imm == target:
                        add(instruction, "branch")
            for operand in operands:
                if operand.type == ARM64_OP_IMM and operand.imm == target and mnemonic not in ("bl", "b") and not mnemonic.startswith("b."):
                    add(instruction, "immediate")
                if operand.type == ARM64_OP_MEM:
                    base = _reg_family(instruction, operand.mem.base)
                    if base in pending and pending[base] + operand.mem.disp == target:
                        add(instruction, "adrp-mem")
            for reg_id in getattr(instruction, "regs_write", ()):
                name = _reg_family(instruction, reg_id)
                if name in pending:
                    pending.pop(name, None)
        if truncated:
            break
    return {"elf_sha256": elf.sha256, "target": hex(target), "count": len(hits),
            "truncated": truncated, "xrefs": hits}


def _parse_pattern(pattern):
    if not isinstance(pattern, str) or not pattern.strip():
        raise ArtifactError("pattern must not be empty")
    text = pattern.strip()
    tokens = text.split()
    if len(tokens) == 1 and len(tokens[0]) > 2:
        token = tokens[0]
        if len(token) % 2:
            raise ArtifactError("contiguous hex pattern must have an even length")
        tokens = [token[i:i + 2] for i in range(0, len(token), 2)]
    if not 1 <= len(tokens) <= 256:
        raise ArtifactError("pattern length must be 1..256 bytes")
    result = []
    for token in tokens:
        if token in ("?", "??"):
            result.append(None)
            continue
        if len(token) == 1:
            token = "0" + token
        if len(token) != 2 or not re.fullmatch(r"[0-9a-fA-F]{2}", token):
            raise ArtifactError("pattern tokens must be hex bytes or wildcards")
        result.append(int(token, 16))
    if all(byte is None for byte in result):
        raise ArtifactError("pattern needs at least one fixed byte")
    return result


def pattern_scan(elf, pattern, *, maximum=64):
    if type(maximum) is not int or not 1 <= maximum <= 4096:
        raise ArtifactError("pattern maximum must be 1..4096")
    pattern_bytes = _parse_pattern(pattern)
    anchor_index = next(i for i, byte in enumerate(pattern_bytes) if byte is not None)
    anchor = bytes([pattern_bytes[anchor_index]])
    data = elf.data
    hits = []
    start = anchor_index
    while len(hits) < maximum:
        found = data.find(anchor, start)
        if found < 0:
            break
        begin = found - anchor_index
        if begin >= 0 and begin + len(pattern_bytes) <= len(data):
            matched = True
            for index, byte in enumerate(pattern_bytes):
                if byte is not None and data[begin + index] != byte:
                    matched = False
                    break
            if matched:
                row = {"file_offset": hex(begin), "bytes": data[begin:begin + len(pattern_bytes)].hex()}
                rva = _file_rva(elf, begin)
                if rva is not None:
                    row["rva"] = hex(rva)
                hits.append(row)
        start = found + 1
    return {"elf_sha256": elf.sha256, "pattern": " ".join("??" if b is None else f"{b:02x}" for b in pattern_bytes),
            "count": len(hits), "truncated": len(hits) >= maximum, "hits": hits}


def diff_elfs(first, second, *, maximum=1000):
    def symbol_sets(elf):
        imports, exports = set(), set()
        for symbol in elf.symbols:
            if not symbol.name:
                continue
            if not symbol.defined:
                imports.add(symbol.name)
            elif symbol.info & 0xF in (1, 2, 10):
                exports.add(symbol.name)
        return imports, exports

    a_imports, a_exports = symbol_sets(first)
    b_imports, b_exports = symbol_sets(second)
    return {
        "first": {"name": first.name, "sha256": first.sha256, "bytes": len(first.data), "soname": first.soname},
        "second": {"name": second.name, "sha256": second.sha256, "bytes": len(second.data), "soname": second.soname},
        "identical": first.sha256 == second.sha256,
        "needed": {"added": sorted(set(second.needed) - set(first.needed))[:maximum],
                   "removed": sorted(set(first.needed) - set(second.needed))[:maximum]},
        "imports": {"added": sorted(b_imports - a_imports)[:maximum],
                    "removed": sorted(a_imports - b_imports)[:maximum]},
        "exports": {"added": sorted(b_exports - a_exports)[:maximum],
                    "removed": sorted(a_exports - b_exports)[:maximum]},
        "layout": {"first_loads": len(first.loads), "second_loads": len(second.loads),
                   "first_relocations": len(first.relocations), "second_relocations": len(second.relocations),
                   "first_entry": hex(first.entry), "second_entry": hex(second.entry)},
    }


def call_substitutions(report, call):
    """Return the history visible at one call, for compact and original reports."""
    if isinstance(call.get("substitutions"), list):
        return list(call["substitutions"])
    end = call.get("substitutions_end")
    history = report.get("substitutions")
    if (report.get("report_schema") != 2 or not isinstance(history, list)
            or type(end) is not int or not 0 <= end <= len(history)):
        raise ArtifactError("invalid call substitution history")
    return history[:end]


def summarize_report(document, *, maximum_imports=128):
    if not isinstance(document, dict):
        raise ArtifactError("execution report must be a JSON object")
    if document.get("mode") == "batch":
        runs = document.get("runs")
        if not isinstance(runs, list) or any(not isinstance(run, dict) or run.get("mode") == "batch" for run in runs):
            raise ArtifactError("invalid batch report")
        return {"mode": "batch", "ok": document.get("ok"),
                "runs": [summarize_report(run, maximum_imports=maximum_imports) for run in runs]}
    calls = document.get("calls", [])
    if not isinstance(calls, list):
        raise ArtifactError("report calls must be a list")
    calls_out = []
    for call in calls[:maximum_imports]:
        if not isinstance(call, dict):
            continue
        jni = call.get("jni") if isinstance(call.get("jni"), dict) else {}
        calls_out.append({"label": call.get("label"), "ok": call.get("ok"), "seconds": call.get("seconds"),
                          "return_value": call.get("return_value") or jni.get("return_value"),
                          "pending_exception": jni.get("pending_exception"),
                          "instructions": call.get("instructions"), "error": call.get("error")})
    imports, events, substitutions, java_calls = {}, {}, {}, {}
    for event in document.get("events", []) if isinstance(document.get("events"), list) else []:
        if not isinstance(event, dict):
            continue
        kind = str(event.get("kind"))
        events[kind] = events.get(kind, 0) + 1
        if kind == "import":
            key = f"{event.get('name')} <- {event.get('provenance')}"
            imports[key] = imports.get(key, 0) + 1
        elif kind == "java-call":
            key = f"{event.get('class_name')}.{event.get('method')}{event.get('signature')}"
            java_calls[key] = java_calls.get(key, 0) + 1
    for item in document.get("substitutions", []) if isinstance(document.get("substitutions"), list) else []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("kind"))
        if "model" in item:
            key = f"{key}:{item.get('model')}"
        substitutions[key] = substitutions.get(key, 0) + 1
    return {"ok": document.get("ok"), "mode": document.get("mode"), "error": document.get("error"),
            "workspace_elf": document.get("workspace_elf"), "environment_complete": document.get("environment_complete"),
            "production_requests": document.get("production_requests"), "calls": calls_out,
            "event_kinds": dict(sorted(events.items())),
            "imports": dict(sorted(imports.items())[:maximum_imports]),
            "substitutions": dict(sorted(substitutions.items())),
            "java_calls": dict(sorted(java_calls.items())[:maximum_imports]),
            "deferred_threads": len(document.get("deferred_threads", []) if isinstance(document.get("deferred_threads"), list) else []),
            "probes": [event for event in (document.get("events") or []) if isinstance(event, dict) and event.get("kind") == "probe"][:64]}
