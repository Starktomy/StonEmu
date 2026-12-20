"""Import/analyze handler metadata; all addresses stay pinned to an ELF digest."""
from __future__ import annotations

import re
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

from ..errors import ArtifactError
from ..io import integer, load_json, digest, read_bytes


def import_table(path, elf, *, vpc_register=21):
    source = load_json(path)
    if not isinstance(source, dict) or not source or len(source) > 65536:
        raise ArtifactError("opcode metadata must be a bounded dictionary")
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    if type(vpc_register) is not int or not 0 <= vpc_register <= 30:
        raise ArtifactError("VPC register must be x0..x30")
    rows = {}
    for key, item in source.items():
        opcode = integer(key, "opcode", maximum=65535)
        if not isinstance(item, dict):
            raise ArtifactError("opcode record must be an object")
        address = integer(item.get("handler"), "handler RVA")
        if address % 4 or not elf.contains(address, 4, 1):
            raise ArtifactError("handler outside ELF executable LOAD")
        recorded = item.get("ops", [])
        if not isinstance(recorded, list) or len(recorded) > 4096 or any(not isinstance(s, str) for s in recorded):
            raise ArtifactError("handler instructions missing")
        instructions = list(md.disasm(elf.at(address, 4 * max(1, len(recorded))), address))
        actual = [ins.mnemonic + (" " + ins.op_str if ins.op_str else "") for ins in instructions]
        # Capstone formatting may differ between releases; compare after whitespace normalization.
        def normalized(lines):
            # The source metadata annotated xzr as literal 0 at four sites.
            # Normalize only that documented register alias, not immediates.
            return [re.sub(r"(?<=[ ,])xzr(?=,|$)", "0", re.sub(r"\s+", " ", text.strip())) for text in lines]
        if not actual or recorded and normalized(recorded) != normalized(actual):
            raise ArtifactError(f"opcode {opcode:#x} disassembly does not match supplied ELF")
        steps = set()
        for text in actual:
            match = re.search(r"ldrh\s+w\d+,\s*\[x" + str(vpc_register) + r",\s*#(0x[0-9a-f]+|\d+)\]!", text)
            if match:
                steps.add(int(match[1], 0))
        rows[str(opcode)] = {"rva": address, "bytes": elf.at(address, 4 * len(actual)).hex(),
                             "instruction_count": len(actual), "step": next(iter(steps)) if len(steps) == 1 else None,
                             "step_candidates": sorted(steps), "source_disassembly_complete": bool(recorded)}
    return {"schema": 1, "elf_sha256": elf.sha256, "source_sha256": digest(read_bytes(path)),
            "vpc_register": "x" + str(vpc_register), "handlers": rows,
            "boundary": "step null means control-flow/unknown, never assumed 16"}


def verify_table(document, elf):
    if not isinstance(document, dict) or document.get("schema") != 1 or document.get("elf_sha256") != elf.sha256:
        raise ArtifactError("handler table ELF identity/schema mismatch")
    rows = document.get("handlers")
    if not isinstance(rows, dict) or not rows or len(rows) > 65536:
        raise ArtifactError("handler table missing")
    for key, value in rows.items():
        integer(key, "opcode", maximum=65535)
        address = integer(value.get("rva"), "handler RVA")
        try:
            expected = bytes.fromhex(value["bytes"])
        except (ValueError, KeyError, TypeError) as error:
            raise ArtifactError("invalid handler byte signature") from error
        if not expected or len(expected) > 16384 or address % 4 or not elf.contains(address, len(expected), 1) or elf.at(address, len(expected)) != expected:
            raise ArtifactError("handler bytes or executable range mismatch")
        step = value.get("step")
        if step is not None and (type(step) is not int or not 16 <= step <= 4096 or step % 16):
            raise ArtifactError("unverified handler step")
    return rows


def scan_dispatch(elf, *, minimum=32):
    """Find data pointer runs, including RELATIVE/RELR initializers. Not proof of VM use."""
    if type(minimum) is not int or not 2 <= minimum <= 65536:
        raise ArtifactError("dispatch minimum must be 2..65536")
    relative = {r.offset: r.addend for r in elf.relocations if r.kind == 1027 and r.addend is not None}
    candidates = []
    for segment in elf.loads:
        if segment.flags & 1:
            continue
        run = []

        def finish():
            if len(run) >= minimum:
                candidates.append({"table_elf_va": hex(run[0][0]), "entries": len(run),
                    "distinct_handlers": len({value for _, value in run}),
                    "sample_handler_rvas": [hex(value) for _, value in run[:8]],
                    "status": "candidate-requires-dispatch-xref-and-opcode-index-validation"})
            run.clear()
        start = (segment.vaddr + 7) & ~7
        for address in range(start, segment.vaddr + segment.filesz - 7, 8):
            value = relative.get(address)
            if value is None:
                value, = struct.unpack("<Q", elf.at(address, 8))
            if value and value % 4 == 0 and elf.contains(value, 4, 1):
                run.append((address, value))
            else:
                finish()
        finish()
    return sorted(candidates, key=lambda row: -row["entries"])[:1000]


def from_dispatch(elf, table_rva, count, *, vpc_register, source, adjustments=()):
    """Read a researcher-confirmed pointer table; bounded handler prefix signatures.

Instruction execution uses the complete original ELF. These prefix signatures are
not a complete control-flow reconstruction and unknown strides remain null.
"""
    if not isinstance(source, str) or not source or not 1 <= count <= 65535:
        raise ArtifactError("dispatch table needs an explicit source and 1..65535 entries")
    if not 0 <= vpc_register <= 30 or table_rva % 8:
        raise ArtifactError("invalid dispatch table alignment/VPC register")
    relative = {r.offset: r.addend for r in elf.relocations if r.kind == 1027 and r.addend is not None}
    elf.at(table_rva, count * 8)
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    deltas = {}
    for record in adjustments:
        first = integer(record.get("first"), "dispatch adjustment first", maximum=count - 1)
        length = integer(record.get("count"), "dispatch adjustment count", maximum=count)
        delta, stride = record.get("delta"), record.get("stride", 0)
        if not length or first + length > count or not record.get("source") or any(
                type(v) is not int or not -(1 << 63) <= v < 1 << 63 for v in (delta, stride)):
            raise ArtifactError("invalid explicit dispatch adjustment")
        for opcode in range(first, first + length):
            if opcode in deltas:
                raise ArtifactError("overlapping dispatch adjustment")
            deltas[opcode] = delta + stride * (opcode - first)
    rows = {}
    for opcode in range(count):
        slot = table_rva + opcode * 8
        address = relative.get(slot)
        if address is None:
            address, = struct.unpack("<Q", elf.at(slot, 8))
        address += deltas.get(opcode, 0)
        if address % 4 or not elf.contains(address, 4, 1):
            raise ArtifactError("dispatch entry is not executable: " + str(opcode))
        encoded = bytearray()
        steps = set()
        terminated = False
        conditional_flow = False
        for index in range(256):
            pc = address + index * 4
            if not elf.contains(pc, 4, 1):
                break
            raw = elf.at(pc, 4)
            instructions = list(md.disasm(raw, pc))
            if len(instructions) != 1:
                break
            ins = instructions[0]
            if ins.mnemonic.startswith("b.") or ins.mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
                conditional_flow = True
            encoded += raw
            match = re.fullmatch(r"w\d+, \[x" + str(vpc_register) + r", #(0x[0-9a-f]+|\d+)\]!", ins.op_str)
            if ins.mnemonic == "ldrh" and match:
                steps.add(int(match[1], 0))
            if ins.mnemonic in ("br", "ret", "b", "braa", "brab", "retaa", "retab"):
                terminated = True
                break
        if not encoded:
            raise ArtifactError("handler has no decodable ARM64 prefix")
        step = next(iter(steps)) if len(steps) == 1 and terminated and not conditional_flow else None
        if step is not None and (step < 16 or step % 16 or step > 4096):
            step = None
        rows[str(opcode)] = {"rva": address, "bytes": encoded.hex(), "instruction_count": len(encoded) // 4,
                             "step": step, "step_candidates": sorted(steps), "prefix_terminated": terminated}
    return {"schema": 1, "elf_sha256": elf.sha256, "vpc_register": "x" + str(vpc_register),
            "dispatch_table_rva": hex(table_rva), "source": source, "adjustments": list(adjustments), "handlers": rows,
            "boundary": "researcher-confirmed dispatch mapping; bounded prefixes, not complete control-flow semantics"}
