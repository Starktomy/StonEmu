"""Hash-bound in-memory code patches for declared CPU capability gaps.

Each patch targets an exact loaded ELF SHA-256 and verifies the original
instruction bytes before writing. Patches are explicit model substitutions and
are recorded in the machine event/substitution audit stream.
"""
from __future__ import annotations

from .errors import ArtifactError
from .io import integer


def validate_library_patches(raw):
    if raw is None:
        return
    if not isinstance(raw, list) or len(raw) > 64:
        raise ArtifactError("runtime_library_patches must be a bounded list")
    seen_libraries = set()
    for index, row in enumerate(raw):
        label = f"runtime_library_patches[{index}]"
        if not isinstance(row, dict) or set(row) != {
                "library_sha256", "soname", "source", "reason", "replacements"}:
            raise ArtifactError(label + " needs exact library_sha256, soname, source, reason and replacements")
        sha = row["library_sha256"]
        if not isinstance(sha, str) or len(sha) != 64:
            raise ArtifactError(label + " library_sha256 must be 64 hex characters")
        try:
            bytes.fromhex(sha)
        except ValueError as error:
            raise ArtifactError(label + " library_sha256 is not hex") from error
        if sha in seen_libraries:
            raise ArtifactError(label + " duplicates a patched library")
        seen_libraries.add(sha)
        for field in ("soname", "source", "reason"):
            if not isinstance(row[field], str) or not row[field].strip():
                raise ArtifactError(f"{label} {field} must be a nonempty string")
        replacements = row["replacements"]
        if not isinstance(replacements, list) or not 1 <= len(replacements) <= 256:
            raise ArtifactError(label + " replacements must contain 1..256 entries")
        seen_rvas = set()
        for item_index, item in enumerate(replacements):
            item_label = f"{label}.replacements[{item_index}]"
            if not isinstance(item, dict) or set(item) != {"rva", "expected", "replacement"}:
                raise ArtifactError(item_label + " needs exact rva, expected and replacement")
            rva = integer(item["rva"], item_label + " rva")
            if rva % 4:
                raise ArtifactError(item_label + " rva must be 4-byte aligned")
            if rva in seen_rvas:
                raise ArtifactError(item_label + " duplicates an rva")
            seen_rvas.add(rva)
            for field in ("expected", "replacement"):
                value = item[field]
                if not isinstance(value, str) or len(value) != 8:
                    raise ArtifactError(item_label + f" {field} must be 4-byte hex")
                try:
                    bytes.fromhex(value)
                except ValueError as error:
                    raise ArtifactError(item_label + f" {field} is not hex") from error
            if item["expected"] == item["replacement"]:
                raise ArtifactError(item_label + " replacement does not change bytes")


def apply_library_patches(machine, loader, patches):
    for row in patches or []:
        matches = [image for image in loader.images.values() if image.elf.sha256 == row["library_sha256"]]
        if len(matches) != 1:
            raise ArtifactError(
                f"runtime patch library {row['library_sha256']} must appear exactly once in the workspace")
        image = matches[0]
        if image.elf.soname != row["soname"]:
            raise ArtifactError("runtime patch soname does not match the loaded library")
        applied = []
        for item in row["replacements"]:
            rva = integer(item["rva"], "patch rva")
            expected = bytes.fromhex(item["expected"])
            replacement = bytes.fromhex(item["replacement"])
            if rva % 4 or not image.elf.contains(rva, 4, 1):
                raise ArtifactError(f"runtime patch rva is not executable: {image.elf.soname} {rva:#x}")
            current = machine.read(image.base + rva, 4)
            if current != expected:
                raise ArtifactError(
                    f"runtime patch bytes mismatch at {image.elf.soname}+{rva:#x}: "
                    f"expected {expected.hex()}, found {current.hex()}")
            machine.write(image.base + rva, replacement, force=True)
            applied.append({"rva": hex(rva), "expected": expected.hex(), "replacement": replacement.hex()})
        machine.flush()
        machine.substitute("runtime-code-patch", library_sha256=image.elf.sha256,
                           soname=image.elf.soname, reason=row["reason"], source=row["source"],
                           replacements=applied)
