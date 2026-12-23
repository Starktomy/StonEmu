"""Hash-bound compatibility descriptors. No version-string based auto-selection."""
from pathlib import Path

from .errors import ArtifactError
from .interfaces import Profile
from .io import load_json, integer


class AdapterProfile(Profile, dict):
    """Validated adapter document implementing the Profile contract."""

    def __init__(self, document):
        super().__init__(document)

    @property
    def name(self):
        value = self.get("name")
        return value if isinstance(value, str) else ""

    @property
    def elf_sha256(self):
        value = self.get("elf_sha256")
        return value if isinstance(value, str) else ""

    @property
    def document(self):
        return self

    def validate(self, elf):
        document = self
        if (not isinstance(document, dict) or document.get("schema") != 1 or
                document.get("elf_sha256") != elf.sha256):
            raise ArtifactError("adapter belongs to another ELF build")
        for name, record in document.get("native", {}).items():
            if not isinstance(record, dict) or not record.get("source"):
                raise ArtifactError("adapter native entry needs provenance: " + name)
            address = integer(record.get("rva"), name + " RVA")
            if not elf.contains(address, 4, 1) or address % 4:
                raise ArtifactError("adapter entry not executable: " + name)
            if record.get("bytes") and elf.at(address, len(bytes.fromhex(record["bytes"]))) != bytes.fromhex(record["bytes"]):
                raise ArtifactError("adapter native signature mismatch: " + name)
        vm = document.get("vm")
        if vm is not None:
            registers = vm.get("registers", {})
            if set(registers) != {"vpc", "vregs", "frame", "dispatch", "context", "module_context"} or any(
                    type(i) is not int or not 0 <= i <= 28 for i in registers.values()) or len(set(registers.values())) != 6:
                raise ArtifactError("invalid VM adapter register convention")
            for field in ("argument_vreg", "result_vreg", "stack_vreg", "return_vreg"):
                integer(vm.get(field), field, maximum=255)
            if vm["argument_vreg"] > 250:
                raise ArtifactError("VM argument vregs overflow")
            integer(vm.get("sentinel_opcode"), "VM sentinel opcode", maximum=65535)
            for field in ("return_bias", "call_stride"):
                if not 1 <= integer(vm.get(field), field, maximum=4096):
                    raise ArtifactError("invalid VM " + field)
            if vm.get("vm_call_opcodes"):
                size = integer(vm.get("call_instruction_bytes"), "call instruction bytes", maximum=4096)
                displacement = integer(vm.get("call_displacement_offset"), "call displacement offset")
                if size < 16 or size % 16 or displacement + 8 > size:
                    raise ArtifactError("invalid VM call operand geometry")
                for key in vm["vm_call_opcodes"]:
                    integer(key, "VM call opcode", maximum=65535)
                if vm.get("merged_call_opcode") is not None:
                    operands = vm.get("merged_call_or", {})
                    if set(operands) != {"destination_byte", "left_byte", "right_byte"} or any(
                            integer(value, "merged call operand byte") >= size for value in operands.values()):
                        raise ArtifactError("merged call operand geometry required")
            for entry in vm.get("fp_bookkeeping_noops", []):
                if not isinstance(entry, dict) or not entry.get("source") or not entry.get("bytes"):
                    raise ArtifactError("VM bookkeeping bypass requires bytes and source")
                address = integer(entry.get("rva"), "FP bypass RVA")
                raw = bytes.fromhex(entry["bytes"])
                if not raw or address % 4 or not elf.contains(address, len(raw), 1) or elf.at(address, len(raw)) != raw:
                    raise ArtifactError("VM bookkeeping bypass signature mismatch")
        dispatch = document.get("dispatch")
        if dispatch is not None:
            table = integer(dispatch.get("table_rva"), "dispatch table RVA")
            count = integer(dispatch.get("count"), "dispatch count", maximum=65535)
            if not count or table % 8:
                raise ArtifactError("invalid adapter dispatch geometry")
            elf.at(table, count * 8)
            for record in dispatch.get("evidence", []):
                address = integer(record.get("rva"), "dispatch evidence RVA")
                raw = bytes.fromhex(record.get("bytes", ""))
                if not raw or not elf.contains(address, len(raw), 1) or elf.at(address, len(raw)) != raw:
                    raise ArtifactError("dispatch decoding evidence bytes mismatch")
        from .runtime_hooks import validate_runtime_hooks
        validate_runtime_hooks(document, elf)
        from .runtime_patches import validate_library_patches
        validate_library_patches(document.get("runtime_library_patches"))


def load_profile(path, elf):
    profile = AdapterProfile(load_json(path))
    profile.validate(elf)
    return profile


def load_adapter(path, elf):
    return load_profile(path, elf)
