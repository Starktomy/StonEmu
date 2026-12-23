"""Reusable bounded PC probes and explicit VM boundary providers."""
from .errors import ArtifactError, ExecutionError, Unsupported
from .io import integer


def bind_vm(vm, document):
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ArtifactError("boundary plan schema must be 1")

    def provider(record):
        if not isinstance(record, dict) or not record.get("source"):
            raise ArtifactError("every supplied VM boundary needs a source description")
        kind = record.get("kind")
        if kind == "constant":
            value = integer(record.get("value"), "boundary constant")
            return lambda vm, args: value
        if kind == "allocate":
            return lambda vm, args: vm.alloc(args[0])
        if kind == "copy":
            def copy(vm, args):
                if args[2] > 16 * 1024 * 1024:
                    raise ExecutionError("boundary copy budget")
                vm.write(args[0], vm.read(args[1], args[2]))
                return args[0]
            return copy
        if kind == "strlen":
            return lambda vm, args: len(vm.cstr(args[0]))
        raise Unsupported("boundary provider kind not implemented: " + str(kind))
    for key, value in document.get("helpers", {}).items():
        vm.helpers[integer(key)] = provider(value)
    for key, value in document.get("vm_calls", {}).items():
        vm.vm_calls[integer(key)] = provider(value)


def add_native_probes(machine, image, rows):
    with machine.batch_updates():
        _install_native_probes(machine, image, rows)


def _install_native_probes(machine, image, rows):
    for row in rows:
        if not isinstance(row, dict):
            raise ArtifactError("native probe must be an object")
        rva = integer(row.get("rva"), "probe RVA")
        registers = row.get("registers", [0, 1, 2, 3, 30])
        if not isinstance(registers, list) or len(registers) > 31 or any(type(i) is not int or not 0 <= i <= 30 for i in registers):
            raise ArtifactError("invalid probe registers")
        label = str(row.get("label", hex(rva)))[:128]
        def probe(m, address, registers=registers, label=label):
            m.event("probe", label=label, rva=hex(address - image.base),
                    registers={"x" + str(i): hex(m.reg(i)) for i in registers})
        machine.add_probe(image.base + rva, probe)


def arguments(machine, values, buffers=None):
    buffers = {} if buffers is None else buffers
    result = []
    for value in values:
        if not isinstance(value, dict):
            result.append(integer(value, "argument"))
            continue
        if "ref" in value:
            if value["ref"] not in buffers:
                raise ArtifactError("argument buffer reference missing")
            result.append(buffers[value["ref"]])
            continue
        if "hex" in value:
            try:
                data = bytes.fromhex(value["hex"])
            except (ValueError, TypeError) as error:
                raise ArtifactError("invalid argument hex") from error
        elif "text" in value:
            if not isinstance(value["text"], str):
                raise ArtifactError("text argument must be a string")
            data = value["text"].encode() + b"\0"
        elif "size" in value:
            size = integer(value["size"], maximum=16 * 1024 * 1024)
            data = bytes(size)
        else:
            raise ArtifactError("argument needs integer/hex/text/size/ref")
        address = machine.alloc(data)
        if "name" in value:
            if value["name"] in buffers:
                raise ArtifactError("duplicate named argument buffer")
            buffers[value["name"]] = address
        result.append(address)
    return result
