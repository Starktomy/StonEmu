"""Construct tiny ELF64/AArch64 images without an external cross compiler.

All instruction bytes and addresses here are synthetic tests, never game offsets.
"""
import struct


def elf_image(*, layout=0, export="add_one", imports=(), needed=(), soname="test.so", kind=1026,
              relative=True, gnu_hash=False, ifunc=False, code=None, constructors=False):
    raw = bytearray(0x3000)
    code_va = 0x2000 + layout * 0x10000
    data_va = code_va + 0x5000
    raw[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 0, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, code_va, code_va, 0x1000, 0x1000, 0x1000)
    struct.pack_into("<IIQQQQQQ", raw, 120, 1, 6, 0x1000, data_va, data_va, 0x2000, 0x3000, 0x1000)
    names = bytearray(b"\0")

    def string(name):
        off = len(names)
        names.extend(name.encode() + b"\0")
        return off
    symbol_names = [string(name) for name in [*imports, export]]
    needed_names = [string(name) for name in needed]
    so_name = string(soname)
    raw[0x1800:0x1800 + len(names)] = names
    symbols = [(0, 0, 0, 0, 0, 0)]
    symbols += [(name, 0x12, 0, 0, 0, 0) for name in symbol_names[:-1]]
    symbols += [(symbol_names[-1], 0x1A if ifunc else 0x12, 0, 1, code_va + 0x400, 8)]
    for index, values in enumerate(symbols):
        struct.pack_into("<IBBHQQ", raw, 0x1A00 + index * 24, *values)
    relocations = []
    if relative:
        relocations.append((data_va + 0xE00, 1027, code_va + 0x400))
    for index in range(len(imports)):
        relocations.append((data_va + 0xE08 + index * 8, ((index + 1) << 32) | kind, 0))
    for index, values in enumerate(relocations):
        struct.pack_into("<QQq", raw, 0x1C00 + index * 24, *values)
    tags = [(5, data_va + 0x800), (10, len(names)), (6, data_va + 0xA00), (11, 24), (14, so_name)]
    tags.extend((1, offset) for offset in needed_names)
    if gnu_hash:
        tags.append((0x6FFFFEF5, data_va + 0x600))
        struct.pack_into("<IIIIQII", raw, 0x1600, 1, len(symbols) - 1, 1, 5, 0, len(symbols) - 1, 1)
    else:
        tags.append((4, data_va + 0x600))
        struct.pack_into("<II", raw, 0x1600, 1, len(symbols))
    if relocations:
        tags += [(7, data_va + 0xC00), (8, len(relocations) * 24), (9, 24)]
    if constructors:
        tags += [(12, code_va + 0x400)]
    tags.append((0, 0))
    dynamic_off = 0x1100 + layout * 0x80
    for index, values in enumerate(tags):
        struct.pack_into("<qQ", raw, dynamic_off + index * 16, *values)
    struct.pack_into("<IIQQQQQQ", raw, 176, 2, 6, dynamic_off, data_va + dynamic_off - 0x1000,
                     data_va + dynamic_off - 0x1000, len(tags) * 16, len(tags) * 16, 8)
    if code is None:
        code = bytes.fromhex("00040091c0035fd6")
    raw[0x400:0x400 + len(code)] = code
    return bytes(raw), {"entry": code_va + 0x400, "data": data_va, "reloc": data_va + 0xE00,
                        "got": data_va + 0xE08, "dynamic_offset": dynamic_off}


def jni_onload_image():
    """Synthetic ELF whose JNI_OnLoad registers test/Native.inc(I)I -> arg+1."""
    def adrp(rd, pages):
        imm = pages & 0x1FFFFF
        return 0x90000000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd
    def add(rd, rn, imm):
        return 0x91000000 | (imm << 10) | (rn << 5) | rd
    def sub(rd, rn, imm):
        return 0xD1000000 | (imm << 10) | (rn << 5) | rd
    def movz(rd, imm, shift=0):
        return 0x52800000 | ((shift // 16) << 21) | (imm << 5) | rd
    def movk(rd, imm, shift=0):
        return 0x72800000 | ((shift // 16) << 21) | (imm << 5) | rd
    def ldr(rt, rn, imm):
        return 0xF9400000 | ((imm // 8) << 10) | (rn << 5) | rt
    def str_(rt, rn, imm):
        return 0xF9000000 | ((imm // 8) << 10) | (rn << 5) | rt
    def blr(rn):
        return 0xD63F0000 | (rn << 5)
    sp = 31
    entry = [
        sub(sp, sp, 0x40), str_(30, sp, 0x30), str_(0, sp, 0x18),
        ldr(9, 0, 0), ldr(8, 9, 0x30), add(1, sp, 0x20), movz(2, 6), movk(2, 1, 16), blr(8),
        ldr(0, sp, 0x20), adrp(1, 5), add(1, 1, 0x200), ldr(9, 0, 0), ldr(8, 9, 0x30), blr(8),
        str_(0, sp, 0x28), adrp(1, 5), add(1, 1, 0x220), str_(1, sp, 0x00),
        adrp(1, 5), add(1, 1, 0x230), str_(1, sp, 0x08),
        adrp(1, 0), add(1, 1, 0x500), str_(1, sp, 0x10),
        ldr(0, sp, 0x20), ldr(1, sp, 0x28), add(2, sp, 0), movz(3, 1),
        ldr(9, 0, 0), ldr(8, 9, 1720), blr(8), movz(0, 4), movk(0, 1, 16),
        ldr(30, sp, 0x30), add(sp, sp, 0x40), 0xD65F03C0,
    ]
    native = [0x11000440, 0xD65F03C0]  # add w0, w2, #1 ; ret
    blob = b"".join(word.to_bytes(4, "little") for word in entry)
    blob += b"\x1f\x20\x03\xd5" * ((0x100 - len(blob)) // 4)
    blob += b"".join(word.to_bytes(4, "little") for word in native)
    raw, at = elf_image(export="JNI_OnLoad", code=blob)
    changed = bytearray(raw)
    data_file = 0x1000
    for offset, data in ((0x200, b"test/Native\0"), (0x220, b"inc\0"), (0x230, b"(I)I\0")):
        changed[data_file + offset:data_file + offset + len(data)] = data
    return bytes(changed), at


def sleb(value):
    result = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        done = value == 0 and not byte & 64 or value == -1 and byte & 64
        result.append(byte if done else byte | 128)
        if done:
            return bytes(result)


def module_image(*, prefix=0, expanded=False, opcode=1):
    raw = bytearray(prefix + 0x300 if expanded else prefix + 0x100)
    struct.pack_into("<16I", raw, prefix, 0xB225081A, 0x40400, 0x100, 0, 0, 0x10003, 0, 0x80,
                     0, 0, 0, 0, 0, 0xE0, 4, 112)
    for offset, pair in zip((0xE0, 0xE8, 0xF0, 0xF8), ((0x18, 0xC0), (0x19, 1), (0x29, 0xA0), (0x2A, 1))):
        struct.pack_into("<II", raw, prefix + offset, *pair)
    raw[prefix + 0xA0:prefix + 0xB0] = bytes(range(16))
    struct.pack_into("<I", raw, prefix + 0xC0, 0x20)
    if expanded:
        struct.pack_into("<H", raw, prefix + 0x180, opcode)
    return bytes(raw)
