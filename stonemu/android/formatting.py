"""Bounded C printf subset and AAPCS64 bionic va_list, including FP slots.

Unsupported conversions fail explicitly. No locale, positional arguments or %n.
"""
import re
import struct

from unicorn import arm64_const as a

from ..errors import Unsupported, ExecutionError


class Arguments:
    def __init__(self, machine, first=0, va_list=None):
        self.m = machine
        self.first = first
        self.index = 0
        self.fp = 0
        self.stack_index = 0
        self.va = va_list
        if va_list is not None:
            self.stack, self.gr_top, self.vr_top, self.gr_off, self.vr_off = struct.unpack(
                "<QQQii", machine.read(va_list, 32))
            if not -64 <= self.gr_off <= 0 or self.gr_off % 8 or not -128 <= self.vr_off <= 0 or self.vr_off % 16:
                raise ExecutionError("invalid AArch64 va_list offsets")

    def take(self, floating=False):
        if self.va is None:
            if floating:
                if self.fp >= 8:
                    bits = self.m.rq(self.m.backend.reg_read(a.UC_ARM64_REG_SP) + self.stack_index * 8)
                    self.stack_index += 1
                else:
                    bits = self.m.backend.reg_read(getattr(a, "UC_ARM64_REG_D" + str(self.fp)))
                self.fp += 1
                return struct.unpack("<d", struct.pack("<Q", bits))[0]
            at = self.first + self.index
            self.index += 1
            if at < 8:
                return self.m.reg(at)
            result = self.m.rq(self.m.backend.reg_read(a.UC_ARM64_REG_SP) + self.stack_index * 8)
            self.stack_index += 1
            return result
        if floating and self.vr_off < 0:
            raw = self.m.read(self.vr_top + self.vr_off, 8)
            self.vr_off += 16
        elif not floating and self.gr_off < 0:
            raw = self.m.read(self.gr_top + self.gr_off, 8)
            self.gr_off += 8
        else:
            raw = self.m.read(self.stack, 8)
            self.stack += 8
        self.m.write(self.va, struct.pack("<QQQii", self.stack, self.gr_top, self.vr_top, self.gr_off, self.vr_off))
        return struct.unpack("<d" if floating else "<Q", raw)[0]


SPEC = re.compile(rb"%([-+ #0]*)(\*|[0-9]*)(?:\.(\*|[0-9]*))?(hh|ll|[hljztL])?([diuoxXfFeEgGcs p%])")


def render(machine, fmt, arguments):
    output = bytearray()
    pos = 0
    while pos < len(fmt):
        marker = fmt.find(b"%", pos)
        if marker < 0:
            output += fmt[pos:]
            break
        output += fmt[pos:marker]
        match = SPEC.match(fmt, marker)
        if match is None:
            raise Unsupported("unimplemented printf conversion near " + repr(fmt[marker:marker + 24]))
        flags, width, precision, length, kind = match.groups()
        width = int(arguments.take()) if width == b"*" else int(width or b"0")
        if width >= 1 << 63:
            width -= 1 << 64
        if width < 0:
            flags += b"-"
            width = -width
        precision = int(arguments.take()) if precision == b"*" else (int(precision or b"0") if precision is not None else None)
        if precision is not None and precision >= 1 << 63:
            precision -= 1 << 64
        if precision is not None and precision < 0:
            precision = None
        if width > 1024 * 1024 or precision is not None and precision > 1024 * 1024:
            raise ExecutionError("printf width/precision budget")
        if kind == b"%":
            value = b"%"
        elif kind == b"s":
            pointer = arguments.take()
            if length:
                raise Unsupported("wide printf strings")
            value = (machine.strn(pointer, precision) if precision is not None else machine.cstr(pointer)) if pointer else b"(null)"
            if precision is not None:
                value = value[:precision]
        elif kind == b"c":
            if length:
                raise Unsupported("wide printf characters")
            value = bytes([arguments.take() & 255])
        elif kind == b"p":
            value = ("0x%x" % arguments.take()).encode()
        elif kind in b"fFeEgG":
            if length == b"L":
                raise Unsupported("128-bit long double printf")
            form = "%" + flags.decode() + (str(width) if width else "") + "." + str(6 if precision is None else precision) + kind.decode()
            value = (form % arguments.take(True)).encode()
            width = 0
        elif kind in b"diuoxX":
            bits = 64 if length in (b"l", b"ll", b"j", b"z", b"t") else 8 if length == b"hh" else 16 if length == b"h" else 32
            number = arguments.take() & ((1 << bits) - 1)
            if kind in b"di" and number & (1 << (bits - 1)):
                number -= 1 << bits
            signed = kind in b"di"
            sign = b"-" if number < 0 else b"+" if signed and b"+" in flags else b" " if signed and b" " in flags else b""
            number = abs(number)
            digits = (format(number, {b"o": "o", b"x": "x", b"X": "X"}.get(kind, "d"))).encode()
            if precision == 0 and number == 0:
                digits = b""
            if precision is not None:
                digits = digits.rjust(precision, b"0")
            prefix = b""
            if b"#" in flags:
                if kind == b"o" and not digits.startswith(b"0"):
                    prefix = b"0"
                elif kind in (b"x", b"X") and number:
                    prefix = b"0x" if kind == b"x" else b"0X"
            if b"0" in flags and b"-" not in flags and precision is None:
                digits = digits.rjust(max(0, width - len(sign + prefix)), b"0")
            value = sign + prefix + digits
        else:
            raise Unsupported("printf conversion not implemented")
        output += value.ljust(width, b" ") if b"-" in flags else value.rjust(width, b" ")
        if len(output) > 1024 * 1024:
            raise ExecutionError("printf output budget")
        pos = match.end()
    return bytes(output)
