"""Android 13 Parcel data and portable Binder object references."""
from dataclasses import dataclass, field
import struct


COMMAND_LIMIT = 1024 * 1024
SYSTEM_PARCEL_HEADER = 0x53595354
FLAT_OBJECT = struct.Struct("<IIQQ")
BUFFER_OBJECT = struct.Struct("<IIQQQQ")
FD_ARRAY_OBJECT = struct.Struct("<IIQQQ")
TYPE_BINDER, TYPE_HANDLE = 0x73622A85, 0x73682A85
TYPE_WEAK_BINDER, TYPE_WEAK_HANDLE = 0x77622A85, 0x77682A85
TYPE_FD, TYPE_PTR, TYPE_FDA = 0x66642A85, 0x70742A85, 0x66646185


@dataclass(eq=False)
class BinderNode:
    owner: object = None
    pointer: int = 0
    cookie: int = 0
    flags: int = 0
    descriptor: str = ""
    handler: object = None
    alive: bool = True
    pinned: bool = False


@dataclass(frozen=True)
class BinderObject:
    node: BinderNode | None
    weak: bool = False


@dataclass(frozen=True)
class BinderFile:
    record: dict


@dataclass(frozen=True)
class BinderBuffer:
    data: bytes
    parent: int | None = None
    parent_offset: int = 0


@dataclass(frozen=True)
class BinderFdArray:
    files: tuple
    parent: int
    parent_offset: int


@dataclass
class Parcel:
    data: bytes = b""
    objects: dict = field(default_factory=dict)
    status: int | None = None
    files_held: bool = False

    def files(self):
        for reference in self.objects.values():
            if isinstance(reference, BinderFile):
                yield reference
            elif isinstance(reference, BinderFdArray):
                yield from reference.files


class ParcelReader:
    def __init__(self, parcel):
        self.parcel = parcel
        self.offset = 0

    def take(self, size):
        end = self.offset + size
        if size < 0 or end > len(self.parcel.data):
            raise ValueError("truncated Binder parcel")
        data = self.parcel.data[self.offset:end]
        self.offset = end
        return data

    def int(self):
        return struct.unpack("<i", self.take(4))[0]

    def long(self):
        return struct.unpack("<q", self.take(8))[0]

    def string(self):
        length = self.int()
        if length == -1:
            return None
        if not 0 <= length <= COMMAND_LIMIT // 2:
            raise ValueError("invalid Binder string length")
        data = self.take((length * 2 + 5) & ~3)
        if data[length * 2:length * 2 + 2] != b"\0\0":
            raise ValueError("unterminated Binder string")
        return data[:length * 2].decode("utf-16-le")

    def string8(self):
        length = self.int()
        if length == -1:
            return None
        if not 0 <= length <= COMMAND_LIMIT:
            raise ValueError("invalid Binder UTF-8 string length")
        data = self.take((length + 4) & ~3)
        if data[length]:
            raise ValueError("unterminated Binder UTF-8 string")
        return data[:length].decode("utf-8")

    def binder(self):
        obj = self.parcel.objects.get(self.offset)
        kind, _, pointer, cookie = FLAT_OBJECT.unpack(self.take(24))
        if obj is not None and not isinstance(obj, BinderObject):
            raise ValueError("expected a Binder reference")
        if obj is None and (kind != TYPE_BINDER or pointer or cookie):
            raise ValueError("untracked Binder object")
        self.int()  # Android 13 binder stability representation.
        return obj.node if obj else None

    def interface(self, expected):
        self.take(8)  # StrictMode policy and work-source UID.
        if self.int() != SYSTEM_PARCEL_HEADER or self.string() != expected:
            raise ValueError("Binder interface token mismatch")


class ParcelWriter:
    def __init__(self, *, exception=True):
        self.data = bytearray()
        self.objects = {}
        if exception:
            self.int(0)

    def int(self, value):
        self.data.extend(struct.pack("<I", value & 0xFFFFFFFF))
        return self

    def long(self, value):
        self.data.extend(struct.pack("<Q", value & ((1 << 64) - 1)))
        return self

    def float(self, value):
        self.data.extend(struct.pack("<f", value))
        return self

    def ints(self, values):
        self.int(len(values))
        for value in values:
            self.int(value)
        return self

    def string(self, text):
        if text is None:
            return self.int(-1)
        data = text.encode("utf-16-le")
        self.int(len(data) // 2)
        self.data.extend((data + b"\0\0").ljust((len(data) + 5) & ~3, b"\0"))
        return self

    def strings(self, values):
        self.int(len(values))
        for value in values:
            self.string(value)
        return self

    def binder(self, node):
        self.objects[len(self.data)] = BinderObject(node)
        self.data.extend(FLAT_OBJECT.pack(TYPE_BINDER, 0, 0, 0))
        self.int(12 if node else 0)  # Stability::SYSTEM, or UNDECLARED for null.
        return self

    def fd(self, record):
        if not isinstance(record, dict):
            raise ValueError("Binder file descriptor needs a file record")
        self.objects[len(self.data)] = BinderFile(record)
        # Match Parcel::writeFileDescriptor.  The accepts-fds bit is part of
        # the native flat_binder_object contract even though the local driver
        # does not otherwise inspect the descriptor flags.
        self.data.extend(FLAT_OBJECT.pack(TYPE_FD, 0x17F, 0, 1))
        return self

    def typed(self, data):
        self.int(int(data is not None))
        if data is not None:
            self.data.extend(data)
        return self

    def append(self, parcel):
        """Append a parcel fragment while preserving its portable Binder references."""
        if parcel.status is not None or len(parcel.data) % 4 or len(self.data) + len(parcel.data) > COMMAND_LIMIT:
            raise ValueError("invalid Binder parcel fragment")
        base = len(self.data)
        for offset, reference in parcel.objects.items():
            if (not isinstance(reference, BinderObject) or offset < 0 or offset % 4 or
                    offset + FLAT_OBJECT.size + 4 > len(parcel.data)):
                raise ValueError("unsupported object in Binder parcel fragment")
            self.objects[base + offset] = reference
        self.data.extend(parcel.data)
        return self

    def finish(self):
        return Parcel(bytes(self.data), dict(self.objects))
