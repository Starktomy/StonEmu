"""Android 13 Parcel data and portable Binder object references."""
from dataclasses import dataclass, field
import struct


COMMAND_LIMIT = 1024 * 1024
SYSTEM_PARCEL_HEADER = 0x53595354
FLAT_OBJECT = struct.Struct("<IIQQ")
TYPE_BINDER, TYPE_HANDLE = 0x73622A85, 0x73682A85
TYPE_WEAK_BINDER, TYPE_WEAK_HANDLE = 0x77622A85, 0x77682A85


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


@dataclass
class Parcel:
    data: bytes = b""
    objects: dict = field(default_factory=dict)
    status: int | None = None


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

    def binder(self):
        obj = self.parcel.objects.get(self.offset)
        kind, _, pointer, cookie = FLAT_OBJECT.unpack(self.take(24))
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

    def typed(self, data):
        self.int(int(data is not None))
        if data is not None:
            self.data.extend(data)
        return self

    def finish(self):
        return Parcel(bytes(self.data), dict(self.objects))
