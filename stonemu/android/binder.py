"""Opt-in, in-process replay of explicitly declared NDK Binder transactions."""
from __future__ import annotations

import struct

from unicorn.arm64_const import UC_ARM64_REG_D0, UC_ARM64_REG_S0, UC_ARM64_REG_SP

from ..errors import ArtifactError, ExecutionError
from ..io import integer

LIMIT = 1024 * 1024
FORMATS = {"Int32": "I", "Uint32": "I", "Int64": "Q", "Uint64": "Q",
           "Float": "I", "Double": "Q", "Bool": "B", "Byte": "B", "Char": "H"}
FP = {"Float": UC_ARM64_REG_S0, "Double": UC_ARM64_REG_D0}
FUNCTIONS = {
    "AServiceManager_checkService": "lookup", "AServiceManager_getService": "lookup",
    "AServiceManager_waitForService": "lookup", "AServiceManager_isDeclared": "declared",
    "AIBinder_Class_define": "define", "AIBinder_associateClass": "associate",
    "AIBinder_incStrong": "inc", "AIBinder_decStrong": "dec",
    "AIBinder_prepareTransaction": "prepare", "AIBinder_transact": "transact",
    "AParcel_create": "create", "AParcel_delete": "delete", "AParcel_setDataPosition": "seek",
    "AParcel_writeString": "write_string", "AParcel_readString": "read_string",
}


def _text(value):
    if not isinstance(value, str) or not value or "\0" in value or len(value.encode()) > 512:
        raise ArtifactError("invalid Binder service name or descriptor")
    return value


def _payload(value):
    if not isinstance(value, str) or len(value) > 2 * LIMIT or len(value) % 8:
        raise ArtifactError("Binder payload must be aligned hex within 1 MiB")
    try:
        data = bytes.fromhex(value)
    except ValueError as error:
        raise ArtifactError("invalid Binder payload hex") from error
    if len(data) * 2 != len(value):
        raise ArtifactError("unexpected whitespace in Binder payload")
    return data


class Binder:
    def __init__(self, android, config):
        self.android = android
        self.services, self.binders, self.classes, self.parcels = {}, {}, {}, {}
        self.size = 0
        if not isinstance(config, dict) or len(config) > 128:
            raise ArtifactError("binder_services must be a bounded service map")
        total = 0
        for name, row in config.items():
            _text(name)
            if not isinstance(row, dict) or set(row) - {"descriptor", "transactions"}:
                raise ArtifactError("invalid Binder service definition")
            descriptor = _text(row.get("descriptor"))
            calls = row.get("transactions", {})
            if not isinstance(calls, dict) or len(calls) > 256:
                raise ArtifactError("invalid Binder transaction table")
            rules = {}
            for key, rule in calls.items():
                code = integer(key, "Binder transaction code", maximum=0xffffff)
                if (not code or code in rules or not isinstance(rule, dict) or
                        set(rule) - {"request_hex", "reply_hex", "oneway", "status"}):
                    raise ArtifactError("invalid Binder transaction rule")
                request = _payload(rule.get("request_hex", ""))
                reply = _payload(rule.get("reply_hex", ""))
                oneway, status = rule.get("oneway", False), rule.get("status", 0)
                if (type(oneway) is not bool or type(status) is not int or not -(2**31) <= status <= 0
                        or reply and (oneway or status)):
                    raise ArtifactError("invalid Binder transaction result")
                total += len(request) + len(reply)
                if total > 8 * LIMIT:
                    raise ArtifactError("Binder fixture budget exceeded")
                rules[code] = (request, reply, oneway, status)
            self.services[name] = dict(name=name, descriptor=descriptor, rules=rules, handle=0)
        functions = {name: getattr(self, method) for name, method in FUNCTIONS.items()}
        functions.update({
            "AIBinder_isAlive": lambda m: int(m.reg(0) in self.binders),
            "AIBinder_isRemote": lambda m: int(m.reg(0) in self.binders),
            "AIBinder_ping": lambda m: 0 if m.reg(0) in self.binders else -32,
            "AIBinder_getCallingPid": lambda m: android.pid,
            "AIBinder_getCallingUid": lambda m: android.uid,
            "AIBinder_getClass": lambda m: self.binders.get(m.reg(0), {}).get("class", 0),
            "AIBinder_Class_getDescriptor": lambda m: self.classes.get(m.reg(0), (None, 0))[1],
            "AIBinder_debugGetRefCount": lambda m: self.binders.get(m.reg(0), {}).get("refs", 0),
            "AParcel_getDataSize": lambda m: len(self.parcel(m)["data"]),
            "AParcel_getDataPosition": lambda m: self.parcel(m)["pos"],
        })
        for kind in FORMATS:
            functions["AParcel_write" + kind] = lambda m, k=kind: self.write_value(m, k)
            functions["AParcel_read" + kind] = lambda m, k=kind: self.read_value(m, k)
        for name, function in functions.items():
            android._sub(name, function)
        self.symbols = tuple(functions)

    def declared(self, m):
        return int(bool(m.reg(0)) and m.cstr(m.reg(0), 513).decode() in self.services)

    def lookup(self, m):
        if not m.reg(0):
            return 0
        name = m.cstr(m.reg(0), 513).decode()
        service = self.services.get(name)
        m.event("binder-lookup", service=name, found=bool(service))
        if not service:
            return 0
        if not service["handle"]:
            service["handle"] = m.alloc(16)
            self.binders[service["handle"]] = {"refs": 0, "service": service, "class": 0}
        self.binders[service["handle"]]["refs"] += 1
        return service["handle"]

    def define(self, m):
        if (not m.reg(0) or len(self.classes) >= 512 or
                any(not m.contains(m.reg(i), 4, 4) or m.reg(i) % 4 for i in (1, 2, 3))):
            return 0
        descriptor = _text(m.cstr(m.reg(0), 513).decode())
        token = m.alloc(16)
        self.classes[token] = descriptor, m.alloc(descriptor.encode() + b"\0")
        return token

    def associate(self, m):
        binder, cls = self.binders.get(m.reg(0)), m.reg(1)
        if (not binder or cls not in self.classes or binder["class"] not in (0, cls)
                or self.classes[cls][0] != binder["service"]["descriptor"]):
            return 0
        binder["class"] = cls
        return 1

    def inc(self, m):
        if m.reg(0):
            if m.reg(0) not in self.binders:
                raise ExecutionError("invalid Binder reference")
            self.binders[m.reg(0)]["refs"] += 1
        return 0

    def dec(self, m):
        if m.reg(0):
            binder = self.binders.get(m.reg(0))
            if not binder:
                raise ExecutionError("invalid Binder reference")
            binder["refs"] -= 1
            if not binder["refs"]:
                binder["service"]["handle"] = 0
                del self.binders[m.reg(0)]
        return 0

    def create(self, m, data=b"", owner=0):
        if self.size + len(data) > 8 * LIMIT or len(self.parcels) >= 1024:
            raise ExecutionError("Binder parcel budget exceeded")
        ptr = m.alloc(16)
        self.parcels[ptr] = dict(data=bytearray(data), pos=0, owner=owner)
        self.size += len(data)
        return ptr

    def parcel(self, m):
        if m.reg(0) not in self.parcels:
            raise ExecutionError("invalid or consumed Binder parcel")
        return self.parcels[m.reg(0)]

    def delete(self, m):
        if m.reg(0):
            self.size -= len(self.parcel(m)["data"])
            del self.parcels[m.reg(0)]
        return 0

    def seek(self, m):
        p = self.parcel(m)
        if m.reg(1) > len(p["data"]) or m.reg(1) % 4:
            return -22
        p["pos"] = m.reg(1)
        return 0

    def put(self, m, data):
        p = self.parcel(m)
        end = p["pos"] + len(data)
        extra = max(0, end - len(p["data"]))
        if end > LIMIT or self.size + extra > 8 * LIMIT:
            return -12
        p["data"][p["pos"]:end] = data
        self.size += extra
        p["pos"] = end
        return 0

    def write_value(self, m, kind):
        value = m.backend.reg_read(FP[kind]) if kind in FP else m.reg(1)
        if kind == "Bool":
            value = int(bool(value & 255))
        elif kind == "Byte":
            value = (value + 128) % 256 - 128
        elif kind == "Char":
            value &= 65535
        width = 8 if FORMATS[kind] == "Q" else 4
        return self.put(m, (value % (1 << (width * 8))).to_bytes(width, "little"))

    def read_value(self, m, kind):
        p = self.parcel(m)
        size = struct.calcsize("<" + FORMATS[kind])
        end = p["pos"] + max(4, size)
        if end > len(p["data"]):
            return -61
        data = bytes(p["data"][p["pos"]:end])
        m.write(m.reg(1), bytes([int(any(data))]) if kind == "Bool" else data[:size])
        p["pos"] = end
        return 0

    def write_string(self, m):
        length = m.reg(2) & 0xffffffff
        if not m.reg(1) and length == 0xffffffff:
            return self.put(m, struct.pack("<i", -1))
        if not m.reg(1) or length > LIMIT:
            return -22
        try:
            data = m.read(m.reg(1), length).decode().encode("utf-16-le")
        except UnicodeError:
            return -22
        return self.put(m, struct.pack("<i", len(data) // 2) + data + bytes(2 + (2 - len(data)) % 4))

    def read_string(self, m):
        p = self.parcel(m)
        start = p["pos"]
        if start + 4 > len(p["data"]):
            return -61
        n, = struct.unpack_from("<i", p["data"], start)
        if n < -1:
            return -22
        end = start + 4 + ((2 * (n + 1) + 3) & ~3)
        if end > len(p["data"]):
            return -61
        data = None
        if n >= 0:
            stop = start + 4 + 2 * n
            if any(p["data"][stop:stop + 2]):
                return -22
            try:
                data = p["data"][start + 4:stop].decode("utf-16-le").encode() + b"\0"
            except UnicodeError:
                return -22
        out = m.alloc(8)
        try:
            ok = m.call_nested(m.reg(2), [m.reg(1), len(data) if data else -1, out],
                               stack_pointer=m.backend.reg_read(UC_ARM64_REG_SP) - 0x100)
            if not ok or data and not m.rq(out):
                return -12
            if data:
                m.write(m.rq(out), data)
        finally:
            m.free(out)
        p["pos"] = end
        return 0

    def prepare(self, m):
        binder = self.binders.get(m.reg(0))
        if not binder or not binder["class"] or not m.contains(m.reg(1), 8, 2):
            return -38
        m.wq(m.reg(1), self.create(m, owner=m.reg(0)))
        return 0

    def transact(self, m):
        handle, code, arg, out, flags = [m.reg(i) for i in range(5)]
        if (not m.contains(arg, 8, 3) or m.rq(arg) not in self.parcels or
                out and (abs(out - arg) < 8 or not m.contains(out, 8, 2))):
            return -22
        packet = self.parcels.pop(m.rq(arg))
        self.size -= len(packet["data"])
        m.wq(arg, 0)
        if out:
            m.wq(out, 0)
        if handle not in self.binders or packet["owner"] != handle or flags & ~0x21:
            return -22
        service = self.binders[handle]["service"]
        rule = service["rules"].get(code)
        status = -74  # STATUS_UNKNOWN_TRANSACTION
        if rule:
            request, reply, oneway, status = rule
            if request != packet["data"] or oneway != bool(flags & 1) or not oneway and not out:
                status = -22
            elif not status and not oneway:
                m.wq(out, self.create(m, reply))
        m.event("binder-transaction", service=service["name"], code=code, status=status,
                request_size=len(packet["data"]), oneway=bool(flags & 1))
        return status
