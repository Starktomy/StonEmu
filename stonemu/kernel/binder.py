"""ARM64 Binder driver ABI for an offline process and an empty service registry."""
from collections import deque
import struct

from ..core.machine import PAGE
from ..errors import ExecutionError, Unsupported


BINDER_PATH = "/dev/binder"
BUFFER_LIMIT = 4 * 1024 * 1024
COMMAND_LIMIT = 1024 * 1024
REPLY_SLOT = 64
WRITE_READ = struct.Struct("<6Q")
TRANSACTION = struct.Struct("<QQIIiI4Q")
BINDER_WRITE_READ = 0xC0306201
BINDER_SET_MAX_THREADS = 0x40046205
BINDER_THREAD_EXIT = 0x40046208
BINDER_VERSION = 0xC0046209
BINDER_ENABLE_ONEWAY_SPAM_DETECTION = 0x40046210
BC_TRANSACTION = 0x40406300
BC_FREE_BUFFER = 0x40086303
HANDLE_COMMANDS = frozenset(range(0x40046304, 0x40046308))  # INCREFS, ACQUIRE, RELEASE, DECREFS
BR_REPLY = 0x80407203
BR_TRANSACTION_COMPLETE = 0x7206
BR_DEAD_REPLY = 0x7205
BR_FAILED_REPLY = 0x7211
PING_TRANSACTION = 0x5F504E47  # IBinder::PING_TRANSACTION, '_PNG'.
SYSTEM_PARCEL_HEADER = 0x53595354  # 'SYST'.
NULL_BINDER = struct.pack("<iIIQQiQ", 0, 0x73622A85, 0, 0, 0, 0, 4)


def _string16(data, offset):
    if len(data) - offset < 4:
        raise ValueError("missing parcel string")
    length, = struct.unpack_from("<i", data, offset)
    start = offset + 4
    end = start + length * 2
    next_field = (end + 2 + 3) & ~3
    if not 0 <= length <= 1024 or next_field > len(data) or data[end:end + 2] != b"\0\0":
        raise ValueError("invalid parcel string")
    return data[start:end].decode("utf-16-le"), next_field


class BinderProcess:
    def __init__(self, android):
        self.android = android
        self.mapping = None
        self.replies = {}
        self.buffers = set()
        self.free_slots = []
        self.next_slot = 0
        self.max_threads = 0
        self.spam_detection = False

    def mmap(self, address, size, prot, flags, offset):
        if prot & ~1:
            return self.android.error(1)  # EPERM, receive buffers are read-only in userspace.
        if self.mapping is not None:
            return -16
        if not 0 < size <= BUFFER_LIMIT or flags & ~0x4002 or not flags & 2 or offset:
            return -22
        m = self.android.m
        try:
            base = m.mmap_new(size, prot, BINDER_PATH, backing="binder", max_prot=1, hint=address)
        except ExecutionError:
            return -12
        self.mapping = (base, size)
        return base

    def ioctl(self, command, arg):
        m = self.android.m
        if command == BINDER_WRITE_READ:
            return self._write_read(arg)
        if command == BINDER_THREAD_EXIT:
            self.replies.pop(self.android._active_tid, None)
            return 0
        if command == BINDER_VERSION:
            if not m.contains(arg, 4, 2):
                return -14
            m.write(arg, struct.pack("<i", 8))
            return 0
        if command in (BINDER_SET_MAX_THREADS, BINDER_ENABLE_ONEWAY_SPAM_DETECTION):
            if not m.contains(arg, 4, 1):
                return -14
            value, = struct.unpack("<I", m.read(arg, 4))
            if command == BINDER_SET_MAX_THREADS:
                self.max_threads = value
            elif value in (0, 1):
                self.spam_detection = bool(value)
            else:
                return -22
            return 0
        return -25

    def _write_read(self, arg):
        m = self.android.m
        if not m.contains(arg, WRITE_READ.size, 3):
            return -14
        wn, wpos, write, rn, rpos, read = WRITE_READ.unpack(m.read(arg, WRITE_READ.size))
        if not 0 <= wpos <= wn <= COMMAND_LIMIT or not 0 <= rpos <= rn <= COMMAND_LIMIT:
            return -22
        if wn > wpos and not m.contains(write + wpos, wn - wpos, 1):
            return -14
        if rn > rpos and not m.contains(read + rpos, rn - rpos, 2):
            return -14
        tid = self.android._active_tid
        queue = self.replies.setdefault(tid, deque())
        result = 0
        while wpos < wn:
            if wn - wpos < 4:
                result = -22
                break
            command, = struct.unpack("<I", m.read(write + wpos, 4))
            size = 4 + (command >> 16 & 0x3FFF)
            if size > wn - wpos:
                result = -22
                break
            result = self._command(queue, command, write + wpos + 4)
            if result:
                break
            wpos += size
        if not result:
            while queue and len(queue[0]) <= rn - rpos:
                data = queue.popleft()
                m.write(read + rpos, data)
                rpos += len(data)
        if not queue:
            self.replies.pop(tid, None)
        m.write(arg, WRITE_READ.pack(wn, wpos, write, rn, rpos, read))
        if not result and not wn and rn and not rpos:
            raise Unsupported("blocking Binder reads require an in-process service")
        return result

    def _command(self, queue, command, arg):
        m = self.android.m
        if command in HANDLE_COMMANDS:
            return 0 if m.read(arg, 4) == bytes(4) else -22
        if command == BC_FREE_BUFFER:
            address = m.rq(arg)
            if address in self.buffers:
                self.buffers.remove(address)
                self.free_slots.append(address)
            return 0
        if command != BC_TRANSACTION:
            return -22
        if len(queue) >= 256:
            return -28
        txn = TRANSACTION.unpack(m.read(arg, TRANSACTION.size))
        queue.append(struct.pack("<I", BR_TRANSACTION_COMPLETE))
        queue.append(self._reply(txn))
        return 0

    def _reply(self, txn):
        target, _, code, flags, _, _, size, offsets, data, _ = txn
        m = self.android.m
        if target:
            return struct.pack("<I", BR_DEAD_REPLY)
        if flags & 1 or offsets or size > COMMAND_LIMIT or size and not m.contains(data, size, 1):
            return struct.pack("<I", BR_FAILED_REPLY)
        if code == PING_TRANSACTION:
            return struct.pack("<I", BR_REPLY) + bytes(TRANSACTION.size)
        if code not in (1, 2) or size < 12:
            return struct.pack("<I", BR_FAILED_REPLY)
        parcel = m.read(data, size)
        try:
            header, = struct.unpack_from("<I", parcel, 8)
            interface, offset = _string16(parcel, 12)
            service, end = _string16(parcel, offset)
        except ValueError:
            return struct.pack("<I", BR_FAILED_REPLY)
        if header != SYSTEM_PARCEL_HEADER or interface != "android.os.IServiceManager" or end != size:
            return struct.pack("<I", BR_FAILED_REPLY)
        m.substitute("binder-service-lookup", service=service, found=False)
        buffer = self._buffer(NULL_BINDER)
        if not buffer:
            return struct.pack("<I", BR_FAILED_REPLY)
        return struct.pack("<I", BR_REPLY) + TRANSACTION.pack(
            0, 0, 0, 0, 0, 0, len(NULL_BINDER) - 8, 8, buffer, buffer + len(NULL_BINDER) - 8)

    def _buffer(self, data):
        if self.mapping is None:
            return 0
        base, size = self.mapping
        if self.free_slots:
            address = self.free_slots.pop()
        else:
            address = base + self.next_slot
            if self.next_slot + REPLY_SLOT > size:
                return 0
            self.next_slot += REPLY_SLOT
        m = self.android.m
        mapping = m._reservation(address, REPLY_SLOT)
        if mapping is None or mapping["backing"] != "binder" or not m.contains(address, REPLY_SLOT, 1):
            return 0
        m.write(address, data.ljust(REPLY_SLOT, b"\0"), force=True)
        self.buffers.add(address)
        return address
