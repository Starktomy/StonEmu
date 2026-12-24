"""Android 13 ARM64 Binder driver and per-session service manager."""
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass
import struct
from threading import Condition

from ..errors import ExecutionError, Unsupported
from .binder_parcel import (BinderNode, BinderObject, Parcel, ParcelReader, ParcelWriter,
                            COMMAND_LIMIT, FLAT_OBJECT, SYSTEM_PARCEL_HEADER,
                            TYPE_BINDER, TYPE_HANDLE, TYPE_WEAK_BINDER, TYPE_WEAK_HANDLE)


BINDER_PATH = "/dev/binder"
BUFFER_LIMIT = 4 * 1024 * 1024
WRITE_READ = struct.Struct("<6Q")
TRANSACTION = struct.Struct("<QQIIiI4Q")
BINDER_WRITE_READ = 0xC0306201
BINDER_SET_MAX_THREADS = 0x40046205
BINDER_THREAD_EXIT = 0x40046208
BINDER_VERSION = 0xC0046209
BINDER_ENABLE_ONEWAY_SPAM_DETECTION = 0x40046210
BC_TRANSACTION, BC_REPLY = 0x40406300, 0x40406301
BC_FREE_BUFFER = 0x40086303
BC_INCREFS, BC_ACQUIRE, BC_RELEASE, BC_DECREFS = range(0x40046304, 0x40046308)
BC_INCREFS_DONE, BC_ACQUIRE_DONE = 0x40106308, 0x40106309
BC_REGISTER_LOOPER, BC_ENTER_LOOPER, BC_EXIT_LOOPER = 0x630B, 0x630C, 0x630D
BC_REQUEST_DEATH_NOTIFICATION, BC_CLEAR_DEATH_NOTIFICATION = 0x400C630E, 0x400C630F
BC_DEAD_BINDER_DONE = 0x40086310
BR_TRANSACTION, BR_REPLY = 0x80407202, 0x80407203
BR_TRANSACTION_COMPLETE, BR_DEAD_REPLY, BR_FAILED_REPLY = 0x7206, 0x7205, 0x7211
BR_INCREFS, BR_ACQUIRE = 0x80107207, 0x80107208
BR_DEAD_BINDER, BR_CLEAR_DEATH_NOTIFICATION_DONE = 0x8008720F, 0x80087210
PING_TRANSACTION, INTERFACE_TRANSACTION = 0x5F504E47, 0x5F4E5446
TF_ONE_WAY, TF_STATUS_CODE = 1, 8
UNKNOWN_TRANSACTION = -74


def _aligned(size):
    return (size + 7) & ~7


def _command(command, payload=b""):
    return struct.pack("<I", command) + payload


@dataclass(eq=False)
class Transaction:
    sender: object
    tid: int
    target: BinderNode
    code: int
    flags: int
    parcel: Parcel
    reply: bool = False
    reply_to: object = None


@dataclass(frozen=True)
class FailedReply:
    transaction: Transaction
    command: int = BR_DEAD_REPLY


class BinderDomain:
    """A guest service manager and Binder namespace, optionally shared by machines."""

    def __init__(self, *, shared=False):
        self.shared = shared
        self.condition = Condition() if shared else None
        self.processes = []
        self.services = {}
        self.declared = set()
        self.notifications = {}
        self.events = []
        self.stopped = False
        self.context = BinderNode(descriptor="android.os.IServiceManager", handler=self._service_manager)

    def lock(self):
        return self.condition if self.condition is not None else nullcontext()

    def notify(self):
        if self.condition is not None:
            self.condition.notify_all()

    def event(self, kind, **fields):
        if len(self.events) < 100_000:
            self.events.append({"kind": kind, **fields})

    def service(self, name, descriptor, handler, *, declared=False):
        with self.lock():
            if name in self.services:
                raise ValueError("duplicate Binder service: " + name)
            node = BinderNode(descriptor=descriptor, handler=handler, pinned=True)
            self.services[name] = (node, 8)
            if declared:
                self.declared.add(name)
            return node

    def stop(self):
        with self.lock():
            self.stopped = True
            self.notify()

    def pin(self, node, caller=None):
        if node is None or node.pinned or node.owner is None or not node.alive:
            return
        payload = struct.pack("<QQ", node.pointer, node.cookie)
        tid = caller.android._active_tid if node.owner is caller else None
        queue = node.owner.incoming if tid is None else node.owner.replies.setdefault(tid, deque())
        if len(queue) > 4094:
            raise ValueError("Binder reference queue exhausted")
        node.owner.enqueue(_command(BR_INCREFS, payload), tid)
        node.owner.enqueue(_command(BR_ACQUIRE, payload), tid)
        node.pinned = True

    def _service_manager(self, process, code, reader, flags):
        response = ParcelWriter()
        if code == 4:
            priority = reader.int()
            return response.strings(sorted(name for name, (node, bits) in self.services.items()
                                           if node.alive and bits & priority)).finish()
        if code == 13:
            live = [(name, node) for name, (node, _) in sorted(self.services.items()) if node.alive]
            response.int(len(live))
            for name, node in live:
                row = ParcelWriter(exception=False).int(0).string(name).int(node.owner.android.pid if node.owner else 1)
                struct.pack_into("<I", row.data, 0, len(row.data))
                response.typed(row.data)
            return response.finish()
        name = reader.string()
        if not name or len(name) > 256:
            raise ValueError("invalid Binder service name")
        node, _ = self.services.get(name, (None, 0))
        if node is not None and not node.alive:
            node = None
        if code in (1, 2):
            process.android.m.substitute("binder-service-lookup", service=name, found=node is not None)
            return response.binder(node).finish()
        if code == 3:
            published = reader.binder()
            reader.int()  # allowIsolated
            priority = reader.int()
            if published is None or not published.alive or node is not None and node is not published:
                return Parcel(status=-22)
            self.pin(published, process)
            self.services[name] = (published, priority or 8)
            self.event("binder-service-register", service=name, pid=process.android.pid)
            for callback in self.notifications.get(name, ()):
                self._notify_registration(process, callback, name, published)
            return response.finish()
        if code in (5, 6):
            callback = reader.binder()
            if callback is None:
                return Parcel(status=-22)
            callbacks = self.notifications.setdefault(name, [])
            if code == 5 and callback not in callbacks:
                self.pin(callback, process)
                callbacks.append(callback)
                if node:
                    self._notify_registration(process, callback, name, node)
            elif code == 6 and callback in callbacks:
                callbacks.remove(callback)
            return response.finish()
        if code == 7:
            return response.int(name in self.declared).finish()
        if code == 8:
            prefix = name + "/"
            return response.strings(sorted(value[len(prefix):] for value in self.declared if value.startswith(prefix))).finish()
        if code == 9:
            return response.string(None).finish()
        if code == 10:
            return response.typed(None).finish()
        if code == 12:
            requested = reader.binder()
            if node is not None and requested is node and node.owner is process:
                self.services.pop(name, None)
                return response.finish()
            return Parcel(status=-13)
        return Parcel(status=UNKNOWN_TRANSACTION)

    def _notify_registration(self, process, callback, name, node):
        if callback.owner is None or not callback.alive:
            return
        packet = ParcelWriter(exception=False).int(0).int(-1).int(SYSTEM_PARCEL_HEADER)
        packet.string("android.os.IServiceCallback").string(name).binder(node)
        callback.owner.enqueue(Transaction(process, process.android._active_tid, callback, 1, TF_ONE_WAY, packet.finish()))


class BinderProcess:
    def __init__(self, android, domain=None):
        self.android = android
        self.domain = domain or BinderDomain()
        self.mapping = None
        self.replies = {}
        self.incoming = deque()
        self.inflight = {}
        self.waiting_calls = {}
        self.loopers = set()
        self.handles = {0: self.domain.context}
        self.nodes = {}
        self.references = {}
        self.deaths = {}
        self.buffers = {}
        self.free_spans = []
        self.max_threads = 0
        self.spam_detection = False
        self.closed = False
        with self.domain.lock():
            self.domain.processes.append(self)

    def handle(self, node):
        for handle, current in self.handles.items():
            if current is node:
                return handle
        if len(self.handles) >= 4096:
            raise ValueError("Binder handle table exhausted")
        handle = max(self.handles) + 1
        self.handles[handle] = node
        self.domain.pin(node)
        return handle

    def enqueue(self, item, tid=None):
        queue = self.incoming if tid is None else self.replies.setdefault(tid, deque())
        if len(queue) >= 4096:
            raise ValueError("Binder queue exhausted")
        queue.append(item)
        self.domain.notify()

    def mmap(self, address, size, prot, flags, offset):
        if prot & ~1:
            return self.android.error(1)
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
        self.free_spans = [(base, size)]
        return base

    def ioctl(self, command, arg, *, explicit=False, nonblocking=False):
        m = self.android.m
        if self.closed:
            return -9
        if command == BINDER_WRITE_READ:
            return self._write_read(arg, explicit=explicit, nonblocking=nonblocking)
        if command == BINDER_THREAD_EXIT:
            with self.domain.lock():
                self.thread_exit(self.android._active_tid)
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

    def _write_read(self, arg, *, explicit, nonblocking):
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
        result = 0
        with self.domain.lock():
            if self.domain.stopped:
                return -111
            while wpos < wn:
                if wn - wpos < 4:
                    result = -22
                    break
                command, = struct.unpack("<I", m.read(write + wpos, 4))
                size = 4 + (command >> 16 & 0x3FFF)
                if size > wn - wpos:
                    result = -22
                    break
                try:
                    result = self._handle_command(tid, command, write + wpos + 4)
                except ValueError:
                    result = -22
                if result:
                    break
                wpos += size
            m.write(arg, WRITE_READ.pack(wn, wpos, write, rn, rpos, read))
            if result or not rn:
                return result
            result = self.receive(tid, arg)
            if result is not None:
                return result
            if nonblocking:
                return -11
            if wn and tid not in self.loopers and not self.waiting_calls.get(tid):
                return 0
        if self.android.scheduler:
            return self.android.scheduler.wait_binder(self, arg, explicit=explicit)
        raise Unsupported("blocking Binder read requires the guest task scheduler")

    def receive(self, tid, arg):
        """Consume queued commands on the receiving machine's execution thread."""
        m = self.android.m
        with self.domain.lock():
            if self.closed or self.domain.stopped:
                return -111
            if not m.contains(arg, WRITE_READ.size, 3):
                return -14
            wn, wpos, write, rn, rpos, read = WRITE_READ.unpack(m.read(arg, WRITE_READ.size))
            initial = rpos
            own = self.replies.setdefault(tid, deque())
            while rpos < rn:
                queue = own if own else self.incoming if tid in self.loopers else None
                if queue is None and self.incoming and isinstance(self.incoming[0], bytes):
                    queue = self.incoming
                if not queue:
                    break
                item = queue[0]
                size = len(item) if isinstance(item, bytes) else 4 if isinstance(item, FailedReply) else 4 + TRANSACTION.size
                if size > rn - rpos:
                    break
                if not m.contains(read + rpos, size, 2):
                    return -14
                if isinstance(item, Transaction):
                    try:
                        data = self._materialize(item, tid)
                    except ValueError:
                        data = self._allocation_failure(item, tid)
                elif isinstance(item, FailedReply):
                    self._finish_wait(tid, item.transaction)
                    data = _command(item.command)
                else:
                    data = item
                queue.popleft()
                if data:
                    m.write(read + rpos, data)
                    rpos += len(data)
                    if isinstance(item, Transaction) and not item.reply:
                        break
            if not own:
                self.replies.pop(tid, None)
            if rpos != initial or rpos:
                m.write(arg, WRITE_READ.pack(wn, wpos, write, rn, rpos, read))
                return 0
            return None

    def _handle_command(self, tid, command, arg):
        m = self.android.m
        if command in (BC_INCREFS, BC_ACQUIRE, BC_RELEASE, BC_DECREFS):
            handle, = struct.unpack("<I", m.read(arg, 4))
            if handle not in self.handles:
                return -22
            counts = self.references.setdefault(handle, [0, 0])
            index = int(command in (BC_ACQUIRE, BC_RELEASE))
            counts[index] = max(0, counts[index] + (1 if command in (BC_INCREFS, BC_ACQUIRE) else -1))
            return 0
        if command in (BC_INCREFS_DONE, BC_ACQUIRE_DONE, BC_DEAD_BINDER_DONE):
            return 0
        if command == BC_FREE_BUFFER:
            self._release_buffer(m.rq(arg))
            return 0
        if command in (BC_REGISTER_LOOPER, BC_ENTER_LOOPER, BC_EXIT_LOOPER):
            if command == BC_EXIT_LOOPER:
                self.loopers.discard(tid)
            else:
                self.loopers.add(tid)
            return 0
        if command in (BC_REQUEST_DEATH_NOTIFICATION, BC_CLEAR_DEATH_NOTIFICATION):
            handle, cookie = struct.unpack("<IQ", m.read(arg, 12))
            node = self.handles.get(handle)
            if node is None:
                return -22
            if command == BC_REQUEST_DEATH_NOTIFICATION:
                self.deaths[handle] = cookie
                if not node.alive:
                    self.enqueue(_command(BR_DEAD_BINDER, struct.pack("<Q", cookie)), tid)
            elif self.deaths.get(handle) == cookie:
                self.deaths.pop(handle)
                self.enqueue(_command(BR_CLEAR_DEATH_NOTIFICATION_DONE, struct.pack("<Q", cookie)), tid)
            else:
                return -22
            return 0
        if command == BC_TRANSACTION:
            self._transact(tid, TRANSACTION.unpack(m.read(arg, TRANSACTION.size)))
            return 0
        if command == BC_REPLY:
            self._reply(tid, TRANSACTION.unpack(m.read(arg, TRANSACTION.size)))
            return 0
        return -22

    def _read_parcel(self, txn):
        _, _, _, flags, _, _, size, offsets_size, data, offsets = txn
        m = self.android.m
        if (size > COMMAND_LIMIT or offsets_size > COMMAND_LIMIT or offsets_size % 8 or
                not m.contains(data, size, 1) or not m.contains(offsets, offsets_size, 1)):
            raise ValueError("invalid Binder transaction buffers")
        raw = m.read(data, size) if size else b""
        if flags & TF_STATUS_CODE:
            if size != 4 or offsets_size:
                raise ValueError("invalid Binder status-code parcel")
            return Parcel(status=struct.unpack("<i", raw)[0])
        objects = {}
        previous = -FLAT_OBJECT.size
        for offset, in struct.iter_unpack("<Q", m.read(offsets, offsets_size) if offsets_size else b""):
            if offset % 4 or offset < previous + FLAT_OBJECT.size or offset + FLAT_OBJECT.size > size:
                raise ValueError("invalid Binder object offsets")
            kind, object_flags, pointer, cookie = FLAT_OBJECT.unpack_from(raw, offset)
            if kind in (TYPE_HANDLE, TYPE_WEAK_HANDLE):
                node = self.handles.get(pointer & 0xFFFFFFFF)
                if node is None:
                    raise ValueError("unknown Binder reference")
            elif kind in (TYPE_BINDER, TYPE_WEAK_BINDER):
                node = None
                if pointer:
                    node = self.nodes.get(pointer)
                    if node is not None and node.cookie != cookie:
                        raise ValueError("Binder object cookie changed")
                    if node is None:
                        if not cookie or len(self.nodes) >= 4096:
                            raise ValueError("invalid local Binder object")
                        node = self.nodes[pointer] = BinderNode(self, pointer, cookie, object_flags)
            else:
                raise ValueError("unsupported Binder object type")
            objects[offset] = BinderObject(node, kind in (TYPE_WEAK_BINDER, TYPE_WEAK_HANDLE))
            previous = offset
        return Parcel(raw, objects)

    def _transact(self, tid, txn):
        target, _, code, flags, *_ = txn
        node = self.handles.get(target & 0xFFFFFFFF)
        if node is None or not node.alive:
            self.enqueue(_command(BR_TRANSACTION_COMPLETE), tid)
            if not flags & TF_ONE_WAY:
                self.enqueue(_command(BR_DEAD_REPLY), tid)
            return
        try:
            parcel = self._read_parcel(txn)
            for obj in parcel.objects.values():
                self.domain.pin(obj.node, self)
        except ValueError:
            self.enqueue(_command(BR_TRANSACTION_COMPLETE), tid)
            if not flags & TF_ONE_WAY:
                self.enqueue(_command(BR_FAILED_REPLY), tid)
            return
        self.enqueue(_command(BR_TRANSACTION_COMPLETE), tid)
        self.domain.event("binder-transaction", sender_pid=self.android.pid,
                          target_pid=node.owner.android.pid if node.owner else 1,
                          descriptor=node.descriptor, code=code, oneway=bool(flags & TF_ONE_WAY))
        transaction = Transaction(self, tid, node, code, flags, parcel)
        if not flags & TF_ONE_WAY:
            self.waiting_calls.setdefault(tid, []).append(transaction)
        if node.handler is not None:
            try:
                if code == PING_TRANSACTION:
                    reply = Parcel()
                elif code == INTERFACE_TRANSACTION:
                    reply = ParcelWriter(exception=False).string(node.descriptor).finish()
                else:
                    reader = ParcelReader(parcel)
                    reader.interface(node.descriptor)
                    reply = node.handler(self, code, reader, flags)
            except (ValueError, struct.error):
                reply = Parcel(status=-22)
            if not flags & TF_ONE_WAY:
                self.enqueue(Transaction(None, tid, node, code, 0, reply, reply=True, reply_to=transaction), tid)
            return
        destination = None
        for active in reversed(self.inflight.get(tid, [])):
            if active.sender is node.owner:
                destination = active.tid
                break
        try:
            node.owner.enqueue(transaction, destination)
        except ValueError:
            if not flags & TF_ONE_WAY:
                self.enqueue(FailedReply(transaction, BR_FAILED_REPLY), tid)

    def _reply(self, tid, txn):
        calls = self.inflight.get(tid)
        if not calls:
            raise ValueError("Binder reply without transaction")
        call = calls.pop()
        if not calls:
            self.inflight.pop(tid, None)
        try:
            parcel = self._read_parcel(txn)
            for obj in parcel.objects.values():
                self.domain.pin(obj.node, self)
        except ValueError:
            parcel = Parcel(status=-22)
        self.enqueue(_command(BR_TRANSACTION_COMPLETE), tid)
        if not call.sender.closed:
            call.sender.enqueue(Transaction(self, call.tid, call.target, call.code, 0, parcel,
                                            reply=True, reply_to=call), call.tid)

    def _finish_wait(self, tid, transaction):
        pending = self.waiting_calls.get(tid)
        if pending and transaction in pending:
            pending.remove(transaction)
            if not pending:
                self.waiting_calls.pop(tid, None)

    def _allocation_failure(self, item, tid):
        if item.reply:
            self._finish_wait(tid, item.reply_to)
            return _command(BR_FAILED_REPLY)
        if not item.flags & TF_ONE_WAY:
            item.sender.enqueue(FailedReply(item, BR_FAILED_REPLY), item.tid)
        return b""

    def _materialize(self, item, tid):
        parcel = item.parcel
        flags = item.flags
        data = bytearray(parcel.data)
        if parcel.status is not None:
            flags |= TF_STATUS_CODE
            data = bytearray(struct.pack("<i", parcel.status))
        for offset, obj in parcel.objects.items():
            node = obj.node
            weak = obj.weak
            if node is None:
                fields = TYPE_WEAK_BINDER if weak else TYPE_BINDER, 0, 0, 0
            elif node.owner is self:
                fields = TYPE_WEAK_BINDER if weak else TYPE_BINDER, node.flags, node.pointer, node.cookie
            else:
                fields = TYPE_WEAK_HANDLE if weak else TYPE_HANDLE, 0, self.handle(node), 0
            FLAT_OBJECT.pack_into(data, offset, *fields)
        offsets = b"".join(struct.pack("<Q", offset) for offset in sorted(parcel.objects))
        payload = bytes(data).ljust(_aligned(len(data)), b"\0") + offsets
        pointer = self._allocate_buffer(payload) if payload else 0
        if payload and not pointer:
            return self._allocation_failure(item, tid)
        if item.reply:
            self._finish_wait(tid, item.reply_to)
        elif not item.flags & TF_ONE_WAY:
            self.inflight.setdefault(tid, []).append(item)
        sender_pid = item.sender.android.pid if item.sender is not None and not item.reply and not flags & TF_ONE_WAY else 0
        sender_uid = item.sender.android.uid if item.sender is not None and not item.reply else 0
        target, cookie = (0, 0) if item.reply else (item.target.pointer, item.target.cookie)
        offset_ptr = pointer + _aligned(len(data)) if offsets else 0
        return _command(BR_REPLY if item.reply else BR_TRANSACTION, TRANSACTION.pack(
            target, cookie, item.code if not item.reply else 0, flags, sender_pid, sender_uid,
            len(data), len(offsets), pointer, offset_ptr))

    def _allocate_buffer(self, data):
        size = max(8, _aligned(len(data)))
        m = self.android.m
        for index, (address, available) in enumerate(self.free_spans):
            if available < size:
                continue
            mapping = m._reservation(address, size)
            if mapping is None or mapping["backing"] != "binder" or not m.contains(address, size, 1):
                continue
            if available == size:
                self.free_spans.pop(index)
            else:
                self.free_spans[index] = (address + size, available - size)
            m.write(address, data.ljust(size, b"\0"), force=True)
            self.buffers[address] = size
            return address
        return 0

    def _release_buffer(self, address):
        size = self.buffers.pop(address, 0)
        if not size:
            return
        spans = sorted([*self.free_spans, (address, size)])
        self.free_spans = []
        for start, length in spans:
            if self.free_spans and sum(self.free_spans[-1]) == start:
                base, old = self.free_spans[-1]
                self.free_spans[-1] = (base, old + length)
            else:
                self.free_spans.append((start, length))

    def thread_exit(self, tid):
        self.loopers.discard(tid)
        self.replies.pop(tid, None)
        self.waiting_calls.pop(tid, None)
        for call in self.inflight.pop(tid, []):
            if not call.sender.closed:
                call.sender.enqueue(FailedReply(call), call.tid)

    def close(self):
        with self.domain.lock():
            if self.closed:
                return
            self.closed = True
            for node in self.nodes.values():
                node.alive = False
            for process in self.domain.processes:
                if process is self or process.closed:
                    continue
                for handle, cookie in process.deaths.items():
                    if process.handles[handle].owner is self:
                        process.enqueue(_command(BR_DEAD_BINDER, struct.pack("<Q", cookie)))
                for tid, calls in process.waiting_calls.items():
                    for call in reversed(calls):
                        if call.target.owner is self:
                            process.enqueue(FailedReply(call), tid)
            self.domain.notify()
