"""Android 13 ARM64 Binder driver and per-session service manager."""
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass
import struct
from threading import Condition

from ..errors import ExecutionError, Unsupported
from .binder_parcel import (BinderNode, BinderObject, BinderFile, BinderBuffer, BinderFdArray, Parcel, ParcelReader,
                            ParcelWriter, COMMAND_LIMIT, FLAT_OBJECT, BUFFER_OBJECT, FD_ARRAY_OBJECT,
                            SYSTEM_PARCEL_HEADER, TYPE_BINDER, TYPE_HANDLE, TYPE_WEAK_BINDER, TYPE_WEAK_HANDLE,
                            TYPE_FD, TYPE_PTR, TYPE_FDA)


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
BC_TRANSACTION_SG, BC_REPLY_SG = 0x40486311, 0x40486312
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
TF_ONE_WAY, TF_STATUS_CODE, TF_ACCEPT_FDS = 1, 8, 16
FLAT_BINDER_FLAG_ACCEPTS_FDS = 0x100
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
        self.platform_services = None
        self.application_group = None
        self.file_transfers = []
        self.shared_files = False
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

    def send_oneway(self, node, descriptor, code, payload):
        """Send a system-server transaction through the recipient's Binder queue."""
        with self.lock():
            if node.owner is None or not node.alive or node.owner.closed:
                raise ValueError("Binder callback recipient is unavailable")
            writer = ParcelWriter(exception=False).int(0).int(-1).int(SYSTEM_PARCEL_HEADER).string(descriptor)
            parcel = writer.append(payload).finish()
            for reference in parcel.objects.values():
                self.pin(reference.node)
            node.owner.enqueue(Transaction(None, 0, node, code, TF_ONE_WAY, parcel))
            self.event("binder-transaction", sender_pid=1, target_pid=node.owner.android.pid,
                       descriptor=descriptor, code=code, oneway=True)

    def stop(self):
        with self.lock():
            self.stopped = True
            self.notify()

    def hold_files(self, process, parcel):
        references = list(parcel.files())
        if not references:
            return
        from ..android.memory import prepare_binder_file

        for reference in references:
            prepare_binder_file(process.android, reference.record)
        for reference in references:
            pending = next((entry for entry in self.file_transfers if entry[0] is reference.record), None)
            if pending is None:
                self.file_transfers.append([reference.record, 1])
            else:
                pending[1] += 1
        parcel.files_held = bool(references)
        self.shared_files |= parcel.files_held

    def release_files(self, parcel):
        if not parcel.files_held:
            return
        for reference in parcel.files():
            pending = next(entry for entry in self.file_transfers if entry[0] is reference.record)
            pending[1] -= 1
            if pending[1] == 0:
                self.file_transfers = [entry for entry in self.file_transfers if entry is not pending]
                self.release_open_file(reference.record)
        parcel.files_held = False

    def release_open_file(self, record):
        if any(entry[0] is record for entry in self.file_transfers) or any(
                fd is record for process in self.processes for fd in process.android.fds.values()):
            return
        if "pipe" in record or "eventfd" in record:
            record["poll_closed"] = True
            if record.get("duplex"):
                record["pipe"].read_closed = True
                record["write_pipe"].write_closed = True
            elif "pipe" in record:
                setattr(record["pipe"], "read_closed" if record["read"] else "write_closed", True)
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
        self.buffer_fds = {}
        self.free_spans = []
        self.pending_handlers = deque()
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
            if result:
                return result
        # Python service handlers can perform nested Binder calls.  Keep the
        # queue mutation under the domain lock, then execute handlers without
        # holding the lock so another guest process can make progress.
        self._dispatch_pending_handlers()
        if not rn:
            return 0
        result = self.receive(tid, arg)
        if result is not None:
            return result
        with self.domain.lock():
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
                    finally:
                        self.domain.release_files(item.parcel)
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
        if command in (BC_TRANSACTION, BC_TRANSACTION_SG):
            extra = m.rq(arg + TRANSACTION.size) if command == BC_TRANSACTION_SG else None
            self._transact(tid, TRANSACTION.unpack(m.read(arg, TRANSACTION.size)), extra)
            return 0
        if command in (BC_REPLY, BC_REPLY_SG):
            extra = m.rq(arg + TRANSACTION.size) if command == BC_REPLY_SG else None
            self._reply(tid, TRANSACTION.unpack(m.read(arg, TRANSACTION.size)), extra)
            return 0
        return -22

    def _file_reference(self, fd):
        record = self.android.fds.get(fd)
        if record is None or record.get("flags", 0) & 0x200000:  # O_PATH
            raise ValueError("invalid Binder file descriptor")
        file = record.get("file", {})
        if any(key in record for key in ("binder", "epoll", "socket", "directory")):
            raise ValueError("unsupported Binder file descriptor type")
        regular = file.get("mode", 0) & 0o170000 == 0o100000 and not file.get("device")
        if not (regular or "ashmem" in file or "pipe" in record or "eventfd" in record):
            raise ValueError("unsupported Binder file descriptor type")
        return BinderFile(record)

    def _read_parcel(self, txn, extra=None):
        _, _, _, flags, _, _, size, offsets_size, data, offsets = txn
        m = self.android.m
        if (size > COMMAND_LIMIT or offsets_size > COMMAND_LIMIT or offsets_size % 8 or
                offsets_size // 8 > 4096 or (extra is not None and (extra > COMMAND_LIMIT or extra % 8)) or
                not m.contains(data, size, 1) or not m.contains(offsets, offsets_size, 1)):
            raise ValueError("invalid Binder transaction buffers")
        raw = m.read(data, size) if size else b""
        if flags & TF_STATUS_CODE:
            if size != 4 or offsets_size:
                raise ValueError("invalid Binder status-code parcel")
            return Parcel(status=struct.unpack("<i", raw)[0])
        objects = {}
        previous_end = 0
        extra_used = 0
        entries = []
        fixups = {}

        def parent_buffer(index, at, length, alignment):
            if index >= len(entries):
                raise ValueError("invalid Binder buffer parent")
            base = entries[index]
            parent = objects[base]
            if not isinstance(parent, BinderBuffer) or at % alignment or at + length > len(parent.data):
                raise ValueError("invalid Binder parent fixup")
            intervals = fixups.setdefault(base, [])
            if any(left < at + length and at < right for left, right in intervals):
                raise ValueError("overlapping Binder parent fixups")
            intervals.append((at, at + length))
            return base, parent

        for offset, in struct.iter_unpack("<Q", m.read(offsets, offsets_size) if offsets_size else b""):
            if offset % 4 or offset < previous_end or offset + 4 > size:
                raise ValueError("invalid Binder object offsets")
            kind, = struct.unpack_from("<I", raw, offset)
            if kind == TYPE_PTR:
                if extra is None or offset + BUFFER_OBJECT.size > size:
                    raise ValueError("Binder buffer requires scatter-gather transaction")
                _, flags, pointer, length, parent, parent_offset = BUFFER_OBJECT.unpack_from(raw, offset)
                extra_used += _aligned(length)
                if flags & ~1 or extra_used > extra or not m.contains(pointer, length, 1):
                    raise ValueError("invalid Binder scatter-gather buffer")
                parent_base = parent_buffer(parent, parent_offset, 8, 8)[0] if flags & 1 else None
                objects[offset] = BinderBuffer(m.read(pointer, length) if length else b"", parent_base, parent_offset)
                previous_end = offset + BUFFER_OBJECT.size
                entries.append(offset)
                continue
            if kind == TYPE_FDA:
                if extra is None or offset + FD_ARRAY_OBJECT.size > size:
                    raise ValueError("Binder FD array requires scatter-gather transaction")
                _, _, count, parent, parent_offset = FD_ARRAY_OBJECT.unpack_from(raw, offset)
                if count > 1024:
                    raise ValueError("Binder FD array exceeds resource limit")
                base, buffer = parent_buffer(parent, parent_offset, count * 4, 4)
                numbers = struct.unpack_from(f"<{count}I", buffer.data, parent_offset)
                objects[offset] = BinderFdArray(tuple(self._file_reference(fd) for fd in numbers), base, parent_offset)
                previous_end = offset + FD_ARRAY_OBJECT.size
                entries.append(offset)
                continue
            if offset + FLAT_OBJECT.size > size:
                raise ValueError("truncated Binder flat object")
            kind, object_flags, pointer, cookie = FLAT_OBJECT.unpack_from(raw, offset)
            if kind == TYPE_FD:
                objects[offset] = self._file_reference(pointer & 0xFFFFFFFF)
                previous_end = offset + FLAT_OBJECT.size
                entries.append(offset)
                continue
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
            previous_end = offset + FLAT_OBJECT.size
            entries.append(offset)
        return Parcel(raw, objects)

    def _transact(self, tid, txn, extra=None):
        target, _, code, flags, *_ = txn
        node = self.handles.get(target & 0xFFFFFFFF)
        if node is None or not node.alive:
            self.enqueue(_command(BR_TRANSACTION_COMPLETE), tid)
            if not flags & TF_ONE_WAY:
                self.enqueue(_command(BR_DEAD_REPLY), tid)
            return
        try:
            parcel = self._read_parcel(txn, extra)
            if any(parcel.files()) and (node.handler is not None or not node.flags & FLAT_BINDER_FLAG_ACCEPTS_FDS):
                raise ValueError("Binder target does not accept file descriptors")
            for obj in parcel.objects.values():
                if isinstance(obj, BinderObject):
                    self.domain.pin(obj.node, self)
            self.domain.hold_files(self, parcel)
        except (ValueError, ExecutionError):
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
            self.pending_handlers.append(transaction)
            return
        destination = None
        for active in reversed(self.inflight.get(tid, [])):
            if active.sender is node.owner:
                destination = active.tid
                break
        try:
            node.owner.enqueue(transaction, destination)
        except ValueError:
            self.domain.release_files(parcel)
            if not flags & TF_ONE_WAY:
                self.enqueue(FailedReply(transaction, BR_FAILED_REPLY), tid)

    def _dispatch_pending_handlers(self):
        """Run local Python Binder endpoints outside the shared domain lock."""
        while True:
            with self.domain.lock():
                if not self.pending_handlers:
                    return
                transaction = self.pending_handlers.popleft()
            node = transaction.target
            try:
                if transaction.code == PING_TRANSACTION:
                    reply = Parcel()
                elif transaction.code == INTERFACE_TRANSACTION:
                    reply = ParcelWriter(exception=False).string(node.descriptor).finish()
                else:
                    reader = ParcelReader(transaction.parcel)
                    reader.interface(node.descriptor)
                    reply = node.handler(self, transaction.code, reader, transaction.flags)
            except (ValueError, struct.error):
                reply = Parcel(status=-22)
            if not transaction.flags & TF_ONE_WAY:
                with self.domain.lock():
                    self.enqueue(Transaction(None, transaction.tid, node, transaction.code, 0, reply,
                                             reply=True, reply_to=transaction), transaction.tid)

    def _reply(self, tid, txn, extra=None):
        calls = self.inflight.get(tid)
        if not calls:
            raise ValueError("Binder reply without transaction")
        call = calls.pop()
        if not calls:
            self.inflight.pop(tid, None)
        try:
            parcel = self._read_parcel(txn, extra)
            if any(parcel.files()) and not call.flags & TF_ACCEPT_FDS:
                raise ValueError("Binder caller does not accept reply file descriptors")
            for obj in parcel.objects.values():
                if isinstance(obj, BinderObject):
                    self.domain.pin(obj.node, self)
            self.domain.hold_files(self, parcel)
        except (ValueError, ExecutionError):
            parcel = Parcel(status=-22)
        self.enqueue(_command(BR_TRANSACTION_COMPLETE), tid)
        if not call.sender.closed:
            try:
                call.sender.enqueue(Transaction(self, call.tid, call.target, call.code, 0, parcel,
                                                reply=True, reply_to=call), call.tid)
            except ValueError:
                self.domain.release_files(parcel)
                raise
        else:
            self.domain.release_files(parcel)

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
        offsets = b"".join(struct.pack("<Q", offset) for offset in sorted(parcel.objects))
        buffers = {offset: bytearray(obj.data) for offset, obj in parcel.objects.items() if isinstance(obj, BinderBuffer)}
        extra_start = _aligned(len(data)) + len(offsets)
        size = extra_start + sum(_aligned(len(value)) for value in buffers.values())
        pointer = self._allocate_buffer(size) if size else 0
        if size and not pointer:
            return self._allocation_failure(item, tid)
        addresses = {}
        position = pointer + extra_start
        for offset, value in buffers.items():
            addresses[offset] = position
            position += _aligned(len(value))
        installed = []
        buffer_fds = []

        def install(reference):
            fd = self._receive_fd(reference.record)
            installed.append((fd, reference.record))
            return fd

        try:
            for offset, obj in parcel.objects.items():
                if isinstance(obj, BinderFile):
                    _, pad, _, cookie = FLAT_OBJECT.unpack_from(data, offset)
                    FLAT_OBJECT.pack_into(data, offset, TYPE_FD, pad, install(obj), cookie)
                elif isinstance(obj, BinderBuffer):
                    struct.pack_into("<Q", data, offset + 8, addresses[offset])
                    if obj.parent is not None:
                        struct.pack_into("<Q", buffers[obj.parent], obj.parent_offset, addresses[offset])
                elif isinstance(obj, BinderFdArray):
                    for index, reference in enumerate(obj.files):
                        fd = install(reference)
                        struct.pack_into("<I", buffers[obj.parent], obj.parent_offset + index * 4, fd)
                        buffer_fds.append((fd, reference.record))
                else:
                    node, weak = obj.node, obj.weak
                    if node is None:
                        fields = TYPE_WEAK_BINDER if weak else TYPE_BINDER, 0, 0, 0
                    elif node.owner is self:
                        fields = TYPE_WEAK_BINDER if weak else TYPE_BINDER, node.flags, node.pointer, node.cookie
                    else:
                        handle = self.handle(node)
                        fields = TYPE_WEAK_HANDLE if weak else TYPE_HANDLE, 0, handle, 0
                    FLAT_OBJECT.pack_into(data, offset, *fields)
            if pointer:
                payload = bytes(data).ljust(_aligned(len(data)), b"\0") + offsets
                payload += b"".join(bytes(value).ljust(_aligned(len(value)), b"\0") for value in buffers.values())
                self.android.m.write(pointer, payload, force=True)
        except (ValueError, ExecutionError):
            for fd, _ in installed:
                self.android._close(fd)
            self._release_buffer(pointer)
            raise ValueError("Binder object delivery failed")
        if buffer_fds:
            self.buffer_fds[pointer] = buffer_fds
        if installed:
            self.domain.event("binder-fd-transfer", sender_pid=item.sender.android.pid if item.sender is not None else 1,
                              target_pid=self.android.pid,
                              descriptor=item.target.descriptor, code=item.code, count=len(installed), reply=item.reply)
        if item.reply:
            self._finish_wait(tid, item.reply_to)
        elif not item.flags & TF_ONE_WAY:
            self.inflight.setdefault(tid, []).append(item)
        sender_pid = item.sender.android.pid if item.sender is not None and not item.reply and not flags & TF_ONE_WAY else 0
        sender_uid = (item.sender.android.uid if item.sender is not None else 1000) if not item.reply else 0
        target, cookie = (0, 0) if item.reply else (item.target.pointer, item.target.cookie)
        offset_ptr = pointer + _aligned(len(data)) if offsets else 0
        return _command(BR_REPLY if item.reply else BR_TRANSACTION, TRANSACTION.pack(
            target, cookie, item.code if not item.reply else 0, flags, sender_pid, sender_uid,
            len(data), len(offsets), pointer, offset_ptr))

    def _receive_fd(self, record):
        android = self.android
        limit = min(android.rlimits.get(7, (1 << 20,))[0], 1 << 20)
        fd = 10
        while fd < limit and fd in android.fds:
            fd += 1
        if fd >= limit:
            raise ValueError("Binder recipient descriptor table exhausted")
        android.fds[fd] = record
        android.fds.set_flags(fd, 1)  # Binder installs descriptors close-on-exec.
        while android.next_fd in android.fds:
            android.next_fd += 1
        return fd

    def _allocate_buffer(self, size):
        size = max(8, _aligned(size))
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
            self.buffers[address] = size
            return address
        return 0

    def _release_buffer(self, address):
        size = self.buffers.pop(address, 0)
        if not size:
            return
        for fd, record in self.buffer_fds.pop(address, ()):
            if self.android.fds.get(fd) is record:
                self.android._close(fd)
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
        for item in self.replies.pop(tid, ()):
            if isinstance(item, Transaction):
                self.domain.release_files(item.parcel)
                if not item.reply and not item.flags & TF_ONE_WAY and not item.sender.closed:
                    item.sender.enqueue(FailedReply(item), item.tid)
        self.waiting_calls.pop(tid, None)
        for call in self.inflight.pop(tid, []):
            if not call.sender.closed:
                call.sender.enqueue(FailedReply(call), call.tid)

    def close(self):
        with self.domain.lock():
            if self.closed:
                return
            self.closed = True
            for queue in (self.incoming, *self.replies.values(), self.pending_handlers):
                for item in queue:
                    if isinstance(item, Transaction):
                        self.domain.release_files(item.parcel)
                queue.clear()
            for address in list(self.buffers):
                self._release_buffer(address)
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
