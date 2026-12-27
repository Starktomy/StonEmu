"""Deterministic guest threads sharing a Unicorn address space."""
from collections import deque
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from heapq import heappop, heappush
import struct
import time

from unicorn import arm64_const as arm64

from ..core.machine import PAGE
from ..errors import ExecutionError, Unsupported
from . import eventpoll


CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND = 0x100, 0x200, 0x400, 0x800
CLONE_THREAD, CLONE_SYSVSEM, CLONE_SETTLS = 0x10000, 0x40000, 0x80000
CLONE_PARENT_SETTID, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID = 0x100000, 0x200000, 0x1000000
REQUIRED = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS
ALLOWED = REQUIRED | CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID
FUTEX_WAIT, FUTEX_WAKE, FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET = 0, 1, 9, 10
FUTEX_REQUEUE, FUTEX_CMP_REQUEUE = 3, 4
FUTEX_PRIVATE_FLAG, FUTEX_CLOCK_REALTIME = 128, 256
FUTEX_BITSET_MATCH_ANY = 0xFFFFFFFF


@dataclass
class Task:
    tid: int
    tls: int
    thread: int
    errno: int
    stack: tuple
    context: object = None
    clear_tid: int = 0
    sigmask: int = 0
    altstack: bytes = bytes(24)
    name: bytes = b""
    dlerror: bytes | None = None
    dl_iterate: list = field(default_factory=list)
    pending_loads: list = field(default_factory=list)
    constructors: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    wait: dict | None = None
    resume: tuple | None = None
    poll_file: dict | None = None
    binder_wait: tuple | None = None


class TaskScheduler:
    """Run guest CPU contexts in instruction-bounded turns.

    Each turn shares the same backend memory. A blocked syscall has already
    advanced the PC, so wakeup only supplies its eventual result. The full turn
    size is charged to the call budget even if a syscall ends it early.
    """

    def __init__(self, android):
        self.android = android
        self.machine = m = android.m
        self.main = Task(android.pid, m.tls, m.thread, android.errno, m.active_stack)
        self.tasks = {self.main.tid: self.main}
        self.ready = deque()
        self.waiters = {}
        self.next_tid = android.pid + 1
        self.current = self.main
        self.action = None
        self.running = False
        self.failed = False
        self.suspended = False
        self._epoll_boundary = None
        self._timers = []
        self._timer_order = 0
        self.quantum = 1_000_000

    def _capture(self, task):
        a, m = self.android, self.machine
        task.sigmask = a.sigmask
        task.altstack = a.altstack
        task.name = a.thread_name
        a._thread_names[task.tid] = task.name
        task.dlerror = a.dlerror_text
        task.dl_iterate = a._dl_iterate_states
        task.constructors = m.dynamic_constructors
        task.pending_loads = a.linker.pending if a.linker else []

    def _activate(self, task):
        a, m = self.android, self.machine
        self.current = task
        if task.context is not None:
            m.backend.context_restore(task.context)
            task.context = None
        m.set_thread_pointer(task.tls)
        m.tls = task.tls
        m.thread = task.thread
        m.dtv = m.rq(task.tls)
        m.bionic_tls = m.rq(task.tls - 8)
        m.active_stack = task.stack
        a.errno, a._active_tid = task.errno, task.tid
        a.sigmask, a.altstack, a.thread_name = task.sigmask, task.altstack, task.name
        a.dlerror_text, a._dl_iterate_states = task.dlerror, task.dl_iterate
        m.dynamic_constructors = task.constructors
        if a.linker:
            a.linker.pending = task.pending_loads
        if task.resume is not None:
            result, explicit = task.resume
            task.resume = None
            if explicit and result < 0:
                result = a.error(-result)
            m.set_reg(0, result)

    @contextmanager
    def main_poll_window(self, wake_file, duration_ns):
        if self.running or self.failed or self.suspended or self._epoll_boundary is not None:
            raise ExecutionError("native task scheduler cannot enter a main poll window")
        self._epoll_boundary = (wake_file, self._now(1) + duration_ns)
        try:
            yield
        finally:
            self._epoll_boundary = None

    def _at_main_poll(self):
        if self._epoll_boundary is None or self.main.poll_file is None:
            return False
        wake_file, _ = self._epoll_boundary
        return any(watch.enabled and watch.file is wake_file for watch in self.main.poll_file["epoll"])

    def _suspend_at_poll(self):
        self._activate(self.main)
        self.suspended = True

    def run(self, address, timeout, instructions):
        m = self.machine
        if self.running or self.failed or self.suspended or self.current is not self.main:
            raise ExecutionError("native task scheduler cannot start another host call")
        self._capture(self.main)
        m.backend.reg_write(arm64.UC_ARM64_REG_PC, address)
        task = self.main
        self.running = True
        deadline = time.perf_counter() + timeout
        remaining = instructions
        try:
            while True:
                self._activate(task)
                self.action = None
                remaining_time = deadline - time.perf_counter()
                if remaining_time <= 0 or remaining <= 0:
                    m.failure = "native task scheduler execution budget exhausted"
                    break
                # The uniprocessor may run a larger turn before it has children.
                quantum = self.quantum if len(self.tasks) > 1 else 10 * self.quantum
                count = min(max(1, remaining // 2), quantum)
                pc = m.backend.reg_read(arm64.UC_ARM64_REG_PC)
                m.backend.emu_start(pc, m.sentinel, timeout=max(1, int(remaining_time * 1e6)), count=count)
                remaining -= count
                if m.failure is not None or m.backend.timed_out():
                    break
                pc = m.backend.reg_read(arm64.UC_ARM64_REG_PC)
                if pc == m.sentinel:
                    if task is not self.main:
                        m.failure = "guest clone thread returned without exit"
                        break
                    self._capture(task)
                    return
                self._capture(task)
                if self.action == "exit":
                    self._reap(task)
                else:
                    task.context = m.backend.context_save()
                    if self.action != "block":
                        self.ready.append(task.tid)
                self._wake_due()
                if not self.ready:
                    stop_reason = self._advance_time()
                    if stop_reason is not None:
                        self._suspend_at_poll()
                        return stop_reason
                if not self.ready:
                    if self._at_main_poll() and not self._external_wait_pending():
                        self._suspend_at_poll()
                        return "epoll_idle"
                    self._wait_external(deadline)
                    if not self.ready and self._at_main_poll() and not self._external_wait_pending():
                        self._suspend_at_poll()
                        return "epoll_idle"
                if not self.ready:
                    if m.failure is None:
                        m.failure = "guest deadlock: every runnable thread is blocked"
                    break
                task = self.tasks[self.ready.popleft()]
        finally:
            self.running = False
            if not self.suspended and (m.failure is not None or self.current is not self.main or
                                       m.backend.reg_read(arm64.UC_ARM64_REG_PC) != m.sentinel):
                self.failed = True

    def clone(self, flags, stack, parent_tid, tls, child_tid):
        a, m = self.android, self.machine
        if not self.running:
            raise ExecutionError("clone requires an active native task scheduler")
        if flags & ~ALLOWED or (flags & REQUIRED) != REQUIRED:
            raise Unsupported(f"non-thread clone flags {flags:#x}")
        if len(self.tasks) >= 128 or self.next_tid >= 1 << 31:
            return -11
        if stack % 16 or not m.contains(stack, 16, 3) or not m.contains(tls - 8, 64, 3):
            return -14
        if any(task.tls == tls for task in self.tasks.values()):
            return -22
        for bit, pointer in ((CLONE_PARENT_SETTID, parent_tid),
                             (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID, child_tid)):
            if flags & bit and (not pointer or not m.contains(pointer, 4, 2)):
                return -14
        pthread = m.rq(tls + 8)
        if not m.contains(pthread, 0x304, 3):
            raise Unsupported("clone requires a valid Android ARM64 pthread TLS block")
        region = next(r for r in m.regions if r.address <= stack < r.address + r.size)
        if a.loader:
            a.loader.attach_tls(tls, native=True)
        tid = self.next_tid
        self.next_tid += 1
        child = Task(tid, tls, pthread, pthread + 0x300, (region.address, stack + 16),
                     clear_tid=child_tid if flags & CLONE_CHILD_CLEARTID else 0,
                     sigmask=a.sigmask, name=a.thread_name)
        if flags & CLONE_PARENT_SETTID:
            m.write(parent_tid, struct.pack("<I", tid))
        if flags & CLONE_CHILD_SETTID:
            m.write(child_tid, struct.pack("<I", tid))
        saved = m.backend.context_save()
        try:
            m.set_reg(0, 0)
            m.backend.reg_write(arm64.UC_ARM64_REG_SP, stack)
            m.set_thread_pointer(tls)
            child.context = m.backend.context_save()
        finally:
            m.backend.context_restore(saved)
        self.tasks[tid] = child
        a._priorities[tid] = a._priorities[self.current.tid]
        a._schedulers[tid] = a._schedulers[self.current.tid]
        if a.vfs.resolver:
            a.vfs.resolver.proc.add_thread(tid)
        self.ready.append(tid)
        m.event("task-clone", tid=tid, parent=self.current.tid, flags=hex(flags), tls=hex(tls))
        return tid

    def yield_current(self):
        self.action = "yield"
        self.machine.backend.emu_stop()
        return 0

    def exit_current(self, status):
        if self.current is self.main:
            raise ExecutionError(f"guest main thread exited with status {status}")
        self.action = "exit"
        self.machine.backend.emu_stop()
        return 0

    def _reap(self, task):
        a, m = self.android, self.machine
        if a.binder_domain is not None:
            with a.binder_domain.lock():
                for process in a.binder_domain.processes:
                    if process.android is a and not process.closed:
                        process.thread_exit(task.tid)
        if task.clear_tid and m.contains(task.clear_tid, 4, 2):
            m.write(task.clear_tid, bytes(4))
            self.wake(task.clear_tid, 1, FUTEX_BITSET_MATCH_ANY)
        if a.loader:
            a.loader.detach_tls(task.tls)
        a._priorities.pop(task.tid, None)
        a._schedulers.pop(task.tid, None)
        a._thread_names.pop(task.tid, None)
        if a.vfs.resolver:
            a.vfs.resolver.proc.remove_thread(task.tid)
        self.tasks.pop(task.tid)
        m.event("task-exit", tid=task.tid)

    def futex(self, address, opcode, value, timeout, address2, mask, *, explicit=False):
        m = self.machine
        operation = opcode & 0x7F
        if opcode & ~(0x7F | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME):
            return -22
        if address % 4:
            return -22
        if not m.contains(address, 4, 1):
            return -14
        value &= 0xFFFFFFFF
        bitset = mask & 0xFFFFFFFF if operation in (FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET) else FUTEX_BITSET_MATCH_ANY
        if not bitset or (opcode & FUTEX_CLOCK_REALTIME and operation != FUTEX_WAIT_BITSET):
            return -22
        if operation in (FUTEX_WAKE, FUTEX_WAKE_BITSET):
            if value >= 1 << 31:
                return -22
            return self.wake(address, value, bitset)
        if operation in (FUTEX_REQUEUE, FUTEX_CMP_REQUEUE):
            requeue = timeout & 0xFFFFFFFF
            if value >= 1 << 31 or requeue >= 1 << 31 or address2 == address or address2 % 4:
                return -22
            if not m.contains(address2, 4, 1):
                return -14
            if operation == FUTEX_CMP_REQUEUE and struct.unpack("<I", m.read(address, 4))[0] != mask & 0xFFFFFFFF:
                return -11
            return self.requeue(address, address2, value, requeue)
        if operation not in (FUTEX_WAIT, FUTEX_WAIT_BITSET):
            raise Unsupported(f"native futex operation {opcode:#x}")
        if struct.unpack("<I", m.read(address, 4))[0] != value:
            return -11
        deadline = None
        clock = 0 if opcode & FUTEX_CLOCK_REALTIME else 1
        if timeout:
            if not m.contains(timeout, 16, 1):
                return -14
            seconds, nanos = struct.unpack("<qq", m.read(timeout, 16))
            if seconds < 0 or not 0 <= nanos < 1_000_000_000:
                return -22
            deadline = seconds * 1_000_000_000 + nanos
            now = self._now(clock)
            if operation == FUTEX_WAIT:
                deadline += now
            if deadline <= now:
                return -110
        task = self.current
        task.wait = {"kind": "futex", "address": address, "mask": bitset, "deadline": deadline,
                     "clock": clock, "explicit": explicit}
        self.waiters.setdefault(address, deque()).append(task.tid)
        self.action = "block"
        m.event("futex-wait", tid=task.tid, address=hex(address), deadline_ns=deadline)
        m.backend.emu_stop()
        return 0

    def wait_signal(self, mask_addr, info, timeout, sigsetsize, *, explicit=False):
        m = self.machine
        if sigsetsize != 8:
            return -22
        if not m.contains(mask_addr, 8, 1) or info and not m.contains(info, 128, 2):
            return -14
        mask = m.rq(mask_addr) & ~((1 << 8) | (1 << 18))
        task = self.current
        for signal, code in sorted(task.signals):
            if mask & (1 << (signal - 1)):
                task.signals.remove((signal, code))
                self._signal_info(info, signal, code)
                return signal
        deadline = None
        if timeout:
            remaining = self._timespec(timeout)
            if remaining < 0:
                return remaining
            if remaining == 0:
                return -11
            deadline = self._now(1) + remaining
        return self._block({"kind": "signal", "mask": mask, "info": info,
                            "deadline": deadline, "clock": 1, "explicit": explicit})

    def sleep(self, clock, flags, request, *, explicit=False):
        if clock not in (0, 1, 7) or flags not in (0, 1):
            return -22
        nanoseconds = self._timespec(request)
        if nanoseconds < 0:
            return nanoseconds
        now = self._now(clock)
        deadline = nanoseconds if flags else now + nanoseconds
        if deadline <= now:
            return 0
        return self._block({"kind": "sleep", "deadline": deadline, "clock": clock, "explicit": explicit})

    def wait_epoll(self, file, output, count, timeout, *, explicit):
        deadline = self._now(1) + timeout * 1_000_000 if timeout > 0 else None
        result = self._block({"kind": "epoll", "output": output, "count": count, "deadline": deadline,
                              "clock": 1, "explicit": explicit})
        self.current.poll_file = file
        return result

    def _poll_waiters(self):
        for task in self.tasks.values():
            if task.poll_file is not None:
                wait = task.wait
                domain = self.android.binder_domain
                with domain.lock() if domain is not None and domain.shared_files else nullcontext():
                    result = eventpoll.collect(self.android, task.poll_file, wait["output"], wait["count"])
                if result:
                    self._resume(task, result)
            if task.binder_wait is not None:
                process, arg = task.binder_wait
                result = process.receive(task.tid, arg)
                if result is not None:
                    self._resume(task, result)

    def wait_binder(self, process, arg, *, explicit):
        result = self._block({"kind": "binder", "deadline": None, "clock": 1, "explicit": explicit})
        self.current.binder_wait = (process, arg)
        return result

    def _external_wait_pending(self):
        domain = self.android.binder_domain
        if domain is not None and domain.application_group is not None and self._at_main_poll():
            return domain.application_group.wait_at_idle(self.android.pid)
        return domain is not None and domain.shared and any(
            task.binder_wait or (domain.shared_files and task.poll_file) for task in self.tasks.values())

    def _wait_external(self, deadline):
        if not self._external_wait_pending():
            return
        domain = self.android.binder_domain
        with domain.lock():
            while not self.ready:
                if not self._external_wait_pending():
                    return
                self._poll_waiters()
                if self.ready:
                    return
                if domain.stopped:
                    for task in self.tasks.values():
                        if task.poll_file is not None:
                            self._resume(task, -4)
                    return
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    self.machine.failure = "native Binder transaction wait budget exhausted"
                    return
                # Only wait after Unicorn has saved the blocked CPU context.
                domain.condition.wait(timeout=remaining)

    def _timespec(self, address):
        if not self.machine.contains(address, 16, 1):
            return -14
        seconds, nanos = struct.unpack("<qq", self.machine.read(address, 16))
        if seconds < 0 or not 0 <= nanos < 1_000_000_000:
            return -22
        return seconds * 1_000_000_000 + nanos

    def _block(self, wait):
        if not self.running:
            raise ExecutionError("guest wait requires an active task scheduler")
        self.current.wait = wait
        self.action = "block"
        self.machine.event("task-wait", tid=self.current.tid, wait=wait["kind"], deadline_ns=wait["deadline"])
        self.machine.backend.emu_stop()
        return 0

    def _signal_info(self, pointer, signal, code):
        if pointer:
            self.machine.write(pointer, struct.pack("<iii4xII", signal, 0, code,
                                                    self.android.pid, self.android.uid & 0xFFFFFFFF).ljust(128, b"\0"))

    def send_signal(self, tid, signal, *, code):
        task = self.tasks.get(tid)
        if task is None:
            return -3
        if not 0 <= signal <= 64:
            return -22
        if signal == 0:
            return 0
        bit = 1 << (signal - 1)
        if task.wait and task.wait["kind"] == "signal" and task.wait["mask"] & bit:
            self._signal_info(task.wait["info"], signal, code)
            self._resume(task, signal)
            return 0
        mask = self.android.sigmask if task is self.current else task.sigmask
        if mask & bit:
            if signal < 32 and any(number == signal for number, _ in task.signals):
                return 0
            if len(task.signals) >= 256:
                return -11
            task.signals.append((signal, code))
            return 0
        action = self.android.sigactions.get(signal, bytes(32))
        handler, = struct.unpack_from("<Q", action)
        if handler == 1 or handler == 0 and signal in (17, 23, 28):
            return 0
        raise Unsupported(f"asynchronous guest signal delivery: signal {signal} to thread {tid}")

    def send_process_signal(self, signal):
        if 1 <= signal <= 64:
            bit = 1 << (signal - 1)
            for task in self.tasks.values():
                if task.wait and task.wait["kind"] == "signal" and task.wait["mask"] & bit:
                    return self.send_signal(task.tid, signal, code=0)
        return self.send_signal(self.main.tid, signal, code=0)

    def wake(self, address, count, mask):
        woken = 0
        for tid in tuple(self.waiters.get(address, ())):
            task = self.tasks[tid]
            if woken == count:
                break
            if task.wait["mask"] & mask:
                self._resume(task, 0)
                woken += 1
        self.machine.event("futex-wake", address=hex(address), count=woken)
        return woken

    def requeue(self, address, target, wake_count, requeue_count):
        woken = self.wake(address, wake_count, FUTEX_BITSET_MATCH_ANY)
        source = self.waiters.get(address)
        moved = min(requeue_count, len(source)) if source else 0
        if moved:
            destination = self.waiters.setdefault(target, deque())
            for _ in range(moved):
                tid = source.popleft()
                self.tasks[tid].wait["address"] = target
                destination.append(tid)
            if not source:
                del self.waiters[address]
        self.machine.event("futex-requeue", address=hex(address), target=hex(target), woken=woken, moved=moved)
        return woken + moved

    def _resume(self, task, result):
        wait = task.wait
        if wait["kind"] == "futex":
            queue = self.waiters[wait["address"]]
            queue.remove(task.tid)
            if not queue:
                del self.waiters[wait["address"]]
        task.wait = None
        task.poll_file = None
        task.binder_wait = None
        task.resume = (result, wait["explicit"])
        self.ready.append(task.tid)

    def _now(self, clock):
        return self.android.now if clock == 0 else self.android.clocks.get(clock, 0)

    def call_at(self, deadline_ns, callback, *args):
        """Schedule a device callback on the guest monotonic clock."""
        self._timer_order += 1
        heappush(self._timers, (deadline_ns, self._timer_order, callback, args))

    def _wake_due(self):
        now = self._now(1)
        while self._timers and self._timers[0][0] <= now:
            _, _, callback, args = heappop(self._timers)
            callback(*args)
        self._poll_waiters()
        for task in self.tasks.values():
            wait = task.wait
            if wait and wait["deadline"] is not None and wait["deadline"] <= self._now(wait["clock"]):
                result = {"futex": -110, "signal": -11, "sleep": 0, "epoll": 0}[wait["kind"]]
                self._resume(task, result)

    def _advance_time(self):
        delays = [task.wait["deadline"] - self._now(task.wait["clock"])
                  for task in self.tasks.values() if task.wait and task.wait["deadline"] is not None]
        if self._timers:
            delays.append(self._timers[0][0] - self._now(1))
        duration = max(0, min(delays)) if delays else None
        reason = None
        if duration is not None:
            if self._at_main_poll():
                remaining = max(0, self._epoll_boundary[1] - self._now(1))
                if duration > remaining:
                    duration = remaining
                    reason = "epoll_virtual_timeout"
            self.android.now += duration
            for clock in (1, 4, 5, 6, 7):
                if clock in self.android.clocks:
                    self.android.clocks[clock] += duration
            self.android.vfs.now = self.android.now
            self._wake_due()
        return reason

    def summary(self):
        return [{"tid": task.tid, "tls": hex(task.tls), "blocked": task.wait.copy() if task.wait else None}
                for task in self.tasks.values()]

    def shutdown(self):
        """Discard guest worker contexts after the owning process has stopped.

        Native helper workers are guest threads even though their producer is
        controlled by the host.  Closing the process must release their saved
        Unicorn contexts, wait queues and timers without attempting another
        guest execution turn.
        """
        if self.running:
            raise ExecutionError("cannot shut down a running guest scheduler")
        children = [task for task in self.tasks.values() if task is not self.main]
        self.ready.clear()
        self.waiters.clear()
        self._timers.clear()
        self.main.wait = None
        self.main.poll_file = None
        self.main.binder_wait = None
        self.tasks = {self.main.tid: self.main}
        self.current = self.main
        self.suspended = False
        self._epoll_boundary = None
        self.machine.event("task-scheduler-shutdown", children=len(children))
