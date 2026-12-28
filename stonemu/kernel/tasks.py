"""Deterministic guest threads sharing a Unicorn address space."""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import select
import struct
import time

from unicorn import arm64_const as arm64

from ..errors import ExecutionError
from .host import kernel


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
        self.ready = kernel.RunQueue()
        self.next_tid = android.pid + 1
        self.current = self.main
        self.action = None
        self.running = False
        self.failed = False
        self.suspended = False
        self._epoll_boundary = None
        self._timers = {}
        self._timer_order = 0
        self.quantum = 1_000_000

    @contextmanager
    def main_poll_window(self, wake_file, duration_ns):
        if self.running or self.failed or self.suspended or self._epoll_boundary is not None:
            raise ExecutionError("native task scheduler cannot enter a main poll window")
        self._epoll_boundary = (wake_file, self.android.clocks.get(1, 0) + duration_ns)
        try:
            yield
        finally:
            self._epoll_boundary = None

    def _at_main_poll(self):
        if self._epoll_boundary is None or self.main.poll_file is None:
            return False
        wake_file, _ = self._epoll_boundary
        return self.main.poll_file["epoll"].watches(wake_file)

    def run(self, address, timeout, instructions):
        m = self.machine
        if self.running or self.failed or self.suspended or self.current is not self.main:
            raise ExecutionError("native task scheduler cannot start another host call")
        self.running = True
        try:
            return kernel.run_tasks(self, address, timeout, instructions, arm64.UC_ARM64_REG_PC)
        finally:
            self.running = False
            if not self.suspended and (m.failure is not None or self.current is not self.main or
                                       m.backend.reg_read(arm64.UC_ARM64_REG_PC) != m.sentinel):
                self.failed = True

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

    def _poll_waiters(self):
        for task in list(self.tasks.values()):
            if task.poll_file is not None:
                wait = task.wait
                if wait is None:
                    continue
                domain = self.android.binder_domain
                with domain.lock() if domain is not None and domain.shared_files else nullcontext():
                    result = task.poll_file["epoll"].collect(self.machine, wait["output"], wait["count"])
                if result:
                    kernel.resume(self, task, result)
                    continue
            if task.binder_wait is not None:
                process, arg = task.binder_wait
                result = process.receive(task.tid, arg)
                if result is not None:
                    kernel.resume(self, task, result)
                    continue
            wait = task.wait
            if not wait:
                continue
            kind = wait.get("kind")
            if kind == "socket":
                result = kernel.retry_io_wait(self, task)
                if result is not None:
                    kernel.resume(self, task, result)
            elif kind == "poll":
                result = kernel.retry_poll_wait(self, task)
                if result is not None:
                    kernel.resume(self, task, result)
            elif kind == "select":
                result = kernel.retry_select_wait(self, task)
                if result is not None:
                    kernel.resume(self, task, result)

    def wait_binder(self, process, arg, *, explicit):
        return kernel.wait_binder(self, process, arg, explicit)

    def _host_backed_task(self, task):
        wait = task.wait
        if not wait:
            return False
        kind = wait.get("kind")
        if kind == "socket":
            return True
        if kind in ("poll", "epoll", "select"):
            return bool(wait.get("host_backed"))
        return False

    def _host_wait_pending(self):
        return any(self._host_backed_task(task) for task in self.tasks.values())

    def _binder_external_pending(self):
        domain = self.android.binder_domain
        if domain is not None and domain.application_group is not None and self._at_main_poll():
            return domain.application_group.wait_at_idle(self.android.pid)
        return domain is not None and domain.shared and any(
            task.binder_wait or (domain.shared_files and task.poll_file) for task in self.tasks.values())

    def _external_wait_pending(self):
        return self._binder_external_pending() or self._host_wait_pending()

    def _advance_guest_time(self, elapsed_ns):
        if elapsed_ns <= 0:
            return
        limit = (1 << 63) - 1
        a = self.android
        a.now = min(limit, a.now + elapsed_ns)
        a.vfs.now = a.now
        for clock in (1, 4, 6, 7):
            if clock in a.clocks:
                a.clocks[clock] = min(limit, a.clocks[clock] + elapsed_ns)

    def _init_host_deadlines(self):
        now = time.monotonic_ns()
        for task in self.tasks.values():
            if not self._host_backed_task(task):
                continue
            wait = task.wait
            if "_host_deadline" in wait:
                continue
            timeout = wait.get("timeout_ns")
            wait["_host_deadline"] = None if timeout is None else now + int(timeout)

    def _next_host_timeout_ns(self):
        now = time.monotonic_ns()
        result = None
        for task in self.tasks.values():
            if not self._host_backed_task(task):
                continue
            deadline = task.wait.get("_host_deadline")
            if deadline is None:
                continue
            delay = max(0, deadline - now)
            result = delay if result is None else min(result, delay)
        return result

    def _expire_host_waits(self):
        now = time.monotonic_ns()
        for task in list(self.tasks.values()):
            wait = task.wait
            if not wait or not self._host_backed_task(task):
                continue
            deadline = wait.get("_host_deadline")
            if deadline is None or deadline > now:
                continue
            result = int(wait.get("timeout_result", -11 if wait.get("kind") == "socket" else 0))
            kernel.resume(self, task, result)

    def _host_select_lists(self):
        reads, writes, errors = {}, {}, {}
        has_host = False

        def add_sock(sock, events):
            nonlocal has_host
            if sock is None:
                return
            has_host = True
            key = id(sock)
            if events & 1:
                reads[key] = sock
            if events & 4:
                writes[key] = sock
            errors[key] = sock

        def add_host(host, events):
            if host is None or getattr(host, "closed", False):
                return
            sock = host.selectable() if hasattr(host, "selectable") else None
            add_sock(sock, events)

        for task in self.tasks.values():
            wait = task.wait
            if not wait:
                continue
            kind = wait.get("kind")
            if kind == "socket":
                add_host(wait.get("host"), int(wait.get("events", 0)))
            elif kind == "poll" and wait.get("host_backed"):
                snapshot = wait.get("snapshot") or b""
                for offset in range(0, len(snapshot) - 7, 8):
                    fd = struct.unpack_from("<i", snapshot, offset)[0]
                    if fd < 0:
                        continue
                    row = self.android.fds.get(fd)
                    if not row:
                        continue
                    events = struct.unpack_from("<H", snapshot, offset + 4)[0]
                    poll_events = 0
                    if events & 3:
                        poll_events |= 1
                    if events & 4:
                        poll_events |= 4
                    add_host(row.get("host"), poll_events)
            elif kind == "select" and wait.get("host_backed"):
                nfds = int(wait.get("nfds", 0))
                rb = wait.get("rb") or b""
                wb = wait.get("wb") or b""
                eb = wait.get("eb") or b""
                for fd in range(min(nfds, 16384)):
                    byte = fd // 8
                    bit = 1 << (fd % 8)
                    if byte >= len(rb) or not ((rb[byte] | wb[byte] | eb[byte]) & bit):
                        continue
                    row = self.android.fds.get(fd)
                    if not row:
                        continue
                    events = 0
                    if rb[byte] & bit:
                        events |= 1
                    if wb[byte] & bit:
                        events |= 4
                    if eb[byte] & bit:
                        events |= 8
                    add_host(row.get("host"), events)
            elif kind == "epoll" and wait.get("host_backed") and task.poll_file is not None:
                epoll = task.poll_file.get("epoll")
                if epoll is not None:
                    for sock, events in epoll.host_sockets():
                        add_sock(sock, events)
        return list(reads.values()), list(writes.values()), list(errors.values()), has_host

    def _wait_host(self, budget):
        deadline = time.perf_counter() + budget
        domain = self.android.binder_domain
        while not self.ready and not self.failed and not self.suspended:
            lock = domain.lock() if domain is not None and domain.shared else nullcontext()
            with lock:
                if domain is not None and domain.shared and domain.stopped:
                    for task in list(self.tasks.values()):
                        if task.poll_file is not None or self._host_backed_task(task):
                            kernel.resume(self, task, -4)
                    return
                self._poll_waiters()
                self._init_host_deadlines()
                self._expire_host_waits()
                if self.ready:
                    return
            remaining_ns = int((deadline - time.perf_counter()) * 1_000_000_000)
            if remaining_ns <= 0:
                self.machine.failure = "native external wait budget exhausted"
                return
            limits = [remaining_ns]
            host_timeout = self._next_host_timeout_ns()
            if host_timeout is not None:
                limits.append(host_timeout)
            clocks = (int(self.android.now), int(self.android.clocks.get(1, 0)),
                      int(self.android.clocks.get(7, 0)))
            virtual_delay = self.ready.delay(clocks)
            if virtual_delay is not None:
                limits.append(int(virtual_delay))
            with lock:
                binder_pending = self._binder_external_pending()
            if binder_pending:
                limits.append(10_000_000)
            timeout_ns = max(0, min(limits))
            reads, writes, errors, has_host = self._host_select_lists()
            if not has_host and binder_pending:
                timeout_ns = min(timeout_ns, 10_000_000)
            before = time.monotonic_ns()
            if has_host or reads or writes or errors:
                try:
                    select.select(reads, writes, errors, timeout_ns / 1_000_000_000)
                except (OSError, ValueError):
                    time.sleep(min(timeout_ns / 1_000_000_000, 0.001))
            elif timeout_ns > 0:
                time.sleep(timeout_ns / 1_000_000_000)
            elapsed = time.monotonic_ns() - before
            if elapsed > 0:
                self._advance_guest_time(elapsed)
                kernel.wake_timers(self)

    def _wait_external(self, budget):
        if self._host_wait_pending():
            self._wait_host(budget)
            return
        deadline = time.perf_counter() + budget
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
                            kernel.resume(self, task, -4)
                    return
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    self.machine.failure = "native Binder transaction wait budget exhausted"
                    return
                # Only wait after Unicorn has saved the blocked CPU context.
                domain.condition.wait(timeout=remaining)

    @property
    def waiters(self):
        return self.ready.waiters()

    def wake(self, address, count, mask):
        return kernel.wake(self, address, count, mask, 0, 0)

    def call_at(self, deadline_ns, callback, *args):
        """Schedule a device callback on the guest monotonic clock."""
        self._timer_order += 1
        self._timers[self._timer_order] = (callback, args)
        self.ready.schedule(deadline_ns, self._timer_order)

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
        for task in children:
            self._reap(task)
        self.ready.clear()
        self._timers.clear()
        self.main.wait = None
        self.main.poll_file = None
        self.main.binder_wait = None
        self.tasks = {self.main.tid: self.main}
        self.current = self.main
        self.suspended = False
        self._epoll_boundary = None
        self.machine.event("task-scheduler-shutdown", children=len(children))
