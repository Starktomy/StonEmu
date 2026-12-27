from pathlib import Path
import struct
import sys
import tempfile
import unittest

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.batch import timer_period
from stonemu.core.machine import MASK64, PAGE
from stonemu.errors import ExecutionError
from stonemu.snapshot import RuntimeCheckpoint
from stonemu.workspace import Workspace, create
from .fixtures import elf_image


class NativeThreadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        source = root / "main.so"
        source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(root / "work", source)
        timer = timer_period(sys.platform == "win32")
        timer.__enter__()
        self.addCleanup(timer.__exit__, None, None, None)
        self.m, self.android, self.loader = Workspace(root / "work").build(environment={
            "single_thread": False,
            "native_threads": True,
            "rlimits": {"3": [4 * 1024 * 1024, 4 * 1024 * 1024]},
            "clocks_ns": {"2": 0, "3": 0},
        })
        self.loader.initialize("primary")
        self.libc = self.loader.images["libc.so"]
        self.code = 0x100000
        self.m.map(self.code, PAGE, 5, "thread-fixture")
        self.m.write(self.code, bytes.fromhex("010000d4c0035fd6"), force=True)

    def raw(self, number, *args):
        return self.m.call(self.code, args, registers={UC_ARM64_REG_X8: number}, timeout=5,
                           max_instructions=10_000_000)

    def call(self, name, *args):
        return self.m.call(self.libc.address(name), args, timeout=5, max_instructions=10_000_000)

    def start(self, entry, value):
        out = self.m.alloc(8)
        self.assertEqual(self.call("pthread_create", out, 0, entry, value), 0)
        return self.m.rq(out)

    def test_bionic_clone_and_join_use_real_thread_context(self):
        m, android = self.m, self.android
        self.assertEqual(self.loader.resolve("pthread_create")[1], "libc.so")
        worker = self.code + 0x40
        m.write(worker, bytes.fromhex("00040091c0035fd6"), force=True)  # add x0,x0,#1 / ret
        original_tp = m.thread_pointer()
        handle = self.start(worker, 41)
        self.assertNotEqual(handle, m.thread)
        out = m.alloc(8)
        self.assertEqual(self.call("pthread_join", handle, out), 0)
        self.assertEqual(m.rq(out), 42)
        self.assertEqual(m.thread_pointer(), original_tp)
        self.assertEqual(android._active_tid, android.pid)
        self.assertEqual(len(android.scheduler.tasks), 1)
        self.assertIn("task-exit", {event["kind"] for event in m.events})
        self.assertTrue(any(event["kind"] == "futex-wait" for event in m.events))
        RuntimeCheckpoint(self.loader).restore()

    def test_two_native_workers_wait_and_wake_in_fifo_order(self):
        m, android = self.m, self.android
        worker = self.code + 0x80
        instructions = [
            0xAA0003EA,  # mov x10,x0
            0xF9400000,  # ldr x0,[x0]
            0xD2801001,  # mov x1,#128 (FUTEX_WAIT_PRIVATE)
            0xAA1F03E2,  # mov x2,xzr
            0xAA1F03E3,  # mov x3,xzr
            0xAA1F03E4,  # mov x4,xzr
            0xAA1F03E5,  # mov x5,xzr
            0xD2800C48,  # mov x8,#98
            0xD4000001,  # svc #0
            0xF9000540,  # str x0,[x10,#8]
            0xD65F03C0,  # ret
        ]
        m.write(worker, struct.pack("<" + "I" * len(instructions), *instructions), force=True)
        futex = m.alloc(8)
        args = [m.alloc(struct.pack("<QQ", futex, MASK64)) for _ in range(2)]
        handles = [self.start(worker, arg) for arg in args]
        self.assertEqual(self.raw(124), 0)
        self.assertEqual(len(android.scheduler.waiters[futex]), 2)
        other = m.alloc(8)
        self.assertEqual(self.raw(98, futex, 132, 0, 1, other, 1), (-11) & MASK64)
        self.assertEqual(self.raw(98, futex, 131, 0, 1, other, 0), 1)
        self.assertEqual(len(android.scheduler.waiters[other]), 1)
        self.assertEqual(len(android.scheduler.waiters[futex]), 1)
        self.assertEqual(self.raw(98, other, 129, 1, 0, 0, 0), 1)
        self.assertEqual(self.raw(124), 0)
        self.assertEqual(m.rq(args[0] + 8), 0)
        self.assertEqual(m.rq(args[1] + 8), MASK64)
        self.assertEqual(self.call("pthread_join", handles[0], 0), 0)
        self.assertEqual(self.raw(98, futex, 129, 1, 0, 0, 0), 1)
        self.assertEqual(self.call("pthread_join", handles[1], 0), 0)
        self.assertEqual(m.rq(args[1] + 8), 0)
        self.assertFalse(android.scheduler.waiters)
        self.assertEqual(len(android.scheduler.tasks), 1)

    def test_native_futex_wait_timeout_and_mismatch(self):
        m = self.m
        futex = m.alloc(4)
        self.assertEqual(self.raw(98, futex, 128, 1, 0, 0, 0), (-11) & MASK64)
        timeout = m.alloc(struct.pack("<qq", 0, 200))
        self.assertEqual(self.raw(98, futex, 128, 0, timeout, 0, 0), (-110) & MASK64)
        self.assertEqual(self.android.clocks[1], 200)
        self.assertFalse(self.android.scheduler.waiters)

    def test_bionic_epoll_wakes_on_eventfd_from_another_thread(self):
        m = self.m
        counter = self.call("eventfd", 0, 0x80800)
        epoll = self.call("epoll_create1", 0x80000)
        self.assertLess(counter, 100)
        self.assertLess(epoll, 100)
        output = m.alloc(16)
        cookie = 0x123456789ABCDEF0
        self.assertEqual(self.call("epoll_ctl", epoll, 1, counter, m.alloc(struct.pack("<I4xQ", 1, cookie))), 0)
        worker = self.code + 0x100
        code = (
            0xA9410C02,  # ldp x2,x3,[x0,#16]
            0xA9400400,  # ldp x0,x1,[x0]
            0xAA1F03E4,  # mov x4,xzr (no signal mask)
            0xAA1F03E5,  # mov x5,xzr
            0xD28002C8,  # mov x8,#22 (epoll_pwait)
            0xD4000001,  # svc #0
            0xD65F03C0,  # ret
        )
        m.write(worker, struct.pack("<7I", *code), force=True)
        handle = self.start(worker, m.alloc(struct.pack("<3Qq", epoll, output, 1, -1)))
        self.raw(124)
        self.assertTrue(any(e.get("wait") == "epoll" for e in m.events))
        self.assertEqual(self.raw(64, counter, m.alloc(struct.pack("<Q", 3)), 8), 8)
        result = m.alloc(8)
        self.assertEqual(self.call("pthread_join", handle, result), 0)
        self.assertEqual(m.rq(result), 1)
        self.assertEqual(struct.unpack("<I4xQ", m.read(output, 16)), (1, cookie))
        self.assertEqual(self.raw(63, counter, result, 8), 8)
        self.assertEqual(m.rq(result), 3)
        before = self.android.clocks[1]
        self.assertEqual(self.call("epoll_wait", epoll, output, 1, 5), 0)
        self.assertEqual(self.android.clocks[1] - before, 5_000_000)

    def test_main_poll_drains_a_timed_wait_before_suspending_at_idle(self):
        counter = self.raw(19, 0, 0x80800)
        epoll = self.raw(20, 0x80000)
        interest = self.m.alloc(struct.pack("<I4xQ", 1, counter))
        self.assertEqual(self.raw(21, epoll, 1, counter, interest), 0)
        entry = self.code + 0x40
        self.m.write(entry, struct.pack("<5I", 0xD4000001, 0xAA0603E0, 0x92800003, 0xD4000001, 0xD65F03C0),
                     force=True)  # epoll_pwait, then the same epoll with timeout -1
        scheduler = self.android.scheduler
        start = self.android.clocks[1]
        with scheduler.main_poll_window(self.android.fds[counter], 10_000_000):
            self.assertIsNone(self.m.call(entry, (epoll, self.m.alloc(16), 1, 5, 0, 0, epoll),
                                          registers={UC_ARM64_REG_X8: 22}))
        self.assertEqual(self.android.clocks[1] - start, 5_000_000)
        self.assertEqual(self.m.last_report["stop_reason"], "epoll_idle")
        self.assertTrue(self.m.last_report["ok"])
        self.assertFalse(self.m.last_report["returned"])
        self.assertIsNone(self.m.last_report["return_value"])
        self.assertEqual(scheduler.main.wait["kind"], "epoll")
        with self.assertRaisesRegex(ExecutionError, "suspended inside a guest epoll wait"):
            self.raw(172)

    def test_main_poll_keeps_future_events_pending_at_the_virtual_time_limit(self):
        counter = self.raw(19, 0, 0x80800)
        epoll = self.raw(20, 0x80000)
        interest = self.m.alloc(struct.pack("<I4xQ", 1, counter))
        self.assertEqual(self.raw(21, epoll, 1, counter, interest), 0)
        scheduler = self.android.scheduler
        start = self.android.clocks[1]
        with scheduler.main_poll_window(self.android.fds[counter], 5_000_000):
            self.assertIsNone(self.raw(22, epoll, self.m.alloc(16), 1, 20, 0, 0))
        self.assertEqual(self.android.clocks[1] - start, 5_000_000)
        self.assertEqual(scheduler.main.wait["deadline"], start + 20_000_000)
        self.assertEqual(self.m.last_report["stop_reason"], "epoll_virtual_timeout")

    def test_device_timer_delivers_before_an_epoll_timeout_at_the_same_deadline(self):
        counter = self.raw(19, 0, 0x80800)
        epoll = self.raw(20, 0)
        output = self.m.alloc(16)
        self.assertEqual(self.raw(21, epoll, 1, counter, self.m.alloc(struct.pack("<I4xQ", 1, 71))), 0)
        start = self.android.clocks[1]
        self.android.scheduler.call_at(start + 5_000_000, self.android.fds[counter].__setitem__, "eventfd", 1)
        self.assertEqual(self.raw(22, epoll, output, 1, 5, 0, 0), 1)
        self.assertEqual(self.android.clocks[1] - start, 5_000_000)
        self.assertEqual(struct.unpack("<I4xQ", self.m.read(output, 16)), (1, 71))

    def test_main_poll_does_not_mask_a_block_on_an_unrelated_epoll(self):
        counter = self.raw(19, 0, 0x80800)
        epoll = self.raw(20, 0x80000)
        with self.android.scheduler.main_poll_window(self.android.fds[counter], 10_000_000):
            with self.assertRaisesRegex(ExecutionError, "every runnable thread is blocked"):
                self.raw(22, epoll, self.m.alloc(16), 1, -1, 0, 0)

    def test_eventfd_alias_lifetime_and_epoll_oneshot(self):
        m = self.m
        counter = self.raw(19, 2, 0x80801)
        duplicate = self.raw(23, counter)
        epoll = self.raw(20, 0)
        interest = m.alloc(struct.pack("<I4xQ", (1 << 30) | 1, 71))
        output = m.alloc(16)
        self.assertEqual(self.raw(21, epoll, 1, counter, interest), 0)
        self.assertEqual(self.raw(21, epoll, 1, counter, interest), (-17) & MASK64)
        self.assertEqual(self.raw(22, epoll, output, 1, 0, 0, 0), 1)
        self.assertEqual(self.raw(22, epoll, output, 1, 0, 0, 0), 0)
        self.assertEqual(self.raw(21, epoll, 3, counter, interest), 0)
        self.assertEqual(self.raw(57, counter), 0)
        self.assertEqual(self.raw(22, epoll, output, 1, 0, 0, 0), 1)
        self.assertEqual(m.rq(output + 8), 71)
        for _ in range(2):
            self.assertEqual(self.raw(63, duplicate, output, 8), 8)
            self.assertEqual(m.rq(output), 1)
        self.assertEqual(self.raw(63, duplicate, output, 8), (-11) & MASK64)
        self.assertEqual(self.raw(57, duplicate), 0)
        self.assertEqual(self.raw(22, epoll, output, 1, 0, 0, 0), 0)

    def test_poll_checkpoint_replays_fd_reuse_round_robin_and_bad_output(self):
        m = self.m
        first, second = self.raw(19, 1, 0x800), self.raw(19, 2, 0x800)
        alias = self.raw(23, first)
        poll = self.raw(20, 0)
        for fd, cookie in ((first, 57), (second, 58)):
            self.assertEqual(self.raw(21, poll, 1, fd, m.alloc(struct.pack("<I4xQ", 1, cookie))), 0)
        out = m.alloc(16)
        checkpoint = RuntimeCheckpoint(self.loader)
        for _ in range(2):
            self.assertEqual(self.raw(24, second, first, 0x80000), first)
            self.assertEqual(self.raw(25, first, 1), 1)
            self.assertEqual(self.raw(22, poll, 0, 1, 0, 0, 0), -14 & MASK64)
            for expected in (57, 58, 57):
                self.assertEqual(self.raw(22, poll, out, 1, 0, 0, 0), 1)
                self.assertEqual(m.rq(out + 8), expected)
            self.assertEqual(self.raw(63, alias, out, 8), 8)
            self.assertEqual(m.rq(out), 1)
            checkpoint.restore()

    def test_svc_signal_order_timeouts_and_bad_timespec(self):
        mask = self.m.alloc(struct.pack("<Q", (1 << 9) | (1 << 33)))
        info = self.m.alloc(128)
        timeout = self.m.alloc(struct.pack("<qq", 0, 80))
        self.assertEqual(self.raw(135, 0, mask, 0, 8), 0)
        for signal in (34, 10, 10):
            self.assertEqual(self.raw(129, self.android.pid, signal), 0)
        self.assertEqual(self.raw(131, self.android.pid, self.android.pid, 34), 0)
        for signal, code in ((10, 0), (34, 0), (34, -6)):
            self.assertEqual(self.raw(137, mask, info, timeout, 8), signal)
            self.assertEqual(struct.unpack("<iii", self.m.read(info, 12)), (signal, 0, code))
        start = self.android.clocks[1]
        self.assertEqual(self.raw(137, mask, info, timeout, 8), -11 & MASK64)
        self.assertEqual(self.android.clocks[1] - start, 80)
        self.assertEqual(self.raw(101, 1, 0), -14 & MASK64)
        self.assertEqual(self.raw(101, timeout, 0), 0)
        self.assertEqual(self.raw(115, 1, 1, timeout, 0), 0)
        self.assertEqual(self.android.clocks[1] - start, 160)

    def test_native_sigwait_receives_a_thread_directed_signal(self):
        m, android = self.m, self.android
        mask = m.alloc(struct.pack("<Q", 1 << 9))  # SIGUSR1
        info = m.alloc(128)
        self.assertEqual(self.raw(135, 0, mask, 0, 8), 0)
        worker = self.code + 0xC0
        code = [
            0xA9400400,  # ldp x0,x1,[x0]
            0xAA1F03E2,  # mov x2,xzr
            0xD2800103,  # mov x3,#8
            0xD2801128,  # mov x8,#137
            0xD4000001,  # svc #0
            0xD65F03C0,  # ret
        ]
        m.write(worker, struct.pack("<6I", *code), force=True)
        handle = self.start(worker, m.alloc(struct.pack("<QQ", mask, info)))
        tid = self.call("pthread_gettid_np", handle)
        self.assertNotEqual(tid, android.pid)
        self.assertEqual(self.raw(124), 0)
        self.assertEqual(android.scheduler.tasks[tid].wait["kind"], "signal")
        self.assertEqual(self.raw(131, android.pid, tid, 10), 0)
        out = m.alloc(8)
        self.assertEqual(self.call("pthread_join", handle, out), 0)
        self.assertEqual(m.rq(out), 10)
        self.assertEqual(struct.unpack("<iii4xII", m.read(info, 24)), (10, 0, -6, android.pid, android.uid))
        self.assertEqual(self.raw(135, 1, mask, 0, 8), 0)
        self.assertEqual(android.sigmask & (1 << 9), 0)
