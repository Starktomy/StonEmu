import struct
import sys
import tempfile
import unittest
from pathlib import Path

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.batch import timer_period
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ExecutionError
from stonemu.workspace import Workspace, create
from .fixtures import elf_image


SA_SIGINFO = 0x00000004
SA_ONSTACK = 0x08000000
SA_RESETHAND = 0x80000000


def signed64(value):
    return value - (1 << 64) if value >= (1 << 63) else value


class SignalFrameTests(unittest.TestCase):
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
        self.code = 0x100000
        self.m.map(self.code, PAGE, 5, "signal-svc")
        self.m.write(self.code, bytes.fromhex("010000d4c0035fd6"), force=True)
        self.handler = 0x101000
        self.m.map(self.handler, PAGE, 5, "signal-handler")
        # Handler writes si_signo (x1 points at siginfo) into the saved x0
        # slot of ucontext (x2 points at struct ucontext). rt_sigreturn then
        # restores that modified register value.
        self.m.write(self.handler, struct.pack("<III", 0xB9400023, 0xF9005C43, 0xD65F03C0), force=True)

    def raw(self, number, *args):
        value = self.m.call(
            self.code, args, registers={UC_ARM64_REG_X8: number},
            timeout=5, max_instructions=100_000_000)
        return signed64(value)

    def call(self, name, *args):
        pointer = self.loader.images["libc.so"].address(name)
        return signed64(self.m.call(
            pointer, args, timeout=5, max_instructions=100_000_000))

    def start(self, entry, value):
        out = self.m.alloc(8)
        self.assertEqual(self.call("pthread_create", out, 0, entry, value), 0)
        return self.m.rq(out)

    def install(self, signum, handler, flags=0, mask=0, restorer=0):
        action = self.m.alloc(struct.pack("<QQQQ", handler, flags, restorer, mask))
        self.assertEqual(self.raw(134, signum, action, 0, 8), 0)
        return action

    def test_siginfo_frame_ucontext_and_return(self):
        self.install(10, self.handler, SA_SIGINFO)
        self.assertEqual(self.raw(129, self.android.pid, 10), 10)
        self.assertEqual(self.android.scheduler.main.signals, [])
        self.assertEqual(self.android.sigmask, 0)
        delivered = [item for item in self.m.substitutions if item["kind"] == "signal-delivered"]
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0]["signum"], 10)
        self.assertTrue(delivered[0]["siginfo"])
        self.assertTrue(any(item["kind"] == "signal-returned" for item in self.m.substitutions))

    def test_blocked_signal_delivers_when_unblocked_and_old_action(self):
        self.install(10, self.handler, SA_SIGINFO)
        blocked = self.m.alloc(struct.pack("<Q", 1 << 9))
        self.assertEqual(self.raw(135, 0, blocked, 0, 8), 0)
        self.assertEqual(self.raw(129, self.android.pid, 10), 0)
        self.assertEqual(self.android.scheduler.main.signals, [(10, 0)])
        self.assertEqual(self.raw(135, 1, blocked, 0, 8), 10)
        self.assertEqual(self.android.scheduler.main.signals, [])
        self.assertEqual(self.android.sigmask, 0)

        old = self.m.alloc(32)
        self.assertEqual(self.raw(134, 12, 0, old, 8), 0)
        self.assertEqual(struct.unpack("<QQQQ", self.m.read(old, 32)), (0, 0, 0, 0))
        action = self.m.alloc(struct.pack("<QQQQ", self.handler, 0, 0, 1 << 11))
        self.assertEqual(self.raw(134, 12, action, old, 8), 0)
        self.assertEqual(struct.unpack("<QQQQ", self.m.read(old, 32)), (0, 0, 0, 0))
        self.assertEqual(self.raw(134, 12, 0, old, 8), 0)
        self.assertEqual(struct.unpack("<QQQQ", self.m.read(old, 32)),
                         (self.handler, 0, 0, 1 << 11))

    def test_sigaltstack_receives_siginfo_frame(self):
        alt_base = 0x104000
        alt_size = 2 * PAGE
        self.m.map(alt_base, alt_size, 3, "signal-alt-stack")
        alt = struct.pack("<Qi4xq", alt_base, 0, alt_size)
        ss = self.m.alloc(alt)
        self.assertEqual(self.raw(132, ss, 0), 0)
        self.assertEqual(bytes(self.android.altstack), alt)
        handler = self.handler + 0x80
        # Store the siginfo pointer (and therefore the frame base) into the
        # saved x0 slot, so rt_sigreturn returns the frame address.
        self.m.write(handler, struct.pack("<II", 0xF9005C41, 0xD65F03C0), force=True)
        self.install(10, handler, SA_SIGINFO | SA_ONSTACK)
        frame = self.raw(129, self.android.pid, 10)
        self.assertGreaterEqual(frame, alt_base)
        self.assertLessEqual(frame + 4688, alt_base + alt_size)
        old = self.m.alloc(24)
        self.assertEqual(self.raw(132, 0, old), 0)
        self.assertEqual(self.m.read(old, 24), alt)

    def test_tgkill_interrupts_worker_nanosleep_and_returns_eintr(self):
        simple = self.handler + 0x80
        self.m.write(simple, struct.pack("<I", 0xD65F03C0), force=True)
        self.install(10, simple, 0)
        worker = 0x102000
        self.m.map(worker, PAGE, 5, "signal-worker")
        code = [
            0xAA0003EA,  # mov x10,x0
            0xAA0A03E0,  # mov x0,x10
            0xAA1F03E1,  # mov x1,xzr
            0xD2800CA8,  # mov x8,#101 (nanosleep)
            0xD4000001,  # svc #0
            0xF9000940,  # str x0,[x10,#16]
            0xD65F03C0,  # ret
        ]
        self.m.write(worker, struct.pack("<7I", *code), force=True)
        arg = self.m.alloc(struct.pack("<qqQ", 5, 0, 0))
        handle = self.start(worker, arg)
        tid = self.call("pthread_gettid_np", handle)
        self.assertEqual(self.raw(124), 0)
        self.assertEqual(self.android.scheduler.tasks[tid].wait["kind"], "sleep")
        self.assertEqual(self.raw(131, self.android.pid, tid, 10), 0)
        self.assertIsNone(self.android.scheduler.tasks[tid].wait)
        self.assertEqual(self.android.scheduler.tasks[tid].signals, [(10, -6)])
        out = self.m.alloc(8)
        self.assertEqual(self.call("pthread_join", handle, out), 0)
        self.assertEqual(struct.unpack("<q", self.m.read(arg + 16, 8))[0], -4)
        self.assertTrue(any(item["kind"] == "signal-delivered" and item["signum"] == 10
                            for item in self.m.substitutions))

    def test_rt_tgsigqueueinfo_queues_siginfo_code(self):
        self.install(10, self.handler, SA_SIGINFO)
        blocked = self.m.alloc(struct.pack("<Q", 1 << 9))
        self.assertEqual(self.raw(135, 0, blocked, 0, 8), 0)
        info = self.m.alloc(bytearray(128))
        self.m.write(info, struct.pack("<iii", 10, 0, -1))
        tid = self.android.scheduler.main.tid
        self.assertEqual(self.raw(240, self.android.pid, tid, 10, info), 0)
        self.assertEqual(self.android.scheduler.main.signals, [(10, -1)])
        bad_signo = self.m.alloc(bytearray(128))
        self.m.write(bad_signo, struct.pack("<iii", 11, 0, -1))
        self.assertEqual(self.raw(240, self.android.pid, tid, 10, bad_signo), -22)
        bad_code = self.m.alloc(bytearray(128))
        self.m.write(bad_code, struct.pack("<iii", 10, 0, 1))
        self.assertEqual(self.raw(240, self.android.pid, tid, 10, bad_code), -22)
        self.assertEqual(self.raw(240, self.android.pid, tid, 10, 0), -14)
        self.assertEqual(self.raw(240, self.android.pid + 1, tid, 10, info), -3)
        self.assertEqual(self.raw(240, self.android.pid, 99999, 10, info), -3)
        self.assertEqual(self.raw(135, 1, blocked, 0, 8), 10)
        self.assertEqual(self.android.scheduler.main.signals, [])
        delivered = [item for item in self.m.substitutions if item["kind"] == "signal-delivered"]
        self.assertEqual(delivered[-1]["signum"], 10)

    def test_fpsimd_context_survives_handler_clobber(self):
        program = 0x103000
        self.m.map(program, PAGE, 5, "signal-fp-program")
        code = [
            0x3DC00040,  # ldr q0,[x2]
            0xD2801028,  # mov x8,#129
            0xD4000001,  # svc #0
            0x3D800440,  # str q0,[x2,#16]
            0xD65F03C0,  # ret
        ]
        self.m.write(program, struct.pack("<5I", *code), force=True)
        clobber = self.handler + 0x80
        self.m.write(clobber, struct.pack("<II", 0x6F00E400, 0xD65F03C0), force=True)
        self.install(10, clobber, 0)
        pattern = bytes(range(16))
        data = self.m.alloc(pattern + bytes(16))
        self.m.call(program, [self.android.pid, 10, data],
                    timeout=5, max_instructions=100_000_000)
        self.assertEqual(self.m.read(data + 16, 16), pattern)

    def test_ignore_default_and_resethand_actions(self):
        self.install(10, 1, 0)  # SIG_IGN
        self.assertEqual(self.raw(129, self.android.pid, 10), 0)
        self.assertEqual(self.android.scheduler.main.signals, [])
        self.assertFalse(any(item["kind"] == "signal-delivered"
                             for item in self.m.substitutions))
        self.assertEqual(self.raw(129, self.android.pid, 17), 0)  # default ignored SIGCHLD
        self.assertEqual(self.android.scheduler.main.signals, [])
        self.install(12, self.handler, SA_SIGINFO | SA_RESETHAND)
        self.assertEqual(self.raw(129, self.android.pid, 12), 12)
        with self.assertRaisesRegex(ExecutionError, "terminated by signal 12"):
            self.raw(129, self.android.pid, 12)


if __name__ == "__main__":
    unittest.main()
