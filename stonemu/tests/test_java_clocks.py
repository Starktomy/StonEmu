import struct

from stonemu.snapshot import RuntimeCheckpoint
from .java_calls import JavaCalls

CLOCK = "android/os/SystemClock"
SYSTEM = "java/lang/System"


class JavaClockTests(JavaCalls):
    def test_sleep_updates_native_clocks_vfs_and_events_but_not_thread_cpu(self):
        self.build({"clocks_ns": {"1": 3_000_000, "7": 5_000_000, "3": 2_000_000},
                    "wall_time_ns": 10_000_000, "sensors": [
                        {"type": 1, "events": [{"timestamp_ns": 9_000_000, "values": [1]}]}]})
        def ndk(name, *args):
            return self.m.call(self.a.resolve(name), args)
        loop = ndk("ALooper_prepare", 1)
        manager = ndk("ASensorManager_getInstance")
        sensor = ndk("ASensorManager_getDefaultSensor", manager, 1)
        queue = ndk("ASensorManager_createEventQueue", manager, loop, 5, 0, 0)
        ndk("ASensorEventQueue_enableSensor", queue, sensor)
        out = self.m.alloc(16)
        checkpoint = RuntimeCheckpoint(self.loader)
        for _ in range(2):
            self.static(CLOCK, "sleep", "(J)V", -1)
            self.assertFalse(ndk("ASensorEventQueue_hasEvents", queue))
            self.assertEqual(self.static(CLOCK, "uptimeMillis", "()J"), 3)
            self.static(CLOCK, "sleep", "(J)V", 4)
            self.assertEqual(self.static(CLOCK, "elapsedRealtime", "()J"), 9)
            self.assertEqual(self.static(CLOCK, "currentThreadTimeMillis", "()J"), 2)
            self.assertEqual(self.static(SYSTEM, "nanoTime", "()J"), 7_000_000)
            self.assertEqual(self.static(SYSTEM, "currentTimeMillis", "()J"), 14)
            self.assertEqual(self.a.vfs.now, 14_000_000)
            self.assertTrue(ndk("ASensorEventQueue_hasEvents", queue))
            for clock, value in ((0, 14), (1, 7), (3, 2), (7, 9)):
                self.assertEqual(ndk("clock_gettime", clock, out), 0)
                self.assertEqual(struct.unpack("<qq", self.m.read(out, 16)), (0, value * 1_000_000))
            checkpoint.restore()

    def test_clock_steps_are_shared_and_sleep_saturates(self):
        self.build({"clocks_ns": {"1": 1000}, "clock_step_ns": 100})
        self.assertEqual(self.static(SYSTEM, "nanoTime", "()J"), 1000)
        self.m.call(self.a.resolve("clock_gettime"), [1, self.m.alloc(16)])
        self.assertEqual(self.static(CLOCK, "elapsedRealtimeNanos", "()J"), 1200)
        self.static(CLOCK, "sleep", "(J)V", (1 << 63) - 1)
        self.assertEqual(self.a.now, (1 << 63) - 1)
        self.assertEqual(self.a.clocks[1], self.a.now)
