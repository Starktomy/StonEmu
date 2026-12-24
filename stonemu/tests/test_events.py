import struct
import unittest

from stonemu.android.runtime import Android
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine, MASK64
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.snapshot import RuntimeCheckpoint


class EventTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.a = Android(self.m, {"clocks_ns": {"1": 0, "7": 100}, "frame_interval_ns": 10_000_000,
                                  "sensors": [{"type": 1, "min_delay_us": 10, "events": [
                                      {"timestamp_ns": i * 1_000_000 + 100, "values": [i, 0.5, -1]}
                                      for i in (1, 2, 3)]}]})
        self.loader = Loader(self.m, self.a)
        self.loop = self.call("ALooper_prepare", 1)
        self.manager = self.call("ASensorManager_getInstance")
        self.sensor = self.call("ASensorManager_getDefaultSensor", self.manager, 1)
        self.out = self.m.alloc(512)

    def call(self, name, *args):
        return self.m.call(self.a.resolve(name), args)

    def test_queue_poll_rate_and_rewind(self):
        call, m, out = self.call, self.m, self.out
        self.assertEqual(call("ASensorManager_getSensorList", self.manager, out), 1)
        self.assertEqual(m.rq(m.rq(out)), self.sensor)
        self.assertEqual(call("ASensor_getType", self.sensor), 1)
        q = call("ASensorManager_createEventQueue", self.manager, self.loop, 42, 0, 123)
        self.assertEqual(call("ASensorEventQueue_enableSensor", q, self.sensor), 0)
        self.assertEqual(call("ASensorEventQueue_setEventRate", q, self.sensor, 2000), 0)
        self.assertEqual(call("ASensorEventQueue_hasEvents", q), 0)
        call("ALooper_wake", self.loop)
        self.assertEqual(call("ALooper_pollOnce", 0), MASK64)
        self.assertEqual(call("ALooper_pollOnce", 1, out, out + 4, out + 8), 42)
        self.assertEqual(struct.unpack("<iQ", m.read(out + 4, 12)), (1, 123))
        checkpoint = RuntimeCheckpoint(self.loader)
        for _ in range(2):
            self.assertEqual(call("ASensorEventQueue_hasEvents", q), 1)
            self.assertEqual(call("ASensorEventQueue_getEvents", q, out, 4), 1)
            self.assertEqual(struct.unpack("<4iq3f", m.read(out, 36)), (104, 1, 1, 0, 1000100, 1, .5, -1))
            self.assertEqual(call("ALooper_pollOnce", 1), MASK64 - 2)
            self.assertEqual(call("ALooper_pollOnce", 1), 42)
            self.assertEqual(call("ASensorEventQueue_disableSensor", q, self.sensor), 0)
            self.assertEqual(call("ASensorEventQueue_getEvents", q, out, 4), 0)
            self.assertEqual(call("ASensorManager_destroyEventQueue", self.manager, q), 0)
            self.assertEqual(call("ASensorEventQueue_hasEvents", q), MASK64 - 21)
            checkpoint.restore()

    def test_callbacks_and_frame_data(self):
        call, m = self.call, self.m
        records = []
        def callback(m):
            records.append((m.reg(0), m.reg(1), m.reg(2)))
            return 0
        cb = m.stub("record", callback)
        queue = call("ASensorManager_createEventQueue", self.manager, self.loop, -1, cb, 33)
        call("ASensorEventQueue_enableSensor", queue, self.sensor)
        self.assertEqual(call("ALooper_pollOnce", -1), MASK64 - 1)
        self.assertEqual(records[-1][1:], (1, 33))
        choreographer = call("AChoreographer_getInstance")
        call("AChoreographer_postFrameCallbackDelayed64", choreographer, cb, 9, 10)
        call("AChoreographer_postFrameCallback", choreographer, cb, 7)
        call("AChoreographer_registerRefreshRateCallback", choreographer, cb, 8)
        self.assertEqual(call("ALooper_pollOnce", 8), MASK64 - 2)
        self.assertEqual(call("ALooper_pollOnce", 1), MASK64 - 1)
        self.assertEqual([row[:2] for row in records[1:]], [(10000000, 7), (10000000, 8)])
        self.assertEqual(call("ALooper_pollOnce", -1), MASK64 - 1)
        self.assertEqual(records[-1][:2], (20000000, 9))
        frame_time = self.a.resolve("AChoreographerFrameCallbackData_getFrameTimeNanos")

        def vsync(m):
            token = m.reg(0)
            stamp = m.call_nested(frame_time, [token], stack_pointer=m.nested_stack_pointer())
            records.append((stamp, token))
            return 0

        call("AChoreographer_postVsyncCallback", choreographer, m.stub("vsync", vsync), 0)
        self.assertEqual(call("ALooper_pollOnce", -1), MASK64 - 1)
        self.assertEqual(records[-1][0], 30000000)
        with self.assertRaisesRegex(ExecutionError, "invalid frame data"):
            call("AChoreographerFrameCallbackData_getFrameTimeNanos", records[-1][1])

    def test_invalid_event(self):
        with self.assertRaises(ArtifactError):
            Android(Machine(), {"sensors": [{"type": 1, "events": [{"timestamp_ns": 1, "values": [float("nan")]}]}]})
