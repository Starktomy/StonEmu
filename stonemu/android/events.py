"""Deterministic NDK looper, timestamped sensor replay and frame callbacks."""
from bisect import bisect_left
import struct

from unicorn.arm64_const import UC_ARM64_REG_SP

from ..errors import ArtifactError, ExecutionError
from ..io import integer

MAX_TIME = (1 << 63) - 1
EVENT_SIZE = 104
# Keep symbol selection identical for startup relocations, dlopen and dlsym.
FUNCTIONS = {
    "ALooper_prepare": "prepare", "ALooper_forThread": "current",
    "ALooper_acquire": "acquire", "ALooper_release": "release",
    "ALooper_wake": "wake", "ALooper_pollOnce": "poll",
    "ASensorManager_getInstance": "instance", "ASensorManager_getInstanceForPackage": "instance",
    "ASensorManager_getSensorList": "inventory", "ASensorManager_getDefaultSensor": "default",
    "ASensorManager_createEventQueue": "create", "ASensorManager_destroyEventQueue": "destroy",
    "ASensorEventQueue_enableSensor": "enable", "ASensorEventQueue_disableSensor": "disable",
    "ASensorEventQueue_setEventRate": "rate", "ASensorEventQueue_hasEvents": "has_events",
    "ASensorEventQueue_getEvents": "read", "AChoreographer_getInstance": "choreographer",
    "AChoreographer_postFrameCallback": "post", "AChoreographer_postFrameCallback64": "post",
    "AChoreographer_postFrameCallbackDelayed": "delayed",
    "AChoreographer_postFrameCallbackDelayed64": "delayed",
    "AChoreographer_postVsyncCallback": "vsync",
    "AChoreographer_registerRefreshRateCallback": "register_refresh",
    "AChoreographer_unregisterRefreshRateCallback": "unregister_refresh",
}
ATTRS = {"ASensor_getName": "name", "ASensor_getVendor": "vendor", "ASensor_getType": "type",
         "ASensor_getHandle": "handle", "ASensor_getMinDelay": "min_delay_us"}
TIMELINES = {f"AChoreographerFrameCallbackData_get{key}": key for key in (
    "FrameTimeNanos", "PreferredFrameTimelineIndex", "FrameTimelinesLength", "FrameTimelineVsyncId",
    "FrameTimelineDeadlineNanos", "FrameTimelineExpectedPresentationTimeNanos")}
EVENT_SYMBOLS = (*FUNCTIONS, *ATTRS, *TIMELINES)


def signed32(value):
    return (value + 2**31) % 2**32 - 2**31


# Android SensorManager chooses a wake-up sensor by default for these types.
WAKE_UP_TYPES = frozenset((8, 17, 22, 23, 24, 25, 26, 32, 34, 36))


def sensor_spec(row, index, *, allow_events=False):
    allowed = {"type", "name", "vendor", "min_delay_us", "min_delay", "version", "max_range",
               "resolution", "power", "wake_up"}
    if allow_events:
        allowed.add("events")
    if not isinstance(row, dict) or set(row) - allowed or ("min_delay" in row and "min_delay_us" in row):
        raise ArtifactError("invalid sensor definition")
    kind = integer(row.get("type"), "sensor type", maximum=0x7fffffff)
    wake = row.get("wake_up", kind in WAKE_UP_TYPES)
    if not kind or type(wake) is not bool:
        raise ArtifactError("invalid sensor type or wake_up flag")
    spec = dict(type=kind, wake_up=wake,
                min_delay_us=integer(row.get("min_delay_us", row.get("min_delay", 0)),
                                     "sensor minimum delay", maximum=0x7fffffff),
                version=integer(row.get("version", 1), "sensor version", maximum=0x7fffffff))
    for key, default in (("name", f"Sensor {index}"), ("vendor", "StonEMU")):
        text = row.get(key, default)
        if not isinstance(text, str) or not text or "\0" in text or len(text) > 256:
            raise ArtifactError("invalid sensor name or vendor")
        spec[key] = text
    for key in ("max_range", "resolution", "power"):
        value = row.get(key, 0)
        if type(value) not in (float, int) or not 0 <= value <= 3.4028234e38:
            raise ArtifactError("invalid sensor " + key)
        spec[key] = float(value)
    return spec


class EventLoop:
    def __init__(self, android):
        self.a = android
        self.loopers, self.threads, self.queues, self.sensors = {}, {}, {}, {}
        self.manager = self.array = self.time = 0
        self.serial = 0
        self.active_frames = {}
        self.java_serial = 0
        self.java_workers = {}
        self.java_dispatch = None
        self.interval = integer(android.env.get("frame_interval_ns", 16_666_667),
                                "frame interval", maximum=1_000_000_000)
        rows = android.env.get("sensors", [])
        if not self.interval or not isinstance(rows, list) or len(rows) > 128:
            raise ArtifactError("invalid frame interval or sensor inventory")
        total = 0
        for index, row in enumerate(rows, 1):
            spec = sensor_spec(row, index, allow_events=True)
            kind = spec["type"]
            samples = row.get("events", [])
            if not isinstance(samples, list) or total + len(samples) > 65536:
                raise ArtifactError("invalid sensor type or event count")
            total += len(samples)
            times, records = [], []
            for sample in samples:
                if not isinstance(sample, dict) or set(sample) != {"timestamp_ns", "values"}:
                    raise ArtifactError("invalid sensor event")
                stamp = integer(sample["timestamp_ns"], "sensor timestamp", maximum=MAX_TIME)
                values = sample["values"]
                if (times and times[-1] > stamp or not isinstance(values, list) or not 1 <= len(values) <= 16
                        or any(type(v) not in (float, int) or not -3.4028234e38 <= v <= 3.4028234e38
                               for v in values)):
                    raise ArtifactError("sensor events need ordered timestamps and bounded float data")
                times.append(stamp)
                records.append(struct.pack("<iiiiq16f16x", EVENT_SIZE, index, kind, 0, stamp,
                                           *values, *([0] * (16 - len(values)))))
            sensor = dict(type=kind, handle=index, min_delay_us=spec["min_delay_us"], spec=spec,
                          times=times, records=records)
            for key in ("name", "vendor"):
                sensor[key] = android.m.alloc(spec[key].encode() + b"\0")
            self.sensors[android.m.alloc(16)] = sensor
        for name, method in FUNCTIONS.items():
            android._sub(name, getattr(self, method))
        for name, key in TIMELINES.items():
            android._sub(name, lambda m, key=key: self.timeline(m, key))
        for name, key in ATTRS.items():
            android._sub(name, lambda m, key=key: self.sensors[m.reg(0)][key] if m.reg(0) in self.sensors else 0)

    def now(self):
        return max(self.time, self.a.clocks.get(1, 0))

    def advance(self, target):
        delta = max(0, target - self.now())
        self.time = min(MAX_TIME, self.now() + delta)
        for clock in (1, 4, 6, 7):
            if clock in self.a.clocks:
                self.a.clocks[clock] = min(MAX_TIME, self.a.clocks[clock] + delta)

    def current(self, m):
        return self.threads.get(self.a._active_tid, 0)

    def prepare(self, m):
        return self.prepare_for(self.a._active_tid)

    def prepare_for(self, tid):
        if tid not in self.threads:
            handle = self.a.m.alloc(16)
            self.threads[tid] = handle
            self.loopers[handle] = dict(refs=1, awake=False, choreographer=0, frames=[], refresh=set(),
                                        messages=[], java=0, quitting=False)
        return self.threads[tid]

    def ready_workers(self):
        for handle, entry in self.java_workers.items():
            messages = self.loopers[handle]["messages"]
            if messages and messages[0][0] <= self.now():
                self.a._ready_threads.setdefault(handle, entry)
            else:
                self.a._ready_threads.pop(handle, None)

    def retire(self, tid):
        handle = self.threads.pop(tid, None)
        if handle:
            self.java_workers.pop(handle, None)
            self.a._ready_threads.pop(handle, None)
            self.loopers[handle].update(quitting=True, messages=[])
            self.drop(handle)

    def drop(self, handle):
        loop = self.loopers.get(handle)
        if loop:
            loop["refs"] = max(0, loop["refs"] - 1)
            if loop["refs"] <= 0 and handle not in self.threads.values():
                del self.loopers[handle]

    def acquire(self, m):
        if m.reg(0) in self.loopers:
            self.loopers[m.reg(0)]["refs"] += 1
        return 0

    def release(self, m):
        self.drop(m.reg(0))
        return 0

    def wake(self, m):
        if m.reg(0) in self.loopers:
            self.loopers[m.reg(0)]["awake"] = True
        return 0

    def instance(self, m):
        if not self.manager:
            self.manager = m.alloc(16)
        return self.manager

    def inventory(self, m):
        if not self.manager or m.reg(0) != self.manager or not m.reg(1):
            return -22
        if not self.array and self.sensors:
            self.array = m.alloc(struct.pack(f"<{len(self.sensors)}Q", *self.sensors))
        m.wq(m.reg(1), self.array)
        return len(self.sensors)

    def default(self, m):
        if self.manager and m.reg(0) == self.manager:
            kind = signed32(m.reg(1))
            return next((p for p, s in self.sensors.items()
                         if s["type"] == kind and s["spec"]["wake_up"] == (kind in WAKE_UP_TYPES)), 0)
        return 0

    def create(self, m):
        loop, ident, callback = m.reg(1), signed32(m.reg(2)), m.reg(3)
        if (not self.manager or self.manager != m.reg(0) or loop not in self.loopers
                or len(self.queues) >= 256 or not callback and ident < 0
                or callback and (callback % 4 or not m.contains(callback, 4, 4))):
            return 0
        handle = m.alloc(16)
        self.serial += 1
        self.loopers[loop]["refs"] += 1
        self.queues[handle] = dict(loop=loop, ident=ident, callback=callback, data=m.reg(4),
                                   enabled={}, registered=True, fd=0x40000000 + self.serial)
        return handle

    def destroy(self, m):
        if m.reg(0) != self.manager or m.reg(1) not in self.queues:
            return -22
        self.drop(self.queues.pop(m.reg(1))["loop"])
        return 0

    def boot_time(self):
        return self.a.clocks.get(7, self.now())

    def enable(self, m):
        q, s = self.queues.get(m.reg(0)), self.sensors.get(m.reg(1))
        if not q or not s:
            return -22
        q["enabled"].setdefault(m.reg(1), dict(index=bisect_left(s["times"], self.boot_time()),
                                                period=s["min_delay_us"] * 1000, last=None))
        return 0

    def disable(self, m):
        q = self.queues.get(m.reg(0))
        if not q or m.reg(1) not in self.sensors:
            return -22
        q["enabled"].pop(m.reg(1), None)
        return 0

    def rate(self, m):
        q, delay = self.queues.get(m.reg(0)), signed32(m.reg(2))
        if not q or m.reg(1) not in q["enabled"] or delay < 0:
            return -22
        q["enabled"][m.reg(1)]["period"] = max(delay, self.sensors[m.reg(1)]["min_delay_us"]) * 1000
        return 0

    def first(self, q):
        candidate = None
        for ptr, state in q["enabled"].items():
            times = self.sensors[ptr]["times"]
            i = state["index"]
            if state["last"] is not None:
                i = bisect_left(times, state["last"] + state["period"], lo=i)
            if i < len(times) and (candidate is None or times[i] < candidate[0]):
                candidate = times[i], ptr, i
        return candidate

    def has_events(self, m):
        q = self.queues.get(m.reg(0))
        if not q:
            return -22
        first = self.first(q)
        return int(first is not None and first[0] <= self.boot_time())

    def read(self, m):
        q = self.queues.get(m.reg(0))
        if not q:
            return -22
        count = 0
        while count < min(m.reg(2), 4096):
            first = self.first(q)
            if first is None or first[0] > self.boot_time():
                break
            stamp, ptr, index = first
            m.write(m.reg(1) + count * EVENT_SIZE, self.sensors[ptr]["records"][index])
            q["enabled"][ptr].update(index=index + 1, last=stamp)
            count += 1
        return count

    def choreographer(self, m):
        if not self.current(m):
            return 0
        loop = self.loopers[self.current(m)]
        if not loop["choreographer"]:
            loop["choreographer"] = m.alloc(16)
        return loop["choreographer"]

    def post(self, m):
        return self.delayed(m, 0)

    def vsync(self, m):
        return self.delayed(m, 0, "vsync")

    def register_refresh(self, m):
        loop = self.loopers.get(self.current(m))
        key = (m.reg(1), m.reg(2))
        if not loop or not m.reg(0) or loop["choreographer"] != m.reg(0):
            raise ExecutionError("invalid Choreographer")
        if key not in loop["refresh"]:
            self.delayed(m, 0, "refresh")
            loop["refresh"].add(key)
        return 0

    def unregister_refresh(self, m):
        loop = self.loopers.get(self.current(m))
        if loop and m.reg(0) and m.reg(0) == loop["choreographer"]:
            key = (m.reg(1), m.reg(2))
            loop["refresh"].discard(key)
            loop["frames"] = [item for item in loop["frames"] if item[1:] != (*key, "refresh")]
        return 0

    def timeline(self, m, key):
        stamp = self.active_frames.get(m.reg(0))
        if stamp is None or key.startswith("FrameTimeline") and key != "FrameTimelinesLength" and m.reg(1):
            raise ExecutionError("invalid frame data or timeline index")
        return {"FrameTimeNanos": stamp, "PreferredFrameTimelineIndex": 0, "FrameTimelinesLength": 1,
                "FrameTimelineVsyncId": stamp // self.interval,
                "FrameTimelineDeadlineNanos": stamp + self.interval * 3 // 4,
                "FrameTimelineExpectedPresentationTimeNanos": stamp + self.interval}[key]

    def delayed(self, m, delay=None, kind="frame"):
        loop = self.loopers.get(self.current(m))
        if (not loop or not m.reg(0) or loop["choreographer"] != m.reg(0)
                or m.reg(1) % 4 or not m.contains(m.reg(1), 4, 4) or len(loop["frames"]) >= 4096):
            raise ExecutionError("invalid Choreographer callback or frame queue full")
        target = self.now() + (m.reg(3) if delay is None else delay) * 1_000_000
        due = (target // self.interval + 1) * self.interval
        if due + self.interval > MAX_TIME:
            raise ExecutionError("frame timestamp overflow")
        loop["frames"].append((due, m.reg(1), m.reg(2), kind))
        return 0

    def callback(self, m, address, args):
        sp = m.backend.reg_read(UC_ARM64_REG_SP)
        return m.call_nested(address, args, stack_pointer=sp - 0x100,
                             timeout=self.a.thread_timeout, max_instructions=self.a.thread_instructions)

    def poll(self, m):
        handle = self.current(m)
        loop = self.loopers.get(handle)
        if not loop:
            return -4
        timeout = signed32(m.reg(0))
        for i, size in ((1, 4), (2, 4), (3, 8)):
            if m.reg(i):
                m.write(m.reg(i), bytes(size))
        if loop["awake"]:
            loop["awake"] = False
            return -1
        frame = min((item[0] for item in loop["frames"]), default=None)
        ready = None
        for q in self.queues.values():
            if q["loop"] != handle or not q["registered"]:
                continue
            first = self.first(q)
            if first:
                due = self.now() + max(0, first[0] - self.boot_time())
                if ready is None or due < ready[0]:
                    ready = due, q
        message = loop["messages"][0][0] if loop["messages"] else None
        next_time = min((t for t in (frame, message, ready and ready[0]) if t is not None), default=None)
        if next_time is None or (timeout >= 0 and next_time > self.now() + timeout * 1_000_000):
            self.advance(self.now() + max(0, timeout) * 1_000_000)
            return -3
        self.advance(next_time)
        if message == next_time:
            self.java_dispatch(loop)
            return -2
        if frame == next_time:
            # Snapshot this turn. Posts by the callback belong to a future frame.
            pending, later = [], []
            for item in loop["frames"]:
                (pending if item[0] == frame and len(pending) < 16 else later).append(item)
            loop["frames"] = later
            for _, callback, data, kind in pending:
                if kind == "vsync":
                    token = m.alloc(16)
                    self.active_frames[token] = frame
                    try:
                        self.callback(m, callback, [token, data])
                    finally:
                        del self.active_frames[token]
                        m.free(token)
                elif kind == "refresh":
                    if (callback, data) in loop["refresh"]:
                        self.callback(m, callback, [self.interval, data])
                else:
                    self.callback(m, callback, [frame, data])
            return -2
        q = ready[1]
        if q["callback"]:
            if not self.callback(m, q["callback"], [q["fd"], 1, q["data"]]):
                q["registered"] = False
            return -2
        for i, fmt, value in ((1, "<i", q["fd"]), (2, "<i", 1), (3, "<Q", q["data"])):
            if m.reg(i):
                m.write(m.reg(i), struct.pack(fmt, value))
        return q["ident"]
