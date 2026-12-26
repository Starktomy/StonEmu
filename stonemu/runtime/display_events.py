"""SurfaceFlinger display events for the original Android 13 BitTube client."""
import struct
from collections import deque

from ..kernel.binder import UNKNOWN_TRANSACTION
from ..kernel.binder_parcel import Parcel, ParcelWriter


DISPLAY_EVENT_CONNECTION = "android.gui.IDisplayEventConnection"
FRAME_INTERVAL_NS = 1_000_000_000 // 60
FRAME_TIMELINES = 7
VSYNC_EVENT = int.from_bytes(b"vsyn", "big")
EVENT_HEADER = struct.Struct("<I4xQqI4x")
TIMELINE = struct.Struct("<qqq")


def event_channel(android, *, duplex=False):
    """Create pollable guest endpoints for a headless platform event channel."""
    pipe = {"buffer": bytearray(), "read_closed": False, "write_closed": False}
    if duplex:
        pipe.update(packets=deque(), queued=0)
        outgoing = {"buffer": bytearray(), "packets": deque(), "queued": 0,
                    "read_closed": False, "write_closed": False}
    else:
        outgoing = pipe
    file = {"content": b"", "mtime": android.now // 10**9, "mode": 0o140600}
    common = {"pipe": pipe, "socket": True, "domain": 1, "type": 5, "file": file}
    receive = {**common, "flags": 0x800, "read": True}
    send = {**common, "flags": 0x801, "read": False, "pipe": outgoing}
    if duplex:
        receive.update(duplex=True, write_pipe=outgoing)
        send.update(duplex=True, read=True, write_pipe=pipe)
    return receive, send


def _timelines(timestamp):
    frame = timestamp // FRAME_INTERVAL_NS
    for index in range(FRAME_TIMELINES):
        presentation = timestamp + (index + 1) * FRAME_INTERVAL_NS
        yield frame + index, presentation - FRAME_INTERVAL_NS // 4, presentation


class DisplayEventConnection:
    def __init__(self, android, native=None):
        self.android = android
        self.native = native
        if native is None:
            self.read_file, self.write_file = event_channel(android)
        else:
            self.read_file, self.write_file = native.read_file, native.write_file
        self.rate = 0
        self.pending = False
        self.one_shot = False
        self.transferred = False

    def dispatch(self, process, code, reader, flags):
        if process.android is not self.android:
            raise ValueError("foreign display event connection")
        response = ParcelWriter()
        if code == 1:  # stealReceiveChannel
            if self.transferred:
                return Parcel(status=-22)
            self.transferred = True
            if self.native is not None:
                self.native.configure(self.rate, self.one_shot and not self.rate)
            return response.int(1).fd(self.read_file).fd(self.write_file).finish()
        if code == 2:  # setVsyncRate
            rate = reader.int()
            if rate < 0:
                return Parcel(status=-22)
            self.rate = rate
            if rate:
                self.one_shot = False
            self._schedule(False)
            return response.finish()
        if code == 3:  # requestNextVsync
            if not self.rate:
                self.one_shot = True
                self._schedule(True)
            return response.finish()
        if code == 4:  # getLatestVsyncEventData
            timestamp = self.android.clocks[1] // FRAME_INTERVAL_NS * FRAME_INTERVAL_NS
            response.int(1).long(FRAME_INTERVAL_NS).int(0)
            for timeline in _timelines(timestamp):
                response.data.extend(TIMELINE.pack(*timeline))
            return response.finish()
        return Parcel(status=UNKNOWN_TRANSACTION)

    def _schedule(self, one_shot=None):
        scheduler = self.android.scheduler
        pipe = self.read_file["pipe"]
        if scheduler is None or not self.transferred or pipe["read_closed"] or pipe["write_closed"]:
            return
        requested = self.one_shot if one_shot is None else one_shot
        if self.native is not None:
            self.native.configure(self.rate, requested and not self.rate)
            return
        if self.pending or not (requested or self.rate):
            return
        interval = FRAME_INTERVAL_NS * (self.rate or 1)
        timestamp = (self.android.clocks[1] // interval + 1) * interval
        self.pending = True
        scheduler.call_at(timestamp, self._deliver, timestamp)

    def _deliver(self, timestamp):
        self.pending = False
        pipe = self.read_file["pipe"]
        if pipe["read_closed"] or pipe["write_closed"] or not (self.one_shot or self.rate):
            return
        self.one_shot = False
        # DisplayEventReceiver::Event carries an aligned VsyncEventData after its count.
        frame = timestamp // FRAME_INTERVAL_NS
        event = EVENT_HEADER.pack(VSYNC_EVENT, 0, timestamp, frame & 0xFFFFFFFF)
        event += struct.pack("<qI4x", FRAME_INTERVAL_NS, 0)
        event += b"".join(TIMELINE.pack(*timeline) for timeline in _timelines(timestamp))
        if len(pipe["buffer"]) + len(event) <= 64 * 1024:
            pipe["buffer"].extend(event)
        if self.rate:
            self._schedule()
