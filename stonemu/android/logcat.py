"""Bounded guest log buffers. No host sockets and no message payload in ordinary reports."""
from collections import deque
import struct

from .formatting import Arguments, render

LOGD = "/dev/socket/logdw"
LOG_DEVICES = {"/dev/log/" + name: i for i, name in enumerate(
    ("main", "radio", "events", "system", "crash", "stats", "security", "kernel"))}


class Logcat:
    def __init__(self, android):
        self.android = android
        self.records = deque(maxlen=256)

    def append(self, channel, payload, *, tid=None, timestamp=None):
        if not 0 <= channel <= 7 or not payload:
            return -22
        record = {"buffer": channel, "pid": self.android.pid, "tid": tid or self.android.pid,
                  "time_ns": self.android.now if timestamp is None else timestamp}
        if channel in (2, 5, 6):
            record["binary"] = payload[:4068].hex()
        else:
            tag, _, text = payload[1:4068].partition(b"\0")
            record.update(priority=payload[0], tag=tag.decode(errors="replace"),
                          message=text.partition(b"\0")[0].decode(errors="replace"))
        self.records.append(record)
        self.android.m.event("logcat", buffer=channel, bytes=len(payload))
        return len(payload)

    def datagram(self, data):
        # Android 13 android_log_header_t is packed, followed by priority/tag/text.
        if len(data) <= 11:
            return -22
        channel, tid, seconds, nanos = struct.unpack_from("<BHII", data)
        if nanos >= 10**9:
            return -22
        result = self.append(channel, data[11:], tid=tid, timestamp=seconds * 10**9 + nanos)
        return result if result < 0 else len(data)

    def native(self, m, formatted=False):
        tag = m.cstr(m.reg(1)) if m.reg(1) else b""
        message = m.cstr(m.reg(2))
        if formatted:
            message = render(m, message, Arguments(m, 3))
        self.append(0, bytes([m.reg(0) & 255]) + tag + b"\0" + message + b"\0")
        return 1
