"""In-process ARM64 eventfd and epoll descriptors used by Android's Looper."""
from dataclasses import dataclass
import struct

from ..android.vfs import O_PATH
from ..errors import Unsupported


NONBLOCK, CLOEXEC, SEMAPHORE = 0x800, 0x80000, 1
IN, OUT, ERR, HUP = 1, 4, 8, 16
RDNORM, WRNORM, ONESHOT = 0x40, 0x100, 1 << 30
EVENT = struct.Struct("<I4xQ")  # AArch64 epoll_event has an aligned eight-byte data union.
MAX_COUNTER = (1 << 64) - 2


@dataclass(eq=False)
class Watch:
    fd: int
    file: dict
    events: int
    data: int
    enabled: bool = True


def _open(android, name, flags):
    file = {"content": b"", "mode": 0o600, "mtime": android.now // 10**9}
    fd = android._store_open_file("anon_inode:[" + name + "]", file, 2 | (flags & NONBLOCK))
    android.fd_flags[fd] = int(bool(flags & CLOEXEC))
    return fd, android.fds[fd]


def eventfd(android, initial, flags):
    if flags & ~(CLOEXEC | NONBLOCK | SEMAPHORE):
        return -22
    fd, file = _open(android, "eventfd", flags)
    file.update(eventfd=initial & 0xFFFFFFFF, semaphore=bool(flags & SEMAPHORE))
    return fd


def read_counter(android, file, output, size):
    if size < 8:
        return -22
    if file["eventfd"] == 0:
        if file["flags"] & NONBLOCK:
            return -11
        raise Unsupported("blocking eventfd read requires an in-process producer")
    if not android.m.contains(output, 8, 2):
        return -14
    value = 1 if file["semaphore"] else file["eventfd"]
    android.m.wq(output, value)
    file["eventfd"] -= value
    return 8


def write_counter(android, file, data, size):
    if size < 8:
        return -22
    if not android.m.contains(data, 8, 1):
        return -14
    value = android.m.rq(data)
    if value > MAX_COUNTER:
        return -22
    if file["eventfd"] + value > MAX_COUNTER:
        if file["flags"] & NONBLOCK:
            return -11
        raise Unsupported("blocking eventfd write requires an in-process consumer")
    file["eventfd"] += value
    return 8


def create(android, flags):
    if flags & ~CLOEXEC:
        return -22
    fd, file = _open(android, "eventpoll", flags)
    file.update(epoll=[], creator_tid=android._active_tid)
    return fd


def control(android, epfd, operation, fd, event):
    epfile, file = android.fds.get(epfd), android.fds.get(fd)
    if epfile is None or file is None or file["flags"] & O_PATH:
        return -9
    if "epoll" not in epfile or file is epfile or operation not in (1, 2, 3):
        return -22
    if "eventfd" not in file and "pipe" not in file:
        return -1  # EPERM for files without a poll source.
    watches = epfile["epoll"]
    watches[:] = [watch for watch in watches if not watch.file.get("poll_closed")]
    watch = next((watch for watch in watches if watch.fd == fd and watch.file is file), None)
    if operation == 1 and watch is not None:
        return -17
    if operation != 1 and watch is None:
        return -2
    if operation == 2:
        watches.remove(watch)
        return 0
    if operation == 1 and len(watches) >= 1024:
        return -28
    if not android.m.contains(event, EVENT.size, 1):
        return -14
    events, data = EVENT.unpack(android.m.read(event, EVENT.size))
    if events & ~(IN | OUT | ERR | HUP | RDNORM | WRNORM | ONESHOT):
        raise Unsupported(f"epoll event flags {events:#x}")
    if watch is None:
        watches.append(Watch(fd, file, events, data))
    else:
        watch.events, watch.data, watch.enabled = events, data, True
    return 0


def _readiness(file):
    if "eventfd" in file:
        readable = (IN | RDNORM) if file["eventfd"] else 0
        writable = (OUT | WRNORM) if file["eventfd"] < MAX_COUNTER else 0
        return readable | writable
    pipe = file["pipe"]
    buffered = bool(pipe.get("buffer")) or bool(pipe.get("packets"))
    if file.get("duplex"):
        outgoing = file["write_pipe"]
        readable = (IN | RDNORM) if buffered else 0
        outgoing_size = outgoing.get("queued", 0) if "packets" in outgoing else len(outgoing["buffer"])
        writable = (OUT | WRNORM) if outgoing_size < 64 * 1024 else 0
        return readable | writable | (HUP if pipe["write_closed"] else 0) | (ERR if outgoing["read_closed"] else 0)
    if file["read"]:
        return ((IN | RDNORM) if buffered else 0) | (HUP if pipe["write_closed"] else 0)
    size = pipe.get("queued", 0) if "packets" in pipe else len(pipe["buffer"])
    return ((OUT | WRNORM) if size < 64 * 1024 else 0) | (ERR if pipe["read_closed"] else 0)


def collect(android, file, output, count):
    watches = file["epoll"]
    watches[:] = [watch for watch in watches if not watch.file.get("poll_closed")]
    events = []
    for watch in watches:
        if watch.enabled:
            ready = _readiness(watch.file) & (watch.events | ERR | HUP)
            if ready:
                events.append((watch, ready))
                if len(events) == count:
                    break
    if events:
        if not android.m.contains(output, len(events) * EVENT.size, 2):
            return -14
        android.m.write(output, b"".join(EVENT.pack(ready, watch.data) for watch, ready in events))
        for watch, _ in events:
            watch.enabled = not bool(watch.events & ONESHOT)
            watches.remove(watch)
            watches.append(watch)
    return len(events)


def wait(android, epfd, output, count, timeout, mask, *, explicit):
    if not 0 < count <= (1 << 31) // EVENT.size - 1:
        return -22
    file = android.fds.get(epfd)
    if file is None or file["flags"] & O_PATH:
        return -9
    if "epoll" not in file:
        return -22
    if mask:
        raise Unsupported("epoll_pwait with a temporary signal mask")
    result = collect(android, file, output, count)
    if result or not timeout:
        return result
    if not android.scheduler:
        raise Unsupported("blocking epoll wait requires a native task scheduler")
    return android.scheduler.wait_epoll(file, output, count, timeout, explicit=explicit)
