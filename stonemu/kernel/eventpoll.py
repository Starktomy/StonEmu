"""In-process ARM64 eventfd and epoll descriptors used by Android's Looper."""
import struct

from ..android.vfs import O_PATH
from ..errors import Unsupported
from .host import kernel


NONBLOCK, CLOEXEC, SEMAPHORE = 0x800, 0x80000, 1
EVENT = struct.Struct("<I4xQ")


def _open(android, name, flags):
    file = {"content": b"", "mode": 0o600, "mtime": android.now // 10**9}
    fd = android._store_open_file("anon_inode:[" + name + "]", file, 2 | (flags & NONBLOCK))
    android.fds.set_flags(fd, int(bool(flags & CLOEXEC)))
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
    if not android.m.contains(output, 8, 2):
        return -14
    status, value = kernel.counter(file, None)
    if status == -11 and not file["flags"] & NONBLOCK:
        raise Unsupported("blocking eventfd read requires an in-process producer")
    if status > 0:
        android.m.wq(output, value)
    return status


def write_counter(android, file, data, size):
    if size < 8:
        return -22
    if not android.m.contains(data, 8, 1):
        return -14
    status, _ = kernel.counter(file, android.m.rq(data))
    if status == -11 and not file["flags"] & NONBLOCK:
        raise Unsupported("blocking eventfd write requires an in-process consumer")
    return status


def create(android, flags):
    if flags & ~CLOEXEC:
        return -22
    fd, file = _open(android, "eventpoll", flags)
    file.update(epoll=kernel.Poll(), creator_tid=android._active_tid)
    return fd


def control(android, epfd, operation, fd, event):
    epfile, file = android.fds.get(epfd), android.fds.get(fd)
    if epfile is None or file is None or file["flags"] & O_PATH:
        return -9
    if "epoll" not in epfile or file is epfile or operation not in (1, 2, 3):
        return -22
    if "eventfd" not in file and "pipe" not in file:
        return -1  # EPERM for files without a poll source.
    events = data = 0
    if operation != 2:
        if not android.m.contains(event, EVENT.size, 1):
            return -14
        events, data = EVENT.unpack(android.m.read(event, EVENT.size))
    try:
        return epfile["epoll"].control(operation, fd, file, events, data)
    except ValueError as exc:
        raise Unsupported(str(exc)) from exc


def collect(android, file, output, count):
    return file["epoll"].collect(android.m, output, count)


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
