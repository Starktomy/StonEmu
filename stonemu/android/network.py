"""Explicit host-network backend for API 33 sockets and Bionic DNS proxy.

This module is only instantiated when the environment supplies
``host_network: true``. Without that flag guest sockets remain the offline
in-process model and never touch the host network stack.
"""
from __future__ import annotations

import ipaddress
import select
import socket
import struct

from ..errors import ArtifactError

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
SOCK_STREAM = 1
SOCK_DGRAM = 2
SOCK_NONBLOCK = 0x800
SOCK_CLOEXEC = 0x80000

# Guest Linux poll/epoll readiness bits.
POLLIN = 1
POLLOUT = 4
POLLERR = 8
POLLHUP = 16
POLLNVAL = 32

# Guest errno values used by the syscall-facing backend.
EPERM = 1
ENOENT = 2
EINTR = 4
EIO = 5
EBADF = 9
EAGAIN = 11
ENOMEM = 12
EACCES = 13
EFAULT = 14
EBUSY = 16
EEXIST = 17
EINVAL = 22
EMFILE = 24
ENOSPC = 28
EPIPE = 32
ENOSYS = 38
ENOTSOCK = 88
EDESTADDRREQ = 89
EMSGSIZE = 90
ENOPROTOOPT = 92
EPROTONOSUPPORT = 93
ESOCKTNOSUPPORT = 94
EOPNOTSUPP = 95
EAFNOSUPPORT = 97
EADDRINUSE = 98
EADDRNOTAVAIL = 99
ENETDOWN = 100
ENETUNREACH = 101
ENETRESET = 102
ECONNABORTED = 103
ECONNRESET = 104
ENOBUFS = 105
EISCONN = 106
ENOTCONN = 107
ETIMEDOUT = 110
ECONNREFUSED = 111
EHOSTDOWN = 112
EHOSTUNREACH = 113
EALREADY = 114
EINPROGRESS = 115

_MSG_OOB = 0x1
_MSG_PEEK = 0x2
_MSG_DONTROUTE = 0x4
_MSG_DONTWAIT = 0x40
_MSG_WAITALL = 0x100
_MSG_NOSIGNAL = 0x4000
_MSG_CMSG_CLOEXEC = 0x40000000

_AI_PASSIVE = 0x1
_AI_CANONNAME = 0x2
_AI_NUMERICHOST = 0x4
_AI_V4MAPPED = 0x8
_AI_ALL = 0x10
_AI_ADDRCONFIG = 0x20
_AI_NUMERICSERV = 0x400

_SOL_SOCKET = 1
_SO_REUSEADDR = 2
_SO_TYPE = 3
_SO_ERROR = 4
_SO_BROADCAST = 6
_SO_SNDBUF = 7
_SO_RCVBUF = 8
_SO_KEEPALIVE = 9
_SO_OOBINLINE = 10
_SO_LINGER = 13
_SO_REUSEPORT = 15
_SO_RCVLOWAT = 18
_SO_SNDLOWAT = 19
_SO_RCVTIMEO = 20
_SO_SNDTIMEO = 21
_SO_BINDTODEVICE = 25
_SO_ACCEPTCONN = 30
_SO_PROTOCOL = 38
_SO_DOMAIN = 39

_IPPROTO_IP = 0
_IP_TOS = 1
_IP_TTL = 2
_IP_MULTICAST_IF = 32
_IP_MULTICAST_TTL = 33
_IP_MULTICAST_LOOP = 34
_IP_ADD_MEMBERSHIP = 35
_IP_DROP_MEMBERSHIP = 36

_IPPROTO_TCP = 6
_TCP_NODELAY = 1
_TCP_MAXSEG = 2
_TCP_KEEPIDLE = 4
_TCP_KEEPINTVL = 5
_TCP_KEEPCNT = 6

_IPPROTO_IPV6 = 41
_IPV6_UNICAST_HOPS = 16
_IPV6_MULTICAST_HOPS = 18
_IPV6_MULTICAST_LOOP = 19
_IPV6_ADD_MEMBERSHIP = 20
_IPV6_DROP_MEMBERSHIP = 21
_IPV6_V6ONLY = 26
_IPV6_TCLASS = 67

# Winsock error numbers returned by Python's socket objects on Windows.
_WSA_TO_LINUX = {
    10004: EINTR,
    10013: EACCES,
    10014: EFAULT,
    10022: EINVAL,
    10024: EMFILE,
    10035: EAGAIN,
    10036: EINPROGRESS,
    10037: EALREADY,
    10038: ENOTSOCK,
    10039: EDESTADDRREQ,
    10040: EMSGSIZE,
    10041: EPROTONOSUPPORT,
    10042: ENOPROTOOPT,
    10043: EOPNOTSUPP,
    10044: ESOCKTNOSUPPORT,
    10045: EOPNOTSUPP,
    10046: EOPNOTSUPP,
    10047: EAFNOSUPPORT,
    10048: EADDRINUSE,
    10049: EADDRNOTAVAIL,
    10050: ENETDOWN,
    10051: ENETUNREACH,
    10052: ENETRESET,
    10053: ECONNABORTED,
    10054: ECONNRESET,
    10055: ENOBUFS,
    10056: EISCONN,
    10057: ENOTCONN,
    10058: EDESTADDRREQ,
    10060: ETIMEDOUT,
    10061: ECONNREFUSED,
    10064: EHOSTDOWN,
    10065: EHOSTUNREACH,
    10022: EINVAL,
}


def _linux_errno(error: BaseException) -> int:
    code = getattr(error, "winerror", None)
    if code is None:
        code = getattr(error, "errno", None)
    if code is None:
        return EIO
    code = abs(int(code))
    if code in _WSA_TO_LINUX:
        return _WSA_TO_LINUX[code]
    if 10000 <= code < 12000:
        return EIO
    if 0 < code <= 255:
        return code
    return EIO


def _host_socket_module():
    return socket


def _host_family(domain: int) -> int:
    if domain == AF_INET:
        return socket.AF_INET
    if domain == AF_INET6:
        return socket.AF_INET6
    raise ValueError("unsupported host socket domain")


def _parse_sockaddr(raw: bytes, domain: int):
    if len(raw) < 2:
        raise OSError(EINVAL, "short socket address")
    family = int.from_bytes(raw[:2], "little")
    if family != domain:
        raise OSError(EAFNOSUPPORT, "socket address family mismatch")
    if domain == AF_INET:
        if len(raw) < 16:
            raise OSError(EINVAL, "short IPv4 socket address")
        port = int.from_bytes(raw[2:4], "big")
        return socket.inet_ntop(socket.AF_INET, raw[4:8]), port
    if domain == AF_INET6:
        if len(raw) < 28:
            raise OSError(EINVAL, "short IPv6 socket address")
        port = int.from_bytes(raw[2:4], "big")
        flowinfo = int.from_bytes(raw[4:8], "big")
        address = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        scope_id = int.from_bytes(raw[24:28], "little")
        return address, port, flowinfo, scope_id
    raise OSError(EAFNOSUPPORT, "unsupported socket address family")


def _format_sockaddr(address, domain: int) -> bytes:
    if domain == AF_INET:
        host, port = address[0], int(address[1])
        return (struct.pack("<H", AF_INET) + struct.pack(">H", port & 0xFFFF)
                + socket.inet_pton(socket.AF_INET, host.split("%")[0]) + bytes(8))
    if domain == AF_INET6:
        host = address[0].split("%")[0]
        if ":" not in host:
            # A dual-stack Android socket reports IPv4 peers in mapped form.
            host = "::ffff:" + host
        port = int(address[1]) & 0xFFFF
        flowinfo = int(address[2]) & 0xFFFFFFFF if len(address) > 2 else 0
        scope_id = int(address[3]) & 0xFFFFFFFF if len(address) > 3 else 0
        return (struct.pack("<H", AF_INET6) + struct.pack(">H", port)
                + struct.pack(">I", flowinfo)
                + socket.inet_pton(socket.AF_INET6, host)
                + struct.pack("<I", scope_id))
    raise OSError(EAFNOSUPPORT, "unsupported socket address family")


def _host_destination(raw: bytes, domain: int):
    """Translate a guest sockaddr into a host address and host family."""
    address = _parse_sockaddr(raw, domain)
    if domain != AF_INET6:
        return address, AF_INET
    host = address[0].split("%", 1)[0]
    try:
        mapped = ipaddress.IPv6Address(host).ipv4_mapped
    except ValueError as error:
        raise OSError(EINVAL, "invalid IPv6 socket address") from error
    if mapped is not None:
        # Windows AF_INET6 sockets reject IPv4-mapped destinations; keep the
        # guest socket dual-stack while connecting a host AF_INET socket.
        return (str(mapped), address[1]), AF_INET
    return address, AF_INET6


def _map_flags(flags: int, *, recv: bool) -> int:
    allowed = _MSG_OOB | _MSG_PEEK | _MSG_DONTROUTE | _MSG_DONTWAIT | _MSG_WAITALL | _MSG_NOSIGNAL
    if recv:
        allowed |= _MSG_CMSG_CLOEXEC
    if flags & ~allowed:
        raise OSError(EOPNOTSUPP, "unsupported socket message flags")
    out = 0
    if flags & _MSG_OOB:
        out |= getattr(socket, "MSG_OOB", 0)
    if flags & _MSG_PEEK:
        out |= getattr(socket, "MSG_PEEK", 0)
    if flags & _MSG_DONTROUTE:
        out |= getattr(socket, "MSG_DONTROUTE", 0)
    if recv and flags & _MSG_WAITALL:
        out |= getattr(socket, "MSG_WAITALL", 0)
    return out


def _host_option(level: int, option: int):
    """Translate a guest Linux socket option to a host socket option pair."""
    if level == _SOL_SOCKET:
        names = {
            _SO_REUSEADDR: "SO_REUSEADDR",
            _SO_TYPE: "SO_TYPE",
            _SO_ERROR: "SO_ERROR",
            _SO_BROADCAST: "SO_BROADCAST",
            _SO_SNDBUF: "SO_SNDBUF",
            _SO_RCVBUF: "SO_RCVBUF",
            _SO_KEEPALIVE: "SO_KEEPALIVE",
            _SO_OOBINLINE: "SO_OOBINLINE",
            _SO_LINGER: "SO_LINGER",
            _SO_REUSEPORT: "SO_REUSEPORT",
            _SO_RCVLOWAT: "SO_RCVLOWAT",
            _SO_SNDLOWAT: "SO_SNDLOWAT",
            _SO_ACCEPTCONN: "SO_ACCEPTCONN",
        }
        name = names.get(option)
        host_level = getattr(socket, "SOL_SOCKET", None)
    elif level == _IPPROTO_IP:
        names = {
            _IP_TOS: "IP_TOS",
            _IP_TTL: "IP_TTL",
            _IP_MULTICAST_IF: "IP_MULTICAST_IF",
            _IP_MULTICAST_TTL: "IP_MULTICAST_TTL",
            _IP_MULTICAST_LOOP: "IP_MULTICAST_LOOP",
            _IP_ADD_MEMBERSHIP: "IP_ADD_MEMBERSHIP",
            _IP_DROP_MEMBERSHIP: "IP_DROP_MEMBERSHIP",
        }
        name = names.get(option)
        host_level = getattr(socket, "IPPROTO_IP", None)
    elif level == _IPPROTO_TCP:
        names = {
            _TCP_NODELAY: "TCP_NODELAY",
            _TCP_MAXSEG: "TCP_MAXSEG",
            _TCP_KEEPIDLE: "TCP_KEEPIDLE",
            _TCP_KEEPINTVL: "TCP_KEEPINTVL",
            _TCP_KEEPCNT: "TCP_KEEPCNT",
        }
        name = names.get(option)
        host_level = getattr(socket, "IPPROTO_TCP", None)
    elif level == _IPPROTO_IPV6:
        names = {
            _IPV6_UNICAST_HOPS: "IPV6_UNICAST_HOPS",
            _IPV6_MULTICAST_HOPS: "IPV6_MULTICAST_HOPS",
            _IPV6_MULTICAST_LOOP: "IPV6_MULTICAST_LOOP",
            _IPV6_ADD_MEMBERSHIP: "IPV6_JOIN_GROUP",
            _IPV6_DROP_MEMBERSHIP: "IPV6_LEAVE_GROUP",
            _IPV6_V6ONLY: "IPV6_V6ONLY",
            _IPV6_TCLASS: "IPV6_TCLASS",
        }
        name = names.get(option)
        host_level = getattr(socket, "IPPROTO_IPV6", None)
    else:
        return None, None
    if name is None or host_level is None:
        return None, None
    host_option = getattr(socket, name, None)
    if host_option is None:
        return None, None
    return host_level, host_option


def _timeout_bytes(timeout_ns):
    if timeout_ns is None:
        return struct.pack("<qq", 0, 0)
    return struct.pack("<qq", timeout_ns // 1_000_000_000, (timeout_ns % 1_000_000_000) // 1000)


def _parse_timeout(data: bytes):
    if len(data) < 16:
        return None, EINVAL
    sec, usec = struct.unpack_from("<qq", data)
    if sec < 0 or usec < 0 or usec >= 1_000_000:
        return None, EINVAL
    value = sec * 1_000_000_000 + usec * 1000
    return (None if value == 0 else value), 0


class HostSocket:
    """One live host socket shared by duplicate guest descriptors."""

    __slots__ = (
        "_sock", "network", "domain", "host_domain", "socktype", "protocol", "listener",
        "connected", "connect_pending", "bound", "pending_error",
        "shutdown_read", "shutdown_write", "rcvtimeout_ns", "sndtimeout_ns",
        "closed",
    )

    def __init__(self, sock, network, domain: int, socktype: int, protocol: int, *,
                 connected=False, listener=False):
        self._sock = sock
        self.network = network
        self.domain = domain
        self.host_domain = AF_INET if sock.family == socket.AF_INET else AF_INET6
        self.socktype = socktype
        self.protocol = protocol
        self.listener = listener
        self.connected = connected
        self.connect_pending = False
        self.bound = False
        self.pending_error = 0
        self.shutdown_read = False
        self.shutdown_write = False
        self.rcvtimeout_ns = None
        self.sndtimeout_ns = None
        self.closed = False

    @classmethod
    def create(cls, network, domain: int, socktype: int, protocol: int):
        try:
            host_family = _host_family(domain)
            if socktype == SOCK_STREAM:
                host_type = socket.SOCK_STREAM
            elif socktype == SOCK_DGRAM:
                host_type = socket.SOCK_DGRAM
            else:
                return None, ESOCKTNOSUPPORT
            protocol = int(protocol)
            if protocol < 0:
                return None, EPROTONOSUPPORT
            if protocol == 0:
                protocol = _IPPROTO_TCP if socktype == SOCK_STREAM else 17
            sock = socket.socket(host_family, host_type, protocol)
            sock.setblocking(False)
        except (OSError, ValueError) as error:
            return None, (_linux_errno(error) if isinstance(error, OSError) else EAFNOSUPPORT)
        return cls(sock, network, domain, socktype, protocol), 0

    def __deepcopy__(self, memo):
        raise ArtifactError("cannot checkpoint an active host socket")

    def selectable(self):
        if self.closed or self._sock is None:
            return None
        return self._sock

    def fileno(self):
        if self.closed or self._sock is None:
            return -1
        try:
            return self._sock.fileno()
        except OSError:
            return -1

    def _clear_pending_error(self):
        if self.pending_error:
            error = self.pending_error
            self.pending_error = 0
            return error
        return 0

    def _finish_connect(self):
        try:
            code = self._sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_ERROR", 0x1007))
        except OSError as error:
            code = _linux_errno(error)
        else:
            if isinstance(code, bytes):
                code = int.from_bytes(code[:4], "little") if len(code) >= 4 else EIO
            if code in _WSA_TO_LINUX:
                code = _WSA_TO_LINUX[code]
        self.connect_pending = False
        if code == 0:
            self.connected = True
            return True, 0
        self.pending_error = int(code)
        return True, int(code)

    def connect_complete(self):
        if self.closed or self._sock is None:
            return True, EBADF
        if not self.connect_pending:
            return True, self._clear_pending_error() if not self.connected else 0
        try:
            _, writable, exceptional = select.select([], [self._sock], [self._sock], 0)
        except (OSError, ValueError) as error:
            self.connect_pending = False
            return True, _linux_errno(error)
        if not writable and not exceptional:
            return False, 0
        return self._finish_connect()

    def readiness(self) -> int:
        if self.closed or self._sock is None:
            return POLLNVAL
        try:
            if self.connect_pending:
                _, writable, exceptional = select.select([], [self._sock], [self._sock], 0)
                if not writable and not exceptional:
                    return 0
                self._finish_connect()
            readable_list, writable_list, error_list = select.select(
                [self._sock], [self._sock], [self._sock], 0)
        except (OSError, ValueError):
            return POLLNVAL
        bits = 0
        if readable_list:
            if self.listener:
                bits |= POLLIN
            elif self.shutdown_read:
                bits |= POLLIN | POLLHUP
            elif self.socktype == SOCK_STREAM:
                bits |= POLLIN
                if self.connected:
                    try:
                        peek = self._sock.recv(1, getattr(socket, "MSG_PEEK", 2))
                        if peek == b"":
                            bits |= POLLHUP
                    except BlockingIOError:
                        pass
                    except OSError as error:
                        code = _linux_errno(error)
                        if code not in (EAGAIN,):
                            bits |= POLLERR
                            self.pending_error = code
            else:
                bits |= POLLIN
        if writable_list and not self.listener:
            if self.socktype == SOCK_DGRAM or self.connected or self.connect_pending:
                bits |= POLLOUT
            else:
                bits |= POLLOUT
        if error_list:
            bits |= POLLERR
        if self.pending_error:
            bits |= POLLERR
            if not self.connected:
                bits |= POLLHUP
                if self.socktype == SOCK_STREAM:
                    bits |= POLLOUT
        return bits

    def _switch_host_family(self, target: int) -> int:
        if self.host_domain == target:
            return 0
        if self.listener or self.connected or self.connect_pending or self.bound:
            return EAFNOSUPPORT
        try:
            host_family = socket.AF_INET if target == AF_INET else socket.AF_INET6
            host_type = socket.SOCK_STREAM if self.socktype == SOCK_STREAM else socket.SOCK_DGRAM
            sock = socket.socket(host_family, host_type, self.protocol)
            sock.setblocking(False)
        except (OSError, ValueError) as error:
            return _linux_errno(error) if isinstance(error, OSError) else EAFNOSUPPORT
        previous, self._sock = self._sock, sock
        self.host_domain = target
        if previous is not None:
            try:
                previous.close()
            except OSError:
                pass
        return 0

    def bind(self, raw: bytes) -> int:
        if self.closed:
            return EBADF
        if self.listener:
            return EINVAL
        try:
            address, target = _host_destination(raw, self.domain)
            code = self._switch_host_family(target)
            if code:
                return code
            self._sock.bind(address)
        except OSError as error:
            return _linux_errno(error)
        except ValueError:
            return EINVAL
        self.bound = True
        return 0

    def listen(self, backlog: int) -> int:
        if self.closed:
            return EBADF
        if self.socktype != SOCK_STREAM:
            return EOPNOTSUPP
        if self.listener:
            return 0
        backlog = max(0, min(int(backlog), 65535))
        try:
            self._sock.listen(backlog)
        except OSError as error:
            return _linux_errno(error)
        self.listener = True
        return 0

    def accept(self):
        if self.closed:
            return None, None, EBADF
        if not self.listener:
            return None, None, EINVAL
        try:
            connection, peer = self._sock.accept()
            connection.setblocking(False)
        except OSError as error:
            return None, None, _linux_errno(error)
        except ValueError:
            return None, None, EINVAL
        client = HostSocket(connection, self.network, self.domain, self.socktype,
                            self.protocol, connected=True)
        try:
            raw = _format_sockaddr(peer, self.domain)
        except (OSError, ValueError, IndexError):
            raw = None
        return client, raw, 0

    def connect(self, raw: bytes) -> int:
        if self.closed:
            return EBADF
        if self.connect_pending:
            return EALREADY
        if self.listener:
            return EISCONN
        if self.connected and self.socktype != SOCK_DGRAM:
            return EISCONN
        self.pending_error = 0
        try:
            address, target = _host_destination(raw, self.domain)
            family_error = self._switch_host_family(target)
            if family_error:
                return family_error
            code = self._sock.connect_ex(address)
        except OSError as error:
            return _linux_errno(error)
        except ValueError:
            return EINVAL
        if isinstance(code, bytes):
            code = int.from_bytes(code[:4], "little")
        if code in _WSA_TO_LINUX:
            code = _WSA_TO_LINUX[code]
        if code == 0:
            self.connected = True
            self.bound = True
            return 0
        if code in (EINPROGRESS, EAGAIN, EALREADY):
            self.connect_pending = True
            return EINPROGRESS
        self.pending_error = int(code)
        return int(code)

    def send(self, data: bytes, flags: int, raw_addr):
        if self.closed:
            return 0, EBADF
        if self.listener:
            return 0, ENOTCONN
        if self.shutdown_write:
            return 0, (EPIPE if self.socktype == SOCK_STREAM else EBADF)
        if raw_addr is not None:
            try:
                address, target = _host_destination(raw_addr, self.domain)
                family_error = self._switch_host_family(target)
                if family_error:
                    return 0, family_error
            except OSError as error:
                return 0, _linux_errno(error)
            except ValueError:
                return 0, EINVAL
        else:
            if self.socktype == SOCK_DGRAM and not self.connected:
                return 0, EDESTADDRREQ
            if self.pending_error and not self.connected:
                return 0, self._clear_pending_error()
            address = None
        try:
            host_flags = _map_flags(flags, recv=False)
            if address is not None:
                count = self._sock.sendto(data, host_flags, address)
            else:
                count = self._sock.send(data, host_flags)
        except OSError as error:
            return 0, _linux_errno(error)
        except ValueError:
            return 0, EINVAL
        return int(count), 0

    def recv(self, size: int, flags: int):
        if self.closed:
            return None, None, EBADF
        if self.listener:
            return None, None, ENOTCONN
        if self.shutdown_read:
            return b"", None, 0
        if self.pending_error and not self.connected:
            return None, None, self._clear_pending_error()
        try:
            host_flags = _map_flags(flags, recv=True)
            if self.socktype == SOCK_STREAM:
                data = self._sock.recv(size, host_flags)
                raw = None
                if self.connected:
                    try:
                        raw = _format_sockaddr(self._sock.getpeername(), self.domain)
                    except (OSError, ValueError, IndexError):
                        raw = None
            else:
                data, peer = self._sock.recvfrom(size, host_flags)
                raw = None
                if peer:
                    try:
                        raw = _format_sockaddr(peer, self.domain)
                    except (OSError, ValueError, IndexError):
                        raw = None
        except OSError as error:
            return None, None, _linux_errno(error)
        except ValueError:
            return None, None, EINVAL
        return bytes(data), raw, 0

    def shutdown(self, how: int) -> int:
        if self.closed:
            return EBADF
        if how not in (0, 1, 2):
            return EINVAL
        try:
            self._sock.shutdown(how)
        except OSError as error:
            return _linux_errno(error)
        if how in (0, 2):
            self.shutdown_read = True
        if how in (1, 2):
            self.shutdown_write = True
        return 0

    def getsockname(self):
        if self.closed:
            return None, EBADF
        try:
            return _format_sockaddr(self._sock.getsockname(), self.domain), 0
        except OSError as error:
            return None, _linux_errno(error)
        except (ValueError, IndexError):
            return None, EINVAL

    def getpeername(self):
        if self.closed:
            return None, EBADF
        if self.connect_pending:
            return None, ENOTCONN
        try:
            return _format_sockaddr(self._sock.getpeername(), self.domain), 0
        except OSError as error:
            return None, _linux_errno(error)
        except (ValueError, IndexError):
            return None, EINVAL

    def _get_option_bytes(self, level: int, option: int):
        if (self.domain == AF_INET6 and self.host_domain == AF_INET and
                level == _IPPROTO_IPV6 and option == _IPV6_V6ONLY):
            return struct.pack("<i", 0), 0
        if level == _SOL_SOCKET:
            if option == _SO_TYPE:
                return struct.pack("<I", self.socktype), 0
            if option == _SO_DOMAIN:
                return struct.pack("<I", self.domain), 0
            if option == _SO_PROTOCOL:
                return struct.pack("<I", self.protocol), 0
            if option == _SO_ACCEPTCONN:
                return struct.pack("<I", int(self.listener)), 0
            if option == _SO_ERROR:
                if self.connect_pending:
                    return struct.pack("<i", EINPROGRESS), 0
                if self.pending_error:
                    return struct.pack("<i", self._clear_pending_error()), 0
                try:
                    code = self._sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_ERROR", 0x1007))
                except OSError as error:
                    return None, _linux_errno(error)
                if isinstance(code, bytes):
                    code = int.from_bytes(code[:4], "little") if len(code) >= 4 else EIO
                if code in _WSA_TO_LINUX:
                    code = _WSA_TO_LINUX[code]
                return struct.pack("<i", int(code)), 0
            if option == _SO_RCVTIMEO:
                return _timeout_bytes(self.rcvtimeout_ns), 0
            if option == _SO_SNDTIMEO:
                return _timeout_bytes(self.sndtimeout_ns), 0
            if option in (_SO_RCVLOWAT, _SO_SNDLOWAT):
                return struct.pack("<i", 1), 0
        host_level, host_option = _host_option(level, option)
        if host_level is None or host_option is None:
            return None, ENOPROTOOPT
        try:
            value = self._sock.getsockopt(host_level, host_option)
        except OSError as error:
            return None, _linux_errno(error)
        if isinstance(value, int):
            if level == _SOL_SOCKET and option == _SO_LINGER:
                return struct.pack("<ii", 0, 0), 0
            return struct.pack("<i", value), 0
        return bytes(value), 0

    def getsockopt(self, level: int, option: int):
        if self.closed:
            return None, EBADF
        try:
            return self._get_option_bytes(level, option)
        except (OSError, ValueError):
            return None, ENOPROTOOPT

    def setsockopt(self, level: int, option: int, data: bytes) -> int:
        if self.closed:
            return EBADF
        if level == _SOL_SOCKET and option == _SO_RCVTIMEO:
            value, code = _parse_timeout(data)
            if code:
                return code
            self.rcvtimeout_ns = value
            return 0
        if level == _SOL_SOCKET and option == _SO_SNDTIMEO:
            value, code = _parse_timeout(data)
            if code:
                return code
            self.sndtimeout_ns = value
            return 0
        if level == _SOL_SOCKET and option in (_SO_RCVLOWAT, _SO_SNDLOWAT):
            if len(data) < 4:
                return EINVAL
            return 0
        if level == _SOL_SOCKET and option == _SO_BINDTODEVICE:
            return ENOPROTOOPT
        if (self.domain == AF_INET6 and self.host_domain == AF_INET and
                level == _IPPROTO_IPV6 and option == _IPV6_V6ONLY):
            return 0 if len(data) >= 4 else EINVAL
        host_level, host_option = _host_option(level, option)
        if host_level is None or host_option is None:
            return ENOPROTOOPT
        if option in (_SO_REUSEADDR, _SO_BROADCAST, _SO_SNDBUF, _SO_RCVBUF, _SO_KEEPALIVE,
                      _SO_OOBINLINE, _IP_TOS, _IP_TTL, _IP_MULTICAST_TTL, _IP_MULTICAST_LOOP,
                      _TCP_NODELAY, _TCP_MAXSEG, _TCP_KEEPIDLE, _TCP_KEEPINTVL, _TCP_KEEPCNT,
                      _IPV6_UNICAST_HOPS, _IPV6_MULTICAST_HOPS, _IPV6_MULTICAST_LOOP, _IPV6_V6ONLY, _IPV6_TCLASS):
            if len(data) < 4:
                return EINVAL
            value = int.from_bytes(data[:4], "little", signed=True)
        elif option == _SO_LINGER:
            if len(data) < 8:
                return EINVAL
            value = data[:8]
        else:
            value = data
        try:
            self._sock.setsockopt(host_level, host_option, value)
        except OSError as error:
            return _linux_errno(error)
        except (ValueError, TypeError):
            return EINVAL
        if level == _SOL_SOCKET and option == _SO_REUSEADDR:
            pass
        return 0

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.connect_pending = False
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class HostDnsProxy:
    """Virtual AF_UNIX stream carrying Bionic's text `getaddrinfo` protocol."""

    __slots__ = ("network", "input", "output", "closed")

    LIMIT = 64 * 1024
    OUTPUT_LIMIT = 1024 * 1024

    def __init__(self, network):
        self.network = network
        self.input = bytearray()
        self.output = bytearray()
        self.closed = False

    def __deepcopy__(self, memo):
        raise ArtifactError("cannot checkpoint an active DNS proxy socket")

    def selectable(self):
        return None

    def fileno(self):
        return -1

    def readiness(self) -> int:
        if self.closed:
            return POLLNVAL
        bits = 0
        if self.output:
            bits |= POLLIN
        if len(self.input) < self.LIMIT:
            bits |= POLLOUT
        return bits

    def write(self, data: bytes, flags: int = 0):
        if self.closed:
            return 0, EBADF
        if len(self.input) + len(data) > self.LIMIT:
            return 0, EMSGSIZE
        self.input.extend(data)
        while True:
            try:
                index = self.input.index(0)
            except ValueError:
                break
            command = bytes(self.input[:index])
            del self.input[:index + 1]
            self.network.handle_dns_command(self, command)
        return len(data), 0

    def read(self, size: int, flags: int = 0):
        if self.closed:
            return None, EBADF
        if size == 0:
            return b"", 0
        if not self.output:
            return None, EAGAIN
        data = bytes(self.output[:size])
        del self.output[:size]
        return data, 0

    def shutdown(self, how: int) -> int:
        if self.closed:
            return EBADF
        if how not in (0, 1, 2):
            return EINVAL
        if how in (1, 2):
            self.input.clear()
        return 0

    def getsockname(self):
        return struct.pack("<H", AF_UNIX) + b"\0dnsproxyd\0", 0

    def getpeername(self):
        return self.getsockname()

    def connect(self, raw: bytes) -> int:
        return EISCONN

    def bind(self, raw: bytes) -> int:
        return EOPNOTSUPP

    def listen(self, backlog: int) -> int:
        return EOPNOTSUPP

    def accept(self):
        return None, None, EOPNOTSUPP

    def setsockopt(self, level: int, option: int, data: bytes) -> int:
        return 0

    def getsockopt(self, level: int, option: int):
        if level == _SOL_SOCKET and option == _SO_ERROR:
            return struct.pack("<i", 0), 0
        return None, ENOPROTOOPT

    def close(self):
        self.closed = True
        self.input.clear()
        self.output.clear()


class HostNetwork:
    """Lifecycle and address-resolution state for one explicit network run."""

    def __init__(self, android):
        self.android = android
        self._resolve_cache = {}
        self._resolve_cache_limit = 512

    def socket(self, domain: int, socktype: int, protocol: int):
        return HostSocket.create(self, domain, socktype, protocol)

    def dns_proxy(self):
        return HostDnsProxy(self)

    def _translate_flags(self, flags: int) -> int:
        if flags < 0:
            flags = 0
        table = (
            (_AI_PASSIVE, "AI_PASSIVE"),
            (_AI_CANONNAME, "AI_CANONNAME"),
            (_AI_NUMERICHOST, "AI_NUMERICHOST"),
            (_AI_V4MAPPED, "AI_V4MAPPED"),
            (_AI_ALL, "AI_ALL"),
            (_AI_ADDRCONFIG, "AI_ADDRCONFIG"),
            (_AI_NUMERICSERV, "AI_NUMERICSERV"),
        )
        out = 0
        for guest_bit, name in table:
            if flags & guest_bit:
                out |= int(getattr(socket, name, 0) or 0)
        return out

    def resolve(self, hostname, service, flags: int, family: int, socktype: int, protocol: int):
        host_arg = None if hostname in ("^", None) else hostname
        service_arg = None if service in ("^", None) else service
        key = (host_arg, service_arg, flags, family, socktype, protocol)
        if key in self._resolve_cache:
            return self._resolve_cache[key]
        if family in (-1, 0):
            host_family = 0
            guest_family = 0
        elif family == AF_INET:
            host_family = socket.AF_INET
            guest_family = AF_INET
        elif family == AF_INET6:
            host_family = socket.AF_INET6
            guest_family = AF_INET6
        else:
            return None
        if socktype in (-1, 0):
            host_type = 0
        elif socktype in (SOCK_STREAM, SOCK_DGRAM):
            host_type = socket.SOCK_STREAM if socktype == SOCK_STREAM else socket.SOCK_DGRAM
        else:
            return None
        host_proto = 0 if protocol in (-1, 0) else int(protocol)
        host_flags = self._translate_flags(flags)
        try:
            rows = socket.getaddrinfo(host_arg, service_arg, host_family, host_type,
                                      host_proto, host_flags)
        except (OSError, ValueError, UnicodeError):
            return None
        results = []
        canonical_done = False
        for host_family_value, type_value, proto_value, canonname, address in rows:
            if host_family_value == socket.AF_INET:
                guest_family_value = AF_INET
            elif host_family_value == socket.AF_INET6:
                guest_family_value = AF_INET6
            else:
                continue
            if guest_family and guest_family_value != guest_family:
                continue
            try:
                raw = _format_sockaddr(address, guest_family_value)
            except (OSError, ValueError, IndexError):
                continue
            name = b""
            if flags > 0 and flags & _AI_CANONNAME and not canonical_done:
                candidate = canonname or hostname or ""
                if candidate and candidate != "^":
                    name = candidate.encode("utf-8", "surrogateescape") + b"\0"
                    canonical_done = True
            results.append((0, guest_family_value, int(type_value), int(proto_value), raw, name))
        value = results or None
        self._remember(key, value)
        try:
            self.android.m.substitute("dns-host-query",
                                      host=host_arg if host_arg is not None else "^",
                                      service=service_arg if service_arg is not None else "^",
                                      family=guest_family, results=len(results), ok=bool(results))
        except Exception:
            pass
        return value

    def _remember(self, key, value):
        if len(self._resolve_cache) >= self._resolve_cache_limit:
            self._resolve_cache.clear()
        self._resolve_cache[key] = value

    def handle_dns_command(self, proxy: HostDnsProxy, command: bytes):
        response = bytearray()
        try:
            text = command.decode("utf-8", "strict")
            parts = text.split(" ")
            if len(parts) != 8 or parts[0] != "getaddrinfo":
                raise ValueError("unsupported DNS proxy command")
            hostname, service = parts[1], parts[2]
            flags, family, socktype, protocol = (int(value, 10) for value in parts[3:7])
            _netid = int(parts[7], 10)
            if family not in (-1, 0, AF_INET, AF_INET6) or not 0 <= flags <= 0x7FFFFFFF:
                raise ValueError("invalid getaddrinfo request")
            rows = self.resolve(hostname, service, flags, family, socktype, protocol)
        except (ValueError, UnicodeError, OverflowError):
            rows = None
        if not rows:
            # Bionic reads a 4-byte result code; any value other than "222"
            # means failure (it consumes a second 4-byte word before closing).
            proxy.output.extend(b"000\0\0\0\0\0")
            return
        response.extend(b"222\0")
        for ai_flags, family, socktype, protocol, raw, name in rows:
            response.extend(struct.pack(">IIIII", 1, ai_flags, family, socktype, protocol))
            response.extend(struct.pack(">I", len(raw)))
            response.extend(raw)
            response.extend(struct.pack(">I", len(name)))
            response.extend(name)
        response.extend(struct.pack(">I", 0))
        if len(proxy.output) + len(response) > proxy.OUTPUT_LIMIT:
            proxy.output.extend(b"000\0\0\0\0\0")
            return
        proxy.output.extend(response)
