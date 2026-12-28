import copy
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.android.runtime import Android
from stonemu.batch import timer_period
from stonemu.core.machine import Machine
from stonemu.errors import ArtifactError
from stonemu.workspace import Workspace, create
from .fixtures import elf_image


MASK64 = (1 << 64) - 1


def signed(value):
    return value - (1 << 64) if value >= (1 << 63) else value


def sockaddr4(host, port):
    return (struct.pack("<H", 2) + struct.pack(">H", port)
            + socket.inet_aton(host) + bytes(8))


def sockaddr6(host, port, scope_id=0):
    return (struct.pack("<H", 10) + struct.pack(">H", port) + bytes(4)
            + socket.inet_pton(socket.AF_INET6, host) + struct.pack("<I", scope_id))


class RawSyscalls:
    def __init__(self, machine, android, *, threaded=False):
        self.m = machine
        self.a = android
        self.threaded = threaded
        self.code = None
        if threaded:
            self.code = 0x100000
            machine.map(self.code, 4096, 5, "host-network-svc")
            machine.write(self.code, bytes.fromhex("010000d4c0035fd6"), force=True)

    def __call__(self, number, *args):
        args = tuple(args) + (0,) * (6 - len(args))
        if self.threaded:
            value = self.m.call(
                self.code, args, registers={UC_ARM64_REG_X8: number},
                timeout=5, max_instructions=50_000_000)
            return signed(value)
        self.m.set_reg(8, number)
        for index, value in enumerate(args):
            self.m.set_reg(index, value & MASK64)
        return self.a.syscall(self.m)


def wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.002)
    return predicate()


class HostNetworkTests(unittest.TestCase):
    def make(self, *, threaded=False, extra=None, domains=(1, 2, 10)):
        m = Machine()
        env = {
            "allowed_socket_domains": list(domains),
            "host_network": True,
            "clocks_ns": {"1": 0, "4": 0, "6": 0, "7": 0},
        }
        if threaded:
            env.update(native_threads=True, single_thread=False)
        if extra:
            env.update(extra)
        a = Android(m, env)
        self.addCleanup(self._cleanup_android, a)
        return m, a, RawSyscalls(m, a, threaded=threaded)

    @staticmethod
    def _cleanup_android(android):
        if android.host_network is None:
            return
        for row in android.fds.values():
            target = row.get("host") or row.get("dns_proxy")
            if target is not None:
                try:
                    target.close()
                except Exception:
                    pass

    def test_configuration_and_offline_boundary(self):
        with self.assertRaisesRegex(ArtifactError, "host_network must be boolean"):
            Android(Machine(), {"host_network": "yes"})
        with self.assertRaisesRegex(ArtifactError, "cannot both be enabled"):
            Android(Machine(), {"offline_network": True, "host_network": True})
        m = Machine()
        a = Android(m, {"host_network": True, "allowed_socket_domains": [10]})
        m.set_reg(8, 198)
        m.set_reg(0, 2)
        m.set_reg(1, 1)
        self.assertEqual(a.syscall(m), -13)
        self.assertTrue(any(item["kind"] == "socket-denied" for item in m.substitutions))

        m, a, raw = self.make(domains=(2,))
        fd = raw(198, 2, 2 | 0x800, 0)
        self.assertGreaterEqual(fd, 10)
        host = a.fds[fd]["host"]
        with self.assertRaisesRegex(ArtifactError, "active host socket"):
            copy.deepcopy(host)
        self.assertEqual(raw(57, fd), 0)

    def test_udp_sendto_recvfrom_and_socket_options(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(2)
        self.addCleanup(server.close)
        port = server.getsockname()[1]
        m, a, raw = self.make()
        fd = raw(198, 2, 2 | 0x800, 0)
        self.assertGreaterEqual(fd, 10)
        client = sockaddr4("127.0.0.1", 0)
        self.assertEqual(raw(200, fd, m.alloc(client), len(client)), 0)
        dest = m.alloc(sockaddr4("127.0.0.1", port))
        payload = m.alloc(b"hello-udp")
        self.assertEqual(raw(206, fd, payload, 9, 0, dest, 16), 9)
        data, peer = server.recvfrom(64)
        self.assertEqual(data, b"hello-udp")
        name = m.alloc(128)
        length = m.alloc(struct.pack("<I", 128))
        self.assertEqual(raw(204, fd, name, length), 0)
        self.assertEqual(struct.unpack("<I", m.read(length, 4))[0], 16)
        self.assertEqual(struct.unpack("<H", m.read(name, 2))[0], 2)
        server_port = struct.unpack("!H", m.read(name + 2, 2))[0]
        server.sendto(b"reply-udp", ("127.0.0.1", server_port))
        buf = m.alloc(64)
        self.assertEqual(raw(207, fd, buf, 64, 0, name, length), 9)
        self.assertEqual(m.read(buf, 9), b"reply-udp")
        source = m.read(name, 16)
        self.assertEqual(struct.unpack("<H", source[:2])[0], 2)
        self.assertEqual(struct.unpack("!H", source[2:4])[0], port)
        self.assertEqual(socket.inet_ntop(socket.AF_INET, source[4:8]), "127.0.0.1")
        self.assertEqual(raw(207, fd, buf, 64, 0, 0, 0), -11)

        out = m.alloc(8)
        outlen = m.alloc(struct.pack("<I", 8))
        for option, expected in ((3, 2), (39, 2), (38, 17), (4, 0)):
            m.write(outlen, struct.pack("<I", 8))
            self.assertEqual(raw(209, fd, 1, option, out, outlen), 0)
            self.assertEqual(struct.unpack("<I", m.read(out, 4))[0], expected)
            self.assertEqual(struct.unpack("<I", m.read(outlen, 4))[0], 4)
        option_value = m.alloc(struct.pack("<i", 4096))
        self.assertEqual(raw(208, fd, 1, 7, option_value, 4), 0)
        self.assertEqual(raw(208, fd, 1, 2, option_value, 4), 0)
        timeout = m.alloc(struct.pack("<qq", 0, 250_000))
        self.assertEqual(raw(208, fd, 1, 20, timeout, 16), 0)
        m.write(outlen, struct.pack("<I", 16))
        self.assertEqual(raw(209, fd, 1, 20, out, outlen), 0)
        self.assertEqual(struct.unpack("<qq", m.read(out, 16)), (0, 250_000))
        self.assertEqual(raw(208, fd, 1, 20, m.alloc(16), 2), -22)
        self.assertEqual(raw(57, fd), 0)

    def test_tcp_nonblocking_client_and_listener_accept4(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(2)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        m, a, raw = self.make()
        fd = raw(198, 2, 1 | 0x800, 0)
        self.assertGreaterEqual(fd, 10)
        dest = m.alloc(sockaddr4("127.0.0.1", port))
        result = raw(203, fd, dest, 16)
        self.assertIn(result, (0, -115))
        peer, peer_addr = listener.accept()
        self.addCleanup(peer.close)
        self.assertTrue(wait_until(lambda: a.fds[fd]["host"].readiness() & 4))
        err = m.alloc(4)
        errlen = m.alloc(struct.pack("<I", 4))
        self.assertEqual(raw(209, fd, 1, 4, err, errlen), 0)
        self.assertEqual(struct.unpack("<i", m.read(err, 4))[0], 0)
        payload = m.alloc(b"tcp-payload")
        self.assertEqual(raw(206, fd, payload, 11, 0, 0, 0), 11)
        self.assertEqual(peer.recv(32), b"tcp-payload")
        peer.sendall(b"server-data")
        buf = m.alloc(64)
        self.assertTrue(wait_until(lambda: (a.fds[fd]["host"].readiness() & 1)))
        count = raw(207, fd, buf, 64, 0, 0, 0)
        self.assertEqual(count, 11)
        self.assertEqual(m.read(buf, 11), b"server-data")
        remote = m.alloc(128)
        remote_len = m.alloc(struct.pack("<I", 128))
        self.assertEqual(raw(205, fd, remote, remote_len), 0)
        self.assertEqual(struct.unpack("<I", m.read(remote_len, 4))[0], 16)
        sockaddr = m.read(remote, 16)
        self.assertEqual(struct.unpack("!H", sockaddr[2:4])[0], port)
        self.assertEqual(socket.inet_ntop(socket.AF_INET, sockaddr[4:8]), "127.0.0.1")
        self.assertEqual(raw(210, fd, 1), 0)
        self.assertEqual(peer.recv(1), b"")
        peer.close()
        self.assertTrue(wait_until(lambda: (a.fds[fd]["host"].readiness() & 1)))
        self.assertEqual(raw(207, fd, buf, 64, 0, 0, 0), 0)
        self.assertEqual(raw(57, fd), 0)

        # Guest listener: host client connects before guest accept.
        lfd = raw(198, 2, 1 | 0x800, 0)
        local = sockaddr4("127.0.0.1", 0)
        self.assertEqual(raw(200, lfd, m.alloc(local), 16), 0)
        self.assertEqual(raw(201, lfd, 8), 0)
        addr = m.alloc(128)
        addrlen = m.alloc(struct.pack("<I", 128))
        self.assertEqual(raw(204, lfd, addr, addrlen), 0)
        bound_port = struct.unpack("!H", m.read(addr + 2, 2))[0]
        client = socket.create_connection(("127.0.0.1", bound_port), timeout=2)
        self.addCleanup(client.close)
        raw_peer_addr = m.alloc(128)
        raw_peer_len = m.alloc(struct.pack("<I", 128))
        # accept4 with SOCK_NONBLOCK | SOCK_CLOEXEC sets both flags on the new fd.
        cfd = raw(242, lfd, raw_peer_addr, raw_peer_len, 0x800 | 0x80000)
        self.assertGreaterEqual(cfd, 10)
        self.assertTrue(a.fds[cfd]["flags"] & 0x800)
        self.assertEqual(a.fds.flags(cfd), 1)
        self.assertEqual(struct.unpack("<I", m.read(raw_peer_len, 4))[0], 16)
        client.sendall(b"accepted")
        self.assertTrue(wait_until(lambda: (a.fds[cfd]["host"].readiness() & 1)))
        self.assertEqual(raw(207, cfd, buf, 64, 0, 0, 0), 8)
        self.assertEqual(m.read(buf, 8), b"accepted")
        self.assertEqual(raw(206, cfd, m.alloc(b"reply"), 5, 0, 0, 0), 5)
        self.assertEqual(client.recv(16), b"reply")
        self.assertEqual(raw(209, cfd, 1, 3, out_buf := m.alloc(8),
                             out_len := m.alloc(struct.pack("<I", 8))), 0)
        self.assertEqual(struct.unpack("<I", m.read(out_buf, 4))[0], 1)
        self.assertEqual(raw(57, cfd), 0)
        self.assertEqual(raw(57, lfd), 0)

    def test_ipv4_mapped_ipv6_connect_and_sendto(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        m, a, raw = self.make()
        fd = raw(198, 10, 1 | 0x800, 0)
        self.assertGreaterEqual(fd, 10)
        dest = m.alloc(sockaddr6("::ffff:127.0.0.1", port))
        self.assertIn(raw(203, fd, dest, 28), (0, -115))
        peer, _ = listener.accept()
        self.addCleanup(peer.close)
        self.assertTrue(wait_until(lambda: a.fds[fd]["host"].readiness() & 4))
        self.assertEqual(a.fds[fd]["host"].host_domain, 2)
        err = m.alloc(4)
        errlen = m.alloc(struct.pack("<I", 4))
        self.assertEqual(raw(209, fd, 1, 4, err, errlen), 0)
        self.assertEqual(struct.unpack("<i", m.read(err, 4))[0], 0)
        self.assertEqual(raw(206, fd, m.alloc(b"mapped"), 6, 0, 0, 0), 6)
        self.assertEqual(peer.recv(16), b"mapped")
        peer.sendall(b"back")
        buf = m.alloc(16)
        self.assertTrue(wait_until(lambda: a.fds[fd]["host"].readiness() & 1))
        self.assertEqual(raw(207, fd, buf, 16, 0, 0, 0), 4)
        self.assertEqual(m.read(buf, 4), b"back")
        local = m.alloc(64)
        local_len = m.alloc(struct.pack("<I", 64))
        self.assertEqual(raw(204, fd, local, local_len), 0)
        self.assertEqual(struct.unpack("<I", m.read(local_len, 4))[0], 28)
        self.assertEqual(struct.unpack("<H", m.read(local, 2))[0], 10)
        local_address = socket.inet_ntop(socket.AF_INET6, m.read(local + 8, 16))
        self.assertTrue(local_address.startswith("::ffff:127."))
        self.assertEqual(raw(57, fd), 0)

        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(2)
        self.addCleanup(server.close)
        udp_port = server.getsockname()[1]
        udp = raw(198, 10, 2 | 0x800, 0)
        udp_dest = m.alloc(sockaddr6("::ffff:127.0.0.1", udp_port))
        self.assertEqual(raw(206, udp, m.alloc(b"udp-v4"), 6, 0, udp_dest, 28), 6)
        data, sender = server.recvfrom(64)
        self.assertEqual(data, b"udp-v4")
        server.sendto(b"reply", sender)
        name = m.alloc(128)
        name_len = m.alloc(struct.pack("<I", 128))
        buf = m.alloc(64)
        self.assertTrue(wait_until(lambda: a.fds[udp]["host"].readiness() & 1))
        self.assertEqual(raw(207, udp, buf, 64, 0, name, name_len), 5)
        self.assertEqual(m.read(buf, 5), b"reply")
        self.assertEqual(struct.unpack("<I", m.read(name_len, 4))[0], 28)
        self.assertEqual(struct.unpack("<H", m.read(name, 2))[0], 10)
        self.assertEqual(struct.unpack("!H", m.read(name + 2, 2))[0], udp_port)
        self.assertEqual(socket.inet_ntop(socket.AF_INET6, m.read(name + 8, 16)),
                         "::ffff:127.0.0.1")
        self.assertEqual(raw(57, udp), 0)

    def test_blocking_scheduler_socket_epoll_ppoll_and_timeouts(self):
        m, a, raw = self.make(threaded=True)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", 0))
        listener.listen(4)
        listener.settimeout(2)
        self.addCleanup(listener.close)
        lfd = raw(198, 2, 1, 0)
        local = sockaddr4("0.0.0.0", 0)
        self.assertEqual(raw(200, lfd, m.alloc(local), 16), 0)
        self.assertEqual(raw(201, lfd, 8), 0)
        addr = m.alloc(128)
        addrlen = m.alloc(struct.pack("<I", 128))
        self.assertEqual(raw(204, lfd, addr, addrlen), 0)
        port = struct.unpack("!H", m.read(addr + 2, 2))[0]

        holder = {}

        def client():
            time.sleep(0.04)
            connection = socket.create_connection(("127.0.0.1", port), timeout=2)
            holder["client"] = connection
            time.sleep(0.04)
            connection.sendall(b"blocking")
            time.sleep(0.04)
            connection.close()

        thread = threading.Thread(target=client)
        thread.start()
        accepted_addr = m.alloc(128)
        accepted_len = m.alloc(struct.pack("<I", 128))
        cfd = raw(242, lfd, accepted_addr, accepted_len, 0)
        self.assertGreaterEqual(cfd, 10)
        self.assertFalse(a.fds[cfd]["flags"] & 0x800)
        self.assertNotEqual(a.fds.flags(cfd), 1)
        buf = m.alloc(64)
        before = a.clocks[1]
        self.assertEqual(raw(207, cfd, buf, 64, 0, 0, 0), 8)
        self.assertEqual(m.read(buf, 8), b"blocking")
        self.assertGreater(a.clocks[1] - before, 0)
        self.assertLess(a.clocks[1] - before, 900_000_000)
        self.assertEqual(raw(207, cfd, buf, 64, 0, 0, 0), 0)
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(raw(57, cfd), 0)
        self.assertEqual(raw(57, lfd), 0)

        # epoll_wait on a host socket wakes for delayed data and honors timeout.
        host_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        host_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        host_listener.bind(("127.0.0.1", 0))
        host_listener.listen(1)
        host_listener.settimeout(2)
        self.addCleanup(host_listener.close)
        hport = host_listener.getsockname()[1]
        fd = raw(198, 2, 1 | 0x800, 0)
        dest = m.alloc(sockaddr4("127.0.0.1", hport))
        self.assertIn(raw(203, fd, dest, 16), (0, -115))
        conn, _ = host_listener.accept()
        self.addCleanup(conn.close)
        epoll = raw(20, 0x80000)
        interest = m.alloc(struct.pack("<I4xQ", 1, 0xABCD))
        self.assertEqual(raw(21, epoll, 1, fd, interest), 0)
        out = m.alloc(16)

        def send_later():
            time.sleep(0.05)
            conn.sendall(b"epoll-ready")

        thread = threading.Thread(target=send_later)
        thread.start()
        start = a.clocks[1]
        self.assertEqual(raw(22, epoll, out, 1, 1000, 0, 0), 1)
        self.assertEqual(struct.unpack("<I4xQ", m.read(out, 16)), (1, 0xABCD))
        self.assertGreater(a.clocks[1] - start, 0)
        self.assertLess(a.clocks[1] - start, 900_000_000)
        thread.join(2)
        self.assertEqual(raw(207, fd, buf, 64, 0, 0, 0), 11)
        self.assertEqual(m.read(buf, 11), b"epoll-ready")
        start = a.clocks[1]
        self.assertEqual(raw(22, epoll, out, 1, 80, 0, 0), 0)
        self.assertGreater(a.clocks[1] - start, 0)
        self.assertLess(a.clocks[1] - start, 900_000_000)

        # ppoll host wait, then timeout after draining the socket.
        pollfd = m.alloc(struct.pack("<iHH", fd, 1, 0))
        timeout_sec = m.alloc(struct.pack("<qq", 1, 0))

        def send_later2():
            time.sleep(0.04)
            conn.sendall(b"ppoll-ready")

        thread = threading.Thread(target=send_later2)
        thread.start()
        start = a.clocks[1]
        self.assertEqual(raw(73, pollfd, 1, timeout_sec, 0, 0, 0), 1)
        self.assertEqual(struct.unpack("<iHH", m.read(pollfd, 8)), (fd, 1, 1))
        self.assertGreater(a.clocks[1] - start, 0)
        thread.join(2)
        self.assertEqual(raw(207, fd, buf, 64, 0, 0, 0), 11)
        short_timeout = m.alloc(struct.pack("<qq", 0, 80_000_000))
        m.write(pollfd, struct.pack("<iHH", fd, 1, 0))
        start = a.clocks[1]
        self.assertEqual(raw(73, pollfd, 1, short_timeout, 0, 0, 0), 0)
        self.assertEqual(struct.unpack("<iHH", m.read(pollfd, 8)), (fd, 1, 0))
        self.assertGreater(a.clocks[1] - start, 0)
        self.assertLess(a.clocks[1] - start, 900_000_000)

        # pselect6 on a host socket waits in the scheduler and reports the bit.
        fdsize = ((fd // 64) + 2) * 8
        select_set = m.alloc(bytes(fdsize))
        m.write(select_set + (fd // 64) * 8, struct.pack("<Q", 1 << (fd % 64)))
        select_timeout = m.alloc(struct.pack("<qq", 1, 0))

        def send_later3():
            time.sleep(0.04)
            conn.sendall(b"select-ready")

        thread = threading.Thread(target=send_later3)
        thread.start()
        start = a.clocks[1]
        self.assertEqual(raw(72, fd + 1, select_set, 0, 0, select_timeout, 0), 1)
        self.assertEqual(struct.unpack_from("<Q", m.read(select_set + (fd // 64) * 8, 8))[0],
                         1 << (fd % 64))
        self.assertGreater(a.clocks[1] - start, 0)
        thread.join(2)
        self.assertEqual(raw(207, fd, buf, 64, 0, 0, 0), 12)
        self.assertEqual(m.read(buf, 12), b"select-ready")
        m.write(select_set, bytes(fdsize))
        m.write(select_set + (fd // 64) * 8, struct.pack("<Q", 1 << (fd % 64)))
        short_select = m.alloc(struct.pack("<qq", 0, 80_000_000))
        self.assertEqual(raw(72, fd + 1, select_set, 0, 0, short_select, 0), 0)
        self.assertEqual(struct.unpack_from("<Q", m.read(select_set + (fd // 64) * 8, 8))[0], 0)

        # SO_RCVTIMEO on a blocking UDP socket returns EAGAIN after real timeout.
        udp = raw(198, 2, 2, 0)
        self.assertEqual(raw(200, udp, m.alloc(sockaddr4("127.0.0.1", 0)), 16), 0)
        timeout = m.alloc(struct.pack("<qq", 0, 60_000))
        self.assertEqual(raw(208, udp, 1, 20, timeout, 16), 0)
        start = a.clocks[1]
        self.assertEqual(raw(207, udp, buf, 64, 0, 0, 0), -11)
        self.assertGreater(a.clocks[1] - start, 0)
        self.assertLess(a.clocks[1] - start, 900_000_000)
        self.assertEqual(raw(57, udp), 0)
        self.assertEqual(raw(57, fd), 0)
        self.assertEqual(raw(57, epoll), 0)

    def test_readv_writev_sendmsg_recvmsg_and_ipv6(self):
        m, a, raw = self.make()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        fd = raw(198, 2, 1 | 0x800, 0)
        dest = m.alloc(sockaddr4("127.0.0.1", port))
        self.assertIn(raw(203, fd, dest, 16), (0, -115))
        conn, _ = listener.accept()
        self.addCleanup(conn.close)
        self.assertTrue(wait_until(lambda: a.fds[fd]["host"].readiness() & 4))
        first = m.alloc(b"abc")
        second = m.alloc(b"defg")
        iov = m.alloc(struct.pack("<QQQQ", first, 3, second, 4))
        self.assertEqual(raw(66, fd, iov, 2), 7)
        self.assertEqual(conn.recv(16), b"abcdefg")
        buf1 = m.alloc(3)
        buf2 = m.alloc(16)
        riov = m.alloc(struct.pack("<QQQQ", buf1, 3, buf2, 16))
        conn.sendall(b"hello world")
        self.assertTrue(wait_until(lambda: a.fds[fd]["host"].readiness() & 1))
        self.assertEqual(raw(65, fd, riov, 2), 11)
        self.assertEqual(m.read(buf1, 3), b"hel")
        self.assertEqual(m.read(buf2, 8), b"lo world")

        msg_data = m.alloc(b"sendmsg")
        send_iov = m.alloc(struct.pack("<QQ", msg_data, 7))
        send_hdr = m.alloc(struct.pack("<QI4xQQQQI4x", 0, 0, send_iov, 1, 0, 0, 0))
        self.assertEqual(raw(211, fd, send_hdr, 0), 7)
        self.assertEqual(conn.recv(16), b"sendmsg")

        out1 = m.alloc(2)
        out2 = m.alloc(32)
        recv_iov = m.alloc(struct.pack("<QQQQ", out1, 2, out2, 32))
        recv_name = m.alloc(128)
        recv_hdr = m.alloc(struct.pack("<QI4xQQQQI4x", recv_name, 128, recv_iov, 2, 0, 0, 0))
        conn.sendall(b"recvmsg")
        self.assertTrue(wait_until(lambda: a.fds[fd]["host"].readiness() & 1))
        self.assertEqual(raw(212, fd, recv_hdr, 0), 7)
        self.assertEqual(m.read(out1, 2), b"re")
        self.assertEqual(m.read(out2, 5), b"cvmsg")
        self.assertEqual(struct.unpack("<I", m.read(recv_hdr + 8, 4))[0], 16)
        self.assertEqual(struct.unpack("<I", m.read(recv_hdr + 48, 4))[0], 0)
        self.assertEqual(struct.unpack("<Q", m.read(recv_hdr + 40, 8))[0], 0)
        peer = m.read(recv_name, 16)
        self.assertEqual(struct.unpack("!H", peer[2:4])[0], port)
        self.assertEqual(raw(57, fd), 0)

        try:
            host6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            host6.bind(("::1", 0))
        except OSError as error:
            self.skipTest("IPv6 loopback unavailable: " + str(error))
        self.addCleanup(host6.close)
        host6.settimeout(2)
        host6_port = host6.getsockname()[1]
        v6 = raw(198, 10, 2 | 0x800, 0)
        self.assertGreaterEqual(v6, 10)
        self.assertEqual(raw(200, v6, m.alloc(sockaddr6("::1", 0)), 28), 0)
        dest6 = m.alloc(sockaddr6("::1", host6_port))
        self.assertEqual(raw(206, v6, m.alloc(b"v6!"), 3, 0, dest6, 28), 3)
        data, _ = host6.recvfrom(16)
        self.assertEqual(data, b"v6!")
        v6_addr = m.alloc(64)
        v6_len = m.alloc(struct.pack("<I", 64))
        self.assertEqual(raw(204, v6, v6_addr, v6_len), 0)
        self.assertEqual(struct.unpack("<I", m.read(v6_len, 4))[0], 28)
        self.assertEqual(struct.unpack("<H", m.read(v6_addr, 2))[0], 10)
        self.assertEqual(raw(57, v6), 0)

    def test_dns_proxy_protocol_via_guest_socket(self):
        m, a, raw = self.make()
        for path in (b"/dev/socket/dnsproxyd",):
            fd = raw(198, 1, 1 | 0x800, 0)
            raw_path = b"\x01\x00" + path + b"\x00"
            self.assertEqual(raw(203, fd, m.alloc(raw_path), len(raw_path)), 0)
            command = b"getaddrinfo localhost 80 0 2 1 0 0\x00"
            self.assertEqual(raw(64, fd, m.alloc(command), len(command)), len(command))
            buf = m.alloc(4096)
            count = raw(63, fd, buf, 4096)
            self.assertGreater(count, 20)
            response = m.read(buf, count)
            self.assertEqual(response[:4], b"222\0")
            more, flags, family, socktype, protocol, addrlen = struct.unpack_from(">IIIIII", response, 4)
            self.assertEqual((more, family, socktype, protocol, addrlen), (1, 2, 1, 0, 16))
            address = response[28:44]
            self.assertEqual(struct.unpack("!H", address[2:4])[0], 80)
            self.assertEqual(socket.inet_ntop(socket.AF_INET, address[4:8]), "127.0.0.1")
            self.assertEqual(raw(57, fd), 0)
        fd = raw(198, 1, 1 | 0x800, 0)
        abstract = b"\x01\x00\x00dnsproxyd\x00"
        self.assertEqual(raw(203, fd, m.alloc(abstract), len(abstract)), 0)
        self.assertEqual(raw(57, fd), 0)
        fd = raw(198, 1, 1 | 0x800, 0)
        bad = b"not-a-command\x00"
        self.assertEqual(raw(203, fd, m.alloc(b"\x01\x00/dev/socket/dnsproxyd\x00"), 24), 0)
        self.assertEqual(raw(64, fd, m.alloc(bad), len(bad)), len(bad))
        buf = m.alloc(16)
        self.assertEqual(raw(63, fd, buf, 16), 8)
        self.assertFalse(m.read(buf, 4).startswith(b"222"))
        self.assertEqual(raw(57, fd), 0)

    def test_real_bionic_getaddrinfo_uses_dns_proxy(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        source = root / "demo.so"
        source.write_bytes(elf_image(needed=["libc.so"])[0])
        create(root / "work", source)
        with timer_period(sys.platform == "win32"):
            machine, android, loader = Workspace(root / "work").build(environment={
                "allowed_socket_domains": [1, 2, 10],
                "host_network": True,
                "clocks_ns": {"1": 0, "4": 0, "6": 0, "7": 0},
                "missing_property": "empty",
            })
            loader.initialize("primary")
            getaddrinfo = loader.images["libc.so"].address("getaddrinfo")
            host = machine.alloc(b"localhost\0")
            service = machine.alloc(b"80\0")
            hints = machine.alloc(struct.pack("<iiiiI4xQQQ", 0, 2, 1, 0, 0, 0, 0, 0))
            result_ptr = machine.alloc(8)
            status = machine.call(
                getaddrinfo, [host, service, hints, result_ptr],
                timeout=20, max_instructions=200_000_000)
            self.assertEqual(status, 0)
            ai = machine.rq(result_ptr)
            self.assertNotEqual(ai, 0)
            header = machine.read(ai, 48)
            flags, family, socktype, protocol, addrlen = struct.unpack_from("<iiiiI", header, 0)
            self.assertEqual((family, socktype, protocol, addrlen), (2, 1, 0, 16))
            # Bionic's struct addrinfo places ai_addr after ai_canonname.
            address_ptr = struct.unpack_from("<Q", header, 32)[0]
            self.assertNotEqual(address_ptr, 0)
            address = machine.read(address_ptr, 16)
            self.assertEqual(struct.unpack("<H", address[:2])[0], 2)
            self.assertEqual(struct.unpack("!H", address[2:4])[0], 80)
            self.assertEqual(socket.inet_ntop(socket.AF_INET, address[4:8]), "127.0.0.1")
            self.assertTrue(any(item["kind"] == "dns-host-query" for item in machine.substitutions))
            bad_host = machine.alloc(b".invalid\0")
            bad_result = machine.alloc(8)
            bad_status = machine.call(
                getaddrinfo, [bad_host, service, hints, bad_result],
                timeout=20, max_instructions=200_000_000)
            self.assertNotEqual(bad_status, 0)
            self.assertEqual(machine.rq(bad_result), 0)


if __name__ == "__main__":
    unittest.main()
