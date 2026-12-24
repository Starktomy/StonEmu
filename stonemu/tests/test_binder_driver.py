import struct
import tempfile
import unittest
from pathlib import Path

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.kernel import binder
from stonemu.core.machine import MASK64
from stonemu.workspace import Workspace, create
from .fixtures import elf_image


def string16(text):
    data = text.encode("utf-16-le") + b"\0\0"
    return struct.pack("<i", len(text)) + data.ljust((len(data) + 3) & ~3, b"\0")


class Guest:
    def __init__(self, work, domain, pid, uid):
        self.m, self.android, _ = work.build(environment={"pid": pid, "uid": uid}, binder_domain=domain)
        self.svc = 0x100000
        self.m.map(self.svc, 4096, 5, "binder-abi")
        self.m.write(self.svc, bytes.fromhex("010000d4c0035fd6"), force=True)
        self.fd = self.syscall(56, -100, self.m.alloc(b"/dev/binder\0"), 0x80802)
        self.mapping = self.syscall(222, 0, 65536, 1, 0x4002, self.fd, 0)
        self.write_buffer = self.m.alloc(4096)
        self.read_buffer = self.m.alloc(4096)
        self.state = self.m.alloc(48)

    def syscall(self, nr, *args):
        return self.m.call(self.svc, args, registers={UC_ARM64_REG_X8: nr})

    def exchange(self, commands=b"", *, read=True):
        self.m.write(self.write_buffer, commands)
        self.m.write(self.state, struct.pack("<6Q", len(commands), 0, self.write_buffer,
                                            4096 if read else 0, 0, self.read_buffer))
        status = self.syscall(29, self.fd, 0xC0306201, self.state)
        _, sent, _, _, received, _ = struct.unpack("<6Q", self.m.read(self.state, 48))
        if status:
            return status, []
        if sent != len(commands):
            raise AssertionError("Binder write_consumed did not match")
        raw = self.m.read(self.read_buffer, received)
        results = []
        pos = 0
        while pos < len(raw):
            command, = struct.unpack_from("<I", raw, pos)
            length = command >> 16 & 0x3FFF
            results.append((command, raw[pos + 4:pos + 4 + length]))
            pos += 4 + length
        return status, results

    def transaction(self, code, data=b"", *, handle=0, offsets=(), flags=0, reply=False):
        pointer = self.m.alloc(data) if data else 0
        offset_ptr = self.m.alloc(struct.pack(f"<{len(offsets)}Q", *offsets)) if offsets else 0
        entry = binder.TRANSACTION.pack(handle, 0, code, flags, 0, 0, len(data), len(offsets) * 8, pointer, offset_ptr)
        return struct.pack("<I", binder.BC_REPLY if reply else binder.BC_TRANSACTION) + entry

    def lookup(self, name):
        body = struct.pack("<IiI", 0, -1, 0x53595354) + string16("android.os.IServiceManager") + string16(name)
        status, commands = self.exchange(self.transaction(2, body))
        if status:
            raise AssertionError(status)
        message = next(payload for command, payload in commands if command == binder.BR_REPLY)
        _, _, _, _, _, _, _, _, data, _ = binder.TRANSACTION.unpack(message)
        return struct.unpack("<IIQQ", self.m.read(data + 4, 24))[2]


class BinderDriverTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        elf = root / "main.so"
        elf.write_bytes(elf_image()[0])
        create(root / "work", elf)
        work = Workspace(root / "work")
        domain = binder.BinderDomain(shared=True)
        self.server = Guest(work, domain, 2000, 10001)
        self.client = Guest(work, domain, 3000, 10002)
        self.domain = domain

    def test_cross_process_service_callback_and_death_through_driver(self):
        server, client = self.server, self.client
        pointer, cookie = server.m.alloc(8), server.m.alloc(8)
        header = struct.pack("<IiI", 0, -1, 0x53595354) + string16("android.os.IServiceManager")
        prefix = header + string16("stonemu.test")
        published = prefix + struct.pack("<IIQQiii", binder.TYPE_BINDER, 0x100, pointer, cookie, 12, 0, 8)
        status, replies = server.exchange(server.transaction(3, published, offsets=(len(prefix),)))
        self.assertEqual(status, 0)
        self.assertEqual([code for code, _ in replies], [binder.BR_INCREFS, binder.BR_ACQUIRE,
                                                       binder.BR_TRANSACTION_COMPLETE, binder.BR_REPLY])
        self.assertEqual(server.exchange(struct.pack("<I", binder.BC_ENTER_LOOPER), read=False), (0, []))
        handle = client.lookup("stonemu.test")
        self.assertGreater(handle, 0)
        callback_pointer, callback_cookie = client.m.alloc(8), client.m.alloc(8)
        body = struct.pack("<IIQQi", binder.TYPE_BINDER, 0, callback_pointer, callback_cookie, 12) + b"request!"
        status, replies = client.exchange(client.transaction(100, body, handle=handle, offsets=(0,)))
        self.assertEqual(status, 0)
        self.assertEqual([code for code, _ in replies], [binder.BR_INCREFS, binder.BR_ACQUIRE, binder.BR_TRANSACTION_COMPLETE])
        status, replies = server.exchange()
        self.assertEqual(status, 0)
        transaction = next(payload for code, payload in replies if code == binder.BR_TRANSACTION)
        ptr, ck, code, flags, pid, uid, size, offsets_size, data, offsets = binder.TRANSACTION.unpack(transaction)
        self.assertEqual((ptr, ck, code, flags, pid, uid), (pointer, cookie, 100, 0, 3000, 10002))
        self.assertEqual((size, offsets_size, server.m.rq(offsets)), (len(body), 8, 0))
        kind, _, callback_handle, _ = struct.unpack("<IIQQ", server.m.read(data, 24))
        self.assertEqual(kind, binder.TYPE_HANDLE)
        self.assertEqual(server.m.read(data + 28, 8), b"request!")
        self.assertEqual(server.exchange(server.transaction(101, b"callback", handle=callback_handle))[0], 0)
        status, replies = client.exchange()
        self.assertEqual(status, 0)
        call = next(payload for code, payload in replies if code == binder.BR_TRANSACTION)
        ptr, ck, code, _, pid, uid, size, _, data, _ = binder.TRANSACTION.unpack(call)
        self.assertEqual((ptr, ck, code, pid, uid), (callback_pointer, callback_cookie, 101, 2000, 10001))
        self.assertEqual(client.m.read(data, size), b"callback")
        self.assertEqual(client.lookup("missing.service"), 0)
        self.assertEqual(client.exchange(client.transaction(0, b"callback-result", reply=True))[0], 0)
        status, replies = server.exchange()
        self.assertEqual(status, 0)
        call = next(payload for code, payload in replies if code == binder.BR_REPLY)
        *_, size, _, data, _ = binder.TRANSACTION.unpack(call)
        self.assertEqual(server.m.read(data, size), b"callback-result")
        self.assertEqual(server.exchange(server.transaction(0, b"done", reply=True))[0], 0)
        status, replies = client.exchange()
        self.assertEqual(status, 0)
        call = next(payload for code, payload in replies if code == binder.BR_REPLY)
        *_, size, _, data, _ = binder.TRANSACTION.unpack(call)
        self.assertEqual(client.m.read(data, size), b"done")

        death = struct.pack("<IIQ", binder.BC_REQUEST_DEATH_NOTIFICATION, handle, 0x12345678)
        self.assertEqual(client.exchange(death, read=False), (0, []))
        self.assertEqual(server.syscall(57, server.fd), 0)
        status, replies = client.exchange()
        self.assertEqual(status, 0)
        self.assertIn((binder.BR_DEAD_BINDER, struct.pack("<Q", 0x12345678)), replies)
        status, replies = client.exchange(client.transaction(200, handle=handle))
        self.assertEqual(status, 0)
        self.assertIn((binder.BR_DEAD_REPLY, b""), replies)
        self.assertEqual(client.lookup("stonemu.test"), 0)
        self.assertEqual(client.exchange()[0], (-11) & MASK64)
