import struct
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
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

    def transaction(self, code, data=b"", *, handle=0, offsets=(), flags=0, reply=False, buffers_size=None):
        pointer = self.m.alloc(data) if data else 0
        offset_ptr = self.m.alloc(struct.pack(f"<{len(offsets)}Q", *offsets)) if offsets else 0
        entry = binder.TRANSACTION.pack(handle, 0, code, flags, 0, 0, len(data), len(offsets) * 8, pointer, offset_ptr)
        if buffers_size is not None:
            command = binder.BC_REPLY_SG if reply else binder.BC_TRANSACTION_SG
            return struct.pack("<I", command) + entry + struct.pack("<Q", buffers_size)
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

    def publish(self):
        server = self.server
        header = struct.pack("<IiI", 0, -1, 0x53595354) + string16("android.os.IServiceManager")
        prefix = header + string16("stonemu.files")
        body = prefix + binder.FLAT_OBJECT.pack(binder.TYPE_BINDER, 0x100, server.m.alloc(8), server.m.alloc(8))
        body += struct.pack("<iii", 12, 0, 8)
        self.assertEqual(server.exchange(server.transaction(3, body, offsets=(len(prefix),)))[0], 0)
        self.assertEqual(server.exchange(struct.pack("<I", binder.BC_ENTER_LOOPER), read=False), (0, []))
        return self.client.lookup("stonemu.files")

    def test_ioctl_checks_version_ranges_and_consumed_offsets_before_writing(self):
        guest = self.client
        state = guest.state
        self.assertEqual(guest.syscall(29, guest.fd, binder.BINDER_VERSION, state), 0)
        self.assertEqual(guest.m.read(state, 4), struct.pack("<I", 8))
        self.assertEqual(guest.syscall(29, guest.fd, binder.BINDER_VERSION, guest.svc), -14 & MASK64)
        self.assertEqual(guest.syscall(29, guest.fd, binder.BINDER_ENABLE_ONEWAY_SPAM_DETECTION, state),
                         -22 & MASK64)
        self.assertEqual(guest.syscall(222, 0, 4096, 1, 0x4002, guest.fd, 0), -16 & MASK64)
        for fields, error in (((4, 5, guest.write_buffer, 0, 0, 0), 22),
                              ((4, 0, MASK64 - 1, 0, 0, 0), 14),
                              ((0, 0, 0, 4, 0, guest.svc), 14)):
            initial = struct.pack("<6Q", *fields)
            guest.m.write(state, initial)
            self.assertEqual(guest.syscall(29, guest.fd, binder.BINDER_WRITE_READ, state), -error & MASK64)
            self.assertEqual(guest.m.read(state, 48), initial)

    def test_local_endpoint_allows_another_machine_to_enter_binder(self):
        with ThreadPoolExecutor(max_workers=1) as pool:
            def nested(process, code, reader, flags):
                found = pool.submit(self.server.lookup, "test.nested").result(timeout=5)
                return binder.ParcelWriter().int(found).finish()

            self.domain.service("test.nested", "test.INested", nested)
            handle = self.client.lookup("test.nested")
            body = struct.pack("<IiI", 0, -1, 0x53595354) + string16("test.INested")
            status, commands = self.client.exchange(self.client.transaction(1, body, handle=handle))
            self.assertEqual(status, 0)
            reply = next(data for code, data in commands if code == binder.BR_REPLY)
            *_, ptr, _ = binder.TRANSACTION.unpack(reply)
            self.assertGreater(struct.unpack("<ii", self.client.m.read(ptr, 8))[1], 0)

    def test_bad_suffix_does_not_delay_or_replay_consumed_oneway(self):
        seen = []

        def observe(process, code, reader, flags):
            seen.append(code)
            return binder.Parcel()

        self.domain.service("test.observe", "test.IObserve", observe)
        handle = self.client.lookup("test.observe")
        body = struct.pack("<IiI", 0, -1, 0x53595354) + string16("test.IObserve")
        command = self.client.transaction(7, body, handle=handle, flags=binder.TF_ONE_WAY)
        self.assertEqual(self.client.exchange(command + b"x", read=False)[0], -22 & MASK64)
        self.assertEqual(seen, [7])
        self.assertEqual(self.client.m.rq(self.client.state + 8), len(command))
        self.assertEqual(self.client.exchange(), (0, [(binder.BR_TRANSACTION_COMPLETE, b"")]))
        self.assertEqual(seen, [7])

    def test_system_oneway_preserves_binder_objects_and_sender_identity(self):
        self.publish()
        node = self.domain.services["stonemu.files"][0]
        descriptor = "android.app.IApplicationThread"
        payload = binder.ParcelWriter(exception=False).int(42).binder(node).finish()
        self.domain.send_oneway(node, descriptor, 53, payload)
        status, commands = self.server.exchange()
        self.assertEqual(status, 0)
        raw = next(value for code, value in commands if code == binder.BR_TRANSACTION)
        target, cookie, code, flags, sender, uid, size, offsets_size, data, offsets = binder.TRANSACTION.unpack(raw)
        self.assertEqual((target, cookie, code, flags, sender, uid),
                         (node.pointer, node.cookie, 53, binder.TF_ONE_WAY, 0, 1000))
        self.assertEqual(offsets_size, 8)
        header = struct.pack("<IiI", 0, -1, 0x53595354) + string16(descriptor) + struct.pack("<i", 42)
        actual = self.server.m.read(data, size)
        self.assertEqual(actual[:len(header)], header)
        self.assertEqual(self.server.m.rq(offsets), len(header))
        self.assertEqual(binder.FLAT_OBJECT.unpack_from(actual, len(header)),
                         (binder.TYPE_BINDER, node.flags, node.pointer, node.cookie))

    def test_file_descriptor_transfer_shares_offset_and_mapping(self):
        server, client = self.server, self.client
        handle = self.publish()
        client.android.add_file("/data/local/tmp/binder-shared", b"abcdef" + bytes(4096 - 6))
        fd = client.syscall(56, -100, client.m.alloc(b"/data/local/tmp/binder-shared\0"), 2)
        self.assertEqual(client.syscall(62, fd, 2, 0), 2)
        original = client.syscall(222, 0, 4096, 3, 1, fd, 0)
        body = binder.FLAT_OBJECT.pack(binder.TYPE_FD, 0, fd, 0)
        self.assertEqual(client.exchange(client.transaction(100, body, handle=handle, offsets=(0,),
                                                           flags=binder.TF_ACCEPT_FDS))[0], 0)
        status, replies = server.exchange()
        self.assertEqual(status, 0)
        txn = next(payload for code, payload in replies if code == binder.BR_TRANSACTION)
        *_, data, _ = binder.TRANSACTION.unpack(txn)
        kind, _, received_fd, _ = binder.FLAT_OBJECT.unpack(server.m.read(data, 24))
        self.assertEqual(kind, binder.TYPE_FD)
        self.assertEqual(server.syscall(25, received_fd, 1), 1)  # F_GETFD, FD_CLOEXEC
        output = server.m.alloc(8)
        self.assertEqual(server.syscall(63, received_fd, output, 2), 2)
        self.assertEqual(server.m.read(output, 2), b"cd")
        self.assertEqual(client.syscall(62, fd, 0, 1), 4)
        mapped = server.syscall(222, 0, 4096, 3, 1, received_fd, 0)
        server.m.write(mapped + 4, b"XY")
        self.assertEqual(client.m.read(original + 4, 2), b"XY")
        self.assertEqual(client.syscall(57, fd), 0)
        self.assertEqual(server.syscall(63, received_fd, output, 2), 2)
        self.assertEqual(server.m.read(output, 2), b"XY")
        reply = binder.FLAT_OBJECT.pack(binder.TYPE_FD, 0, received_fd, 0)
        self.assertEqual(server.exchange(server.transaction(0, reply, offsets=(0,), reply=True))[0], 0)
        self.assertEqual(server.syscall(57, received_fd), 0)
        status, replies = client.exchange()
        self.assertEqual(status, 0)
        txn = next(payload for code, payload in replies if code == binder.BR_REPLY)
        *_, data, _ = binder.TRANSACTION.unpack(txn)
        _, _, fd, _ = binder.FLAT_OBJECT.unpack(client.m.read(data, 24))
        self.assertEqual(client.syscall(62, fd, 0, 1), 6)
        self.assertEqual(client.syscall(57, fd), 0)
        self.assertFalse(self.domain.file_transfers)

    def test_scatter_gather_nested_pointer_and_fd_array_lifetime(self):
        server, client = self.server, self.client
        handle = self.publish()
        pair = client.m.alloc(8)
        self.assertEqual(client.syscall(59, pair, 0x800), 0)
        read_fd, write_fd = struct.unpack("<II", client.m.read(pair, 8))
        self.assertEqual(client.syscall(64, write_fd, client.m.alloc(b"pipe"), 4), 4)
        self.assertEqual(client.syscall(57, write_fd), 0)
        child = client.m.alloc(b"child\0")
        parent = client.m.alloc(struct.pack("<QII", child, read_fd, 0))
        body = binder.BUFFER_OBJECT.pack(binder.TYPE_PTR, 0, parent, 16, 0, 0)
        body += binder.BUFFER_OBJECT.pack(binder.TYPE_PTR, 1, child, 6, 0, 0)
        body += binder.FD_ARRAY_OBJECT.pack(binder.TYPE_FDA, 0, 1, 0, 8)
        self.assertEqual(client.exchange(client.transaction(101, body, handle=handle, offsets=(0, 40, 80),
                                                           flags=1, buffers_size=24))[0], 0)
        # The queued FD reference keeps the read endpoint alive after sender close.
        self.assertEqual(client.syscall(57, read_fd), 0)
        status, replies = server.exchange()
        self.assertEqual(status, 0)
        txn = next(payload for code, payload in replies if code == binder.BR_TRANSACTION)
        *_, data, offsets = binder.TRANSACTION.unpack(txn)
        self.assertEqual(struct.unpack("<3Q", server.m.read(offsets, 24)), (0, 40, 80))
        parent = binder.BUFFER_OBJECT.unpack(server.m.read(data, 40))[2]
        child = binder.BUFFER_OBJECT.unpack(server.m.read(data + 40, 40))[2]
        self.assertEqual(server.m.rq(parent), child)
        self.assertEqual(server.m.read(child, 6), b"child\0")
        received_fd, = struct.unpack("<I", server.m.read(parent + 8, 4))
        out = server.m.alloc(4)
        self.assertEqual(server.syscall(63, received_fd, out, 4), 4)
        self.assertEqual(server.m.read(out, 4), b"pipe")
        self.assertEqual(server.syscall(63, received_fd, out, 4), 0)
        self.assertEqual(server.exchange(struct.pack("<IQ", binder.BC_FREE_BUFFER, data), read=False), (0, []))
        self.assertEqual(server.syscall(63, received_fd, out, 4), (-9) & MASK64)
        self.assertFalse(self.domain.file_transfers)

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
