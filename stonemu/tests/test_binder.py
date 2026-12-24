import unittest

from stonemu.android.runtime import Android
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine, MASK64
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.snapshot import RuntimeCheckpoint


class BinderTests(unittest.TestCase):
    def setUp(self):
        self.m = m = Machine()
        self.a = Android(m, {"binder_services": {"demo": {"descriptor": "test.IDemo", "transactions": {
            "1": {"request_hex": "07000000", "reply_hex": "2a000000"},
            "2": {"oneway": True}, "3": {"status": -32}}}}})
        self.a.loader = self.loader = Loader(m, self.a)
        self.name = m.alloc(b"demo\0")
        self.inp = m.alloc(16)
        self.out = self.inp + 8
        self.service = self.call("AServiceManager_checkService", self.name)
        cb = m.stub("unused", lambda m: 0)
        self.cls = self.call("AIBinder_Class_define", m.alloc(b"test.IDemo\0"), cb, cb, cb)

    def call(self, name, *args):
        return self.m.call(self.a.resolve(name), args)

    def test_services_and_refs(self):
        call, m = self.call, self.m
        self.assertIsNone(Android(Machine()).resolve("AServiceManager_getService"))
        handle = call("dlopen", m.alloc(b"libbinder_ndk.so\0"), 2)
        self.assertEqual(call("dlsym", handle, m.alloc(b"AIBinder_transact\0")), self.a.resolve("AIBinder_transact"))
        self.assertEqual(call("AServiceManager_waitForService", m.alloc(b"absent\0")), 0)
        self.assertEqual(call("AServiceManager_getService", self.name), self.service)
        self.assertEqual(call("AIBinder_debugGetRefCount", self.service), 2)
        self.assertEqual(call("AIBinder_prepareTransaction", self.service, self.inp), (-38) & MASK64)
        call("AIBinder_decStrong", self.service)
        self.assertTrue(call("AIBinder_isAlive", self.service))
        call("AIBinder_decStrong", self.service)
        self.assertFalse(call("AIBinder_isAlive", self.service))
        self.assertNotEqual(call("AServiceManager_getService", self.name), self.service)

    def test_exact_request_consumption_status_and_replay(self):
        call, m = self.call, self.m
        self.assertEqual(call("AIBinder_associateClass", self.service, self.cls), 1)
        for code, value, flags, status in ((1, 7, 0, 0), (1, 8, 0, -22), (2, None, 1, 0),
                                          (3, None, 0, -32), (4, None, 0, -74)):
            self.assertEqual(call("AIBinder_prepareTransaction", self.service, self.inp), 0)
            parcel = m.rq(self.inp)
            if value is not None:
                self.assertEqual(call("AParcel_writeInt32", parcel, value), 0)
            self.assertEqual(call("AIBinder_transact", self.service, code, self.inp, self.out, flags), status & MASK64)
            self.assertFalse(m.rq(self.inp))
            with self.assertRaisesRegex(ExecutionError, "consumed"):
                call("AParcel_getDataSize", parcel)
            reply = m.rq(self.out)
            if not flags and not status:
                self.assertTrue(reply)
                checkpoint = RuntimeCheckpoint(self.loader)
                for _ in range(2):
                    self.assertEqual(call("AParcel_readInt32", reply, self.inp), 0)
                    self.assertEqual(m.rq(self.inp), 42)
                    self.assertEqual(call("AParcel_readInt32", reply, self.inp), (-61) & MASK64)
                    call("AParcel_delete", reply)
                    checkpoint.restore()
                call("AParcel_delete", reply)
            else:
                self.assertFalse(reply)
        self.assertEqual(self.a.binder.size, 0)

    def test_parcel_alignment_and_utf8_allocator(self):
        call, m = self.call, self.m
        p = call("AParcel_create")
        text = "测试😀".encode()
        self.assertEqual(call("AParcel_writeString", p, m.alloc(text), len(text)), 0)
        self.assertEqual(call("AParcel_writeInt64", p, 999), 0)
        self.assertEqual(call("AParcel_getDataSize", p), 24)
        self.assertEqual(call("AParcel_setDataPosition", p, 0), 0)
        def allocate(m):
            m.wq(m.reg(2), m.reg(0))
            return 1
        output = m.alloc(64)
        self.assertEqual(call("AParcel_readString", p, output, m.stub("allocate", allocate)), 0)
        self.assertEqual(m.cstr(output), text)
        self.assertEqual(call("AParcel_readInt64", p, output), 0)
        self.assertEqual(m.rq(output), 999)
        with self.assertRaises(ArtifactError):
            Android(Machine(), {"binder_services": {"bad": {"descriptor": "x",
                                    "transactions": {"1": {"reply_hex": "ff"}}}}})
