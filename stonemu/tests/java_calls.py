"""Exercise the public JNI function table with AArch64 jvalue arrays."""
import struct
import unittest

from unicorn import arm64_const as arm

from stonemu.android.builtin_models import install_builtin_models
from stonemu.android.jni import JNI, Jni
from stonemu.android.runtime import Android
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine


class JavaCalls(unittest.TestCase):
    def setUp(self):
        self.build()

    def build(self, env=None, options=None):
        self.m = Machine()
        self.a = Android(self.m, {"single_thread": True, "uid": 13456, **(env or {})})
        self.a.loader = self.loader = Loader(self.m, self.a)
        self.install(options)

    def install(self, options=None):
        self.a.jni = self.j = Jni(self.m, single_thread=True)
        install_builtin_models(self.m, self.a, self.j, options=options)
        self.ctx = self.j.named_object("context")
        self.s = self.j.string

    def call(self, obj, name, desc, *args, owner=None, static=False):
        m, j = self.m, self.j
        ret = desc.split(")")[1]
        kind = {"I": "Int", "J": "Long", "Z": "Boolean", "F": "Float", "V": "Void"}.get(ret, "Object")
        slot = "Call" + ("Static" if static else "") + kind + "MethodA"
        method = j.method(owner or j.get(obj)["class"], name, desc, static=static)
        packed = m.alloc(b"".join(struct.pack("<Q", value & ((1 << 64) - 1)) for value in args)) if args else 0
        try:
            result = m.call(m.rq(j.table + JNI[slot] * 8), [j.current_env(), obj, method, packed])
            if ret == "F":
                return struct.unpack("<f", struct.pack("<I", m.backend.reg_read(arm.UC_ARM64_REG_S0)))[0]
            if ret == "I":
                return (result + 2**31) % 2**32 - 2**31
            return result
        finally:
            if packed:
                m.free(packed)

    def static(self, cls, name, desc, *args):
        return self.call(self.j.class_handle(cls), name, desc, *args, owner=cls, static=True)
