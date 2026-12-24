"""Exercise the public JNI function table with AArch64 jvalue arrays."""
import struct
import unittest

from unicorn import arm64_const as arm

from stonemu.android.builtin_models import install_builtin_models
from stonemu.android.jni import JNI, Jni, signature
from stonemu.android.runtime import Android
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine


def table_call(jni, slot, *args, registers=None):
    """Follow JNIEnv* to the guest table, including inside a running worker stub."""
    m, env = jni.m, jni.current_env()
    address = m.rq(m.rq(env) + JNI[slot] * 8)
    if m._running:
        sp = m.nested_stack_pointer(max(0, len(args) + 1 - 8) * 8)
        return m.call_nested(address, [env, *args], stack_pointer=sp, registers=registers,
                             reset_registers=True)
    return m.call(address, [env, *args], registers=registers)


def method_id(jni, cls, name, desc, *, static=False):
    """Return jclass and jmethodID using the same lookups as native code."""
    owner = cls.encode() + b"\0"
    member = name.encode() + b"\0"
    strings = jni.m.alloc(owner + member + desc.encode() + b"\0")
    try:
        clazz = table_call(jni, "FindClass", strings)
        slot = "GetStaticMethodID" if static else "GetMethodID"
        method = table_call(jni, slot, clazz, strings + len(owner), strings + len(owner) + len(member))
        return clazz, method
    finally:
        jni.m.free(strings)


_KINDS = dict(zip("ZBCSIJFDV", ("Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double", "Void")))
_WIDTHS = {"Z": 1, "B": 1, "C": 2, "S": 2, "I": 4, "J": 8}


def _jvalue(param, value):
    if param == "F":
        return struct.pack("<f4x", value)
    if param == "D":
        return struct.pack("<d", value)
    width = _WIDTHS.get(param, 8)
    return struct.pack("<Q", value & ((1 << (width * 8)) - 1))


def call_java(jni, cls, name, desc, args=(), *, obj=None):
    """Call a static or instance method through the corresponding Call*MethodA slot."""
    params, ret = signature(desc)
    if len(args) != len(params):
        raise ValueError("wrong JNI argument count for " + name + desc)
    static = obj is None
    clazz, method = method_id(jni, cls, name, desc, static=static)
    slot = "Call" + ("Static" if static else "") + _KINDS.get(ret, "Object") + "MethodA"
    m = jni.m
    data = b"".join(_jvalue(p, v) for p, v in zip(params, args))
    packed = m.alloc(data) if data else 0
    try:
        result = table_call(jni, slot, clazz if static else obj, method, packed)
        if ret in ("F", "D"):
            bits = (int(m.last_nested_report["return_d0"], 16) if m._running
                    else m.backend.reg_read(arm.UC_ARM64_REG_D0))
            return struct.unpack_from("<f" if ret == "F" else "<d", struct.pack("<Q", bits))[0]
        if ret in _WIDTHS:
            raw = result.to_bytes(8, "little")[:_WIDTHS[ret]]
            return int.from_bytes(raw, "little", signed=ret in "BSIJ")
        if ret != "V" and result:
            jni.get(result)
        return result
    finally:
        if packed:
            m.free(packed)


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

    def call(self, obj, name, desc, *args, owner=None):
        return call_java(self.j, owner or self.j.get(obj)["class"], name, desc, args, obj=obj)

    def assert_java_exception(self, expected):
        self.assertEqual(table_call(self.j, "ExceptionCheck"), 1)
        thrown = table_call(self.j, "ExceptionOccurred")
        table_call(self.j, "ExceptionClear")
        self.assertEqual(table_call(self.j, "ExceptionCheck"), 0)
        self.assertEqual(table_call(self.j, "GetObjectClass", thrown), self.j.class_handle(expected))

    def static(self, cls, name, desc, *args):
        return call_java(self.j, cls, name, desc, args)
