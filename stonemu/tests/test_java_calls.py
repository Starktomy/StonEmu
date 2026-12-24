"""ABI checks for the test bridge used by the built-in Java model suites."""
import struct

from unicorn import arm64_const as arm

from stonemu.errors import ExecutionError
from .java_calls import JavaCalls, method_id, table_call


class TableCallTests(JavaCalls):
    def test_instance_and_static_lookups_and_jvalue_layout(self):
        m, j = self.m, self.j
        obj = j.object("Example")
        j.register("Example", "mix", "(IFDJ)D", lambda obj, args: sum(args))
        j.register("Example", "mix", "(I)I", lambda obj, args: args[0], static=True)
        slots, arrays = [], []

        def observe(jni, slot):
            slots.append(slot)
            if slot == "CallDoubleMethodA":
                arrays.append((m.reg(0), m.reg(1), m.read(m.reg(3), 32)))

        j.add_dispatch_listener(observe)
        self.assertEqual(self.call(obj, "mix", "(IFDJ)D", 7, 1.25, -2.5, 12), 17.75)
        self.assertEqual(self.static("Example", "mix", "(I)I", -2), -2)
        self.assertEqual(slots, ["FindClass", "GetMethodID", "CallDoubleMethodA",
                                 "FindClass", "GetStaticMethodID", "CallStaticIntMethodA"])
        self.assertEqual(arrays, [(j.env, obj, struct.pack("<i4xf4xdq", 7, 1.25, -2.5, 12))])

    def test_promoted_float_in_direct_and_va_list_calls(self):
        # SharedPreferences.getFloat takes a string and returns the supplied default for a missing key.
        m, j = self.m, self.j
        cls = "android/content/SharedPreferences"
        prefs = self.call(self.ctx, "getSharedPreferences", f"(Ljava/lang/String;I)L{cls};", self.s("p"), 0)
        key, desc = self.s("absent"), "(Ljava/lang/String;F)F"
        _, mid = method_id(j, cls, "getFloat", desc)
        expected = -3.125
        self.assertEqual(self.call(prefs, "getFloat", desc, key, expected), expected)
        bits = int.from_bytes(struct.pack("<d", expected), "little")
        single = int.from_bytes(struct.pack("<f", expected), "little")
        table_call(j, "CallFloatMethod", prefs, mid, key, registers={arm.UC_ARM64_REG_D0: bits})
        self.assertEqual(m.backend.reg_read(arm.UC_ARM64_REG_S0), single)
        gr = m.alloc(struct.pack("<Q", key))
        vr = m.alloc(struct.pack("<d8x", expected))
        va = m.alloc(struct.pack("<QQQii", 0, gr + 8, vr + 16, -8, -16))
        table_call(j, "CallFloatMethodV", prefs, mid, va)
        self.assertEqual(m.backend.reg_read(arm.UC_ARM64_REG_S0), single)
        self.assertEqual(struct.unpack("<ii", m.read(va + 24, 8)), (0, 0))
        m.write(va + 24, struct.pack("<ii", -8, -1))
        with self.assertRaisesRegex(ExecutionError, "invalid AArch64 va_list offsets"):
            table_call(j, "CallFloatMethodV", prefs, mid, va)

    def test_nested_table_call_preserves_outer_fp_register(self):
        m, j = self.m, self.j
        j.register("Example", "twice", "(D)D", lambda obj, args: args[0] * 2, static=True)
        values = []

        def outer(m):
            values.append(self.static("Example", "twice", "(D)D", 3.75))
            return m.backend.reg_read(arm.UC_ARM64_REG_D0)

        result = m.call(m.stub("outer", outer), registers={arm.UC_ARM64_REG_D0: 123})
        self.assertEqual(result, 123)
        self.assertEqual(values, [7.5])
