import struct
import unittest

from unicorn import arm64_const as arm

from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ArtifactError, ExecutionError
from .java_calls import method_id, table_call


class NestedJniTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.a = Android(self.m, {"single_thread": True, "thread_stack_size": 0x4000})
        self.a.jni = self.j = Jni(self.m, single_thread=True)

    def test_nested_floating_returns_and_outer_registers(self):
        m, j = self.m, self.j
        m.map(0x100000, PAGE, 5, "identity")
        m.write(0x100000, bytes.fromhex("c0035fd6"), force=True)
        values = []
        def outer(m):
            for desc in ("(D)D", "(F)F"):
                j.natives["C", "id", desc] = 0x100000
                values.append(j.call_native("C", "id", desc, [3.25])["return_value"])
            return m.backend.reg_read(arm.UC_ARM64_REG_D0)
        self.assertEqual(m.call(m.stub("outer", outer), registers={arm.UC_ARM64_REG_D0: 91}), 91)
        self.assertEqual(values, [3.25, 3.25])

    def test_worker_stack_and_environment(self):
        m, j = self.m, self.j
        adjacent = m.mmap_anonymous(0x20000, 3)
        observed = []
        def inner(m):
            sp = m.backend.reg_read(arm.UC_ARM64_REG_SP)
            observed.append((m.active_stack[0] <= sp < m.active_stack[1], m.rq(sp), m.rq(sp + 8)))
            self.assertEqual(m.reg(0), j.current_env())
            self.assertNotEqual(m.reg(0), j.env)
            return table_call(j, "GetVersion")
        desc = "(IIIIIIIDDDDDDDDD)I"
        j.natives["C", "run", desc] = m.stub("inner", inner)
        def worker(m):
            return j.call_native("C", "run", desc, [1] * 6 + [77] + [2.5] * 9)["return_value"]
        out = m.alloc(8)
        m.call(self.a.resolve("pthread_create"), [out, 0, m.stub("worker", worker), 0])
        self.assertEqual(self.a.run_deferred_threads()[0]["return_value"], "0x10006")
        self.assertEqual(observed, [(True, 77, int.from_bytes(struct.pack("<d", 2.5), "little"))])
        self.assertEqual(m.read(adjacent, 0x20000), bytes(0x20000))
        self.assertEqual(m.active_stack, (m.stack, m.stack + m.stack_size))
        with self.assertRaisesRegex(ExecutionError, "stack window"):
            m.call(m.stub("low", worker), stack_pointer=m.stack + 64)

    def test_handle_type_and_method_dispatch(self):
        j = self.j
        j.class_hierarchy["Child"] = ("Base",)
        j.known_classes.update(("Base", "Child"))
        obj = j.object("Child")
        ref = table_call(j, "NewGlobalRef", obj)
        self.assertEqual(j.encode_argument("LBase;", {"handle": hex(ref)}), obj)
        with self.assertRaises(ArtifactError):
            j.encode_argument("Ljava/lang/String;", {"handle": obj})
        with self.assertRaises(ArtifactError):
            j.encode_argument("[Ljava/lang/String;", {"array": [{"handle": obj}]})
        j.register("Base", "<init>", "()V", lambda obj, args: None)
        cls, constructor = method_id(j, "Child", "<init>", "()V")
        with self.assertRaisesRegex(ExecutionError, "Unsupported: Java method not supplied"):
            table_call(j, "NewObjectA", cls, constructor, 0)
        base, mid = method_id(j, "Base", "value", "()I")
        j.register("Base", "value", "()I", lambda obj, args: 1)
        self.assertEqual(table_call(j, "CallIntMethodA", obj, mid, 0), 1)
        j.register("Child", "value", "()I", lambda obj, args: 2)
        self.assertEqual(table_call(j, "CallIntMethodA", obj, mid, 0), 2)
        self.assertEqual(table_call(j, "CallNonvirtualIntMethodA", obj, base, mid, 0), 1)

    def test_method_ids_and_new_object_require_matching_constructor(self):
        j = self.j
        j.register("Child", "<init>", "()V", lambda obj, args: None)
        cls, constructor = method_id(j, "Child", "<init>", "()V")
        self.assertEqual((cls, constructor), method_id(j, "Child", "<init>", "()V"))
        self.assertEqual(j.get(table_call(j, "NewObjectA", cls, constructor, 0))["class"], "Child")
        for bad in (0, method_id(j, "Base", "<init>", "()V")[1], method_id(j, "Child", "run", "()V")[1],
                    method_id(j, "Child", "<init>", "()I")[1], method_id(j, "Child", "<init>", "()V", static=True)[1]):
            with self.subTest(method=bad), self.assertRaisesRegex(ExecutionError, "constructor"):
                table_call(j, "NewObjectA", cls, bad, 0)
