import struct
import unittest

from unicorn import arm64_const as arm

from stonemu.android.jni import JNI, Jni
from stonemu.android.runtime import Android
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ArtifactError, ExecutionError, Unsupported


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
            return j.dispatch("GetVersion")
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
        m, j = self.m, self.j
        j.class_hierarchy["Child"] = ("Base",)
        j.known_classes.update(("Base", "Child"))
        obj = j.object("Child")
        ref = m.call(m.rq(j.table + JNI["NewGlobalRef"] * 8), [j.env, obj])
        self.assertEqual(j.encode_argument("LBase;", {"handle": hex(ref)}), obj)
        with self.assertRaises(ArtifactError):
            j.encode_argument("Ljava/lang/String;", {"handle": obj})
        with self.assertRaises(ArtifactError):
            j.encode_argument("[Ljava/lang/String;", {"array": [{"handle": obj}]})
        j.register("Base", "<init>", "()V", lambda obj, args: None)
        with self.assertRaises(Unsupported):
            j._invoke(j.method("Child", "<init>", "()V"), obj, [])
        mid = j.method("Base", "value", "()I")
        j.register("Base", "value", "()I", lambda obj, args: 1)
        self.assertEqual(j._invoke(mid, obj, []), 1)
        j.register("Child", "value", "()I", lambda obj, args: 2)
        self.assertEqual(j._invoke(mid, obj, []), 2)
        nonvirtual = m.rq(j.table + JNI["CallNonvirtualIntMethodA"] * 8)
        self.assertEqual(m.call(nonvirtual, [j.env, obj, j.class_handle("Base"), mid, 0]), 1)

    def test_method_ids_and_new_object_require_matching_constructor(self):
        m, j = self.m, self.j
        new = m.rq(j.table + JNI["NewObjectA"] * 8)
        cls = j.class_handle("Child")
        j.register("Child", "<init>", "()V", lambda obj, args: None)
        constructor = j.method("Child", "<init>", "()V")
        self.assertEqual(constructor, j.method("Child", "<init>", "()V"))
        self.assertEqual(j.get(m.call(new, [j.env, cls, constructor, 0]))["class"], "Child")
        for bad in (0, j.method("Base", "<init>", "()V"), j.method("Child", "run", "()V"),
                    j.method("Child", "<init>", "()I"), j.method("Child", "<init>", "()V", static=True)):
            with self.assertRaisesRegex(ExecutionError, "constructor"):
                m.call(new, [j.env, cls, bad, 0])
