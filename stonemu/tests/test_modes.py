import unittest

from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.core.machine import Machine
from stonemu.errors import ArtifactError, ExecutionError, Unsupported
from stonemu.mode import COMPAT, STRICT, resolve_mode
from .java_calls import call_java


class ModeTests(unittest.TestCase):
    def test_resolve_mode(self):
        self.assertEqual(resolve_mode({}), STRICT)
        self.assertEqual(resolve_mode({"mode": "strict"}), STRICT)
        self.assertEqual(resolve_mode({"mode": "compat"}), COMPAT)
        for bad in ({"mode": "unknown"}, {"mode": True}, {"mode": None}):
            with self.assertRaises(ArtifactError):
                resolve_mode(bad)
        with self.assertRaises(ArtifactError):
            Android(Machine(), {"mode": "permissive"})

    def test_syscall_strict_and_compat(self):
        strict_machine, compatible_machine = Machine(), Machine()
        strict = Android(strict_machine, {})
        compatible = Android(compatible_machine, {"mode": "compat"})
        strict_machine.set_reg(8, 9999)
        compatible_machine.set_reg(8, 9999)
        with self.assertRaises(Unsupported):
            strict.handle(strict_machine)
        self.assertEqual(compatible.handle(compatible_machine), -38)
        self.assertEqual(compatible_machine.substitutions[-1]["kind"], "compat-unmodeled-syscall")
        self.assertEqual(compatible_machine.substitutions[-1]["number"], 9999)

    def test_unresolved_import_strict_and_compat(self):
        strict_machine, compatible_machine = Machine(), Machine()
        strict_android = Android(strict_machine, {})
        compatible_android = Android(compatible_machine, {"mode": "compat"})
        strict_stub = strict_android.unresolved("missing_import")
        compatible_stub = compatible_android.unresolved("missing_import")
        with self.assertRaises(ExecutionError):
            strict_machine.call(strict_stub, [])
        self.assertEqual(compatible_machine.call(compatible_stub, []), 0)
        self.assertEqual(compatible_machine.substitutions[-1]["kind"], "compat-unmodeled-import")
        self.assertEqual(compatible_machine.substitutions[-1]["name"], "missing_import")

    def test_java_method_strict_and_compat(self):
        strict_machine, compatible_machine = Machine(), Machine()
        strict_jni = Jni(strict_machine)
        compatible_jni = Jni(compatible_machine, mode="compat")
        with self.assertRaisesRegex(ExecutionError, "Unsupported: Java method not supplied"):
            call_java(strict_jni, "test/Unknown", "value", "(I)I", [7])
        self.assertEqual(call_java(compatible_jni, "test/Unknown", "value", "(I)I", [7]), 0)
        self.assertEqual(compatible_machine.substitutions[-1]["kind"], "compat-java-default")
        self.assertEqual(compatible_machine.substitutions[-1]["class_name"], "test/Unknown")

    def test_java_condition_strict_and_compat(self):
        model = {
            "schema": 1, "source": "conditioned method",
            "methods": [{
                "class": "test/Api", "name": "query", "signature": "(I)I", "static": True,
                "when": [{"index": 0, "equals": 1}], "action": {"kind": "constant", "value": 7},
            }],
        }
        strict_machine, compatible_machine = Machine(), Machine()
        strict_jni = Jni(strict_machine)
        compatible_jni = Jni(compatible_machine, mode="compat")
        strict_jni.load_model(model)
        compatible_jni.load_model(model)
        for jni in (strict_jni, compatible_jni):
            self.assertEqual(call_java(jni, "test/Api", "query", "(I)I", [1]), 7)
        with self.assertRaisesRegex(ExecutionError, "Java model method has no matching condition"):
            call_java(strict_jni, "test/Api", "query", "(I)I", [2])
        self.assertEqual(call_java(compatible_jni, "test/Api", "query", "(I)I", [2]), 0)
        self.assertEqual(compatible_machine.substitutions[-1]["kind"], "compat-java-condition-default")


if __name__ == "__main__":
    unittest.main()
