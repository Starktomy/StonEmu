import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from stonemu.cli import main
from .fixtures import elf_image, jni_onload_image


class CliTests(unittest.TestCase):
    def command(self, args, expected=0):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main([str(value) for value in args])
        self.assertEqual(code, expected, output.getvalue())
        return json.loads(output.getvalue())

    def test_cli_native_plan_report_and_constructor(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            raw, at = elf_image(constructors=True)
            source = root / "fixture.so"
            source.write_bytes(raw)
            init = self.command(["init", root / "work", "--so", source])
            self.assertEqual(init["runtime"]["name"], "api33")
            self.assertEqual(init["runtime"]["auto_dependencies"], [])
            self.assertEqual(self.command(["boot", root / "work"])["runtime"], init["runtime"])
            plan = {"schema": 1, "probes": [{"rva": at["entry"]}],
                "calls": [{"symbol": "add_one", "args": [41]}, {"symbol": "add_one", "args": [9]}]}
            (root / "plan.json").write_text(json.dumps(plan))
            report = self.command(["native", root / "work", "--plan", root / "plan.json", "--report", root / "report.json"])
            self.assertEqual([call["return_value"] for call in report["calls"]], ["0x2a", "0xa"])
            self.assertEqual(len([event for event in report["events"] if event["kind"] == "probe"]), 2)
            self.assertFalse(report["environment_complete"])
            self.assertTrue((root / "report.json").exists())
            self.command(["native", root / "work", "--symbol", "add_one", "--report", root / "report.json"], expected=1)

    def test_cli_runtime_selection(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            source = root / "fixture.so"
            source.write_bytes(elf_image(needed=["libdl.so"])[0])
            for name, count in (("api33", 3), ("none", 1)):
                result = self.command(["init", root / name, "--so", source, "--runtime", name])
                self.assertEqual(result["runtime"]["name"], name)
                self.assertEqual(result["images"], count)
                self.assertEqual(self.command(["boot", root / name])["runtime"], result["runtime"])

    def test_cli_init_copies_java_model(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            source = root / "fixture.so"
            source.write_bytes(elf_image()[0])
            model = root / "java.json"
            model.write_text(json.dumps({"schema": 1, "source": "test", "objects": {}, "methods": []}), encoding="utf-8")
            self.command(["init", root / "work", "--so", source, "--java-model", model])
            self.assertTrue((root / "work" / "java-model.json").exists())
            payload = root / "base.bin"
            payload.write_bytes(b"vfs-fixture")
            self.command(["init", root / "with-vfs", "--so", source,
                          "--vfs-file", f"/data/app/demo/base.apk={payload}"])
            manifest = json.loads((root / "with-vfs" / "workspace.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["vfs_files"][0]["path"], "/data/app/demo/base.apk")
            self.assertEqual(manifest["vfs_files"][0]["size"], 11)
            report = self.command(["boot", root / "with-vfs"])
            self.assertEqual(report["workspace_vfs_files"][0]["path"], "/data/app/demo/base.apk")
            self.assertEqual(report["workspace_vfs_files"][0]["size"], 11)
            self.command(["init", root / "bad-vfs", "--so", source, "--vfs-file", "no-equals"], expected=1)

    def test_cli_jni_call_with_synthetic_registration(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            raw, _ = jni_onload_image()
            source = root / "jni.so"
            source.write_bytes(raw)
            self.command(["init", root / "work", "--so", source])
            plan = {"schema": 1, "source": "synthetic CLI JNI plan", "calls": [{
                "class": "test/Native", "method": "inc", "signature": "(I)I", "args": [41],
                "set_wall_time_ns": 1700000000000000000}]}
            (root / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            report = self.command(["jni-call", root / "work", "--plan", root / "plan.json",
                                   "--instructions", 100000])
            self.assertTrue(report["ok"])
            self.assertEqual(report["mode"], "jni-call")
            self.assertEqual(report["registered_natives"][0]["class"], "test/Native")
            self.assertEqual(report["registered_natives"][0]["method"], "inc")
            self.assertEqual(report["calls"][0]["label"], "JNI_OnLoad")
            self.assertEqual(report["calls"][0]["return_value"], "0x10004")
            self.assertEqual(report["calls"][1]["label"], "jni-call")
            self.assertEqual(report["calls"][1]["jni"]["arguments"], [41])
            self.assertEqual(report["calls"][1]["jni"]["return_value"], 42)
            self.assertIsNone(report["calls"][1]["jni"]["pending_exception"])
            self.assertEqual(report["jni_plan"]["calls"], 1)
            self.assertIn("wall-time-boundary", [item["kind"] for item in report["substitutions"]])
            bad_time = {"schema": 1, "calls": [{"class": "test/Native", "method": "inc",
                                                "signature": "(I)I", "args": [1], "set_wall_time_ns": True}]}
            (root / "bad-time.json").write_text(json.dumps(bad_time), encoding="utf-8")
            failed = self.command(["jni-call", root / "work", "--plan", root / "bad-time.json"], expected=1)
            self.assertIn("set_wall_time_ns", failed["error"])
            bad = {"schema": 2, "calls": []}
            (root / "bad.json").write_text(json.dumps(bad), encoding="utf-8")
            failed = self.command(["jni-call", root / "work", "--plan", root / "bad.json"], expected=1)
            self.assertIn("JNI call plan", failed["error"])
            missing = {"schema": 1, "calls": [{"class": "test/Native", "method": "missing",
                                               "signature": "()V", "args": []}]}
            (root / "missing.json").write_text(json.dumps(missing), encoding="utf-8")
            failed = self.command(["jni-call", root / "work", "--plan", root / "missing.json"], expected=1)
            self.assertIn("not registered", failed["error"])

    def test_cli_generic_reverse_tools(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            raw, at = elf_image(export="add_one")
            first = root / "first.so"
            second = root / "second.so"
            first.write_bytes(raw)
            second.write_bytes(elf_image(export="add_two")[0])
            strings = self.command(["strings", first, "--min-length", "6", "--max-count", "20"])
            self.assertTrue(any(row["text"] == "test.so" for row in strings["strings"]))
            disasm = self.command(["native-disasm", first, "--rva", hex(at["entry"]), "--count", "2"])
            self.assertEqual(disasm["instructions"][0]["mnemonic"], "add")
            pattern = self.command(["scan-pattern", first, "--pattern", "00 04 ?? 91", "--maximum", "2"])
            self.assertGreaterEqual(pattern["count"], 1)
            refs = self.command(["xrefs", first, "--target", hex(at["entry"])])
            self.assertTrue(refs["ok"])
            diff = self.command(["diff", first, second])
            self.assertIn("add_two", diff["exports"]["added"])
            report = root / "tiny.json"
            report.write_text(json.dumps({"ok": True, "calls": [], "events": [{"kind": "probe"}],
                                          "substitutions": [], "deferred_threads": []}))
            summary = self.command(["trace-summary", report])
            self.assertEqual(summary["event_kinds"]["probe"], 1)

    def test_cli_corrupt_input_and_missing_entry(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            source = root / "fixture.so"
            source.write_bytes(elf_image()[0])
            self.command(["init", root / "work", "--so", source])
            self.command(["native", root / "work"], expected=1)
            self.command(["native", root / "work", "--symbol", "add_one", "--rva", "0x2400"], expected=1)
            source.write_bytes(b"\x7fELF")
            self.command(["inspect", source], expected=1)

    def test_external_regression_plugin_loader(self):
        from stonemu.errors import ResearchError
        from stonemu.verify import load_regression_plugin, run_regression_plugin
        with tempfile.TemporaryDirectory(prefix="stonemu-reg-") as temp:
            root = Path(temp)
            plugin = root / "plugin.py"
            plugin.write_text("def verify(workspace):\n    return {'ok': True, 'seen': workspace}\n", encoding="utf-8")
            self.assertEqual(run_regression_plugin("demo", plugin), {"ok": True, "seen": "demo"})
            bad = root / "bad.py"
            bad.write_text("value = 1\n", encoding="utf-8")
            with self.assertRaises(ResearchError):
                load_regression_plugin(bad)

    def test_doctor(self):
        result = self.command(["doctor"])
        self.assertTrue(result["arm64_add"])
        self.assertEqual(result["kernel"], {"backend": "rust", "getpid": True})
        self.assertEqual(result["runtime"]["name"], "api33")
        self.assertIn("libc.so", result["runtime"]["libraries"])
