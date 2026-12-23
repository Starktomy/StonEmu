import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.cli import main as cli_main
from stonemu.core.elf import Elf
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine
from .fixtures import jni_onload_image


def canonical_bytes(document):
    return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


class DeterminismTests(unittest.TestCase):
    def test_same_synthetic_elf_two_fresh_runs_byte_identical(self):
        raw, _ = jni_onload_image()

        def run_once():
            machine = Machine()
            android = Android(machine, {
                "mode": "strict", "seed": 7, "wall_time_ns": 1700000000000000000, "single_thread": True,
            })
            loader = Loader(machine, android)
            image = loader.add("deterministic", Elf(raw, "deterministic.so"), 0x40000000)
            loader.relocate()
            jni = Jni(machine, single_thread=True, mode=android.mode)
            android.jni = jni
            jni.load_model({
                "schema": 1, "source": "synthetic deterministic Java boundary",
                "stack_trace": {"class": "test/Native", "method": "inc", "file": "Native.java", "line": 1},
                "objects": {}, "methods": [],
            })
            self.assertEqual(machine.call(image.address("JNI_OnLoad"), [jni.vm, 0],
                                          timeout=5, max_instructions=100000), 0x10004)
            result = jni.call_native("test/Native", "inc", "(I)I", [41],
                                     timeout=5, max_instructions=100000)
            self.assertEqual(result["return_value"], 42)
            output = (result["return_value"].to_bytes(8, "little")
                      + result["machine_report"]["return_value"].encode("utf-8"))
            memory_parts = []
            for region in sorted(machine.regions, key=lambda item: item.address):
                memory_parts.append(f"{region.address}:{region.size}:{region.permissions}:{region.label}\n".encode())
                memory_parts.append(machine.read(region.address, region.size))
            report = canonical_bytes(machine.last_report)
            return output, b"".join(memory_parts), report

        first = run_once()
        second = run_once()
        self.assertEqual(first[0], second[0], "native output bytes differ between fresh runs")
        self.assertEqual(first[1], second[1], "guest memory bytes differ between fresh runs")
        self.assertEqual(first[2], second[2], "machine report bytes differ between fresh runs")
        self.assertNotIn(b'"seconds"', first[2])

    def test_cli_report_and_stdout_bytes_identical_between_runs(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-determinism-") as temp:
            root = Path(temp)
            source = root / "det.so"
            source.write_bytes(jni_onload_image()[0])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["init", str(root / "work"), "--so", str(source)]), 0)
            plan = root / "plan.json"
            plan.write_text(json.dumps({
                "schema": 1, "source": "deterministic CLI plan",
                "calls": [{"class": "test/Native", "method": "inc", "signature": "(I)I", "args": [41],
                           "set_wall_time_ns": 1700000000000000000}],
            }), encoding="utf-8")
            outputs = []
            for index in (1, 2):
                report = root / f"report-{index}.json"
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    code = cli_main(["jni-call", str(root / "work"), "--plan", str(plan),
                                     "--instructions", "100000", "--report", str(report)])
                self.assertEqual(code, 0)
                outputs.append((report.read_bytes(), stdout.getvalue().encode("utf-8")))
            self.assertEqual(outputs[0], outputs[1])


if __name__ == "__main__":
    unittest.main()
