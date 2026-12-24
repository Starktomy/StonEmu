import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from stonemu import cli
from stonemu.android.jni import Jni
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.io import load_json
from stonemu.reversing import call_substitutions
from stonemu.snapshot import RuntimeCheckpoint
from stonemu.workspace import Workspace, create
from .fixtures import jni_onload_image


class BatchTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="stonemu-batch-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.workspace = self.root / "work"
        so, blob = self.root / "fixture.so", self.root / "blob"
        so.write_bytes(jni_onload_image()[0])
        blob.write_bytes(b"original")
        create(self.workspace, so, vfs_files=[("/file", blob)])

    def plan(self, value, *, method="inc", count=1):
        path = self.root / f"plan-{value}-{count}.json"
        call = {"class": "test/Native", "method": method, "signature": "(I)I",
                "args": [value], "set_wall_time_ns": value}
        path.write_text(json.dumps({"schema": 1, "calls": [call] * count}), encoding="utf-8")
        return path

    def execute(self, *args, expected=0):
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            code = cli.main([str(arg) for arg in args])
        self.assertEqual(code, expected, stream.getvalue()[:500])
        return json.loads(stream.getvalue()) if stream.getvalue() else None

    def test_runtime_checkpoint_restores_guest_and_all_aliases(self):
        work = Workspace(self.workspace)
        m, android, loader = work.build()
        jni = android.jni = Jni(m)
        image = loader.images["primary"]
        entry = image.address("JNI_OnLoad")
        self.assertEqual(m.call(entry, [jni.vm, 0]), 0x10004)
        fd = android._open("/file", 2)
        original = work._vfs_data["/file"]
        self.assertIs(android.files["/file"]["content"], original)
        memory = m.mmap_anonymous(8192, 3)
        m.wq(memory, 123)
        m.protect(memory, 4096, 0)
        m.set_reg(9, 42)
        seen = []

        def callback(machine, address):
            seen.append(address)

        code = jni.natives["test/Native", "inc", "(I)I"]
        m.debugger.add_group([code, code + 4], callback, mode="range")
        saved = RuntimeCheckpoint(loader)
        start = m.heap_next
        before = list(m.events)
        rng = android.rng.getstate()
        for _ in range(2):
            self.assertEqual(m.reg(9), 42)
            self.assertEqual(m.heap_next, start)
            self.assertEqual(m.events, before)
            self.assertIs(android.jni, jni)
            self.assertIs(loader.images["primary"], image)
            self.assertIs(android.files, android.vfs.files)
            self.assertIs(android.fds[fd]["file"], android.files["/file"])
            self.assertIs(android.files["/file"]["content"], original)
            self.assertEqual(android.fds[fd]["position"], 0)
            self.assertFalse(jni.pending_exception)
            self.assertEqual(android.rng.getstate(), rng)
            self.assertFalse(m.contains(memory, 8, 1))
            m.protect(memory, 4096, 3)
            self.assertEqual(m.rq(memory), 123)
            m.unmap(memory, 4096)
            android._write(fd, m.alloc(b"changed"), 7)
            android.rng.random()
            self.assertEqual(jni.call_native("test/Native", "inc", "(I)I", [2])["return_value"], 3)
            self.assertEqual(seen, [code, code + 4])
            seen.clear()
            m.remove_probe(code, callback)
            m.write(code, bytes(4), force=True)
            jni.pending_exception = jni.string("error")
            m.add_probe(entry, callback)
            m.stub("extra", lambda machine: 0)
            saved.restore()

    def test_checkpoint_rejects_active_execution(self):
        m, android, loader = Workspace(self.workspace).build()
        stub = m.stub("busy", lambda machine: RuntimeCheckpoint(loader))
        with self.assertRaisesRegex(ExecutionError, "idle machine"):
            m.call(stub)
        with m.batch_updates(), self.assertRaises(ArtifactError):
            RuntimeCheckpoint(loader)

    def test_jni_call_native_nested_inside_callback(self):
        m, android, loader = Workspace(self.workspace).build()
        jni = android.jni = Jni(m)
        entry = loader.images["primary"].address("JNI_OnLoad")
        self.assertEqual(m.call(entry, [jni.vm, 0]), 0x10004)
        seen = []

        def outer(machine):
            before = [machine.reg(i) for i in range(1, 8)]
            result = jni.call_native("test/Native", "inc", "(I)I", [41])
            after = [machine.reg(i) for i in range(1, 8)]
            seen.append((before, after))
            return int(result["return_value"])

        stub = m.stub("nested-native", outer)
        self.assertEqual(m.call(stub, [0, 7, 11, 13, 0x55, 0x66, 0x77]), 42)
        self.assertEqual(m.reg(4), 0x55)
        self.assertEqual(m.reg(5), 0x66)
        self.assertEqual(seen[0][0], seen[0][1])
        self.assertTrue(m.nested_reports[-1]["isolated"])

    def test_compact_calls_round_trip_to_legacy(self):
        args = ["jni-call", self.workspace, "--plan", self.plan(5, count=8)]
        compact = self.execute(*args)
        legacy = self.execute(*args, "--report-format", "legacy")
        self.assertEqual(compact["report_schema"], 2)
        initial = len(legacy["calls"][0]["substitutions"])
        self.assertGreater(initial, 0)
        self.assertEqual([c["substitutions_end"] for c in compact["calls"]], list(range(initial, initial + 9)))
        for call in compact["calls"]:
            call["substitutions"] = call_substitutions(compact, call)
            del call["substitutions_end"]
        del compact["report_schema"]
        self.assertEqual(compact, legacy)
        with self.assertRaises(ArtifactError):
            call_substitutions({"report_schema": 2, "substitutions": []}, {"substitutions_end": 1})

    def test_large_report_does_not_raise_configuration_limit(self):
        report = self.root / "large.json"
        report.write_text('{"ok":true,"padding":"' + "x" * (8 * 1024 * 1024) + '"}', encoding="utf-8")
        with self.assertRaisesRegex(ArtifactError, "exceeds"):
            load_json(report)
        self.assertTrue(self.execute("trace-summary", report)["ok"])

    def test_batch_order_failure_isolation_and_summary(self):
        paths = [self.plan(5), self.plan(3, method="missing"), self.plan(8), self.plan(1)]
        args = ["jni-call", self.workspace]
        refs = [self.execute(*args, "--plan", p, expected=int(i == 1)) for i, p in enumerate(paths)]
        for path in paths:
            args.extend(["--plan", path])
        batch = self.execute(*args, expected=1)
        self.assertEqual(batch["runs"], refs)
        output = self.root / "all.json"
        self.assertIsNone(self.execute(*args, "--jobs", 2, "--report", output, "--quiet", expected=1))
        self.assertEqual(load_json(output), batch)
        summary = self.execute("trace-summary", output)
        self.assertEqual([item["ok"] for item in summary["runs"]], [True, False, True, True])

    def test_native_batch_does_not_retain_probes_or_buffers(self):
        paths = []
        for probes in ([{"rva": 0x2500}], []):
            path = self.root / f"native-{len(paths)}.json"
            path.write_text(json.dumps({"schema": 1, "probes": probes,
                "calls": [{"rva": 0x2500, "args": [{"name": "x", "size": 8}, 0, 41]}]}))
            paths.append(path)
        result = self.execute("native", self.workspace, "--plan", paths[0], "--plan", paths[1])
        left, right = result["runs"]
        self.assertEqual(left["buffers"], right["buffers"])
        self.assertEqual([event["kind"] for event in left["events"]], ["probe"])
        self.assertFalse(right["events"])
        self.assertEqual(right["calls"][0]["return_value"], "0x2a")
