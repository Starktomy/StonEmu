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
