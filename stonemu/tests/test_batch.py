from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from stonemu.android.jni import Jni
from stonemu.errors import ArtifactError, ExecutionError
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
