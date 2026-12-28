import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stonemu.batch import timer_period
from stonemu.errors import ExecutionError
from stonemu.snapshot import RuntimeCheckpoint
from stonemu.workspace import create, Workspace
from .fixtures import elf_image


class DynamicLinkerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.so = self.root / "main.so"
        self.work = self.root / "workspace"
        timer = timer_period(sys.platform == "win32")
        timer.__enter__()
        self.addCleanup(timer.__exit__, None, None, None)

    def build(self, needed=(), runtime="api33"):
        raw, at = elf_image(needed=needed, imports=["dlopen", "dlsym", "dlclose"])
        self.so.write_bytes(raw)
        create(self.work, self.so, runtime=runtime)
        self.m, self.a, self.loader = Workspace(self.work).build()
        self.loader.initialize("primary")
        got = self.loader.images["primary"].base + at["got"]
        self.open, self.sym, self.close = [self.m.rq(got + i * 8) for i in range(3)]
        self.name = self.m.alloc(b"libz.so\0")

    def test_cold_load_and_restore(self):
        self.build()
        m, loader = self.m, self.loader
        checkpoint = RuntimeCheckpoint(loader)
        self.assertEqual(m.call(self.open, [self.name, 6]), 0)
        for _ in range(2):
            handle = m.call(self.open, [self.name, 2])
            self.assertTrue(handle)
            self.assertEqual(len(loader.images), 8)
            self.assertIn("libnetd_client.so", loader.images)
            self.assertIn("libc++.so", loader.images)
            self.assertTrue(all(i.initialized for i in loader.images.values()))
            self.assertIsNotNone(loader.images["libc.so"].tls_offset)
            for symbol in ("pthread_create", "pthread_join", "pthread_detach"):
                self.assertEqual(loader.resolve(symbol)[1], "android-model")
            self.assertTrue(loader.ifunc_cache)
            self.assertIn("/system/lib64/libz.so", self.a.files)
            sym = m.call(self.sym, [handle, m.alloc(b"zlibVersion\0")])
            self.assertEqual(m.cstr(m.call(sym)), b"1.2.11")
            checkpoint.restore()
            self.assertEqual(list(loader.images), ["primary"])
            self.assertNotIn("libz.so", loader._symbol_index)
            self.assertNotIn("/system/lib64/libz.so", self.a.files)

    def test_cold_libandroid_load_and_checkpoint(self):
        self.build()
        m, loader = self.m, self.loader
        path = m.alloc(b"libandroid.so\0")
        self.assertEqual(m.call(self.open, [path, 6]), 0)
        self.assertEqual(list(loader.images), ["primary"])
        self.assertFalse(self.a.data_symbol_models)
        before = RuntimeCheckpoint(loader)
        handle = m.call(self.open, [path, 2], timeout=120)
        self.assertTrue(handle)
        for name in ("libandroid.so", "libutils.so", "libactivitymanager_aidl.so"):
            self.assertTrue(loader.images[name].initialized)
        self.assertGreater(len(loader.images), 200)
        self.assertEqual(len(self.a.data_symbol_models), 0)
        self.assertEqual(sum(s["kind"] == "data-symbol-model" for s in m.substitutions), 0)
        self.assertEqual(m.call(self.sym, [handle, m.alloc(b"ALooper_prepare\0")]),
                         loader.images["libandroid.so"].address("ALooper_prepare"))
        count = len(loader.initialization_reports)
        self.assertEqual(m.call(self.open, [path, 2]), handle)
        self.assertEqual(len(loader.initialization_reports), count)
        before.restore()
        self.assertFalse(self.a.data_symbol_models)
        self.assertNotIn("libandroid.so", loader.images)

    def test_native_libandroid_does_not_need_zero_filled_data_models(self):
        self.so.write_bytes(elf_image()[0])
        create(self.work, self.so)
        m, android, loader = Workspace(self.work).build(environment={"data_symbol_models": {}})
        self.assertTrue(m.call(android.resolve("dlopen"), [m.alloc(b"libandroid.so\0"), 2], timeout=120))
        self.assertTrue(loader.images["libandroid.so"].initialized)
        self.assertFalse(android.data_symbol_models)
        self.assertEqual(loader.resolve("ALooper_prepare")[1], "libandroid.so")

    def test_pthread_models_cover_libc_imports_and_can_be_disabled(self):
        names = ["pthread_create", "pthread_join", "pthread_detach"]
        raw, at = elf_image(needed=["libc.so"], imports=names)
        self.so.write_bytes(raw)
        create(self.work, self.so)
        work = Workspace(self.work)
        m, android, loader = work.build()
        loader.initialize("primary")
        base = loader.images["primary"].base
        calls = [m.rq(base + at["got"] + 8 * i) for i in range(3)]
        self.assertEqual(calls, [android.resolve(name) for name in names])
        out, value = m.alloc(8), m.alloc(8)
        self.assertEqual(m.call(calls[0], [out, 0, base + at["entry"], 41]), 0)
        checkpoint = RuntimeCheckpoint(loader)
        self.assertEqual(m.call(calls[1], [m.rq(out), value]), 0)
        self.assertEqual(m.rq(value), 42)
        checkpoint.restore()
        self.assertEqual(m.call(calls[2], [m.rq(out)]), 0)
        self.assertEqual(android.deferred_threads[0]["trigger"], "pthread_detach")
        _, _, native = work.build(environment={"single_thread": False})
        for name in names:
            self.assertEqual(native.resolve(name)[1], "libc.so")

    def test_image_handle_limit_does_not_overlap_global_or_model_handles(self):
        from stonemu.android.linker import (GLOBAL_HANDLE, IMAGE_HANDLES, IMAGE_INDEX,
                                           MODEL_HANDLE_BASE)
        from stonemu.core.elf import MAX_IMAGES
        self.assertEqual(len(IMAGE_INDEX), MAX_IMAGES)
        self.assertEqual(len(set(IMAGE_HANDLES)), MAX_IMAGES)
        self.assertNotIn(GLOBAL_HANDLE, IMAGE_INDEX)
        # The runtime caps modeled libraries at 64 handles.
        self.assertTrue(set(IMAGE_HANDLES).isdisjoint(
            {GLOBAL_HANDLE, *range(MODEL_HANDLE_BASE, MODEL_HANDLE_BASE + 64)}))
        self.assertEqual(IMAGE_INDEX[IMAGE_HANDLES[-1]], MAX_IMAGES - 1)

    def test_real_libdl_no_double_relocation_or_initialization(self):
        self.build(["libc.so"])
        m, loader = self.m, self.loader
        libc = loader.images["libc.so"]
        handle = m.call(self.open, [self.name, 2])
        counts = len(loader.bindings), len(loader.initialization_reports)
        self.assertEqual(m.call(self.open, [self.name, 2]), handle)
        self.assertEqual(counts, (len(loader.bindings), len(loader.initialization_reports)))
        self.assertIs(loader.images["libc.so"], libc)
        self.assertEqual(m.call(self.close, [handle]), 0)
        self.assertEqual(loader.images["libz.so"].references, 1)
        self.assertEqual(m.call(self.close, [handle]), 0)
        self.assertEqual(m.call(self.sym, [handle, m.alloc(b"zlibVersion\0")]), 0)
        self.assertEqual(m.call(self.open, [m.alloc(b"libunknown.so\0"), 2]), 0)
        self.assertTrue(m.call(self.open, [m.alloc(b"/system/lib64/liblog.so\0"), 2]))
        self.assertTrue(loader.images["libc++.so"].initialized)
        self.assertFalse(self.a.linker.pending)

    def test_old_sdk_catalog_still_replays_its_pinned_platform(self):
        from stonemu.runtime import load_manifest
        self.build()
        archive = load_manifest()["archived_platforms"][0]
        self.a.linker.catalog["platform"] = dict(archive, file="platform.json")
        self.a.linker.catalog["libraries"] = self.a.linker.catalog["libraries"][:7]
        self.assertTrue(self.m.call(self.open, [self.name, 2]))
        self.assertEqual(self.loader.resolve("pthread_join")[1], "android-model")

    def test_no_unverified_dynamic_libraries(self):
        self.build()
        root = self.root / "sdk"
        (root / "lib64").mkdir(parents=True)
        (root / "lib64/libz.so").write_bytes(b"bad")
        with patch("stonemu.android.linker.ANDROID_API33_SDK", root):
            with self.assertRaisesRegex(ExecutionError, "identity mismatch"):
                self.m.call(self.open, [self.name, 2])
        self.assertEqual(list(self.loader.images), ["primary"])

    def test_opt_out(self):
        self.build(runtime="none")
        self.assertEqual(self.m.call(self.open, [self.name, 2]), 0)
