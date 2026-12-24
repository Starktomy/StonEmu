import unittest

from stonemu.android.runtime import Android
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine
from stonemu.errors import ArtifactError
from stonemu.snapshot import RuntimeCheckpoint


class SchedulingTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.a = Android(self.m, {"single_thread": True})
        self.loader = Loader(self.m, self.a)
        self.out = self.m.alloc(16)

    def call(self, name, *args):
        return self.m.call(self.a.resolve(name), args)

    def start(self, address, value):
        self.assertEqual(self.call("pthread_create", self.out, 0, address, value), 0)
        return self.m.rq(self.out)

    def test_fifo_yield_join_and_rewind(self):
        order = []
        def task(m):
            order.append(m.reg(0))
            return m.reg(0) + 1
        worker = self.m.stub("worker", task)
        handles = [self.start(worker, i) for i in range(3)]
        checkpoint = RuntimeCheckpoint(self.loader)
        self.assertEqual(self.a.run_deferred_threads(limit=1)[0]["handle"], hex(handles[0]))
        self.assertEqual(order, [0])
        self.assertEqual(self.call("sched_yield"), 0)
        self.assertEqual(order, [0, 1])
        self.assertEqual(self.call("syscall", 124), 0)
        self.assertEqual(order, [0, 1, 2])
        for i, handle in enumerate(handles):
            self.assertEqual(self.call("pthread_join", handle, self.out), 0)
            self.assertEqual(self.m.rq(self.out), i + 1)
        self.assertFalse(self.a._ready_threads)
        self.assertEqual(order, [0, 1, 2])
        checkpoint.restore()
        self.assertEqual(list(self.a._ready_threads), handles)
        with self.assertRaises(ArtifactError):
            self.a.run_deferred_threads(limit=0)

    def test_worker_destructor_repopulation_and_delete(self):
        seen = []
        def destructor(m):
            seen.append((m.reg(0), self.a.tls_keys[key]))
            self.a.tls_keys[key] = m.reg(0) + 1
            return 0
        def task(m):
            self.a.tls_keys[key] = m.reg(0)
            return 11
        destructor = self.m.stub("destructor", destructor)
        self.assertEqual(self.call("pthread_key_create", self.out, destructor), 0)
        key = self.m.rq(self.out)
        self.assertEqual(self.call("pthread_setspecific", key, 100), 0)
        handle = self.start(self.m.stub("worker", task), 1)
        self.a.run_deferred_threads()
        self.assertEqual(seen, [(1, 0), (2, 0), (3, 0), (4, 0)])
        self.assertEqual(self.call("pthread_getspecific", key), 100)
        self.assertEqual(self.call("pthread_join", handle, self.out), 0)
        self.assertEqual(self.m.rq(self.out), 11)
        self.assertEqual(self.call("pthread_key_delete", key), 0)
        self.assertEqual(self.call("pthread_setspecific", key, 4), 22)
