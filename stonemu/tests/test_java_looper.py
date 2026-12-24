from stonemu.android.java_looper import HANDLER, LOOPER, THREAD
from stonemu.snapshot import RuntimeCheckpoint
from .java_calls import JavaCalls


class JavaLooperTests(JavaCalls):
    def handler(self, looper):
        handler = self.j.object(HANDLER)
        self.call(handler, "<init>", "(Landroid/os/Looper;)V", looper)
        return handler

    def worker(self):
        thread = self.j.object(THREAD)
        self.call(thread, "<init>", "(Ljava/lang/String;)V", self.s("worker"))
        self.assertFalse(self.call(thread, "getLooper", "()Landroid/os/Looper;"))
        self.call(thread, "start", "()V")
        loop = self.call(thread, "getLooper", "()Landroid/os/Looper;")
        self.assertEqual(self.call(loop, "getThread", "()Ljava/lang/Thread;"), thread)
        return thread, loop, self.handler(loop)

    def test_main_delays_removal_and_ndk_poll(self):
        self.assertEqual(self.static(LOOPER, "myLooper", "()Landroid/os/Looper;"), 0)
        self.static(LOOPER, "prepareMainLooper", "()V")
        loop = self.static(LOOPER, "getMainLooper", "()Landroid/os/Looper;")
        self.assertEqual(self.static(LOOPER, "myLooper", "()Landroid/os/Looper;"), loop)
        self.assertEqual(self.call(loop, "getThread", "()Ljava/lang/Thread;"), self.j.main_thread)
        first, second = self.handler(loop), self.handler(loop)
        ran = []
        task = self.j.object("Task")
        self.j.register("Task", "run", "()V", lambda obj, args: ran.append(obj))
        for handler in first, second:
            self.call(handler, "postDelayed", "(Ljava/lang/Runnable;J)Z", task, 3)
        self.call(first, "removeCallbacks", "(Ljava/lang/Runnable;)V", task)
        poll = self.a.resolve("ALooper_pollOnce")
        self.assertEqual(self.m.call(poll, [2, 0, 0, 0]) & 0xffffffff, 0xfffffffd)
        self.assertFalse(ran)
        self.assertEqual(self.m.call(poll, [1, 0, 0, 0]) & 0xffffffff, 0xfffffffe)
        self.call(first, "postDelayed", "(Ljava/lang/Runnable;J)Z", task, -1)
        self.static(LOOPER, "loop", "()V")
        self.assertEqual(ran, [task, task])
        self.assertEqual(self.a.event_loop.now(), 3_000_000)
        self.static(LOOPER, "prepare", "()V")
        self.assertEqual(self.j.get(self.j.clear_exception())["class"], "java/lang/IllegalStateException")

    def test_native_worker_identity_cooperation_and_rewind(self):
        thread, loop, handler = self.worker()
        ran = []
        task = self.j.object("Task")
        def run(m):
            ran.append((m.reg(0) == self.j.current_env() != self.j.env, m.reg(1),
                        self.j.main_thread, self.a._active_tid, self.a.event_loop.current(m)))
            return 0
        self.j.natives["Task", "run", "()V"] = self.m.stub("task", run)
        self.call(handler, "post", "(Ljava/lang/Runnable;)Z", task)
        self.call(handler, "postDelayed", "(Ljava/lang/Runnable;J)Z", task, 10)
        checkpoint = RuntimeCheckpoint(self.loader)
        self.a.run_deferred_threads()
        self.assertEqual(len(ran), 1)
        self.assertEqual(ran[0], (True, task, thread, self.j.get(loop)["fields"]["tid"], self.j.get(loop)["value"]))
        self.assertFalse(self.a.run_deferred_threads())
        self.assertFalse(self.a._thread_states)
        self.assertFalse(self.a._thread_results)
        self.a.event_loop.advance(10_000_000)
        self.m.call(self.a.resolve("sched_yield"))
        self.assertEqual(ran, [ran[0]] * 2)
        self.assertTrue(self.call(thread, "quit", "()Z"))
        self.assertFalse(self.call(thread, "getLooper", "()Landroid/os/Looper;"))
        self.assertFalse(self.call(handler, "post", "(Ljava/lang/Runnable;)Z", task))
        self.assertFalse(self.a.event_loop.java_workers)
        checkpoint.restore()
        self.a.run_deferred_threads()
        self.assertEqual(ran, [ran[0]] * 3)
        self.call(thread, "start", "()V")
        self.assertEqual(self.j.get(self.j.clear_exception())["class"], "java/lang/IllegalThreadStateException")

    def test_safe_quit_only_dispatches_ready_work(self):
        thread, loop, handler = self.worker()
        tasks = [self.j.object("Task") for _ in range(3)]
        ran = []
        self.j.register("Task", "run", "()V", lambda obj, args: ran.append(obj))
        for task, delay in zip(tasks, [0, 10, 0]):
            self.call(handler, "postDelayed", "(Ljava/lang/Runnable;J)Z", task, delay)
        self.assertTrue(self.call(thread, "quitSafely", "()Z"))
        self.assertFalse(self.call(handler, "post", "(Ljava/lang/Runnable;)Z", tasks[0]))
        self.a.run_deferred_threads()
        self.assertEqual(ran, tasks[::2])
        self.assertFalse(self.call(thread, "isAlive", "()Z"))
        self.assertFalse(self.call(thread, "quit", "()Z"))
        self.assertNotIn(self.j.get(loop)["value"], self.a.event_loop.loopers)
