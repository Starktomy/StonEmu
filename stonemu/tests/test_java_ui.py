from stonemu.errors import ArtifactError
from stonemu.snapshot import RuntimeCheckpoint
from .java_calls import JavaCalls

FRAGMENT = "Landroid/app/Fragment;"
TX = "Landroid/app/FragmentTransaction;"


class JavaUiTests(JavaCalls):
    def test_fragment_commit_replace_pop_and_remove(self):
        activity = self.j.object("android/app/Activity")
        manager = self.call(activity, "getFragmentManager", "()Landroid/app/FragmentManager;")
        first, second = (self.j.object("android/app/Fragment") for _ in range(2))
        def begin():
            return self.call(manager, "beginTransaction", "()" + TX)
        def by_id():
            return self.call(manager, "findFragmentById", "(I)" + FRAGMENT, 7)
        def by_tag(tag):
            return self.call(manager, "findFragmentByTag", "(Ljava/lang/String;)" + FRAGMENT, self.s(tag))
        def owner(fragment):
            return self.call(fragment, "getActivity", "()Landroid/app/Activity;")
        desc = "(I" + FRAGMENT + "Ljava/lang/String;)" + TX
        tx = begin()
        self.assertEqual(self.call(tx, "replace", desc, 7, first, self.s("first")), tx)
        self.assertEqual(self.call(tx, "commit", "()I"), -1)
        self.assertEqual(by_id(), 0)
        self.call(tx, "commit", "()I")
        self.assertEqual(self.j.get(self.j.clear_exception())["class"], "java/lang/IllegalStateException")
        self.assertTrue(self.call(manager, "executePendingTransactions", "()Z"))
        self.assertFalse(self.call(manager, "executePendingTransactions", "()Z"))
        self.assertEqual((by_id(), by_tag("first"), owner(first)), (first, first, activity))
        tx = begin()
        self.call(tx, "replace", desc, 7, second, self.s("second"))
        self.call(tx, "addToBackStack", "(Ljava/lang/String;)" + TX, 0)
        self.assertEqual(self.call(tx, "commit", "()I"), 0)
        checkpoint = RuntimeCheckpoint(self.loader)
        for _ in range(2):
            self.assertTrue(self.call(manager, "executePendingTransactions", "()Z"))
            self.assertEqual((by_id(), by_tag("first"), owner(first)), (second, 0, 0))
            self.assertTrue(self.call(manager, "popBackStackImmediate", "()Z"))
            self.assertEqual((by_id(), by_tag("second"), owner(second)), (first, 0, 0))
            tx = begin()
            self.call(tx, "remove", "(" + FRAGMENT + ")" + TX, first)
            self.call(tx, "commitNow", "()V")
            self.assertEqual((by_id(), by_tag("first"), owner(first)), (0, 0, 0))
            checkpoint.restore()

    def test_hierarchy_and_ui_thread_dispatch(self):
        with self.assertRaisesRegex(ArtifactError, "cycle"):
            self.build(options={"class_hierarchy": {"android/content/Context": "android/app/Activity"}})
        self.build(options={"class_hierarchy": {"MyTask": "Task", "MyActivity": "android/app/Activity"}})
        self.assertTrue(self.j.is_assignable("android/os/HandlerThread", "java/lang/Thread"))
        self.assertTrue(self.j.is_assignable("java/lang/String", "java/lang/CharSequence"))
        activity, task = self.j.object("MyActivity"), self.j.object("MyTask")
        ran = []
        self.j.register("Task", "run", "()V", lambda obj, args: ran.append((self.a._active_tid, obj)))
        desc = "(Ljava/lang/Runnable;)V"
        self.call(activity, "runOnUiThread", desc, task)
        method = self.j.method("MyActivity", "runOnUiThread", desc)
        worker = self.m.stub("worker", lambda m: self.j._invoke(method, activity, [task]))
        self.m.call(self.a.resolve("pthread_create"), [0, 0, worker, 0])
        self.a.run_deferred_threads()
        self.assertEqual(ran, [(self.a.pid, task)])
        self.static("android/os/Looper", "loop", "()V")
        self.assertEqual(ran, [(self.a.pid, task)] * 2)

    def test_collections_signed_keys_bounds_and_null(self):
        desc = "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Z"
        self.assertFalse(self.static("android/text/TextUtils", "equals", desc, 0, self.s("")))
        self.assertTrue(self.static("android/text/TextUtils", "equals", desc, 0, 0))
        sparse = self.j.object("android/util/SparseArray")
        for key in [4, -3]:
            self.call(sparse, "put", "(ILjava/lang/Object;)V", key, self.s(str(key)))
        self.assertEqual(self.call(sparse, "keyAt", "(I)I", 0), -3)
        self.assertEqual(self.call(sparse, "indexOfKey", "(I)I", 0), -2)
        self.assertFalse(self.call(sparse, "valueAt", "(I)Ljava/lang/Object;", -1))
        self.assertTrue(self.j.clear_exception())
        items = self.j.object("java/util/ArrayList", [self.s("one")])
        self.assertEqual(self.call(items, "get", "(I)Ljava/lang/Object;", -1, owner="java/util/List"), 0)
        self.assertEqual(self.j.get(self.j.clear_exception())["class"], "java/lang/IndexOutOfBoundsException")
        mapping = self.j.object("java/util/HashMap", {("string", "key"): items})
        self.assertEqual(self.call(mapping, "get", "(Ljava/lang/Object;)Ljava/lang/Object;",
                                   self.s("key"), owner="java/util/Map"), items)
