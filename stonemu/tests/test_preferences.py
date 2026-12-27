from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.errors import ExecutionError
from stonemu.snapshot import RuntimeCheckpoint
from .java_calls import JavaCalls

STRING = "Ljava/lang/String;"
PREF = "Landroid/content/SharedPreferences;"
EDITOR = "Landroid/content/SharedPreferences$Editor;"
PATH = "/data/data/stonemu/shared_prefs/p.xml"


class PreferencesTests(JavaCalls):
    def prefs(self):
        return self.call(self.ctx, "getSharedPreferences", f"({STRING}I){PREF}", self.s("p"), 0)

    def edit(self, prefs):
        return self.call(prefs, "edit", "()" + EDITOR)

    def test_edit_reload_defaults_and_boxing(self):
        c, s = self.call, self.s
        p = self.prefs()
        k = s("key")
        fallback = s("fallback")
        self.assertEqual(c(p, "getString", f"({STRING}{STRING}){STRING}", k, fallback), fallback)
        self.assertEqual(c(p, "getString", f"({STRING}{STRING}){STRING}", k, 0), 0)
        e = self.edit(p)
        c(e, "putString", f"({STRING}{STRING}){EDITOR}", s("text"), s("x<&\r"))
        c(e, "putInt", f"({STRING}I){EDITOR}", k, -7)
        c(e, "putLong", f"({STRING}J){EDITOR}", s("long"), 9)
        self.assertEqual(c(e, "commit", "()Z"), 1)
        self.assertIn(b"<map>", self.a.files[PATH]["content"])
        self.install()
        p, k = self.prefs(), self.s("key")
        self.assertEqual(c(p, "getInt", f"({STRING}I)I", k, 5), -7)
        self.assertEqual(self.j.text(c(p, "getString", f"({STRING}{STRING}){STRING}", self.s("text"), 0)), "x<&\r")
        values = c(p, "getAll", "()Ljava/util/Map;")
        for name, cls in (("key", "Integer"), ("long", "Long")):
            v = c(values, "get", "(Ljava/lang/Object;)Ljava/lang/Object;", self.s(name))
            self.assertEqual(self.j.get(v)["class"], "java/lang/" + cls)
        c(p, "getLong", f"({STRING}J)J", k, 0)
        self.assert_java_exception("java/lang/ClassCastException")
        e = self.edit(p)
        c(e, "remove", f"({STRING}){EDITOR}", k)
        c(e, "putString", f"({STRING}{STRING}){EDITOR}", self.s("text"), 0)
        c(e, "apply", "()V")
        self.assertEqual(c(p, "contains", f"({STRING})Z", k), 0)
        self.assertEqual(c(p, "contains", f"({STRING})Z", self.s("text")), 0)
        c(e, "putInt", f"({STRING}I){EDITOR}", k, 5)
        c(e, "clear", f"(){EDITOR}")
        checkpoint = RuntimeCheckpoint(self.loader)
        for _ in range(2):
            self.assertEqual(c(e, "commit", "()Z"), 1)
            self.assertEqual(c(p, "getInt", f"({STRING}I)I", k, 0), 5)
            self.assertEqual(c(p, "contains", f"({STRING})Z", self.s("long")), 0)
            checkpoint.restore()

    def test_readonly_and_unknown_content_are_never_overwritten(self):
        xml = b'<map><string name="x">original</string></map>'
        self.a.vfs.add_system_file(PATH, xml)
        p = self.prefs()
        e = self.edit(p)
        self.call(e, "clear", "()" + EDITOR)
        self.assertEqual(self.call(e, "commit", "()Z"), 0)
        self.assertEqual(self.a.files[PATH]["content"], xml)
        self.assertTrue(self.a.vfs.protected(PATH))
        self.assertTrue(self.call(p, "contains", f"({STRING})Z", self.s("x")))
        self.install()
        self.a.vfs.add_file(PATH, b"<map><unsupported/></map>")
        with self.assertRaisesRegex(ExecutionError, "SharedPreferences"):
            self.prefs()

    def test_legacy_json_and_shared_vfs_view(self):
        self.a.add_file(PATH, b'{"n":4}')
        p = self.prefs()
        entry = 0x100000
        self.m.map(entry, 4096, 5, "preferences-svc")
        self.m.write(entry, bytes.fromhex("010000d4c0035fd6"), force=True)
        path = self.m.alloc(PATH.encode() + b"\0")
        fd = self.m.call(entry, (-100, path, 2, 0), registers={UC_ARM64_REG_X8: 56})
        view = self.m.call(entry, (0, 7, 3, 1, fd, 0), registers={UC_ARM64_REG_X8: 222})
        self.assertEqual(self.call(p, "getInt", f"({STRING}I)I", self.s("n"), 0), 4)
        self.assertEqual(self.call(self.edit(p), "commit", "()Z"), 1)
        self.assertEqual(self.m.read(view, 5), b"<?xml")
        self.assertIs(self.a.fds[fd]["file"], self.a.files[PATH])

    def test_notifications_follow_successful_changes_on_main(self):
        prefs = self.prefs()
        editor = self.edit(prefs)
        listener = self.j.object("Listener")
        desc = "(Landroid/content/SharedPreferences$OnSharedPreferenceChangeListener;)V"
        seen = []
        self.j.register("Listener", "onSharedPreferenceChanged", f"({PREF}{STRING})V",
                        lambda obj, args: seen.append((self.a._active_tid, args[0],
                                                       self.j.text(args[1]) if args[1] else None)))
        for _ in range(2):
            self.call(prefs, "registerOnSharedPreferenceChangeListener", desc, listener)
        for _ in range(2):
            self.call(editor, "putInt", f"({STRING}I){EDITOR}", self.s("n"), 4)
            self.call(editor, "commit", "()Z")
        self.call(editor, "clear", "()" + EDITOR)
        worker = self.m.stub("commit", lambda m: self.call(editor, "apply", "()V"))
        self.m.call(self.a.resolve("pthread_create"), [0, 0, worker, 0])
        self.a.run_deferred_threads()
        self.assertEqual(seen, [(self.a.pid, prefs, "n")])
        self.static("android/os/Looper", "loop", "()V")
        self.assertEqual(seen[-1], (self.a.pid, prefs, None))
        self.call(prefs, "unregisterOnSharedPreferenceChangeListener", desc, listener)
        self.call(editor, "putInt", f"({STRING}I){EDITOR}", self.s("n"), 4)
        self.call(editor, "commit", "()Z")
        self.assertEqual(len(seen), 2)
