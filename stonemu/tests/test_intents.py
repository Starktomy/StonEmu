from .java_calls import JavaCalls

BUNDLE = "android/os/Bundle"
INTENT = "android/content/Intent"
STRING = "Ljava/lang/String;"


class IntentTests(JavaCalls):
    def test_extra_types_and_void_returns(self):
        c, j, k = self.call, self.j, self.s("count")
        obj = j.object(INTENT)
        c(obj, "<init>", "()V")
        self.assertEqual(c(obj, "getExtras", "()Landroid/os/Bundle;"), 0)
        c(obj, "putExtra", f"({STRING}I)L{INTENT};", k, 3)
        self.assertEqual(c(obj, "getStringExtra", f"({STRING}){STRING}", k), 0)
        self.assertEqual(c(obj, "getLongExtra", f"({STRING}J)J", k, 6), 6)
        bundle = c(obj, "getExtras", "()Landroid/os/Bundle;")
        box = c(bundle, "get", f"({STRING})Ljava/lang/Object;", k)
        self.assertEqual(c(box, "intValue", "()I"), 3)
        self.assertEqual(c(bundle, "getByteArray", f"({STRING})[B", k), 0)
        c(obj, "putExtra", f"({STRING}{STRING})L{INTENT};", k, self.s("abc"))
        self.assertEqual(c(obj, "getIntExtra", f"({STRING}I)I", k, 7), 7)
        self.assertEqual(c(bundle, "getInt", f"({STRING})I", k), 3)
        c(obj, "removeExtra", f"({STRING})V", k)
        self.assertEqual(c(obj, "hasExtra", f"({STRING})Z", k), 0)
        c(bundle, "putString", f"({STRING}{STRING})V", k, self.s("hi"))
        c(bundle, "remove", f"({STRING})V", k)
        self.assertEqual(c(bundle, "size", "()I"), 0)

    def test_typed_bundle_and_handle_collision(self):
        c, j = self.call, self.j
        b = j.object(BUNDLE)
        c(b, "<init>", "()V")
        k = self.s("a")
        c(b, "putLong", f"({STRING}J)V", k, k)
        self.assertEqual(c(b, "getString", f"({STRING}){STRING}", k), 0)
        self.assertEqual(c(b, "getLong", f"({STRING})J", k), k)
        event = next(e for e in reversed(self.m.events) if e.get("kind") == "java-call" and e["method"] == "putLong")
        self.assertEqual(event["arguments"][1], k)
        self.assertEqual(j.describe_handle(b)["entries"]["a"], {"type": "J", "value": k})
        c(b, "putString", f"({STRING}{STRING})V", k, 0)
        self.assertEqual(c(b, "getString", f"({STRING}{STRING}){STRING}", k, k), k)
        data = j.encode_argument("[B", {"bytes": "ab12"})
        c(b, "putByteArray", f"({STRING}[B)V", k, data)
        self.assertEqual(c(b, "getByteArray", f"({STRING})[B", k), data)
        self.assertEqual(c(b, "getInt", f"({STRING}I)I", k, -1), -1)
        c(b, "putInt", f"({STRING}I)V", k, 0xffffffff)
        self.assertEqual(c(b, "getInt", f"({STRING})I", k), -1)

    def test_class_name_overloads_and_flags(self):
        c, j, s = self.call, self.j, self.s
        obj = j.object(INTENT)
        c(obj, "setFlags", f"(I)L{INTENT};", 1)
        c(obj, "addFlags", f"(I)L{INTENT};", 2)
        self.assertEqual(c(obj, "getFlags", "()I"), 3)
        activity = j.object("android/app/Activity")
        c(obj, "setClassName", f"(Landroid/content/Context;{STRING})L{INTENT};", activity, s("stonemu.Main"))
        component = c(obj, "getComponent", "()Landroid/content/ComponentName;")
        self.assertEqual(j.text(c(component, "flattenToShortString", "()" + STRING)), "stonemu/.Main")
        self.assertEqual(c(obj, "getPackage", "()" + STRING), 0)
        c(obj, "setClassName", f"({STRING}{STRING})L{INTENT};", s("other"), s("other.Main"))
        component = c(obj, "getComponent", "()Landroid/content/ComponentName;")
        self.assertEqual(j.text(c(component, "getPackageName", "()" + STRING)), "other")
