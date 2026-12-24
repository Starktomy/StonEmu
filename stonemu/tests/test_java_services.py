from stonemu.errors import ArtifactError
from stonemu.snapshot import RuntimeCheckpoint
from .java_calls import JavaCalls


class ServiceTests(JavaCalls):
    def service(self, name):
        return self.call(self.ctx, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;", self.s(name))

    def test_unknown_services_and_no_implicit_wifi_or_sensors(self):
        self.assertFalse(self.service("missing"))
        cm = self.service("connectivity")
        self.assertFalse(self.call(cm, "getActiveNetworkInfo", "()Landroid/net/NetworkInfo;"))
        self.assertFalse(self.call(cm, "getNetworkInfo", "(I)Landroid/net/NetworkInfo;", 1))
        inventory = self.call(self.service("sensor"), "getSensorList", "(I)Ljava/util/List;", -1)
        self.assertFalse(self.call(inventory, "size", "()I"))
        self.assertEqual(self.static("android/os/Binder", "getCallingUid", "()I"), self.a.uid)
        rt = self.static("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")
        self.assertEqual(self.call(rt, "availableProcessors", "()I"), self.a.cpus)

    def test_network_type_filter_overrides_and_replay(self):
        self.build({"network_info": {"type": 0}, "cpus": 2}, {
            "network_info": {"type": 9, "connected": True, "metered": False},
            "calling_uid": 12001, "available_processors": 3})
        checkpoint = RuntimeCheckpoint(self.loader)
        for _ in range(2):
            cm = self.service("connectivity")
            self.assertEqual(cm, self.service("connectivity"))
            info = self.call(cm, "getActiveNetworkInfo", "()Landroid/net/NetworkInfo;")
            self.assertEqual(info, self.call(cm, "getNetworkInfo", "(I)Landroid/net/NetworkInfo;", 9))
            self.assertFalse(self.call(cm, "getNetworkInfo", "(I)Landroid/net/NetworkInfo;", 1))
            self.assertEqual(self.j.text(self.call(info, "getTypeName", "()Ljava/lang/String;")), "ETHERNET")
            self.assertFalse(self.call(cm, "isActiveNetworkMetered", "()Z"))
            self.assertTrue(self.call(info, "isConnectedOrConnecting", "()Z"))
            self.assertEqual(self.static("android/os/Binder", "getCallingUid", "()I"), 12001)
            rt = self.static("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;")
            self.assertEqual(self.call(rt, "availableProcessors", "()I"), 3)
            checkpoint.restore()

    def test_package_records_are_distinct_and_uid_scoped(self):
        self.build({"installed_packages": ["org.example"]})
        pm = self.call(self.ctx, "getPackageManager", "()Landroid/content/pm/PackageManager;")
        desc = "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;"
        other = self.call(pm, "getPackageInfo", desc, self.s("org.example"), 0)
        app = self.call(pm, "getApplicationInfo", "(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;",
                        self.s("org.example"), 0)
        fields = self.j.get(other)["fields"]
        self.assertEqual(fields["applicationInfo"], app)
        self.assertEqual(self.j.text(fields["packageName"]), "org.example")
        self.assertNotEqual(app, self.j.named_object("app_info"))
        self.assertFalse(self.call(pm, "getPackageInfo", desc, self.s("missing"), 0))
        self.assertTrue(self.j.get(self.j.clear_exception())["class"].endswith("$NameNotFoundException"))
        self.assertFalse(self.call(pm, "getNameForUid", "(I)Ljava/lang/String;", 42))
        own = self.call(pm, "getNameForUid", "(I)Ljava/lang/String;", self.a.uid)
        self.assertEqual(self.j.text(own), "stonemu")

    def test_shared_sensor_inventory_and_wakeup_filter(self):
        self.build({"sensors": [{"type": 1, "name": "Wake", "wake_up": True},
                                {"type": 1, "name": "Accel", "min_delay_us": 412, "power": 0.375}]})
        sm = self.service("sensor")
        for kind, count in ((-1, 2), (-2, 0), (1, 2), (2, 0)):
            inventory = self.call(sm, "getSensorList", "(I)Ljava/util/List;", kind)
            self.assertEqual(self.call(inventory, "size", "()I", owner="java/util/List"), count)
        first = self.call(sm, "getDefaultSensor", "(IZ)Landroid/hardware/Sensor;", 1, 1)
        self.assertTrue(self.call(first, "isWakeUpSensor", "()Z"))
        second = self.call(sm, "getDefaultSensor", "(I)Landroid/hardware/Sensor;", 1)
        self.assertNotEqual(first, second)
        self.assertFalse(self.call(second, "isWakeUpSensor", "()Z"))
        self.assertAlmostEqual(self.call(second, "getPower", "()F"), 0.375)
        def ndk(name, *args):
            return self.m.call(self.a.resolve(name), args)
        sensor = ndk("ASensorManager_getDefaultSensor", ndk("ASensorManager_getInstance"), 1)
        self.assertEqual(self.call(second, "getMinDelay", "()I"), ndk("ASensor_getMinDelay", sensor))
        self.assertEqual(self.j.text(self.call(second, "getName", "()Ljava/lang/String;")), "Accel")
        self.assertEqual(self.m.read(ndk("ASensor_getName", sensor), 6), b"Accel\0")

    def test_reject_invalid_configuration(self):
        for options in ({"network_info": {"connected": "false"}}, {"installed_packages": "app"},
                        {"sensors": [{"type": 1, "power": float("nan")}]}, {"sensors": ["bad"]},
                        {"sensors": [{"type": 1, "wake_up": 2}]}, {"available_processors": 0},
                        {"total_memory": 123, "free_memory": 500}):
            with self.subTest(options=options), self.assertRaises(ArtifactError):
                self.build(options=options)
