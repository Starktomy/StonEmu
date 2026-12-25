"""Drive the Android 13 ActivityThread lifecycle without attaching a display surface."""
from ..errors import ExecutionError
from .application import _FrameworkJNI
from .components import MAIN, LAUNCHER, activity_info


class ActivitySession:
    def __init__(self, android, jni, definition, result):
        self.android = android
        self.j = j = _FrameworkJNI(android.m, jni, result)
        self.services = android.system_services
        self.state = self.services.begin_activity(android, definition)
        self.report = result["activity"] = {
            "component": definition.name, "class": definition.target or definition.name,
            "process": definition.process, "task_id": self.state.task, "history": self.state.history,
            "saved_state_bytes": 0, "restorations": 0, "stage": "instantiate",
        }
        self.thread_class = j.cls("android/app/ActivityThread")
        self.thread = j.call(self.thread_class, self.thread_class, "currentActivityThread",
                             "()Landroid/app/ActivityThread;", static=True)
        bind_class = j.cls("android/app/ActivityThread$AppBindData")
        bind = j.get(self.thread_class, self.thread, "mBoundApplication", "Landroid/app/ActivityThread$AppBindData;")
        info = j.get(bind_class, bind, "appInfo", "Landroid/content/pm/ApplicationInfo;")
        package = j.get(bind_class, bind, "info", "Landroid/app/LoadedApk;")
        compat = j.get(bind_class, bind, "compatInfo", "Landroid/content/res/CompatibilityInfo;")
        _, component = activity_info(j, android.apk_metadata, definition, info, result["application"]["target_sdk"])
        intent_class = j.cls("android/content/Intent")
        if definition.launcher_priority is not None:
            intent = j.new(intent_class, "(Ljava/lang/String;)V", j.string(MAIN))
            j.call(intent_class, intent, "addCategory", "(Ljava/lang/String;)Landroid/content/Intent;", j.string(LAUNCHER))
            j.call(intent_class, intent, "addFlags", "(I)Landroid/content/Intent;", 0x10200000)
        else:
            intent = j.new(intent_class)
        j.call(intent_class, intent, "setClassName", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
               j.string(android.apk_metadata["package"]), j.string(definition.name))
        binder = j.cls("android/os/Binder")
        self.token = j.new(binder)
        assist, shareable = j.new(binder), j.new(binder)
        self.record_class = j.cls("android/app/ActivityThread$ActivityClientRecord")
        self.record = j.new(self.record_class)
        fields = {"token": ("Landroid/os/IBinder;", self.token), "assistToken": ("Landroid/os/IBinder;", assist),
                  "shareableActivityToken": ("Landroid/os/IBinder;", shareable), "ident": ("I", self.state.task),
                  "intent": ("Landroid/content/Intent;", intent), "activityInfo": ("Landroid/content/pm/ActivityInfo;", component),
                  "compatInfo": ("Landroid/content/res/CompatibilityInfo;", compat),
                  "packageInfo": ("Landroid/app/LoadedApk;", package), "isTopResumedActivity": ("Z", 1)}
        for name, (signature, value) in fields.items():
            j.set(self.record_class, self.record, name, signature, value)
        self.activity_class = j.cls("android/app/Activity")
        self.client_class = j.cls("android/app/ActivityClient")
        self.client = j.call(self.client_class, self.client_class, "getInstance", "()Landroid/app/ActivityClient;", static=True)
        self.pending_class = j.cls("android/app/servertransaction/PendingTransactionActions")
        self.pending = j.new(self.pending_class)
        self.activity = 0
        suffix = "Landroid/app/servertransaction/PendingTransactionActions;Ljava/lang/String;)V"
        prefix = "(Landroid/app/ActivityThread$ActivityClientRecord;ZZI"
        self.pause_has_pip = True
        self.pause_method = j.jni("GetMethodID", self.thread_class, j.cstr("handlePauseActivity"), j.cstr(prefix + "Z" + suffix))
        if not self.pause_method:
            # API 33 maintenance releases added the auto-enter-PiP argument.
            missing = j.jni("ExceptionOccurred")
            j.jni("ExceptionClear")
            if not missing or not j.checked("IsInstanceOf", missing, j.cls("java/lang/NoSuchMethodError"), required=False) & 0xFF:
                raise ExecutionError("ART could not resolve ActivityThread.handlePauseActivity")
            self.pause_has_pip = False
            self.pause_method = j.checked("GetMethodID", self.thread_class, j.cstr("handlePauseActivity"), j.cstr(prefix + suffix))

    def _thread(self, name, signature, *args, kind="Void", nullable=False):
        return self.j.call(self.thread_class, self.thread, name, signature, self.record, *args, kind=kind, nullable=nullable)

    def _report(self, name, signature="(Landroid/os/IBinder;)V", *args):
        self.j.call(self.client_class, self.client, name, signature, self.token, *args, kind="Void")

    def _state(self, expected):
        value = self.j.call(self.record_class, self.record, "getLifecycleState", "()I", kind="Int")
        if value != expected:
            raise ExecutionError(f"unexpected ActivityThread lifecycle state {value}, expected {expected}")

    def finished(self):
        return self.state.finishing or bool(self.j.get(self.activity_class, self.activity, "mFinished", "Z"))

    def launch(self, *, restoring=False):
        j = self.j
        self.report["stage"] = "onCreate"
        self.activity = self._thread("performLaunchActivity", "(Landroid/app/ActivityThread$ActivityClientRecord;"
                                     "Landroid/content/Intent;)Landroid/app/Activity;", 0, kind="Object")
        self._state(1)  # ON_CREATE
        self.services.record_state(self.state, "created")
        if self.finished():
            self.destroy()
            return
        self.report["stage"] = "onStart"
        j.call(self.pending_class, self.pending, "setRestoreInstanceState", "(Z)V", int(restoring), kind="Void")
        j.call(self.pending_class, self.pending, "setCallOnPostCreate", "(Z)V", 1, kind="Void")
        self._thread("handleStartActivity", "(Landroid/app/ActivityThread$ActivityClientRecord;"
                     "Landroid/app/servertransaction/PendingTransactionActions;Landroid/app/ActivityOptions;)V", self.pending, 0)
        self._state(2)  # ON_START
        self.services.record_state(self.state, "started")
        if restoring:
            self.report["restorations"] += 1
        self.resume()

    def resume(self):
        if self.finished():
            self.destroy()
            return
        self.report["stage"] = "onResume"
        success = self._thread("performResumeActivity", "(Landroid/app/ActivityThread$ActivityClientRecord;Z"
                               "Ljava/lang/String;)Z", 1, self.j.string("headless-resume"), kind="Boolean")
        if not success & 0xFF:
            raise ExecutionError("ActivityThread declined headless resume")
        self._state(3)  # ON_RESUME
        self._report("activityResumed", "(Landroid/os/IBinder;Z)V", 0)
        if self.state.state != "resumed":
            raise ExecutionError("Activity client did not report resume through Binder")
        self.report["stage"] = "resumed"
        if self.finished():
            self.finish()

    def stop(self):
        self.report["stage"] = "onPause"
        args = [self.record, int(self.finished()), 0, 0]
        if self.pause_has_pip:
            args.append(0)
        args.extend((self.pending, self.j.string("headless-pause")))
        self.j.checked("CallVoidMethodA", self.thread, self.pause_method, self.j._values(args), required=False,
                       operation="invoke handlePauseActivity")
        self._state(4)  # ON_PAUSE
        self._report("activityPaused")
        self.report["stage"] = "onStop"
        self._thread("handleStopActivity", "(Landroid/app/ActivityThread$ActivityClientRecord;I"
                     "Landroid/app/servertransaction/PendingTransactionActions;ZLjava/lang/String;)V",
                     0, self.pending, 1, self.j.string("headless-stop"))
        self._state(5)  # ON_STOP
        stop = self.j.call(self.pending_class, self.pending, "getStopInfo",
                           "()Landroid/app/servertransaction/PendingTransactionActions$StopInfo;")
        self.j.call(self.j.cls("java/lang/Runnable"), stop, "run", "()V", kind="Void")
        if self.state.state != "stopped":
            raise ExecutionError("Activity client did not report stop through Binder")
        self.report["stage"] = "stopped"

    def destroy(self, *, recreating=False):
        self.report["stage"] = "onDestroy"
        self._thread("handleDestroyActivity", "(Landroid/app/ActivityThread$ActivityClientRecord;ZIZLjava/lang/String;)V",
                     int(not recreating), 0, int(recreating), self.j.string("headless-destroy"))
        self._state(6)  # ON_DESTROY
        if recreating:
            self.services.record_state(self.state, "destroyed")
        elif self.state.state != "destroyed":
            raise ExecutionError("Activity client did not report destruction through Binder")
        self.report["stage"] = "destroyed"

    def finish(self):
        self.state.finishing = True
        if self.report["stage"] == "resumed":
            self.stop()
        if self.report["stage"] != "destroyed":
            self.destroy()

    def _restore_bundle(self, name, signature, class_name, reader):
        j = self.j
        bundle = j.get(self.record_class, self.record, name, signature, nullable=True)
        if not bundle:
            return
        with j.local_frame():
            raw = j.parcel_bytes(j.cls(class_name), bundle)
            self.report["saved_state_bytes"] += len(raw)
            data = j.machine.alloc(raw)
            array = j.checked("NewByteArray", len(raw))
            j.checked("SetByteArrayRegion", array, 0, len(raw), data, required=False)
            j.machine.free(data)
            parcel_class = j.cls("android/os/Parcel")
            parcel = j.call(parcel_class, parcel_class, "obtain", "()Landroid/os/Parcel;", static=True)
            j.call(parcel_class, parcel, "unmarshall", "([BII)V", array, 0, len(raw), kind="Void")
            j.call(parcel_class, parcel, "setDataPosition", "(I)V", 0, kind="Void")
            restored = j.call(parcel_class, parcel, reader, "()" + signature)
            j.set(self.record_class, self.record, name, signature, restored)
            j.call(parcel_class, parcel, "recycle", "()V", kind="Void")

    def action(self, action):
        if self.report["stage"] == "destroyed":
            return
        if action == "destroy" or self.finished():
            self.finish()
            return
        self.stop()
        if self.finished():
            self.destroy()
            return
        if action == "restart":
            self.report["stage"] = "onRestart"
            self._thread("performRestartActivity", "(Landroid/app/ActivityThread$ActivityClientRecord;Z)V", 1)
            self._state(2)
            self.services.record_state(self.state, "started")
            self.resume()
        elif action == "recreate":
            self._report("activityLocalRelaunch")
            self._restore_bundle("state", "Landroid/os/Bundle;", "android/os/Bundle", "readBundle")
            self._restore_bundle("persistentState", "Landroid/os/PersistableBundle;", "android/os/PersistableBundle", "readPersistableBundle")
            self.destroy(recreating=True)
            self.j.set(self.record_class, self.record, "activity", "Landroid/app/Activity;", 0)
            self.j.set(self.record_class, self.record, "window", "Landroid/view/Window;", 0)
            self.j.checked("DeleteLocalRef", self.activity, required=False)
            self.services.record_state(self.state, "relaunching")
            self.launch(restoring=True)
            if self.report["stage"] != "destroyed":
                self._report("activityRelaunched")
