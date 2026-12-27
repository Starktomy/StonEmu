"""Bind one APK process using the Android 13 Framework and the guest JNIEnv."""
from contextlib import contextmanager
import struct

from unicorn.arm64_const import UC_ARM64_REG_S0

from ..errors import ArtifactError, ResearchError
from .art import _check_jni
from .components import class_name as _class_name, label_fields, process_name, resource_id


class _FrameworkJNI:
    def __init__(self, machine, jni, result):
        self.machine, self.jni, self.result = machine, jni, result

    def checked(self, name, *args, required=True, operation=None, registers=None):
        value = self.jni(name, *args, registers=registers)
        _check_jni(self.jni, not required or value, operation or name + " during application binding", self.result)
        return value

    def cstr(self, value):
        return self.machine.alloc(value.encode() + b"\0")

    def cls(self, name):
        return self.checked("FindClass", self.cstr(name.replace(".", "/")))

    def string(self, value):
        if not isinstance(value, str):
            raise ArtifactError("Android Framework string field requires a resolved string")
        text = value.encode("utf-16-le")
        return self.checked("NewString", self.machine.alloc(text or bytes(2)), len(text) // 2)

    def text(self, value):
        pointer = self.checked("GetStringUTFChars", value, 0, operation="read Android Framework string")
        try:
            return self.machine.cstr(pointer, 4096).decode("utf-8")
        finally:
            self.jni("ReleaseStringUTFChars", value, pointer)

    def global_ref(self, value):
        return self.checked("NewGlobalRef", value, operation="retain Android Framework object")

    def delete_global_ref(self, value):
        self.checked("DeleteGlobalRef", value, required=False, operation="release Android Framework object")

    def strings(self, values):
        array = self.checked("NewObjectArray", len(values), self.cls("java/lang/String"), 0)
        for index, value in enumerate(values):
            self.checked("SetObjectArrayElement", array, index, self.string(value), required=False)
        return array

    def _values(self, args):
        return self.machine.alloc(struct.pack(f"<{len(args)}Q", *(value & ((1 << 64) - 1) for value in args))) if args else 0

    def new(self, clazz, signature="()V", *args):
        constructor = self.checked("GetMethodID", clazz, self.cstr("<init>"), self.cstr(signature),
                                   operation="resolve constructor " + signature)
        return self.checked("NewObjectA", clazz, constructor, self._values(args))

    def call(self, clazz, receiver, name, signature, *args, static=False, kind="Object", nullable=False):
        prefix = "Static" if static else ""
        method = self.checked(f"Get{prefix}MethodID", clazz, self.cstr(name), self.cstr(signature),
                              operation="resolve " + name + signature)
        return self.checked(f"Call{prefix}{kind}MethodA", receiver, method, self._values(args),
                            required=kind == "Object" and not nullable, operation="invoke " + name + signature)

    def set(self, clazz, target, name, signature, value, *, static=False):
        prefix = "Static" if static else ""
        field = self.checked(f"Get{prefix}FieldID", clazz, self.cstr(name), self.cstr(signature))
        kind = {"I": "Int", "Z": "Boolean", "J": "Long", "F": "Float"}.get(signature, "Object")
        if signature == "F":
            bits, = struct.unpack("<I", struct.pack("<f", value))
            self.checked(f"Set{prefix}{kind}Field", target, field, registers={UC_ARM64_REG_S0: bits}, required=False)
        else:
            self.checked(f"Set{prefix}{kind}Field", target, field, value & ((1 << 64) - 1), required=False)

    def get(self, clazz, target, name, signature, *, static=False, nullable=False):
        prefix = "Static" if static else ""
        field = self.checked(f"Get{prefix}FieldID", clazz, self.cstr(name), self.cstr(signature),
                             operation="resolve field " + name)
        kind = {"I": "Int", "Z": "Boolean", "J": "Long"}.get(signature, "Object")
        return self.checked(f"Get{prefix}{kind}Field", target, field,
                            required=kind == "Object" and not nullable, operation="read field " + name)

    def field_id(self, clazz, name, signature):
        return self.checked("GetFieldID", clazz, self.cstr(name), self.cstr(signature))

    @contextmanager
    def local_frame(self, capacity=32):
        _check_jni(self.jni, self.jni("PushLocalFrame", capacity) & 0xFFFFFFFF == 0,
                   "allocate application JNI local frame", self.result)
        try:
            yield
        finally:
            self.jni("PopLocalFrame", 0)

    def text_fields(self, clazz, target, fields):
        for key, text in fields.items():
            if text is not None:
                self.set(clazz, target, key, "Ljava/lang/String;", self.string(text))

    def static_object(self, clazz, name, signature):
        return self.get(clazz, clazz, name, signature, static=True)

    def parcel_bytes(self, clazz, value):
        with self.local_frame():
            parcel_class = self.cls("android/os/Parcel")
            parcel = self.call(parcel_class, parcel_class, "obtain", "()Landroid/os/Parcel;", static=True)
            self.call(clazz, value, "writeToParcel", "(Landroid/os/Parcel;I)V", parcel, 0, kind="Void")
            array = self.call(parcel_class, parcel, "marshall", "()[B")
            size = self.checked("GetArrayLength", array, required=False)
            if not 0 <= size <= 1024 * 1024:
                raise ArtifactError("Android Parcelable exceeds Binder size limit")
            output = self.machine.alloc(size)
            self.checked("GetByteArrayRegion", array, 0, size, output, required=False)
            data = self.machine.read(output, size)
            self.machine.free(output)
            self.call(parcel_class, parcel, "recycle", "()V", kind="Void")
        return data

    def metadata(self, clazz, instance, values):
        if not values:
            return
        bundle_class = self.cls("android/os/Bundle")
        bundle = self.new(bundle_class)
        for name, value in values.items():
            if isinstance(value, bool):
                self.call(bundle_class, bundle, "putBoolean", "(Ljava/lang/String;Z)V",
                          self.string(name), int(value), kind="Void")
            elif isinstance(value, int):
                self.call(bundle_class, bundle, "putInt", "(Ljava/lang/String;I)V",
                          self.string(name), value & 0xFFFFFFFF, kind="Void")
            else:
                self.call(bundle_class, bundle, "putString", "(Ljava/lang/String;Ljava/lang/String;)V",
                          self.string(name), self.string(value), kind="Void")
        self.set(clazz, instance, "metaData", "Landroid/os/Bundle;", bundle)


def _application_info(j, work, android, splits):
    apk = work.apk_metadata
    attributes = apk["application"]
    clazz = j.cls("android/content/pm/ApplicationInfo")
    info = j.new(clazz)
    factory = attributes.get("appComponentFactory")
    app_class = attributes.get("name")
    j.text_fields(clazz, info, {
        "packageName": apk["package"], "processName": process_name(apk),
        "className": _class_name(apk["package"], app_class) if app_class is not None else None,
        "sourceDir": apk["source_dir"], "publicSourceDir": apk["source_dir"],
        "nativeLibraryDir": apk["native_library_dir"], "primaryCpuAbi": "arm64-v8a", "dataDir": apk["data_dir"],
        "credentialProtectedDataDir": apk["data_dir"], "appComponentFactory": _class_name(apk["package"], factory)
        if factory is not None else None,
        "permission": attributes.get("permission"), "taskAffinity": attributes.get("taskAffinity", apk["package"]),
    })
    minimum = apk["min_sdk"] if apk["min_sdk"] is not None else 1
    target = apk["target_sdk"] if apk["target_sdk"] is not None else minimum
    flags = 4 if attributes.get("hasCode", True) else 0
    for key, flag, default in (("debuggable", 2, False), ("allowBackup", 0x8000, True),
                               ("largeHeap", 0x100000, False), ("supportsRtl", 0x400000, False),
                               ("extractNativeLibs", 0x10000000, True)):
        if attributes.get(key, default):
            flags |= flag
    for key, value in {"minSdkVersion": minimum, "targetSdkVersion": target, "uid": android.uid, "flags": flags,
                       "theme": resource_id(attributes.get("theme", 0))}.items():
        j.set(clazz, info, key, "I", value)
    label_fields(j, clazz, info, attributes)
    j.set(clazz, info, "enabled", "Z", int(attributes.get("enabled") is not False))
    if splits:
        paths = j.strings([path for path, _ in splits])
        names = [manifest.get("split") for _, manifest in splits]
        if all(names):
            j.set(clazz, info, "splitNames", "[Ljava/lang/String;", j.strings(names))
        for field in ("splitSourceDirs", "splitPublicSourceDirs"):
            j.set(clazz, info, field, "[Ljava/lang/String;", paths)
    j.metadata(clazz, info, apk["metadata"])
    return info, target


def _install_providers(j, process, thread_class, thread, app, info, manifests, result, parsed=None):
    apk = result["apk"]
    package = apk["package"]
    providers = [(manifest.get("split"), row) for manifest in manifests for row in manifest.get("providers", [])]
    if any(type(row["attributes"].get("initOrder", 0)) is not int for _, row in providers):
        raise ArtifactError("invalid Android provider initOrder")
    providers.sort(key=lambda item: item[1]["attributes"].get("initOrder", 0), reverse=True)
    provider_class = j.cls("android/content/pm/ProviderInfo") if providers else None
    for split, provider in providers:
        attrs = provider["attributes"]
        if attrs.get("enabled") is False or process_name(apk, attrs.get("process")) != process:
            continue
        name = _class_name(package, attrs.get("name"))
        authorities = attrs.get("authorities")
        if not isinstance(authorities, str) or not authorities:
            raise ArtifactError("Android provider needs an authority: " + name)
        with j.local_frame():
            permission = attrs.get("permission", apk["application"].get("permission"))
            if parsed is None:
                native_info = j.new(provider_class)
                j.text_fields(provider_class, native_info, {
                    "name": name, "packageName": package, "processName": process, "authority": authorities,
                    "splitName": split, "readPermission": attrs.get("readPermission", permission),
                    "writePermission": attrs.get("writePermission", permission),
                })
            else:
                native_info = parsed.providers[name, True]
                j.text_fields(provider_class, native_info, {
                    "packageName": package, "processName": process, "splitName": split,
                })
            j.set(provider_class, native_info, "applicationInfo", "Landroid/content/pm/ApplicationInfo;", info)
            j.set(provider_class, native_info, "initOrder", "I", attrs.get("initOrder", 0))
            exported = attrs.get("exported", result["application"]["target_sdk"] < 17)
            for field, value in {"enabled": True, "exported": exported,
                                 "grantUriPermissions": attrs.get("grantUriPermissions", False),
                                 "directBootAware": attrs.get("directBootAware", False)}.items():
                j.set(provider_class, native_info, field, "Z", int(value))
            j.metadata(provider_class, native_info, provider["metadata"])
            j.call(thread_class, thread, "installProvider", "(Landroid/content/Context;Landroid/app/ContentProviderHolder;"
                   "Landroid/content/pm/ProviderInfo;ZZZ)Landroid/app/ContentProviderHolder;", app, 0, native_info, 0, 1, 1)
        result["application"]["providers"].append({"class": name, "authorities": authorities})


def start_application(work, android, jni, result):
    from .components import activities, services as enumerate_services
    from .package_parser import parse_application_package
    from .services import install_system_services

    apk = work.apk_metadata
    attrs = apk["application"]
    if attrs.get("enabled") is False:
        raise ArtifactError("Android manifest disables the application")
    process = android.env["process_name"]
    name = _class_name(apk["package"], attrs.get("name", "android.app.Application"))
    report = result["application"] = {"class": name, "process": process, "uid": android.uid,
                                      "stage": "bind", "providers": [], "on_create": False}
    j = _FrameworkJNI(android.m, jni, result)
    splits = [(path, work.packages.manifest(path)) for path in apk["split_source_dirs"]]
    if any(manifest and manifest.get("package") != apk["package"] for _, manifest in splits):
        raise ArtifactError("split APK package does not match the base APK")
    manifests = [work.packages.manifest(), *(manifest for _, manifest in splits)]
    definitions = activities(apk, manifests)
    service_definitions = enumerate_services(apk, manifests)
    services = install_system_services(j, android)
    parsed = parse_application_package(j, work, android, definitions, service_definitions, splits)
    result["package_parser"] = parsed.summary
    try:
        loader = _bind_application(work, android, j, result, parsed, definitions, manifests,
                                   service_definitions, services)
    except BaseException:
        try:
            parsed.close()
        except ResearchError:
            # A failed guest call can leave the JNI scheduler failed; cleanup
            # must not replace the original startup error.
            pass
        raise
    parsed.close()
    return loader


def _bind_application(work, android, j, result, parsed, definitions, manifests,
                      service_definitions, services):
    from .services import bind_system_services

    apk = work.apk_metadata
    process = android.env["process_name"]
    attrs = apk["application"]
    name = _class_name(apk["package"], attrs.get("name", "android.app.Application"))
    report = result["application"]
    info, target = parsed.application, parsed.summary["target_sdk"]
    report["target_sdk"] = target
    vm_class = j.cls("dalvik/system/VMRuntime")
    vm = j.call(vm_class, vm_class, "getRuntime", "()Ldalvik/system/VMRuntime;", static=True)
    j.call(vm_class, vm, "setTargetSdkVersion", "(I)V", target, kind="Void")
    j.call(vm_class, vm_class, "setProcessPackageName", "(Ljava/lang/String;)V", j.string(apk["package"]),
           static=True, kind="Void")
    j.call(vm_class, vm_class, "setProcessDataDirectory", "(Ljava/lang/String;)V", j.string(apk["data_dir"]),
           static=True, kind="Void")

    report["stage"] = "system-services"
    services = bind_system_services(j, work, android, info, target, definitions, manifests, parsed=parsed)
    android.system_services = services
    vsync_pool, input_pool = services._events_for(android)
    result["native_events"] = {
        "vsync": "DisplayEventReceiver+BitTube" if vsync_pool is not None else "python-fallback",
        "input": "InputPublisher" if input_pool is not None else "python-fallback",
    }

    thread_class = j.cls("android/app/ActivityThread")
    thread = j.new(thread_class)
    j.set(thread_class, thread_class, "sCurrentActivityThread", "Landroid/app/ActivityThread;", thread, static=True)
    config_class, config = services.display.configuration(j)
    controller_class = j.cls("android/app/ConfigurationController")
    controller = j.new(controller_class, "(Landroid/app/ActivityThreadInternal;)V", thread)
    j.call(controller_class, controller, "setConfiguration", "(Landroid/content/res/Configuration;)V", config, kind="Void")
    j.call(controller_class, controller, "setCompatConfiguration", "(Landroid/content/res/Configuration;)V", config, kind="Void")
    j.set(thread_class, thread, "mConfigurationController", "Landroid/app/ConfigurationController;", controller)
    j.set(thread_class, thread, "mConfiguration", "Landroid/content/res/Configuration;", config)
    j.call(thread_class, thread, "applyConfigurationToResources", "(Landroid/content/res/Configuration;)V", config,
           kind="Void")
    bind_class = j.cls("android/app/ActivityThread$AppBindData")
    bind = j.new(bind_class)
    j.set(bind_class, bind, "appInfo", "Landroid/content/pm/ApplicationInfo;", info)
    j.set(bind_class, bind, "processName", "Ljava/lang/String;", j.string(process))
    j.set(thread_class, thread, "mBoundApplication", "Landroid/app/ActivityThread$AppBindData;", bind)
    profiler_class = j.cls("android/app/ActivityThread$Profiler")
    j.set(thread_class, thread, "mProfiler", "Landroid/app/ActivityThread$Profiler;", j.new(profiler_class))
    # ActivityThread.handleBindApplication installs the serialized font map or
    # falls back to the preinstalled configuration before creating the app.
    report["stage"] = "fonts"
    typeface_class = j.cls("android/graphics/Typeface")
    j.call(typeface_class, typeface_class, "setSystemFontMap", "(Landroid/os/SharedMemory;)V",
           0, static=True, kind="Void")
    compat_class = j.cls("android/content/res/CompatibilityInfo")
    compat = j.static_object(compat_class, "DEFAULT_COMPATIBILITY_INFO", "Landroid/content/res/CompatibilityInfo;")
    j.set(bind_class, bind, "compatInfo", "Landroid/content/res/CompatibilityInfo;", compat)
    loaded = j.call(thread_class, thread, "getPackageInfoNoCheck", "(Landroid/content/pm/ApplicationInfo;"
                    "Landroid/content/res/CompatibilityInfo;)Landroid/app/LoadedApk;", info, compat)
    loaded_class = j.cls("android/app/LoadedApk")
    j.set(bind_class, bind, "info", "Landroid/app/LoadedApk;", loaded)
    cl = j.cls("java/lang/ClassLoader")
    system = j.call(cl, cl, "getSystemClassLoader", "()Ljava/lang/ClassLoader;", static=True)
    factory = j.call(loaded_class, loaded, "createAppFactory", "(Landroid/content/pm/ApplicationInfo;"
                     "Ljava/lang/ClassLoader;)Landroid/app/AppComponentFactory;", info, system)
    j.set(loaded_class, loaded, "mAppComponentFactory", "Landroid/app/AppComponentFactory;", factory)
    factory_class = j.cls("android/app/AppComponentFactory")
    loader = j.call(factory_class, factory, "instantiateClassLoader", "(Ljava/lang/ClassLoader;"
                    "Landroid/content/pm/ApplicationInfo;)Ljava/lang/ClassLoader;", system, info)
    j.set(loaded_class, loaded, "mDefaultClassLoader", "Ljava/lang/ClassLoader;", system)
    j.set(loaded_class, loaded, "mClassLoader", "Ljava/lang/ClassLoader;", loader)
    java_thread = j.cls("java/lang/Thread")
    current = j.call(java_thread, java_thread, "currentThread", "()Ljava/lang/Thread;", static=True)
    j.call(java_thread, current, "setContextClassLoader", "(Ljava/lang/ClassLoader;)V", loader, kind="Void")

    report["stage"] = "context"
    context_class = j.cls("android/app/ContextImpl")
    context = j.call(context_class, context_class, "createAppContext", "(Landroid/app/ActivityThread;"
                     "Landroid/app/LoadedApk;)Landroid/app/ContextImpl;", thread, loaded, static=True)
    services.packages.materialize_services(j, apk,
                                           services.packages.packages[android.uid // 100000, apk["package"]], info)
    instr_class = j.cls("android/app/Instrumentation")
    instr = j.new(instr_class)
    j.call(instr_class, instr, "basicInit", "(Landroid/app/ActivityThread;)V", thread, kind="Void")
    j.set(thread_class, thread, "mInstrumentation", "Landroid/app/Instrumentation;", instr)
    report["stage"] = "attach"
    application = j.call(instr_class, instr, "newApplication", "(Ljava/lang/ClassLoader;Ljava/lang/String;"
                         "Landroid/content/Context;)Landroid/app/Application;", loader, j.string(name), context)
    j.call(context_class, context, "setOuterContext", "(Landroid/content/Context;)V", application, kind="Void")
    j.set(loaded_class, loaded, "mApplication", "Landroid/app/Application;", application)
    j.set(thread_class, thread, "mInitialApplication", "Landroid/app/Application;", application)
    all_apps = j.checked("GetObjectField", thread, j.field_id(thread_class, "mAllApplications", "Ljava/util/ArrayList;"))
    j.call(j.cls("java/util/ArrayList"), all_apps, "add", "(Ljava/lang/Object;)Z", application, kind="Boolean")
    applications = j.static_object(loaded_class, "sApplications", "Landroid/util/ArrayMap;")
    array_map = j.cls("android/util/ArrayMap")
    j.call(array_map, applications, "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
           j.string(apk["package"]), application, nullable=True)

    report["stage"] = "providers"
    _install_providers(j, process, thread_class, thread, application, info,
                       manifests, result, parsed=parsed)
    report["stage"] = "onCreate"
    j.call(instr_class, instr, "callApplicationOnCreate", "(Landroid/app/Application;)V", application, kind="Void")
    report.update(stage="ready", on_create=True)
    return loader


def dispatch_main_messages(android, jni, looper, limit, result):
    j = _FrameworkJNI(android.m, jni, result)
    looper_class = j.cls("android/os/Looper")
    queue = j.call(looper_class, looper, "getQueue", "()Landroid/os/MessageQueue;")
    queue_class = j.cls("android/os/MessageQueue")
    message_class = j.cls("android/os/Message")
    head = j.field_id(queue_class, "mMessages", "Landroid/os/Message;")
    target = j.field_id(message_class, "target", "Landroid/os/Handler;")
    following = j.field_id(message_class, "next", "Landroid/os/Message;")
    when = j.field_id(message_class, "when", "J")
    clock = j.cls("android/os/SystemClock")
    binder = j.cls("android/os/Binder")
    ident = j.call(binder, binder, "clearCallingIdentity", "()J", static=True, kind="Long")
    report = result["application"]
    report["dispatched_messages"] = 0
    for _ in range(limit):
        with j.local_frame():
            message = j.checked("GetObjectField", queue, head, required=False)
            if message and not j.checked("GetObjectField", message, target, required=False):
                # MessageQueue.next skips synchronous messages behind a barrier.
                while message:
                    following_message = j.checked("GetObjectField", message, following, required=False)
                    j.checked("DeleteLocalRef", message, required=False)
                    message = following_message
                    if message and j.call(message_class, message, "isAsynchronous", "()Z", kind="Boolean") & 0xFF:
                        break
            if not message:
                break
            now = j.call(clock, clock, "uptimeMillis", "()J", static=True, kind="Long")
            if j.checked("GetLongField", message, when, required=False) > now:
                break
            if not j.call(looper_class, looper_class, "loopOnce", "(Landroid/os/Looper;JI)Z",
                          looper, ident, 0, static=True, kind="Boolean") & 0xFF:
                break
            report["dispatched_messages"] += 1


def run_main_looper(android, jni, wake_file, limit_ms, result):
    j = _FrameworkJNI(android.m, jni, result)
    looper = j.cls("android/os/Looper")
    method = j.checked("GetStaticMethodID", looper, j.cstr("loop"), j.cstr("()V"), operation="resolve Looper.loop")
    report = result["main_loop"] = {"virtual_budget_ms": limit_ms}
    start = android.clocks[1]
    previous = android.m.last_report
    try:
        with android.scheduler.main_poll_window(wake_file, limit_ms * 1_000_000):
            jni("CallStaticVoidMethodA", looper, method, 0)
    finally:
        call = android.m.last_report
        if call is not previous and call is not None:
            report.update(stop_reason=call["stop_reason"], returned=call["returned"],
                          elapsed_ns=android.clocks[1] - start)
    if report.get("returned"):
        _check_jni(jni, True, "run the Android main Looper", result)
