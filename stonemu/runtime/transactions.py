"""Android 13 system-server ClientTransaction and application-thread parcels."""
from ..errors import ArtifactError, ExecutionError
import struct
from ..io import checked_bytes
from ..kernel.binder_parcel import BinderObject, Parcel, ParcelWriter
from . import ANDROID_API33_SDK
from .package_service import _intent


APPLICATION_THREAD = "android.app.IApplicationThread"
SERVER_TRANSACTION = "android.app.servertransaction."


def transaction_codes(j, descriptor, methods):
    with j.local_frame():
        stub = j.cls(descriptor + "$Stub")
        return {name: j.get(stub, stub, "TRANSACTION_" + name, "I", static=True) for name in methods}


def read_intent(reader, *, nullable=False):
    """Resolve the component while retaining the original Intent parcel, including extras."""
    start = reader.offset
    if reader.int() == 0 and nullable:
        return None, Parcel(bytes(4))
    reader.offset = start
    intent = _intent(reader)
    objects = {offset - start: value for offset, value in reader.parcel.objects.items()
               if start <= offset < reader.offset}
    if any(not isinstance(value, BinderObject) for value in objects.values()):
        raise ValueError("unsupported Binder object in Intent")
    return intent, Parcel(reader.parcel.data[start:reader.offset], objects)


def headless_callbacks(j, application):
    """Register the small guest-side visibility callback through real ART JNI."""
    dex = checked_bytes(ANDROID_API33_SDK / "headless" / "HeadlessCallbacks.dex",
                        "b7c215bc9155b1cfcee84672ce06a7b0be624bad82762e058283f81bfec85f0f")
    with j.local_frame():
        # ActivityThread.handleLaunchActivity otherwise preloads HWUI, whose
        # render thread waits for a display compositor in a headless process.
        renderer = j.cls("android/view/ThreadedRenderer")
        j.set(renderer, renderer, "sRendererEnabled", "Z", 0, static=True)
        array = j.checked("NewByteArray", len(dex))
        data = j.machine.alloc(dex)
        j.checked("SetByteArrayRegion", array, 0, len(dex), data, required=False)
        j.machine.free(data)
        byte_buffer = j.cls("java/nio/ByteBuffer")
        buffer = j.call(byte_buffer, byte_buffer, "wrap", "([B)Ljava/nio/ByteBuffer;", array, static=True)
        class_loader = j.cls("java/lang/ClassLoader")
        parent = j.call(class_loader, class_loader, "getSystemClassLoader", "()Ljava/lang/ClassLoader;", static=True)
        loader = j.new(j.cls("dalvik/system/InMemoryDexClassLoader"),
                       "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V", buffer, parent)
        clazz = j.call(class_loader, loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;",
                       j.string("stonemu.runtime.HeadlessCallbacks"))
        callback = j.new(clazz)
        j.call(j.cls("android/app/Application"), application, "registerActivityLifecycleCallbacks",
               "(Landroid/app/Application$ActivityLifecycleCallbacks;)V", callback, kind="Void")


class ClientTransactions:
    """Marshal lifecycle items using the exact original Framework Parcelable ABI."""

    def __init__(self, j):
        self.codes = transaction_codes(j, APPLICATION_THREAD, ("scheduleTransaction", "scheduleCreateService",
                                          "scheduleBindService", "scheduleUnbindService", "scheduleStopService"))
        self.connection_code = transaction_codes(j, "android.app.IServiceConnection", ("connected",))["connected"]
        self.items = {}
        with j.local_frame(64):
            for name, fields in (
                    ("ResumeActivityItem", {"mProcState": ("I", 2), "mUpdateProcState": ("Z", 1),
                                            "mIsForward": ("Z", 1)}),
                    ("PauseActivityItem", {}), ("StopActivityItem", {}),
                    ("DestroyActivityItem", {"mFinished": ("Z", 1)})):
                clazz = j.cls(SERVER_TRANSACTION + name)
                item = j.new(clazz)
                for field, (signature, value) in fields.items():
                    j.set(clazz, item, field, signature, value)
                self.items[name] = j.parcel_bytes(clazz, item)
            clazz = j.cls(SERVER_TRANSACTION + "LaunchActivityItem")
            item = j.new(clazz)
            j.set(clazz, item, "mProcState", "I", 2)
            j.set(clazz, item, "mIsForward", "Z", 1)
            raw = j.parcel_bytes(clazz, item)
            if raw[:24] != bytes(24):
                raise ArtifactError("unexpected API 33 LaunchActivityItem parcel prefix")
            # Intent, ident, ActivityInfo and three nullable configuration objects
            # precede the original Framework's remaining fields.
            self.launch_suffix = raw[24:]
            compat = j.cls("android/content/res/CompatibilityInfo")
            self.compatibility = j.parcel_bytes(compat, j.static_object(compat, "DEFAULT_COMPATIBILITY_INFO",
                                                                       "Landroid/content/res/CompatibilityInfo;"))
            config = j.cls("android/content/res/Configuration")
            self.override = j.parcel_bytes(config, j.new(config))
            result_info = j.new(j.cls("android/app/ResultInfo"), "(Ljava/lang/String;IILandroid/content/Intent;)V",
                                0, 0, 0, 0)
            lists = j.cls("java/util/Collections")
            values = j.call(lists, lists, "singletonList", "(Ljava/lang/Object;)Ljava/util/List;", result_info, static=True)
            clazz = j.cls(SERVER_TRANSACTION + "ActivityResultItem")
            item = j.call(clazz, clazz, "obtain", "(Ljava/util/List;)Landroid/app/servertransaction/ActivityResultItem;",
                          values, static=True)
            if j.parcel_bytes(clazz, item) != struct.pack("<6i", 1, 1, -1, 0, 0, 0):
                raise ArtifactError("unexpected API 33 ActivityResultItem parcel layout")

    @staticmethod
    def launcher_intent(j, package, definition):
        with j.local_frame():
            clazz = j.cls("android/content/Intent")
            intent = j.new(clazz, "(Ljava/lang/String;)V", j.string("android.intent.action.MAIN"))
            j.call(clazz, intent, "addCategory", "(Ljava/lang/String;)Landroid/content/Intent;",
                   j.string("android.intent.category.LAUNCHER"))
            j.call(clazz, intent, "addFlags", "(I)Landroid/content/Intent;", 0x10200000)
            j.call(clazz, intent, "setClassName", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
                   j.string(package), j.string(definition.name))
            return ParcelWriter(exception=False).typed(j.parcel_bytes(clazz, intent)).finish()

    def launch(self, intent, ident, info, configuration):
        writer = ParcelWriter(exception=False).append(intent).int(ident).typed(info)
        writer.typed(configuration).typed(self.override).typed(self.compatibility)
        writer.data.extend(self.launch_suffix)
        return "LaunchActivityItem", writer.finish()

    @staticmethod
    def result(who, request, code, intent):
        # ActivityResultItem writes a typed list of ResultInfo, preserving the Intent.
        writer = ParcelWriter(exception=False).int(1).int(1).string(who).int(request).int(code).append(intent)
        return "ActivityResultItem", writer.finish()

    def schedule(self, domain, client, token, *, lifecycle=None, callbacks=()):
        # ClientTransaction.writeToParcel writes the application's own local Binder,
        # the system-owned Activity token, the Parcelable lifecycle and callback list.
        writer = ParcelWriter(exception=False).int(1).binder(client).int(1).binder(token)
        writer.string(SERVER_TRANSACTION + lifecycle if lifecycle else None)
        if lifecycle:
            writer.data.extend(self.items[lifecycle])
        writer.int(bool(callbacks))
        if callbacks:
            writer.int(len(callbacks))
            for name, item in callbacks:
                writer.string(SERVER_TRANSACTION + name).append(item)
        domain.send_oneway(client, APPLICATION_THREAD, self.codes["scheduleTransaction"], writer.finish())
        domain.event("client-transaction", pid=client.owner.android.pid,
                     lifecycle=lifecycle, callbacks=[name for name, _ in callbacks])

    def service(self, domain, client, method, token, *, info=None, intent=None):
        writer = ParcelWriter(exception=False).binder(token)
        if method == "scheduleCreateService":
            writer.typed(info).typed(self.compatibility).int(2)
        elif method == "scheduleBindService":
            writer.append(intent).int(0).int(2)
        elif method == "scheduleUnbindService":
            writer.append(intent)
        domain.send_oneway(client, APPLICATION_THREAD, self.codes[method], writer.finish())

    def connected(self, domain, connection, package, name, endpoint):
        payload = ParcelWriter(exception=False).int(1).string(package).string(name).binder(endpoint).int(0)
        domain.send_oneway(connection, "android.app.IServiceConnection", self.connection_code, payload.finish())


def start_binder_pool(android):
    address, provider = android.loader.resolve("ABinderProcess_startThreadPool")
    if address is None or provider != "libbinder_ndk.so":
        raise ExecutionError("original Android Binder thread-pool entry is unavailable")
    android.m.call(address, timeout=30, max_instructions=100_000_000)
