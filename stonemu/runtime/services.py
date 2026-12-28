"""Offline Android 13 system services reached through the guest Binder driver."""
from dataclasses import dataclass, field
import struct

from ..android.java_services import network_spec
from ..errors import ArtifactError
from ..kernel.binder import UNKNOWN_TRANSACTION
from ..kernel.binder_parcel import BinderNode, Parcel, ParcelWriter
from .display_events import DISPLAY_EVENT_CONNECTION, FRAME_INTERVAL_NS, DisplayEventConnection
from .native_events import NativeInputPool, NativeVsyncPool
from .package_service import PackageService, prepare_package
from .parcel import parcelable, parceled_list_slice
from .window_session import WindowSessions


def _typed_array_reply(items):
    """Encode Parcel.createTypedArray's raw reply, including the exception header."""
    response = ParcelWriter()
    response.int(len(items))
    for item in items:
        if item is None:
            response.int(0)
        else:
            response.int(1)
            response.data.extend(item)
    return response.finish()


@dataclass(frozen=True)
class DisplayProfile:
    width: int = 1080
    height: int = 1920
    density_dpi: int = 420

    @classmethod
    def from_environment(cls, environment):
        values = environment.get("headless_display", {})
        if not isinstance(values, dict) or set(values) - {"width", "height", "density_dpi"}:
            raise ArtifactError("headless_display requires width, height and density_dpi")
        profile = cls(**values)
        if (any(type(value) is not int or not 1 <= value <= 16384 for value in (profile.width, profile.height))
                or type(profile.density_dpi) is not int or not 72 <= profile.density_dpi <= 1280):
            raise ArtifactError("invalid headless display dimensions or density")
        return profile

    def configuration(self, j):
        clazz = j.cls("android/content/res/Configuration")
        config = j.new(clazz)
        j.call(clazz, config, "setToDefaults", "()V", kind="Void")
        width = max(1, self.width * 160 // self.density_dpi)
        height = max(1, self.height * 160 // self.density_dpi)
        for name, value in {"densityDpi": self.density_dpi, "screenWidthDp": width, "screenHeightDp": height,
                            "smallestScreenWidthDp": min(width, height), "compatScreenWidthDp": width,
                            "compatScreenHeightDp": height, "compatSmallestScreenWidthDp": min(width, height),
                            "orientation": 1 if height >= width else 2, "touchscreen": 3, "keyboard": 1,
                            "keyboardHidden": 2, "hardKeyboardHidden": 2, "navigation": 1, "uiMode": 1,
                            "seq": 1}.items():
            j.set(clazz, config, name, "I", value)
        window_class = j.cls("android/app/WindowConfiguration")
        window = j.get(clazz, config, "windowConfiguration", "Landroid/app/WindowConfiguration;")
        rect = j.new(j.cls("android/graphics/Rect"), "(IIII)V", 0, 0, self.width, self.height)
        j.call(window_class, window, "setBounds", "(Landroid/graphics/Rect;)V", rect, kind="Void")
        j.call(window_class, window, "setAppBounds", "(Landroid/graphics/Rect;)V", rect, kind="Void")
        j.call(window_class, window, "setMaxBounds", "(Landroid/graphics/Rect;)V", rect, kind="Void")
        j.call(window_class, window, "setWindowingMode", "(I)V", 1, kind="Void")
        return clazz, config

    def display_info(self, j):
        clazz = j.cls("android/view/DisplayInfo")
        info = j.new(clazz)
        j.text_fields(clazz, info, {"name": "StonEMU", "uniqueId": "stonemu:0"})
        minimum, maximum = min(self.width, self.height), max(self.width, self.height)
        values = {"displayId": 0, "layerStack": 0, "type": 1, "flags": 0x80, "state": 2,
                  "appWidth": self.width, "appHeight": self.height, "logicalWidth": self.width,
                  "logicalHeight": self.height, "smallestNominalAppWidth": minimum,
                  "smallestNominalAppHeight": minimum, "largestNominalAppWidth": maximum,
                  "largestNominalAppHeight": maximum, "modeId": 1, "defaultModeId": 1,
                  "logicalDensityDpi": self.density_dpi}
        for name, value in values.items():
            j.set(clazz, info, name, "I", value)
        for name in ("physicalXDpi", "physicalYDpi"):
            j.set(clazz, info, name, "F", float(self.density_dpi))
        j.set(clazz, info, "presentationDeadlineNanos", "J", FRAME_INTERVAL_NS)
        mode_class = j.cls("android/view/Display$Mode")
        refresh, = struct.unpack("<I", struct.pack("<f", 60.0))
        mode = j.new(mode_class, "(IIIF)V", 1, self.width, self.height, refresh)
        modes = j.checked("NewObjectArray", 1, mode_class, mode)
        j.set(clazz, info, "supportedModes", "[Landroid/view/Display$Mode;", modes)
        return clazz, info


@dataclass
class ActivityState:
    pid: int
    uid: int
    package: str
    component: str
    task: int
    orientation: int
    token: BinderNode | None = None
    state: str = "launching"
    finishing: bool = False
    immersive: bool = False
    history: list = field(default_factory=list)


class SystemServices:
    """One service namespace and installed-package database per Binder domain."""

    INTERFACES = {
        "package": ("android.content.pm.IPackageManager", PackageService.METHODS),
        "activity": ("android.app.IActivityManager", (
            "checkPermission", "getConfiguration", "getCurrentUserId", "getCurrentUser", "isUserRunning",
            "isUidActive", "getUidProcessState", "getPackageProcessState", "getContentProvider",
            "waitForNetworkStateUpdate", "getLaunchedFromPackage", "getLaunchedFromUid",
            "attachApplication",
            "bindService", "bindServiceInstance", "unbindService", "publishService", "serviceDoneExecuting", "unbindFinished",
        )),
        "activity_task": ("android.app.IActivityTaskManager", (
            "getActivityClientController", "isTopActivityImmersive", "isInLockTaskMode", "getLockTaskModeState",
            "getTasks", "getAppTasks", "getDeviceConfigurationInfo",
            "startActivity",
        )),
        "activity_client": ("android.app.IActivityClientController", (
            "activityIdle", "activityResumed", "activityTopResumedStateLost", "activityPaused", "activityStopped",
            "activityDestroyed", "activityLocalRelaunch", "activityRelaunched", "reportSizeConfigurations",
            "finishActivity", "finishActivityAffinity", "isTopOfTask", "willActivityBeVisible", "getDisplayId",
            "getTaskForActivity", "getActivityTokenBelow", "getCallingActivity", "getCallingPackage",
            "getLaunchedFromUid", "getLaunchedFromPackage", "setRequestedOrientation", "getRequestedOrientation",
            "isImmersive", "setImmersive", "reportActivityFullyDrawn", "setTaskDescription",
        )),
        "display": ("android.hardware.display.IDisplayManager", (
            "getDisplayInfo", "getDisplayIds", "registerCallback", "registerCallbackWithEventMask",
            "isUidPresentOnDisplay", "isMinimalPostProcessingRequested", "getPreferredWideGamutColorSpaceId",
            "getStableDisplaySize",
        )),
        "window": ("android.view.IWindowManager", (
            "openSession", "getCurrentAnimatorScale", "getAnimationScale", "getAnimationScales", "useBLAST", "isSafeModeEnabled",
            "getInitialDisplaySize", "getBaseDisplaySize", "getInitialDisplayDensity", "getBaseDisplayDensity",
            "getDefaultDisplayRotation", "isWindowToken", "getWindowingMode", "shouldShowSystemDecors",
            "isKeyguardLocked", "isKeyguardSecure", "hasNavigationBar",
        )),
        "permissionmgr": ("android.permission.IPermissionManager", (
            "getPermissionFlags", "shouldShowRequestPermissionRationale", "isPermissionRevokedByPolicy",
            "isAutoRevokeExempted", "getSplitPermissions",
        )),
        "user": ("android.os.IUserManager", (
            "isUserUnlocked", "isUserUnlockingOrUnlocked", "isUserRunning", "isUserForeground", "getUserInfo",
            "getProfileIds", "getProfiles", "getUsers", "getUserSerialNumber", "getUserHandle", "getUserRestrictions",
            "hasUserRestriction", "hasUserRestrictionOnAnyUser", "isQuietModeEnabled", "isDemoUser", "getUserName",
        )),
        "appops": ("com.android.internal.app.IAppOpsService", ("checkOperation", "checkOperationRaw", "checkPackage")),
        "mount": ("android.os.storage.IStorageManager", ("getVolumeList",)),
        "connectivity": ("android.net.IConnectivityManager", (
            "getActiveNetwork", "getActiveNetworkForUid", "getActiveNetworkInfo", "getActiveNetworkInfoForUid",
            "getNetworkInfo", "getNetworkInfoForUid", "getAllNetworkInfo", "getNetworkForType", "getAllNetworks",
            "getDefaultNetworkCapabilitiesForUser", "isNetworkSupported", "getActiveLinkProperties",
            "getLinkPropertiesForType", "getLinkProperties", "getNetworkCapabilities", "isActiveNetworkMetered",
            "getDefaultRequest", "isDefaultNetworkActive", "requestNetwork", "releaseNetworkRequest",
            "listenForNetwork", "pendingRequestForNetwork", "pendingListenForNetwork",
            "getRestoreDefaultNetworkDelay", "getMultipathPreference", "getCaptivePortalServerUrl",
            "shouldAvoidBadWifi", "getGlobalProxy", "getProxyForNetwork", "reportNetworkConnectivity",
            "systemReady", "registerNetworkActivityListener", "unregisterNetworkActivityListener",
        )),
    }

    def __init__(self, domain, j, display, features, settings, android):
        self.domain, self.display = domain, display
        self.packages = PackageService(features, parceled_list_slice(j, ()))
        self.activities = {}
        self.tokens = {}
        self.running = {}
        self.next_task = 1
        self.tables = {}
        self.callbacks = set()
        self.settings = settings
        for name, (descriptor, methods) in self.INTERFACES.items():
            with j.local_frame():
                stub = j.cls(descriptor + "$Stub")
                self.tables[name] = {j.get(stub, stub, "TRANSACTION_" + method, "I", static=True): method
                                     for method in methods}
        with j.local_frame(64):
            clazz, configuration = display.configuration(j)
            self.configuration = j.parcel_bytes(clazz, configuration)
            clazz, value = display.display_info(j)
            self.display_info = j.parcel_bytes(clazz, value)
            clazz = j.cls("android/content/pm/UserInfo")
            user = j.new(clazz, "(ILjava/lang/String;I)V", 0, j.string("Owner"), 0x13)
            self.user_info = j.parcel_bytes(clazz, user)
            self.user_restrictions = parcelable(j, "android.os.Bundle")
            clazz = j.cls("android/content/pm/ConfigurationInfo")
            self.device_configuration = j.parcel_bytes(clazz, j.new(clazz))
            self._prepare_settings(j)
            self._prepare_connectivity(j, android)
            self.windows = WindowSessions(domain, j, display, configuration)
            self.vsync_pools = {}
            self.input_pools = {}

    def _prepare_settings(self, j):
        application_class = j.cls("android/content/pm/ApplicationInfo")
        application = j.new(application_class)
        j.text_fields(application_class, application, {"packageName": "com.android.providers.settings",
                      "processName": "system", "sourceDir": "/system/priv-app/SettingsProvider/SettingsProvider.apk"})
        j.set(application_class, application, "uid", "I", 1000)
        j.set(application_class, application, "targetSdkVersion", "I", 33)
        j.set(application_class, application, "flags", "I", 1)
        clazz = j.cls("android/content/pm/ProviderInfo")
        info = j.new(clazz)
        j.text_fields(clazz, info, {"name": "com.android.providers.settings.SettingsProvider",
                                  "packageName": "com.android.providers.settings", "processName": "system",
                                  "authority": "settings"})
        j.set(clazz, info, "applicationInfo", "Landroid/content/pm/ApplicationInfo;", application)
        j.set(clazz, info, "enabled", "Z", 1)
        j.set(clazz, info, "exported", "Z", 1)
        self.settings_info = j.parcel_bytes(clazz, info)
        provider = j.cls("android/content/IContentProvider")
        self.settings_call = j.get(provider, provider, "CALL_TRANSACTION", "I", static=True)
        self.settings_values = {}
        bundle_class = j.cls("android/os/Bundle")
        for table, values in self.settings.items():
            for name, value in values.items():
                with j.local_frame():
                    bundle = j.new(bundle_class)
                    j.call(bundle_class, bundle, "putString", "(Ljava/lang/String;Ljava/lang/String;)V",
                           j.string("value"), j.string(value), kind="Void")
                    self.settings_values[table, name] = j.parcel_bytes(bundle_class, bundle)

    def _prepare_connectivity(self, j, android):
        """Pre-encode API 33 connectivity Parcelables while the JNI frame is active."""
        self.network = network_spec(android.env.get("network_info"))
        self.network_active = bool(self.network and
                                   (self.network["connected"] or self.network["connecting"]))
        self.network_id = 100 if self.network is not None else None
        self.network_bytes = None
        self.network_info_bytes = None
        self.link_properties_bytes = None
        self.next_request_id = 1
        with j.local_frame(256):
            caps_class = j.cls("android/net/NetworkCapabilities")
            caps = j.new(caps_class)
            if self.network is not None:
                transport = {0: 0, 1: 1, 7: 2, 9: 3}.get(self.network["type"], 0)
                j.call(caps_class, caps, "addTransportType",
                       "(I)Landroid/net/NetworkCapabilities;", transport)
                capabilities = [12, 13, 14, 15, 18, 21]
                if self.network["connected"]:
                    capabilities.extend((16, 20))
                if not self.network["metered"]:
                    capabilities.append(11)
                for capability in capabilities:
                    j.call(caps_class, caps, "addCapability",
                           "(I)Landroid/net/NetworkCapabilities;", capability)
            self.network_caps_bytes = j.parcel_bytes(caps_class, caps)

            if self.network is not None:
                net_class = j.cls("android/net/Network")
                net = j.new(net_class, "(I)V", self.network_id)
                self.network_bytes = j.parcel_bytes(net_class, net)

                info_class = j.cls("android/net/NetworkInfo")
                info = j.new(info_class, "(IILjava/lang/String;Ljava/lang/String;)V",
                             self.network["type"], self.network["subtype"],
                             j.string(self.network["type_name"]), j.string(""))
                state = ("CONNECTED" if self.network["connected"] else
                         "CONNECTING" if self.network["connecting"] else "DISCONNECTED")
                detailed_class = j.cls("android/net/NetworkInfo$DetailedState")
                detailed = j.static_object(detailed_class, state,
                                           "Landroid/net/NetworkInfo$DetailedState;")
                extra = (j.string(self.network["extra_info"])
                         if self.network["extra_info"] is not None else 0)
                j.call(info_class, info, "setDetailedState",
                       "(Landroid/net/NetworkInfo$DetailedState;Ljava/lang/String;Ljava/lang/String;)V",
                       detailed, 0, extra, kind="Void")
                j.call(info_class, info, "setIsAvailable", "(Z)V",
                       int(self.network["available"]), kind="Void")
                self.network_info_bytes = j.parcel_bytes(info_class, info)

                link_class = j.cls("android/net/LinkProperties")
                link = j.new(link_class)
                interface = {0: "rmnet0", 1: "wlan0", 9: "eth0"}.get(self.network["type"], "net0")
                j.call(link_class, link, "setInterfaceName", "(Ljava/lang/String;)V",
                       j.string(interface), kind="Void")
                self.link_properties_bytes = j.parcel_bytes(link_class, link)

            request_class = j.cls("android/net/NetworkRequest")
            type_class = j.cls("android/net/NetworkRequest$Type")
            request_type = j.static_object(type_class, "REQUEST", "Landroid/net/NetworkRequest$Type;")
            request = j.new(request_class,
                            "(Landroid/net/NetworkCapabilities;IILandroid/net/NetworkRequest$Type;)V",
                            caps, 0, 1, request_type)
            template = j.parcel_bytes(request_class, request)
            alternate = j.new(request_class,
                              "(Landroid/net/NetworkCapabilities;IILandroid/net/NetworkRequest$Type;)V",
                              caps, 0, 0x11223344, request_type)
            changed = j.parcel_bytes(request_class, alternate)
            differing = [index for index, (left, right) in enumerate(zip(template, changed))
                         if left != right]
            if (len(template) != len(changed) or len(differing) != 4 or differing[0] % 4 or
                    differing != list(range(differing[0], differing[0] + 4))):
                raise ArtifactError("unexpected API 33 NetworkRequest parcel layout")
            self.request_template = template
            self.request_id_offset = differing[0]

    def _request_bytes(self):
        data = bytearray(self.request_template)
        struct.pack_into("<i", data, self.request_id_offset, self.next_request_id)
        self.next_request_id = 1 if self.next_request_id >= 0x7FFFFFFF else self.next_request_id + 1
        return bytes(data)

    def install(self):
        for name, (descriptor, _) in self.INTERFACES.items():
            handler = self._handler(name)
            if name == "activity_client":
                self.activity_client = BinderNode(descriptor=descriptor, handler=handler, pinned=True)
            else:
                self.domain.service(name, descriptor, handler)
        # ContextImpl asks ServiceManager for these endpoints while the
        # application context is being created.  They belong to the platform
        # service namespace, so install them with the other system services
        # before any application process is attached.
        self.domain.service("input_method", "com.android.internal.view.IInputMethodManager",
                           self._input_method_direct)
        self.domain.service("SurfaceFlinger", "android.ui.ISurfaceComposer", self._surfaceflinger)
        self.domain.service("audio", "android.media.IAudioService", self._audio_direct)
        self.surface_composer_client = BinderNode(descriptor="android.ui.ISurfaceComposerClient",
                                                  handler=self._surface_composer_client, pinned=True)
        self.settings_provider = BinderNode(descriptor="android.content.IContentProvider", handler=self._settings_call,
                                            pinned=True)

    def _settings_call(self, process, code, reader, flags):
        if code != self.settings_call:
            self.domain.event("binder-system-unsupported", service="settings", code=code, pid=process.android.pid)
            return Parcel(status=UNKNOWN_TRANSACTION)
        size = reader.int()  # AttributionSourceState is a sized AIDL parcelable.
        if size < 4 or size % 4:
            raise ValueError("invalid settings attribution source")
        reader.take(size - 4)
        authority, method, name = reader.string(), reader.string(), reader.string()
        if authority != "settings" or method not in ("GET_system", "GET_secure", "GET_global", "GET_config"):
            self.domain.event("binder-system-unsupported", service="settings", method=method, pid=process.android.pid)
            return Parcel(status=UNKNOWN_TRANSACTION)
        self.domain.event("binder-system-call", service="settings", method=method, name=name, pid=process.android.pid)
        response = ParcelWriter()
        response.data.extend(self.settings_values.get((method[4:], name), bytes(4)))
        return response.finish()

    def _handler(self, name):
        callback = self.packages.dispatch if name == "package" else getattr(self, "_" + name)

        def dispatch(process, code, reader, flags):
            method = self.tables[name].get(code)
            if method is None:
                self.domain.event("binder-system-unsupported", service=name, code=code, pid=process.android.pid)
                return Parcel(status=UNKNOWN_TRANSACTION)
            # Serialize shared system-server state, including condition notifications.
            with self.domain.lock():
                self.domain.event("binder-system-call", service=name, method=method, pid=process.android.pid)
                return callback(process, method, reader)
        return dispatch

    def begin_activity(self, android, definition):
        with self.domain.lock():
            if android.pid in self.activities:
                raise ArtifactError("guest process already has an activity")
            state = ActivityState(android.pid, android.uid, android.apk_metadata["package"], definition.name,
                                  self.next_task, definition.attributes.get("screenOrientation", -1))
            self.next_task += 1
            self.activities[android.pid] = state
            return state

    def record_state(self, state, lifecycle):
        with self.domain.lock():
            state.state = lifecycle
            state.history.append(lifecycle)
            self.domain.event("activity-lifecycle", pid=state.pid, component=state.component, state=lifecycle)

    def _activity_token(self, process, reader, *, launch=False):
        node = reader.binder()
        state = self.tokens.get(node)
        if state is None and launch:
            pending = self.activities.get(process.android.pid)
            if pending is not None and pending.token is None and node is not None and node.owner is process:
                state = pending
                state.token = node
                self.tokens[node] = state
        if state is None or state.pid != process.android.pid:
            raise ValueError("unknown or foreign Activity token")
        return state

    def _activity_client(self, process, method, reader):
        response = ParcelWriter()
        if method == "activityTopResumedStateLost":
            return response.finish()
        state = self._activity_token(process, reader, launch=method == "getDisplayId")
        if method == "getDisplayId":
            return response.int(0).finish()
        if method in ("finishActivity", "finishActivityAffinity"):
            group = self.domain.application_group
            if group is not None and method == "finishActivity" and state.token in group.activities:
                return response.int(group.finish_activity(state, reader)).finish()
            state.finishing = True
            return response.int(1).finish()
        if method in ("isTopOfTask", "willActivityBeVisible"):
            return response.int(not state.finishing and state.state != "destroyed").finish()
        if method == "getTaskForActivity":
            return response.int(state.task).finish()
        if method == "getActivityTokenBelow":
            return response.binder(None).finish()
        if method == "getCallingActivity":
            return response.typed(None).finish()
        if method == "getCallingPackage":
            return response.string(None).finish()
        if method == "getLaunchedFromUid":
            return response.int(1000).finish()
        if method == "getLaunchedFromPackage":
            return response.string("android").finish()
        transitions = {"activityResumed": "resumed", "activityPaused": "paused", "activityStopped": "stopped",
                       "activityDestroyed": "destroyed"}
        if method in transitions:
            self.record_state(state, transitions[method])
            if self.domain.application_group is not None and state.token in self.domain.application_group.activities:
                self.domain.application_group.lifecycle(state, transitions[method])
            return response.finish()
        if method == "setRequestedOrientation":
            state.orientation = reader.int()
        elif method == "getRequestedOrientation":
            return response.int(state.orientation).finish()
        elif method == "isImmersive":
            return response.int(state.immersive).finish()
        elif method == "setImmersive":
            state.immersive = bool(reader.int())
        return response.finish()

    def _process_state(self, uid):
        if any(state.uid == uid and state.state == "resumed" for state in self.activities.values()):
            return 2  # PROCESS_STATE_TOP
        return 10 if uid in self.running.values() else 20

    def _activity(self, process, method, reader):
        response = ParcelWriter()
        group = self.domain.application_group
        if method == "attachApplication":
            if group is None:
                return Parcel(status=UNKNOWN_TRANSACTION)
            caller = reader.binder()
            reader.long()
            group.attach(process, caller)
            return response.finish()
        if method in ("bindService", "bindServiceInstance", "unbindService", "publishService", "serviceDoneExecuting", "unbindFinished"):
            if group is None:
                return Parcel(status=UNKNOWN_TRANSACTION)
            if method in ("bindService", "bindServiceInstance"):
                return response.int(group.bind_service(process, reader, instance=method == "bindServiceInstance")).finish()
            if method == "unbindService":
                return response.int(group.unbind_service(process, reader)).finish()
            if method == "publishService":
                group.publish_service(process, reader)
            elif method == "serviceDoneExecuting":
                group.service_done(process, reader)
            else:
                group.unbind_finished(process, reader)
            return response.finish()
        if method == "checkPermission":
            permission, _, uid = reader.string(), reader.int(), reader.int()
            return response.int(self.packages.permission(permission, uid)).finish()
        if method == "getConfiguration":
            return response.typed(self.configuration).finish()
        if method == "getCurrentUserId":
            return response.int(0).finish()
        if method == "getCurrentUser":
            return response.typed(self.user_info).finish()
        if method == "isUserRunning":
            user = reader.int()
            return response.int(user == 0 or any(row.user == user for row in self.packages.packages.values())).finish()
        if method == "isUidActive":
            return response.int(reader.int() in self.running.values()).finish()
        if method == "getUidProcessState":
            return response.int(self._process_state(reader.int())).finish()
        if method == "getPackageProcessState":
            row = self.packages.packages.get((process.android.uid // 100000, reader.string()))
            return response.int(self._process_state(row.uid) if row else 20).finish()
        if method == "getContentProvider":
            reader.binder()
            reader.string()  # calling package
            name, user = reader.string(), reader.int()
            if name == "settings" and user == 0:
                response.int(1)
                response.data.extend(self.settings_info)
                return response.binder(self.settings_provider).binder(None).int(1).int(0).finish()
            return response.typed(None).finish()
        if method == "getLaunchedFromPackage":
            return response.string("android").finish()
        if method == "getLaunchedFromUid":
            return response.int(1000).finish()
        return response.finish()

    def _activity_task(self, process, method, reader):
        response = ParcelWriter()
        if method == "startActivity":
            group = self.domain.application_group
            return (response.int(group.start_activity(process, reader)).finish() if group is not None
                    else Parcel(status=UNKNOWN_TRANSACTION))
        if method == "getActivityClientController":
            return response.binder(self.activity_client).finish()
        if method in ("getTasks", "getAppTasks"):
            return response.int(0).finish()
        if method == "getDeviceConfigurationInfo":
            return response.typed(self.device_configuration).finish()
        if method == "isTopActivityImmersive":
            return response.int(any(state.state == "resumed" and state.immersive for state in self.activities.values())).finish()
        return response.int(0).finish()

    def _display(self, process, method, reader):
        response = ParcelWriter()
        if method == "getDisplayInfo":
            return response.typed(self.display_info if reader.int() == 0 else None).finish()
        if method == "getDisplayIds":
            return response.ints([0]).finish()
        if method == "getStableDisplaySize":
            return response.int(1).int(self.display.width).int(self.display.height).finish()
        if method in ("registerCallback", "registerCallbackWithEventMask"):
            callback = reader.binder()
            if callback is None:
                raise ValueError("missing display callback")
            self.callbacks.add(callback)
            return response.finish()
        if method == "isUidPresentOnDisplay":
            uid, display = reader.int(), reader.int()
            return response.int(display == 0 and bool(self.packages.by_uid(uid))).finish()
        return response.int(0).finish()

    def _window(self, process, method, reader):
        response = ParcelWriter()
        if method == "openSession":
            return response.binder(self.windows.open(process, reader)).finish()
        if method in ("getCurrentAnimatorScale", "getAnimationScale"):
            return response.float(0.0).finish()
        if method == "getAnimationScales":
            return response.int(3).float(0.0).float(0.0).float(0.0).finish()
        if method in ("getInitialDisplaySize", "getBaseDisplaySize"):
            if reader.int() != 0:
                return Parcel(status=-22)
            return response.int(1).int(self.display.width).int(self.display.height).finish()
        if method in ("getInitialDisplayDensity", "getBaseDisplayDensity"):
            return response.int(self.display.density_dpi if reader.int() == 0 else -1).finish()
        if method == "getWindowingMode":
            return response.int(1 if reader.int() == 0 else 0).finish()
        if method == "isWindowToken":
            state = self.tokens.get(reader.binder())
            return response.int(state is not None and state.state != "destroyed").finish()
        return response.int(0).finish()

    def _connectivity(self, process, method, reader):
        response = ParcelWriter()
        net = self.network
        active = self.network_active

        def read_network_id():
            return reader.int() if reader.int() else None

        if method in ("getActiveNetwork", "getActiveNetworkForUid"):
            if method == "getActiveNetworkForUid":
                reader.int()
                reader.int()
            return response.typed(self.network_bytes if active else None).finish()
        if method in ("getActiveNetworkInfo", "getActiveNetworkInfoForUid"):
            if method == "getActiveNetworkInfoForUid":
                reader.int()
                reader.int()
            return response.typed(self.network_info_bytes if active else None).finish()
        if method == "getNetworkInfo":
            kind = reader.int()
            info = self.network_info_bytes if net is not None and kind == net["type"] else None
            return response.typed(info).finish()
        if method == "getNetworkInfoForUid":
            network_id = read_network_id()
            reader.int()
            reader.int()
            info = (self.network_info_bytes if active and network_id == self.network_id else None)
            return response.typed(info).finish()
        if method == "getAllNetworkInfo":
            return _typed_array_reply([self.network_info_bytes] if net is not None else [])
        if method == "getNetworkForType":
            kind = reader.int()
            selected = (self.network_bytes if active and kind == net["type"] else None)
            return response.typed(selected).finish()
        if method == "getAllNetworks":
            return _typed_array_reply([self.network_bytes] if active else [])
        if method == "getDefaultNetworkCapabilitiesForUser":
            reader.int()
            reader.string()
            reader.string()
            return _typed_array_reply([self.network_caps_bytes] if active else [])
        if method == "isNetworkSupported":
            kind = reader.int()
            return response.int(int(net is not None and kind == net["type"])).finish()
        if method == "getActiveLinkProperties":
            return response.typed(self.link_properties_bytes if active else None).finish()
        if method == "getLinkPropertiesForType":
            kind = reader.int()
            selected = (self.link_properties_bytes if active and kind == net["type"] else None)
            return response.typed(selected).finish()
        if method == "getLinkProperties":
            network_id = read_network_id()
            selected = (self.link_properties_bytes if active and network_id == self.network_id else None)
            return response.typed(selected).finish()
        if method == "getNetworkCapabilities":
            network_id = read_network_id()
            reader.string()
            reader.string()
            selected = (self.network_caps_bytes if active and network_id == self.network_id else None)
            return response.typed(selected).finish()
        if method == "isActiveNetworkMetered":
            metered = net is None or not active or bool(net["metered"])
            return response.int(int(metered)).finish()
        if method == "isDefaultNetworkActive":
            return response.int(int(active)).finish()
        if method == "getDefaultRequest":
            return response.typed(self._request_bytes()).finish()
        if method in ("requestNetwork", "listenForNetwork", "pendingRequestForNetwork"):
            return response.typed(self._request_bytes()).finish()
        if method in ("releaseNetworkRequest", "pendingListenForNetwork", "reportNetworkConnectivity",
                      "systemReady", "registerNetworkActivityListener", "unregisterNetworkActivityListener"):
            return response.finish()
        if method == "getRestoreDefaultNetworkDelay":
            reader.int()
            return response.int(0).finish()
        if method == "getMultipathPreference":
            read_network_id()
            return response.int(0).finish()
        if method == "getCaptivePortalServerUrl":
            return response.string("http://connectivitycheck.gstatic.com/generate_204").finish()
        if method == "shouldAvoidBadWifi":
            return response.int(0).finish()
        if method in ("getGlobalProxy", "getProxyForNetwork"):
            if method == "getProxyForNetwork":
                read_network_id()
            return response.typed(None).finish()
        return response.finish()

    def _mount(self, process, method, reader):
        if method == "getVolumeList":
            reader.int()  # user id
            reader.string()  # package name
            reader.int()  # flags
            return ParcelWriter().int(0).finish()  # empty StorageVolume[]
        return ParcelWriter().finish()

    def _permissionmgr(self, process, method, reader):
        return ParcelWriter().int(0).finish()

    def _user(self, process, method, reader):
        response = ParcelWriter()
        if method == "getUserName":
            return response.string("Owner").finish()
        if method == "getUsers":
            return response.int(1).typed(self.user_info).finish()
        if method in ("hasUserRestriction", "hasUserRestrictionOnAnyUser"):
            return response.int(0).finish()
        user = reader.int()
        if method == "getUserInfo":
            return response.typed(self.user_info if user == 0 else None).finish()
        if method == "getProfiles":
            return (response.int(1).typed(self.user_info) if user == 0 else response.int(0)).finish()
        if method == "getProfileIds":
            return response.ints([0] if user == 0 else []).finish()
        if method in ("getUserSerialNumber", "getUserHandle"):
            return response.int(0 if user == 0 else -1).finish()
        if method == "getUserRestrictions":
            return response.typed(self.user_restrictions).finish()
        if method in ("isUserUnlocked", "isUserUnlockingOrUnlocked", "isUserRunning", "isUserForeground"):
            return response.int(user == 0).finish()
        return response.int(0).finish()

    def _appops(self, process, method, reader):
        if method != "checkPackage":
            reader.int()  # operation
        uid, package = reader.int(), reader.string()
        known = any(row.name == package for row in self.packages.by_uid(uid))
        return ParcelWriter().int((0 if method == "checkPackage" else 3) if known else 2).finish()

    def _input_method(self, process, method, reader):
        """Headless IME service. It preserves the Framework Binder contract and reports no IME."""
        self.domain.event("binder-system-call", service="input_method", method=method, pid=process.android.pid)
        if method in ("getInputMethodList", "getAwareLockedInputMethodList", "getEnabledInputMethodList"):
            return ParcelWriter().int(0).finish()
        if method in ("getEnabledInputMethodSubtypeList", "getLastInputMethodSubtype",
                      "getCurrentInputMethodSubtype", "startInputOrWindowGainedFocus"):
            return ParcelWriter().typed(None).finish()
        if method in ("showSoftInput", "hideSoftInput", "isInputMethodPickerShownForTest", "isImeTraceEnabled"):
            return ParcelWriter().int(0).finish()
        if method == "getInputMethodWindowVisibleHeight":
            return ParcelWriter().int(0).finish()
        return ParcelWriter().finish()

    def _input_method_direct(self, process, code, reader, flags):
        # This service is registered without loading the full hidden Stub class
        # during ContextImpl startup. The client still reaches the original
        # Binder endpoint and receives the headless empty-IME result shapes.
        self.domain.event("binder-system-call", service="input_method", code=code, pid=process.android.pid)
        if code in (2, 3, 4):
            return ParcelWriter().int(0).finish()
        if code in (5, 6, 14, 15, 17):
            return ParcelWriter().typed(None).finish()
        if code in (7, 8, 16, 23):
            return ParcelWriter().int(0).finish()
        return ParcelWriter().finish()

    def _surfaceflinger(self, process, code, reader, flags):
        self.domain.event("binder-system-call", service="SurfaceFlinger", code=code, pid=process.android.pid)
        if code == 2:  # ISurfaceComposer::CREATE_CONNECTION
            # ISurfaceComposer is the legacy native Binder interface. Its
            # hand-written BnSurfaceComposer replies start directly with the
            # strong Binder, without a Java exception header.
            return ParcelWriter(exception=False).binder(self.surface_composer_client).finish()
        if code == 4:  # ISurfaceComposer::CREATE_DISPLAY_EVENT_CONNECTION
            native = self._events_for(process.android)[0]
            native = native.take(process.android) if native is not None else None
            connection = DisplayEventConnection(process.android, native=native)
            node = BinderNode(descriptor=DISPLAY_EVENT_CONNECTION, handler=connection.dispatch, pinned=True)
            return ParcelWriter(exception=False).binder(node).finish()
        return ParcelWriter().finish()

    def _audio_direct(self, process, code, reader, flags):
        self.domain.event("binder-system-call", service="audio", code=code, pid=process.android.pid)
        # AudioManager queries this boolean while resuming a headless Activity.
        # Keep the native IAudioService endpoint alive and report the platform
        # default for simple scalar queries.
        return ParcelWriter().int(0).finish()

    @staticmethod
    def _surface_composer_client(process, code, reader, flags):
        return ParcelWriter(exception=False).finish()

    def _events_for(self, android):
        """Create native event pools inside the owning ART process."""
        pid = android.pid
        if pid not in self.vsync_pools:
            vsync = NativeVsyncPool.create(android)
            try:
                inputs = NativeInputPool.create(android)
            except Exception:
                if vsync is not None:
                    vsync.close(android)
                raise
            self.vsync_pools[pid] = vsync
            self.input_pools[pid] = inputs
            self.windows.input_pools[pid] = inputs
        return self.vsync_pools[pid], self.input_pools[pid]

    def close_process(self, android):
        pid = android.pid
        self.windows.close_process(android)
        vsync = self.vsync_pools.pop(pid, None)
        if vsync is not None:
            vsync.close(android)
        self.input_pools.pop(pid, None)
        self.running.pop(pid, None)


def install_system_services(j, android):
    """Publish the platform Binder endpoints without registering an APK yet."""
    domain = android.binder_domain
    profile = DisplayProfile.from_environment(android.env)
    features = android.env.get("system_features", {})
    if (not isinstance(features, dict) or len(features) > 1024 or
            any(not isinstance(key, str) or type(value) is not int or value < 0 for key, value in features.items())):
        raise ArtifactError("system_features must map Android feature names to nonnegative versions")
    settings = android.env.get("android_settings", {})
    if (not isinstance(settings, dict) or set(settings) - {"system", "secure", "global", "config"} or
            any(not isinstance(values, dict) or len(values) > 1024 or
                any(not isinstance(key, str) or not isinstance(value, str) for key, value in values.items())
                for values in settings.values())):
        raise ArtifactError("android_settings requires string values grouped by Android settings table")
    with domain.lock():
        services = domain.platform_services
    if services is None:
        candidate = SystemServices(domain, j, profile, features, settings, android)
        with domain.lock():
            if domain.platform_services is None:
                candidate.install()
                domain.platform_services = candidate
            services = domain.platform_services
    with domain.lock():
        if services.display != profile or services.packages.features != features or services.settings != settings:
            raise ArtifactError("all processes in a Binder domain require the same platform configuration")
    return services


def bind_system_services(j, work, android, app_info, target_sdk, definitions, manifests, parsed=None):
    services = install_system_services(j, android)
    package = prepare_package(j, work, android, app_info, target_sdk, definitions, manifests, parsed=parsed)
    with android.binder_domain.lock():
        services.packages.register(package)
        services.running[android.pid] = android.uid
    return services
