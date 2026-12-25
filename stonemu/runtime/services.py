"""Offline Android 13 system services reached through the guest Binder driver."""
from dataclasses import dataclass, field
import struct

from ..errors import ArtifactError
from ..kernel.binder import UNKNOWN_TRANSACTION
from ..kernel.binder_parcel import BinderNode, Parcel, ParcelWriter
from .package_service import PackageService, prepare_package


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
        j.set(clazz, info, "presentationDeadlineNanos", "J", 16666666)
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
        )),
        "activity_task": ("android.app.IActivityTaskManager", (
            "getActivityClientController", "isTopActivityImmersive", "isInLockTaskMode", "getLockTaskModeState",
            "getTasks", "getAppTasks", "getDeviceConfigurationInfo",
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
            "getCurrentAnimatorScale", "getAnimationScale", "getAnimationScales", "useBLAST", "isSafeModeEnabled",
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
    }

    def __init__(self, domain, j, display, features, settings):
        self.domain, self.display = domain, display
        self.packages = PackageService(features)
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
        with j.local_frame():
            clazz, value = display.configuration(j)
            self.configuration = j.parcel_bytes(clazz, value)
            clazz, value = display.display_info(j)
            self.display_info = j.parcel_bytes(clazz, value)
            clazz = j.cls("android/content/pm/UserInfo")
            user = j.new(clazz, "(ILjava/lang/String;I)V", 0, j.string("Owner"), 0x13)
            self.user_info = j.parcel_bytes(clazz, user)
            clazz = j.cls("android/content/pm/ConfigurationInfo")
            self.device_configuration = j.parcel_bytes(clazz, j.new(clazz))
            self._prepare_settings(j)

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

    def install(self):
        for name, (descriptor, _) in self.INTERFACES.items():
            handler = self._handler(name)
            if name == "activity_client":
                self.activity_client = BinderNode(descriptor=descriptor, handler=handler, pinned=True)
            else:
                self.domain.service(name, descriptor, handler)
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
            return response.typed(struct.pack("<i", 0)).finish()
        if method in ("isUserUnlocked", "isUserUnlockingOrUnlocked", "isUserRunning", "isUserForeground"):
            return response.int(user == 0).finish()
        return response.int(0).finish()

    def _appops(self, process, method, reader):
        if method != "checkPackage":
            reader.int()  # operation
        uid, package = reader.int(), reader.string()
        known = any(row.name == package for row in self.packages.by_uid(uid))
        return ParcelWriter().int((0 if method == "checkPackage" else 3) if known else 2).finish()


def bind_system_services(j, work, android, app_info, target_sdk, definitions, manifests):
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
    package = prepare_package(j, work, android, app_info, target_sdk, definitions, manifests)
    with domain.lock():
        services = domain.platform_services
    if services is None:
        candidate = SystemServices(domain, j, profile, features, settings)
        with domain.lock():
            if domain.platform_services is None:
                candidate.install()
                domain.platform_services = candidate
            services = domain.platform_services
    with domain.lock():
        if services.display != profile or services.packages.features != features or services.settings != settings:
            raise ArtifactError("all processes in a Binder domain require the same platform configuration")
        services.packages.register(package)
        services.running[android.pid] = android.uid
    return services
