"""Guest-only Android services. No host network, package or sensor discovery."""
from ..errors import ArtifactError
from ..io import integer
from .events import MAX_TIME, WAKE_UP_TYPES, sensor_spec
from .jni import signed

PM = "android/content/pm/PackageManager"
CONNECTIVITY = "android/net/ConnectivityManager"
INFO = "android/net/NetworkInfo"
MANAGER = "android/hardware/SensorManager"
SENSOR = "android/hardware/Sensor"
RUNTIME = "java/lang/Runtime"


def network_spec(row):
    if row is None:
        return None
    flags = ("available", "connected", "connecting", "metered")
    if not isinstance(row, dict) or set(row) - {*flags, "type", "type_name", "subtype", "extra_info"}:
        raise ArtifactError("invalid network_info")
    if not row:
        return None
    for key in flags:
        if key in row and (type(row[key]) not in (bool, int) or row[key] not in (0, 1)):
            raise ArtifactError("invalid network_info flag " + key)
    kind = integer(row.get("type", 1), "network type", maximum=0x7fffffff)
    connected = bool(row.get("connected", False))
    connecting = bool(row.get("connecting", False))
    available = bool(row.get("available", True))
    if connected and connecting or (connected or connecting) and not available:
        raise ArtifactError("inconsistent network_info state")
    name = row.get("type_name", {0: "MOBILE", 1: "WIFI", 9: "ETHERNET"}.get(kind, str(kind)))
    extra = row.get("extra_info")
    for value in [name] + ([] if extra is None else [extra]):
        if not isinstance(value, str) or len(value) > 1024 or "\0" in value:
            raise ArtifactError("invalid network_info string")
    return dict(type=kind, subtype=integer(row.get("subtype", 0), "network subtype", maximum=0x7fffffff),
                type_name=name, extra_info=extra, available=available, connected=connected,
                connecting=connecting, metered=bool(row.get("metered", kind not in (1, 9))))


def install_services(android, jni, register, options, package_name, package_info, app_info):
    def option(name, default=None):
        return options.get(name, android.env.get(name, default))

    def singleton(key, cls):
        handle = jni.builtin_state.get(key)
        if not handle:
            handle = jni.object(cls)
            jni.builtin_state[key] = handle
        jni.get(handle, cls)
        return handle

    installed = option("installed_packages", [])
    if not isinstance(installed, list) or len(installed) > 4096 or any(
            not isinstance(p, str) or not p or len(p) > 255 or "/" in p or "\0" in p for p in installed):
        raise ArtifactError("installed_packages requires a list of package names")
    names = frozenset(installed)
    jni.get(app_info)["fields"].setdefault("uid", android.uid)

    def lookup(requested, application):
        name = jni.text(requested)
        if name == package_name:
            return app_info if application else package_info
        if name not in names:
            jni.pending_exception = jni.object(PM + "$NameNotFoundException", name)
            return 0
        packages = jni.builtin_state.setdefault("package_records", {})
        if name not in packages:
            app = jni.object("android/content/pm/ApplicationInfo")
            pkg = jni.object("android/content/pm/PackageInfo")
            label = jni.string(name)
            jni.get(app)["fields"].update(packageName=label, processName=label)
            jni.get(pkg)["fields"].update(packageName=label, applicationInfo=app)
            packages[name] = (pkg, app)
        return packages[name][int(application)]

    uid = integer(option("calling_uid", android.uid), "calling_uid", maximum=0xffffffff)
    register(PM, "getPackageInfo", "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
             lambda obj, args: lookup(args[0], False))
    register(PM, "getApplicationInfo", "(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;",
             lambda obj, args: lookup(args[0], True))
    register(PM, "getNameForUid", "(I)Ljava/lang/String;",
             lambda obj, args: jni.string(package_name) if args[0] & 0xffffffff == android.uid else 0)
    register("android/os/Binder", "getCallingUid", "()I", lambda obj, args: uid, static=True)

    def service(obj, args):
        name = jni.text(args[0]) if args[0] else None
        if name == "connectivity":
            return singleton("connectivity_manager", CONNECTIVITY)
        if name == "sensor":
            return singleton("sensor_manager", MANAGER)
        jni.m.substitute("android-get-system-service", service=name)
        return 0

    net = network_spec(option("network_info"))
    active = net is not None and (net["connected"] or net["connecting"])

    def network_info(obj, args):
        if not net or (not args and not active) or (args and signed(args[0], 32) != net["type"]):
            return 0
        handle = singleton("network_info", INFO)
        fields = jni.get(handle)["fields"]
        if not fields:
            fields.update(net)
            fields["type_name"] = jni.string(net["type_name"])
            fields["extra_info"] = jni.string(net["extra_info"]) if net["extra_info"] is not None else 0
            fields["connected_or_connecting"] = active
        return handle

    register("android/content/Context", "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;", service)
    register(CONNECTIVITY, "getActiveNetworkInfo", f"()L{INFO};", network_info)
    register(CONNECTIVITY, "getNetworkInfo", f"(I)L{INFO};", network_info)
    register(CONNECTIVITY, "isActiveNetworkMetered", "()Z",
             lambda obj, args: int(not active or net["metered"]))
    for name, desc, field in (
            ("isAvailable", "Z", "available"), ("isConnected", "Z", "connected"),
            ("isConnectedOrConnecting", "Z", "connected_or_connecting"), ("getType", "I", "type"),
            ("getSubtype", "I", "subtype"), ("getTypeName", "Ljava/lang/String;", "type_name"),
            ("getExtraInfo", "Ljava/lang/String;", "extra_info")):
        register(INFO, name, "()" + desc, lambda obj, args, key=field: int(jni.get(obj)["fields"].get(key, 0)))

    if "sensors" in options:
        rows = options["sensors"]
        if not isinstance(rows, list) or len(rows) > 128:
            raise ArtifactError("invalid Java sensor inventory")
        specs = tuple(sensor_spec(row, i) for i, row in enumerate(rows, 1))
    else:
        specs = tuple(sensor["spec"] for sensor in android.event_loop.sensors.values())

    def sensors():
        if "sensor_handles" not in jni.builtin_state:
            handles = []
            for spec in specs:
                handle = jni.object(SENSOR)
                fields = jni.get(handle)["fields"]
                fields.update(spec)
                for key in ("name", "vendor"):
                    fields[key] = jni.string(spec[key])
                handles.append(handle)
            jni.builtin_state["sensor_handles"] = handles
        return jni.builtin_state["sensor_handles"]

    def default_sensor(obj, args):
        kind = signed(args[0], 32)
        wake = bool(args[1] & 255) if len(args) > 1 else kind in WAKE_UP_TYPES
        return next((handle for handle, spec in zip(sensors(), specs)
                     if spec["type"] == kind and spec["wake_up"] == wake), 0)

    def sensor_list(obj, args):
        kind = signed(args[0], 32)
        return jni.object("java/util/ArrayList", [handle for handle, spec in zip(sensors(), specs)
                                                 if kind == -1 or spec["type"] == kind])

    register(MANAGER, "getDefaultSensor", f"(I)L{SENSOR};", default_sensor)
    register(MANAGER, "getDefaultSensor", f"(IZ)L{SENSOR};", default_sensor)
    register(MANAGER, "getSensorList", "(I)Ljava/util/List;", sensor_list)
    for name, desc, field in (
            ("getName", "Ljava/lang/String;", "name"), ("getVendor", "Ljava/lang/String;", "vendor"),
            ("getType", "I", "type"), ("getVersion", "I", "version"), ("getMaxRange", "F", "max_range"),
            ("getResolution", "F", "resolution"), ("getPower", "F", "power"),
            ("getMinDelay", "I", "min_delay_us"), ("isWakeUpSensor", "Z", "wake_up")):
        register(SENSOR, name, "()" + desc, lambda obj, args, key=field: jni.get(obj)["fields"].get(key, 0))

    cpus = integer(option("available_processors", android.cpus), "available_processors", maximum=1024)
    maximum = integer(option("max_memory", 256 << 20), "max_memory", maximum=MAX_TIME)
    total = integer(option("total_memory", min(maximum, 128 << 20)), "total_memory", maximum=maximum)
    free = integer(option("free_memory", min(total, 64 << 20)), "free_memory", maximum=total)
    if not cpus or not maximum:
        raise ArtifactError("available_processors and max_memory must be positive")
    register(RUNTIME, "getRuntime", f"()L{RUNTIME};", lambda obj, args: singleton("runtime", RUNTIME), static=True)
    for name, desc, value in (("availableProcessors", "I", cpus), ("maxMemory", "J", maximum),
                              ("totalMemory", "J", total), ("freeMemory", "J", free)):
        register(RUNTIME, name, "()" + desc, lambda obj, args, v=value: v)
