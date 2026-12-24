"""Optional built-in Java/Android boundary models for common native probes.

These are explicit harness models (not ART): VFS-backed File, Build/SystemProperties,
Base64, UUID/clock, DexClassLoader, Context/ApplicationInfo/PackageInfo, and a
small JCA surface (BigInteger, RSA KeyFactory/Signature/Cipher, MessageDigest).
Each probe can override any registered handler or supply options for measured
device values; nothing here performs host filesystem or network I/O.
"""
from __future__ import annotations

import base64
import hashlib
import posixpath
import re

from ..errors import ArtifactError, Unsupported

DEFAULT_CLOCK_MILLIS = 1_700_000_000_000
DEFAULT_CLOCK_NANOS = 1_700_000_000_000_000_000
DEFAULT_WALL_MILLIS = 1_700_000_000_000


def _text_or_default(jni, value, default=""):
    if value is None:
        return jni.string(default)
    if isinstance(value, bool):
        return jni.string("true" if value else "false")
    return jni.string(str(value))


def _build_fields(props, overrides, default_sdk=33):
    get = lambda key: str(props.get(key, ""))
    sdk_text = get("ro.build.version.sdk") or str(default_sdk)
    try:
        sdk = int(sdk_text)
    except ValueError:
        sdk = default_sdk
    release = get("ro.build.version.release")
    codename = get("ro.build.version.codename")
    strings = {
        "MODEL": get("ro.product.model"), "BRAND": get("ro.product.brand"),
        "MANUFACTURER": get("ro.product.manufacturer"), "DEVICE": get("ro.product.device"),
        "PRODUCT": get("ro.product.name") or get("ro.product.device"),
        "HARDWARE": get("ro.hardware"), "BOARD": get("ro.product.board"),
        "DISPLAY": get("ro.build.display.id"), "FINGERPRINT": get("ro.build.fingerprint"),
        "TAGS": get("ro.build.tags"), "TYPE": get("ro.build.type"), "ID": get("ro.build.id"),
        "HOST": get("ro.build.host"), "USER": get("ro.build.user"),
        "BOOTLOADER": get("ro.bootloader"), "SERIAL": get("ro.serialno") or get("ro.boot.serialno"),
        "RADIO": get("gsm.version.baseband") or get("ro.radio.baseband"),
    }
    strings.update(overrides.get("build_strings", {}))
    versions = {
        "RELEASE": release, "INCREMENTAL": get("ro.build.version.incremental"),
        "CODENAME": codename, "SECURITY_PATCH": get("ro.build.version.security_patch"),
        "BASE_OS": get("ro.build.version.base_os"), "ALLOWED_PRELOAD": get("ro.build.version.allowed_preload"),
    }
    versions.update(overrides.get("build_versions", {}))
    integers = {"SDK_INT": sdk, "PREVIEW_SDK_INT": 0}
    for key, value in overrides.get("build_ints", {}).items():
        integers[key] = int(value)
    return strings, versions, integers


def install_builtin_models(machine, android, jni, *, options=None, state=None):
    """Install optional generic Java/Android models; returns mutable state."""
    if options is None:
        options = {}
    if not isinstance(options, dict):
        raise ArtifactError("builtin model options must be a dictionary")
    if state is None:
        state = {}
    if not isinstance(state, dict):
        raise ArtifactError("builtin model state must be a dictionary")
    jni.builtin_state = state
    meta = getattr(android, "apk_metadata", None) or {}
    package_name = (options.get("package_name") or meta.get("package")
                    or android.env.get("package_name") or "stonemu")
    data_dir = options.get("data_dir") or meta.get("data_dir") or f"/data/data/{package_name}"
    native_library_dir = (options.get("native_library_dir") or meta.get("native_library_dir")
                          or f"/data/app/{package_name}/lib/arm64")
    source_dir = options.get("source_dir") or meta.get("source_dir") or f"/data/app/{package_name}/base.apk"
    split_dirs = options.get("split_source_dirs", meta.get("split_source_dirs") or [])
    version_name = options.get("version_name", meta.get("version_name"))
    version_code = options.get("version_code", meta.get("version_code"))
    min_sdk = options.get("min_sdk", meta.get("min_sdk"))
    target_sdk = options.get("target_sdk", meta.get("target_sdk"))
    metadata = dict(meta.get("metadata") or {})
    metadata.update(options.get("metadata") or {})
    fallback_mtime = int(options.get("fallback_mtime_millis", DEFAULT_WALL_MILLIS))
    props = dict(android.props)
    props.update(options.get("property_overrides") or {})
    build_strings, build_versions, build_ints = _build_fields(props, options)

    def register(cls, name, desc, function, *, static=False):
        if (cls, name, desc, static) in getattr(jni, "explicit_methods", ()):
            return
        type(jni).register(jni, cls, name, desc, function, static=static)

    def named(name, cls, *, spec_model=None):
        if name in jni.named_objects:
            return jni.named_objects[name]
        if name in jni.object_specs:
            return jni.named_object(name)
        handle = jni.object(cls, model=spec_model)
        jni.object_specs[name] = {"class": cls}
        if spec_model:
            jni.object_specs[name]["model"] = spec_model
        jni.named_objects[name] = handle
        return handle

    def byte_array(raw):
        handle = jni.object("[B", bytearray(raw))
        jni.objects[handle]["width"] = 1
        return handle

    def file_object(path):
        handle = jni.object("java/io/File")
        record = jni.get(handle)
        record["fields"]["path"] = jni.string(path)
        record["value"] = path
        return handle

    # ---- named application/context objects ----
    context_handle = named("context", "android/content/Context")
    loader_handle = named("loader", "java/lang/ClassLoader", spec_model="class_loader")
    meta_handle = named("meta_data", "android/os/Bundle")
    jni.get(meta_handle)["value"] = {k: v for k, v in metadata.items()}
    app_info = named("app_info", "android/content/pm/ApplicationInfo")
    info_fields = jni.get(app_info)["fields"]
    info_fields.setdefault("sourceDir", jni.string(source_dir))
    info_fields.setdefault("publicSourceDir", jni.string(source_dir))
    info_fields.setdefault("dataDir", jni.string(data_dir))
    info_fields.setdefault("nativeLibraryDir", jni.string(native_library_dir))
    info_fields.setdefault("packageName", jni.string(package_name))
    info_fields.setdefault("processName", jni.string(package_name))
    split_handles = jni.object("[Ljava/lang/String;", [jni.string(p) for p in split_dirs]) if split_dirs else 0
    info_fields.setdefault("splitSourceDirs", split_handles)
    info_fields.setdefault("splitPublicSourceDirs", split_handles)
    info_fields.setdefault("metaData", meta_handle)
    package_manager = named("package_manager", "android/content/pm/PackageManager")
    package_info = named("package_info", "android/content/pm/PackageInfo")
    pkg_fields = jni.get(package_info)["fields"]
    pkg_fields.setdefault("packageName", jni.string(package_name))
    pkg_fields.setdefault("versionName", jni.string("" if version_name is None else str(version_name)))
    pkg_fields.setdefault("versionCode", int(version_code) if version_code is not None else 0)
    pkg_fields.setdefault("firstInstallTime", int(options.get("first_install_time", DEFAULT_WALL_MILLIS)))
    pkg_fields.setdefault("lastUpdateTime", int(options.get("last_update_time", DEFAULT_WALL_MILLIS)))
    pkg_fields.setdefault("targetSdkVersion", int(target_sdk if target_sdk is not None else build_ints["SDK_INT"]))
    pkg_fields.setdefault("minSdkVersion", int(min_sdk if min_sdk is not None else 23))
    pkg_fields.setdefault("sharedUserId", 0)
    pkg_fields.setdefault("applicationInfo", app_info)
    for key in ("targetSdkVersion", "minSdkVersion"):
        info_fields.setdefault(key, pkg_fields[key])

    # ---- Build / SystemProperties ----
    def set_static(cls, name, value, *, explicit=False):
        key = (cls, name)
        if explicit or key not in jni.static_fields:
            jni.static_fields[key] = value

    explicit_strings = set(options.get("build_strings", {}))
    for key, value in build_strings.items():
        set_static("android/os/Build", key, jni.string(value), explicit=key in explicit_strings)
    explicit_ints = set(options.get("build_ints", {}))
    for key, value in build_ints.items():
        set_static("android/os/Build$VERSION", key, value, explicit=key in explicit_ints)
    explicit_versions = set(options.get("build_versions", {}))
    for key, value in build_versions.items():
        set_static("android/os/Build$VERSION", key, jni.string(value), explicit=key in explicit_versions)

    def system_properties_get(obj, args):
        key = jni.text(args[0])
        if key in props:
            return jni.string(str(props[key]))
        if len(args) > 1:
            return args[1]
        return jni.string("")

    register("android/os/SystemProperties", "get", "(Ljava/lang/String;)Ljava/lang/String;",
                 system_properties_get, static=True)
    register("android/os/SystemProperties", "get",
                 "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                 system_properties_get, static=True)

    # ---- Bundle (manifest meta-data) ----
    def bundle_value(handle):
        return jni.get(handle, "android/os/Bundle")["value"]

    def bundle_get_string(obj, args):
        data = bundle_value(obj)
        key = jni.text(args[0])
        if key not in data:
            return 0
        value = data[key]
        return jni.string(str(value))

    def bundle_contains(obj, args):
        return int(jni.text(args[0]) in bundle_value(obj))

    def bundle_get(obj, args):
        data = bundle_value(obj)
        key = jni.text(args[0])
        if key not in data:
            return 0
        value = data[key]
        if isinstance(value, str):
            return jni.string(value)
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        return 0

    register("android/os/Bundle", "getString", "(Ljava/lang/String;)Ljava/lang/String;", bundle_get_string)
    register("android/os/Bundle", "containsKey", "(Ljava/lang/String;)Z", bundle_contains)
    register("android/os/Bundle", "get", "(Ljava/lang/String;)Ljava/lang/Object;", bundle_get)
    register("android/os/Bundle", "getBoolean", "(Ljava/lang/String;)Z",
                 lambda obj, args: int(bool(bundle_value(obj).get(jni.text(args[0]), False))))

    # ---- Object basics ----
    register("java/lang/Object", "<init>", "()V", lambda obj, args: None)
    register("java/lang/Object", "getClass", "()Ljava/lang/Class;",
             lambda obj, args: jni.class_handle(jni.get(obj)["class"]))
    register("java/lang/Object", "equals", "(Ljava/lang/Object;)Z",
             lambda obj, args: int(bool(args[0]) and jni._canonical(obj) == jni._canonical(args[0])))
    register("java/lang/Object", "hashCode", "()I", lambda obj, args: int(obj) & 0x7FFFFFFF)

    # ---- String/Class/ClassLoader ----
    def decode_charset(raw, charset):
        name = (charset or "UTF-8").strip().lower().replace("_", "-")
        mapping = {"utf8": "utf-8", "utf-8": "utf-8", "us-ascii": "ascii", "ascii": "ascii",
                   "iso-8859-1": "latin-1", "iso8859-1": "latin-1", "latin1": "latin-1",
                   "gb2312": "gbk", "utf-16": "utf-16", "utf16": "utf-16-le"}
        try:
            return raw.decode(mapping.get(name, charset or "UTF-8"))
        except (LookupError, UnicodeDecodeError):
            return raw.decode("utf-8", "replace")

    def charset_name(handle):
        record = jni.objects.get(handle)
        if record and record["class"] == "java/lang/String":
            return jni.text(handle)
        if record and record["class"] == "java/nio/charset/Charset":
            return str(record.get("value") or "UTF-8")
        return "UTF-8"

    def string_init_bytes(obj, args):
        raw = bytes(jni.get(args[0])["value"])
        jni.get(obj)["value"] = decode_charset(raw, "UTF-8")
        return None

    def string_init_bytes_charset(obj, args):
        raw = bytes(jni.get(args[0])["value"])
        jni.get(obj)["value"] = decode_charset(raw, charset_name(args[1]))
        return None

    def string_init_bytes_range(obj, args):
        raw = bytes(jni.get(args[0])["value"])
        offset, length = int(args[1]), int(args[2])
        raw = raw[max(0, offset):max(0, offset) + max(0, length)]
        jni.get(obj)["value"] = decode_charset(raw, "UTF-8")
        return None

    def string_init_bytes_range_charset(obj, args):
        raw = bytes(jni.get(args[0])["value"])
        offset, length = int(args[1]), int(args[2])
        raw = raw[max(0, offset):max(0, offset) + max(0, length)]
        jni.get(obj)["value"] = decode_charset(raw, charset_name(args[3]))
        return None

    register("java/lang/String", "<init>", "([B)V", string_init_bytes)
    register("java/lang/String", "<init>", "([BLjava/lang/String;)V", string_init_bytes_charset)
    register("java/lang/String", "<init>", "([BII)V", string_init_bytes_range)
    register("java/lang/String", "<init>", "([BIILjava/lang/String;)V", string_init_bytes_range_charset)
    register("java/nio/charset/Charset", "forName", "(Ljava/lang/String;)Ljava/nio/charset/Charset;",
                 lambda obj, args: jni.object("java/nio/charset/Charset", value=jni.text(args[0])), static=True)
    for _name, _value in (("UTF_8", "UTF-8"), ("ISO_8859_1", "ISO-8859-1"), ("US_ASCII", "US-ASCII")):
        jni.static_fields.setdefault(("java/nio/charset/StandardCharsets", _name),
                                     jni.object("java/nio/charset/Charset", value=_value))

    def string_get_bytes(obj, args):
        text = jni.text(obj)
        charset = charset_name(args[0]) if args else "UTF-8"
        name = charset.strip().lower().replace("_", "-")
        mapping = {"utf8": "utf-8", "utf-8": "utf-8", "us-ascii": "ascii", "ascii": "ascii",
                   "iso-8859-1": "latin-1", "iso8859-1": "latin-1", "latin1": "latin-1",
                   "gb2312": "gbk", "utf-16": "utf-16", "utf16": "utf-16-le"}
        try:
            raw = text.encode(mapping.get(name, charset or "UTF-8"))
        except (LookupError, UnicodeEncodeError):
            raw = text.encode("utf-8", "replace")
        return byte_array(raw)

    register("java/lang/String", "getBytes", "()[B", lambda obj, args: string_get_bytes(obj, []))
    register("java/lang/String", "getBytes", "(Ljava/lang/String;)[B", string_get_bytes)
    register("java/lang/String", "getBytes", "(Ljava/nio/charset/Charset;)[B", string_get_bytes)

    def string_equals(obj, args):
        if not args[0] or args[0] not in jni.objects:
            return 0
        other = jni.objects[args[0]]
        return int(other["class"] == "java/lang/String" and jni.text(obj) == jni.text(args[0]))

    register("java/lang/String", "equals", "(Ljava/lang/Object;)Z", string_equals)
    register("java/lang/String", "isEmpty", "()Z", lambda obj, args: int(not jni.text(obj)))
    register("java/lang/String", "trim", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(jni.text(obj).strip()))
    register("java/lang/String", "startsWith", "(Ljava/lang/String;)Z",
                 lambda obj, args: int(jni.text(obj).startswith(jni.text(args[0]))))
    register("java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z",
                 lambda obj, args: int(jni.text(args[0]) in jni.text(obj)))
    register("java/lang/String", "toString", "()Ljava/lang/String;", lambda obj, args: obj)
    def substring(obj, args):
        raw = jni.text(obj).encode("utf-16-le", "surrogatepass")
        lo, hi = args[0], args[1] if len(args) > 1 else len(raw) // 2
        if not 0 <= lo <= hi <= len(raw) // 2:
            raise ArtifactError("String substring outside UTF-16 range")
        return jni.string(raw[lo * 2:hi * 2].decode("utf-16-le", "surrogatepass"))

    def signed(value, width):
        sign = 1 << (width - 1)
        return (int(value) + sign) % (2 * sign) - sign

    register("java/lang/String", "intern", "()Ljava/lang/String;",
             lambda obj, args: jni.builtin_state.setdefault("intern", {}).setdefault(jni.text(obj), obj))
    register("java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;",
             lambda obj, args: jni.string(jni.text(obj) + jni.text(args[0])))
    register("java/lang/String", "<init>", "(Ljava/lang/String;)V",
                 lambda obj, args: jni.get(obj).__setitem__("value", jni.text(args[0])))
    register("java/lang/String", "substring", "(I)Ljava/lang/String;",
             substring)
    register("java/lang/String", "substring", "(II)Ljava/lang/String;",
             substring)

    def object_text(handle):
        record = jni.objects.get(handle)
        if record is None:
            return "" if handle == 0 else str(handle)
        if record["class"] == "java/lang/String":
            return str(record.get("value", ""))
        if record["class"] in ("java/lang/Integer", "java/lang/Long", "java/lang/Short",
                               "java/lang/Byte", "java/lang/Boolean"):
            return str(record.get("value", 0))
        if record["class"] == "java/lang/Character":
            return chr(int(record.get("value", 0)))
        if "value" in record and isinstance(record["value"], str):
            return record["value"]
        return str(handle)

    register("java/lang/String", "valueOf", "(I)Ljava/lang/String;",
             lambda obj, args: jni.string(str(signed(args[0], 32))), static=True)
    register("java/lang/String", "valueOf", "(J)Ljava/lang/String;",
             lambda obj, args: jni.string(str(args[0])), static=True)
    register("java/lang/String", "valueOf", "(Z)Ljava/lang/String;",
             lambda obj, args: jni.string("true" if args[0] else "false"), static=True)
    register("java/lang/String", "valueOf", "(C)Ljava/lang/String;",
             lambda obj, args: jni.string(chr(int(args[0]) & 0xFFFF)), static=True)
    register("java/lang/String", "valueOf", "(F)Ljava/lang/String;",
             lambda obj, args: jni.string(str(args[0])), static=True)
    register("java/lang/String", "valueOf", "(D)Ljava/lang/String;",
             lambda obj, args: jni.string(str(args[0])), static=True)

    for _cls, _desc, _parse_name in (("java/lang/Integer", "I", "parseInt"),
                                     ("java/lang/Long", "J", "parseLong"),
                                     ("java/lang/Short", "S", "parseShort"),
                                     ("java/lang/Byte", "B", "parseByte"),
                                     ("java/lang/Boolean", "Z", "parseBoolean")):
        register(_cls, _parse_name, "(Ljava/lang/String;)" + _desc,
                 lambda obj, args, _desc=_desc: (int(jni.text(args[0])) if _desc != "Z"
                                                 else int(jni.text(args[0]).lower() == "true")),
                 static=True)
        register(_cls, "toString", "(" + _desc + ")Ljava/lang/String;",
                 lambda obj, args, _desc=_desc: jni.string(
                     ("true" if args[0] else "false") if _desc == "Z" else str(args[0])),
                 static=True)
    register("java/lang/Integer", "toHexString", "(I)Ljava/lang/String;",
             lambda obj, args: jni.string(format(int(args[0]) & 0xFFFFFFFF, "x")), static=True)

    def string_builder_init(obj, args):
        jni.get(obj)["value"] = jni.text(args[0]) if args else ""
        return None

    def string_builder_append(obj, args, descriptor="Ljava/lang/String;"):
        record = jni.get(obj)
        if descriptor == "Ljava/lang/String;":
            text = jni.text(args[0]) if args[0] else "null"
        elif descriptor == "Ljava/lang/Object;":
            text = object_text(args[0]) if args[0] else "null"
        elif descriptor == "C":
            text = chr(int(args[0]) & 0xFFFF)
        elif descriptor == "Z":
            text = "true" if args[0] else "false"
        elif descriptor in ("I", "J", "S", "B"):
            width = {"I": 32, "J": 64, "S": 16, "B": 8}[descriptor]
            value = int(args[0]) & ((1 << width) - 1)
            if value & (1 << (width - 1)):
                value -= 1 << width
            text = str(value)
        else:
            text = str(args[0])
        if len(str(record.get("value", ""))) + len(text) > 1 << 20:
            raise ArtifactError("StringBuilder exceeds model budget")
        record["value"] = str(record.get("value", "")) + text
        return obj

    register("java/lang/StringBuilder", "<init>", "()V", string_builder_init)
    def capacity_init(obj, args):
        if not 0 <= args[0] <= 1 << 20:
            raise ArtifactError("StringBuilder capacity outside model budget")
        return string_builder_init(obj, [])

    register("java/lang/StringBuilder", "<init>", "(I)V", capacity_init)
    register("java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", string_builder_init)
    for _desc in ("Ljava/lang/String;", "Ljava/lang/Object;", "I", "J", "Z", "C", "S", "B", "F", "D"):
        register("java/lang/StringBuilder", "append",
                 "(" + _desc + ")Ljava/lang/StringBuilder;",
                 lambda obj, args, _desc=_desc: string_builder_append(obj, args, _desc))
    register("java/lang/StringBuilder", "toString", "()Ljava/lang/String;",
             lambda obj, args: jni.string(str(jni.get(obj).get("value", ""))))
    register("java/lang/StringBuilder", "length", "()I",
             lambda obj, args: len(jni.get(obj)["value"].encode("utf-16-le", "surrogatepass")) // 2)

    def delete_char(obj, args):
        raw = jni.get(obj)["value"].encode("utf-16-le", "surrogatepass")
        pos = int(args[0]) * 2
        if not 0 <= pos < len(raw):
            raise ArtifactError("StringBuilder index outside UTF-16 range")
        jni.get(obj)["value"] = (raw[:pos] + raw[pos+2:]).decode("utf-16-le", "surrogatepass")
        return obj

    register("java/lang/StringBuilder", "deleteCharAt", "(I)Ljava/lang/StringBuilder;", delete_char)
    register("java/lang/String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;",
                 lambda obj, args: jni.string(jni.text(args[0]) if args and args[0] and
                                              args[0] in jni.objects and
                                              jni.objects[args[0]]["class"] == "java/lang/String"
                                              else str(args[0] if args else "")), static=True)

    register("java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;",
                 lambda obj, args: jni.class_handle(jni.text(args[0]).replace(".", "/")), static=True)
    register("java/lang/Class", "getClassLoader", "()Ljava/lang/ClassLoader;",
                 lambda obj, args: loader_handle)
    register("java/lang/Class", "getName", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(str(jni.get(obj).get("value", "")).replace("/", ".")))
    register("java/lang/ClassLoader", "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;",
                 lambda obj, args: jni.class_handle(jni.text(args[0]).replace(".", "/")))

    # ---- String.format ----
    format_pattern = re.compile(r"%(?:(\d+)\$)?([-#+ 0,(]*)(\d*)(?:\.(\d+))?([a-zA-Z%])")

    def format_java(fmt, arg_handles):
        out, position, arg_index = [], 0, 0
        remaining = (1 << 20) - len(fmt)
        for match in format_pattern.finditer(fmt):
            out.append(fmt[position:match.start()])
            position = match.end()
            index, flags, width, precision, conv = match.groups()
            if any(len(num or "") > 7 for num in (index, width, precision)) or int(width or 0) > remaining:
                raise ArtifactError("Java format size budget")
            if conv == "%":
                out.append("%")
                continue
            if conv == "n":
                out.append("\n")
                continue
            if index:
                arg_index = int(index) - 1
            handle = arg_handles[arg_index] if arg_index < len(arg_handles) else 0
            arg_index += 1
            record = jni.objects.get(handle)
            if record is None:
                value = handle
            elif record["class"] == "java/lang/String":
                value = record["value"]
            else:
                value = record.get("value", 0)
            if conv == "d":
                text = str(int(value))
            elif conv == "x":
                text = format(int(value) & ((1 << 64) - 1), "x")
            elif conv == "X":
                text = format(int(value) & ((1 << 64) - 1), "X")
            elif conv in ("s", "S"):
                text = str(value)
                if conv == "S":
                    text = text.upper()
            elif conv == "c":
                text = chr(int(value))
            else:
                text = str(value)
            if precision and conv in ("s", "S"):
                text = text[:int(precision)]
            if width:
                width = int(width)
                if "0" in flags and conv in ("d", "x", "X"):
                    sign = ""
                    if text.startswith("-"):
                        sign, text = "-", text[1:]
                    text = sign + text.rjust(width - len(sign), "0")
                elif "-" in flags:
                    text = text.ljust(width)
                else:
                    text = text.rjust(width)
            remaining -= len(text)
            if remaining < 0:
                raise ArtifactError("Java format size budget")
            out.append(text)
        out.append(fmt[position:])
        return "".join(out)

    def string_format(obj, args):
        fmt = jni.text(args[0])
        array = jni.get(args[1]) if args[1] else {"value": []}
        return jni.string(format_java(fmt, list(array["value"])))

    register("java/lang/String", "format",
                 "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;", string_format, static=True)
    register("java/lang/String", "format",
                 "(Ljava/util/Locale;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;",
                 lambda obj, args: jni.string(format_java(jni.text(args[1]), list(jni.get(args[2])["value"]))),
                 static=True)

    # ---- Clock / UUID / properties ----
    clock = state.setdefault("clock", {"millis": DEFAULT_CLOCK_MILLIS, "nanos": DEFAULT_CLOCK_NANOS})
    clock.setdefault("millis", DEFAULT_CLOCK_MILLIS)
    clock.setdefault("nanos", DEFAULT_CLOCK_NANOS)
    uuid_state = state.setdefault("uuid", {"next": 0})
    uuid_state.setdefault("next", 0)

    def current_time_millis(obj, args):
        clock = jni.builtin_state["clock"]
        clock["millis"] += 1
        return clock["millis"]

    def nano_time(obj, args):
        clock = jni.builtin_state["clock"]
        clock["nanos"] += 1_000_000
        return clock["nanos"]

    register("java/lang/System", "currentTimeMillis", "()J", current_time_millis, static=True)
    register("java/lang/System", "nanoTime", "()J", nano_time, static=True)

    def uuid_random(obj, args):
        uuid_state = jni.builtin_state["uuid"]
        uuid_state["next"] += 1
        value = "10000000-0000-4000-8000-%012x" % uuid_state["next"]
        handle = jni.object("java/util/UUID", value=value)
        jni.objects[handle]["fields"].update({
            "mostSigBits": 0x1000000000004000,
            "leastSigBits": 0x8000000000000000 + uuid_state["next"],
        })
        return handle

    register("java/util/UUID", "randomUUID", "()Ljava/util/UUID;", uuid_random, static=True)
    register("java/util/UUID", "toString", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(jni.get(obj)["value"]))
    register("java/util/UUID", "getMostSignificantBits", "()J",
                 lambda obj, args: jni.get(obj)["fields"]["mostSigBits"])
    register("java/util/UUID", "getLeastSignificantBits", "()J",
                 lambda obj, args: jni.get(obj)["fields"]["leastSigBits"])

    java_properties = {
        "java.io.tmpdir": "/data/local/tmp",
        "os.name": "Linux", "os.arch": "aarch64", "line.separator": "\n",
        "file.separator": "/", "path.separator": ":", "user.dir": "/", "user.home": "/",
        "java.vendor": "The Android Project", "java.version": "0",
        "http.agent": "Dalvik/2.1.0 (Linux; U; Android %s; %s Build/%s)" % (
            build_versions.get("RELEASE") or "13", build_strings.get("MODEL") or "generic_arm64",
            build_strings.get("DISPLAY") or build_strings.get("ID") or ""),
    }
    java_properties.update(options.get("java_properties") or {})

    def system_get_property(obj, args):
        key = jni.text(args[0])
        if key in java_properties:
            return jni.string(java_properties[key])
        if len(args) > 1:
            return args[1]
        return 0

    register("java/lang/System", "getProperty", "(Ljava/lang/String;)Ljava/lang/String;",
                 system_get_property, static=True)
    register("java/lang/System", "getProperty",
                 "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                 system_get_property, static=True)
    register("java/lang/System", "getenv", "(Ljava/lang/String;)Ljava/lang/String;",
                 lambda obj, args: jni.string("") if jni.text(args[0]) else 0, static=True)

    # ---- Base64 ----
    def base64_decode_text(text, flags):
        if flags & 8:
            text = text.replace("-", "+").replace("_", "/")
        if flags & 2:
            text = "".join(text.split())
        else:
            text = text.rstrip("\r\n")
        padding = (-len(text)) % 4
        try:
            return base64.b64decode(text + "=" * padding, validate=False)
        except Exception:
            return b""

    def base64_decode(obj, args):
        flags = int(args[1]) & 0xFFFFFFFF
        if args[0] in jni.objects and jni.objects[args[0]]["class"] == "[B":
            text = bytes(jni.get(args[0])["value"]).decode("ascii", "ignore")
        else:
            text = jni.text(args[0])
        return byte_array(base64_decode_text(text, flags))

    def base64_encode(obj, args):
        raw = bytes(jni.get(args[0])["value"])
        flags = int(args[1]) & 0xFFFFFFFF
        text = (base64.urlsafe_b64encode(raw) if flags & 8 else base64.b64encode(raw)).decode()
        if flags & 1:
            text = text.rstrip("=")
        if text and not flags & 2:
            sep = "\r\n" if flags & 4 else "\n"
            text = "".join(text[i:i + 76] + sep for i in range(0, len(text), 76))
        return jni.string(text)

    def base64_encode_bytes(obj, args):
        return byte_array(jni.text(base64_encode(obj, args)).encode("ascii"))

    register("android/util/Base64", "decode", "(Ljava/lang/String;I)[B", base64_decode, static=True)
    register("android/util/Base64", "decode", "([BI)[B", base64_decode, static=True)
    register("android/util/Base64", "encodeToString", "([BI)Ljava/lang/String;", base64_encode, static=True)
    register("android/util/Base64", "encode", "([BI)[B", base64_encode_bytes, static=True)

    # ---- Class loaders ----
    def dex_loader_init(obj, args):
        record = jni.get(obj)
        record["model"] = "class_loader"
        if len(args) >= 4:
            record["fields"].update(dexPath=args[0], optimizedDirectory=args[1],
                                    librarySearchPath=args[2], parent=args[3])
        elif len(args) >= 1:
            record["fields"]["dexPath"] = args[0]
            if len(args) >= 2:
                record["fields"]["parent"] = args[-1]
        jni.m.substitute("dex-class-loader-model",
                         dex_path=jni.describe_handle(args[0]) if args and args[0] else None)
        return None

    register("dalvik/system/DexClassLoader", "<init>",
                 "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V",
                 dex_loader_init)
    register("dalvik/system/PathClassLoader", "<init>", "(Ljava/lang/String;Ljava/lang/ClassLoader;)V",
                 dex_loader_init)
    register("dalvik/system/PathClassLoader", "<init>",
                 "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V", dex_loader_init)

    # ---- Context / PackageManager ----
    def new_dir_handle(path):
        return file_object(path)

    register("android/content/Context", "getPackageManager", "()Landroid/content/pm/PackageManager;",
                 lambda obj, args: package_manager)
    register("android/content/Context", "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;",
                 lambda obj, args: app_info)
    register("android/content/Context", "getPackageName", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(package_name))
    register("android/content/Context", "getApplicationContext", "()Landroid/content/Context;",
                 lambda obj, args: obj or context_handle)
    register("android/content/Context", "getFilesDir", "()Ljava/io/File;",
                 lambda obj, args: new_dir_handle(data_dir + "/files"))
    register("android/content/Context", "getCacheDir", "()Ljava/io/File;",
                 lambda obj, args: new_dir_handle(data_dir + "/cache"))
    register("android/content/Context", "getDataDir", "()Ljava/io/File;",
                 lambda obj, args: new_dir_handle(data_dir))
    register("android/content/Context", "getDir", "(Ljava/lang/String;I)Ljava/io/File;",
                 lambda obj, args: new_dir_handle(data_dir + "/app_" + jni.text(args[0])))
    register("android/content/Context", "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;",
                 lambda obj, args: new_dir_handle(data_dir + "/files"))
    register("android/content/pm/PackageManager", "getPackageInfo",
                 "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
                 lambda obj, args: package_info)
    register("android/content/pm/PackageManager", "getApplicationInfo",
                 "(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;",
                 lambda obj, args: app_info)

    # ---- File bridge ----
    def file_path(obj):
        record = jni.get(obj)
        fields = record.get("fields") or {}
        if "path" in fields:
            value = fields["path"]
            if type(value) is int and value in jni.objects:
                return jni.text(value)
            if isinstance(value, str):
                return value
        if record.get("value") and isinstance(record["value"], str):
            return record["value"]
        return data_dir

    def set_file_path(obj, path):
        record = jni.get(obj)
        record["fields"]["path"] = jni.string(path)
        record["value"] = path

    def file_init_string(obj, args):
        set_file_path(obj, jni.text(args[0]))
        return None

    def file_init_parent_string(obj, args):
        parent = jni.text(args[0])
        child = jni.text(args[1])
        set_file_path(obj, posixpath.join(parent, child) if parent else child)
        return None

    def file_init_parent_file(obj, args):
        parent = file_path(args[0]) if args[0] else ""
        child = jni.text(args[1])
        set_file_path(obj, posixpath.join(parent, child) if parent else child)
        return None

    def file_norm(obj):
        return posixpath.normpath(file_path(obj))

    def file_lookup(obj):
        return android.vfs.lookup(file_norm(obj))

    def file_exists(obj, args):
        path = file_norm(obj)
        return int(android.vfs.lookup(path) is not None or path in android.directories)

    def file_isdir(obj, args):
        return int(file_norm(obj) in android.directories)

    def file_isfile(obj, args):
        return int(android.vfs.lookup(file_norm(obj)) is not None)

    def file_list(obj, args):
        path = file_norm(obj)
        if path not in android.directories:
            return 0
        children = []
        for name, is_dir in android.vfs.list_children(path):
            child = file_object(posixpath.join(path, name))
            children.append(child)
        return jni.object("[Ljava/io/File;", children)

    def file_mkdirs(obj, args):
        path = file_norm(obj)
        if not path.startswith("/") or path in android.directories or android.vfs.protected(path):
            return 0
        current = path
        chain = []
        while current and current not in android.directories:
            if android.vfs.lookup(current) is not None or len(chain) >= 256:
                return 0
            chain.append(current)
            if current == "/":
                break
            current = posixpath.dirname(current)
        for item in reversed(chain):
            android.directories.add(item)
        return 1

    def file_length(obj, args):
        record = file_lookup(obj)
        return len(record["content"]) if record else 0

    def file_last_modified(obj, args):
        record = file_lookup(obj)
        if record is not None:
            mtime = record.get("mtime", 0)
            if isinstance(mtime, int):
                return max(0, mtime * 1000)
        return fallback_mtime

    register("java/io/File", "<init>", "(Ljava/lang/String;)V", file_init_string)
    register("java/io/File", "<init>", "(Ljava/lang/String;Ljava/lang/String;)V", file_init_parent_string)
    register("java/io/File", "<init>", "(Ljava/io/File;Ljava/lang/String;)V", file_init_parent_file)
    register("java/io/File", "getPath", "()Ljava/lang/String;", lambda obj, args: jni.string(file_path(obj)))
    register("java/io/File", "getAbsolutePath", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(file_path(obj)))
    register("java/io/File", "getCanonicalPath", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(file_path(obj)))
    register("java/io/File", "toString", "()Ljava/lang/String;", lambda obj, args: jni.string(file_path(obj)))
    register("java/io/File", "getAbsoluteFile", "()Ljava/io/File;", lambda obj, args: obj)
    register("java/io/File", "getName", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(posixpath.basename(file_path(obj))))
    register("java/io/File", "getParent", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(posixpath.dirname(file_path(obj))))
    register("java/io/File", "getParentFile", "()Ljava/io/File;",
                 lambda obj, args: file_object(posixpath.dirname(file_path(obj))))
    register("java/io/File", "exists", "()Z", file_exists)
    register("java/io/File", "isDirectory", "()Z", file_isdir)
    register("java/io/File", "isFile", "()Z", file_isfile)
    register("java/io/File", "canRead", "()Z", lambda obj, args: 1)
    register("java/io/File", "canWrite", "()Z", lambda obj, args: 1)
    register("java/io/File", "canExecute", "()Z", lambda obj, args: 1)
    register("java/io/File", "length", "()J", file_length)
    register("java/io/File", "lastModified", "()J", file_last_modified)
    register("java/io/File", "listFiles", "()[Ljava/io/File;", file_list)
    register("java/io/File", "listFiles", "([Ljava/io/FileFilter;)[Ljava/io/File;", file_list)
    register("java/io/File", "mkdir", "()Z", file_mkdirs)
    register("java/io/File", "mkdirs", "()Z", file_mkdirs)
    jni.static_fields.setdefault(("java/io/File", "separator"), jni.string("/"))

    # ---- BigInteger / JCA ----
    def bounded(value):
        if value.bit_length() > 16384:
            raise ArtifactError("BigInteger exceeds model size budget")
        return value

    def bigint_new(value):
        return jni.object("java/math/BigInteger", value=bounded(value))

    def bigint_value(handle):
        return bounded(int(jni.get(handle, "java/math/BigInteger")["value"]))

    def bigint_to_bytes(value):
        bits = (value if value >= 0 else ~value).bit_length()
        return value.to_bytes(bits // 8 + 1, "big", signed=True)

    def shift(obj, distance):
        if abs(distance) > 16384:
            raise ArtifactError("BigInteger shift budget")
        value = bigint_value(obj)
        return bigint_new(value << distance if distance >= 0 else value >> -distance)

    def power(obj, args):
        exponent = int(args[0])
        value = bigint_value(obj)
        if not 0 <= exponent <= 16384 or exponent * value.bit_length() > 16384:
            raise ArtifactError("BigInteger exponent budget")
        return bigint_new(value ** exponent)

    def bigint_init_str(obj, args):
        radix = int(args[1]) if len(args) > 1 else 10
        text = jni.text(args[0])
        if not 2 <= radix <= 36 or len(text) > 16385:
            raise ArtifactError("invalid BigInteger input")
        jni.get(obj)["value"] = bounded(int(text, radix))
        return None

    def bigint_init_int(obj, args):
        jni.get(obj)["value"] = int(args[0])
        return None

    def bigint_init_bytes(obj, args):
        raw = jni.get(args[0], "[B")["value"]
        if not 1 <= len(raw) <= 2049:
            raise ArtifactError("invalid BigInteger byte count")
        jni.get(obj)["value"] = bounded(int.from_bytes(raw, "big", signed=True))
        return None

    register("java/math/BigInteger", "<init>", "(Ljava/lang/String;)V", bigint_init_str)
    register("java/math/BigInteger", "<init>", "(Ljava/lang/String;I)V", bigint_init_str)
    register("java/math/BigInteger", "<init>", "(I)V", bigint_init_int)
    register("java/math/BigInteger", "<init>", "(J)V", bigint_init_int)
    register("java/math/BigInteger", "<init>", "([B)V", bigint_init_bytes)
    register("java/math/BigInteger", "valueOf", "(J)Ljava/math/BigInteger;",
                 lambda obj, args: bigint_new(int(args[0])), static=True)
    for _name, _func in (
        ("abs", lambda v: abs(v)), ("negate", lambda v: -v),
        ("add", lambda v, a: v + a), ("subtract", lambda v, a: v - a),
        ("multiply", lambda v, a: v * a), ("mod", lambda v, a: v % a),
        ("divide", lambda v, a: v // a), ("remainder", lambda v, a: v % a),
        ("and", lambda v, a: v & a), ("or", lambda v, a: v | a),
        ("xor", lambda v, a: v ^ a),
    ):
        if _name in ("abs", "negate"):
            register("java/math/BigInteger", _name, "()Ljava/math/BigInteger;",
                         lambda obj, args, _func=_func: bigint_new(_func(bigint_value(obj))))
        else:
            register("java/math/BigInteger", _name, "(Ljava/math/BigInteger;)Ljava/math/BigInteger;",
                         lambda obj, args, _func=_func: bigint_new(_func(bigint_value(obj), bigint_value(args[0]))))
    register("java/math/BigInteger", "pow", "(I)Ljava/math/BigInteger;", power)
    register("java/math/BigInteger", "modPow",
                 "(Ljava/math/BigInteger;Ljava/math/BigInteger;)Ljava/math/BigInteger;",
                 lambda obj, args: bigint_new(pow(bigint_value(obj), bigint_value(args[0]),
                                                  bigint_value(args[1]))))
    register("java/math/BigInteger", "shiftLeft", "(I)Ljava/math/BigInteger;",
                 lambda obj, args: shift(obj, int(args[0])))
    register("java/math/BigInteger", "shiftRight", "(I)Ljava/math/BigInteger;",
                 lambda obj, args: shift(obj, -int(args[0])))
    register("java/math/BigInteger", "testBit", "(I)Z",
                 lambda obj, args: int(bool((bigint_value(obj) >> (int(args[0]) & 0xFFFFFFFF)) & 1)))

    def format_radix(value, radix):
        if not 2 <= radix <= 36:
            radix = 10
        if radix == 16:
            return format(value, "x")
        if radix == 10:
            return str(value)
        if radix == 2:
            return format(value, "b")
        if radix == 8:
            return format(value, "o")
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"
        if value == 0:
            return "0"
        sign, value, out = ("-" if value < 0 else ""), abs(value), []
        while value:
            value, rem = divmod(value, radix)
            out.append(digits[rem])
        return sign + "".join(reversed(out))

    register("java/math/BigInteger", "toString", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(str(bigint_value(obj))))
    register("java/math/BigInteger", "toString", "(I)Ljava/lang/String;",
                 lambda obj, args: jni.string(format_radix(bigint_value(obj), int(args[0]))))
    register("java/math/BigInteger", "intValue", "()I",
                 lambda obj, args: bigint_value(obj) & 0xFFFFFFFF)
    register("java/math/BigInteger", "longValue", "()J",
                 lambda obj, args: bigint_value(obj) & ((1 << 64) - 1))
    register("java/math/BigInteger", "bitLength", "()I",
                 lambda obj, args: bigint_value(obj).bit_length())
    register("java/math/BigInteger", "signum", "()I",
                 lambda obj, args: (bigint_value(obj) > 0) - (bigint_value(obj) < 0))
    register("java/math/BigInteger", "toByteArray", "()[B",
                 lambda obj, args: byte_array(bigint_to_bytes(bigint_value(obj))))
    register("java/math/BigInteger", "equals", "(Ljava/lang/Object;)Z",
                 lambda obj, args: int(bool(args[0]) and bigint_value(obj) == bigint_value(args[0])))
    register("java/math/BigInteger", "compareTo", "(Ljava/math/BigInteger;)I",
                 lambda obj, args: ((bigint_value(obj) > bigint_value(args[0])) -
                                    (bigint_value(obj) < bigint_value(args[0]))))
    for _name, _value in (("ZERO", 0), ("ONE", 1), ("TEN", 10)):
        jni.static_fields.setdefault(("java/math/BigInteger", _name), bigint_new(_value))

    def key_spec_init(obj, args):
        record = jni.get(obj)
        record["fields"]["modulus"] = args[0]
        record["fields"]["exponent"] = args[1]
        return None

    register("java/security/spec/RSAPublicKeySpec", "<init>",
                 "(Ljava/math/BigInteger;Ljava/math/BigInteger;)V", key_spec_init)
    register("java/security/spec/RSAPublicKeySpec", "getModulus", "()Ljava/math/BigInteger;",
                 lambda obj, args: jni.get(obj)["fields"]["modulus"])
    register("java/security/spec/RSAPublicKeySpec", "getPublicExponent", "()Ljava/math/BigInteger;",
                 lambda obj, args: jni.get(obj)["fields"]["exponent"])

    def rsa_backend():
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError as exc:
            raise Unsupported("RSA models require the optional cryptography package") from exc
        return rsa, serialization, padding, hashes

    def key_factory_generate(obj, args):
        rsa, serialization, _, _ = rsa_backend()
        if jni.get(obj)["value"].upper() != "RSA":
            raise Unsupported("only RSA public keys are modeled")
        record = jni.get(args[0])
        if record["class"] == "java/security/spec/X509EncodedKeySpec":
            der = bytes(jni.get(record["fields"]["encoded"], "[B")["value"])
            key = serialization.load_der_public_key(der)
            if not isinstance(key, rsa.RSAPublicKey):
                raise Unsupported("expected RSA public key")
        elif record["class"] == "java/security/spec/RSAPublicKeySpec":
            fields = record["fields"]
            key = rsa.RSAPublicNumbers(bigint_value(fields["exponent"]), bigint_value(fields["modulus"])).public_key()
        else:
            raise Unsupported("unsupported public key specification")
        if key.key_size > 16384:
            raise ArtifactError("RSA key exceeds size budget")
        public = key.public_numbers()
        handle = jni.object("java/security/PublicKey")
        jni.get(handle)["fields"].update(modulus=bigint_new(public.n), exponent=bigint_new(public.e))
        return handle

    def public_key(handle):
        rsa, _, _, _ = rsa_backend()
        fields = jni.get(handle, "java/security/PublicKey")["fields"]
        return rsa.RSAPublicNumbers(bigint_value(fields["exponent"]), bigint_value(fields["modulus"])).public_key()

    def encoded_key_init(obj, args):
        jni.get(obj)["fields"]["encoded"] = args[0]
        return None

    for _spec_cls in ("java/security/spec/X509EncodedKeySpec", "java/security/spec/PKCS8EncodedKeySpec"):
        register(_spec_cls, "<init>", "([B)V", encoded_key_init)
        register(_spec_cls, "getEncoded", "()[B",
                     lambda obj, args: jni.get(obj)["fields"]["encoded"])
        register(_spec_cls, "getFormat", "()Ljava/lang/String;",
                     lambda obj, args: jni.string("X.509" if "X509" in jni.get(obj)["class"] else "PKCS#8"))

    register("java/security/KeyFactory", "getInstance",
                 "(Ljava/lang/String;)Ljava/security/KeyFactory;",
                 lambda obj, args: jni.object("java/security/KeyFactory", value=jni.text(args[0])),
                 static=True)
    register("java/security/KeyFactory", "generatePublic",
                 "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;", key_factory_generate)
    register("java/security/KeyFactory", "getAlgorithm", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(jni.get(obj).get("value", "RSA")))

    def cipher_init(obj, args):
        record = jni.get(obj)
        if len(args) >= 2:
            record["fields"]["mode"] = int(args[0])
            record["fields"]["key"] = args[1]
            if len(args) >= 3:
                record["fields"]["params"] = args[2]
        return None

    def cipher_do_final(obj, args):
        record = jni.get(obj)
        if record["value"].upper() != "RSA/ECB/PKCS1PADDING" or record["fields"].get("mode") != 1:
            raise Unsupported("only RSA/ECB/PKCS1Padding public encryption is modeled")
        _, _, padding, _ = rsa_backend()
        data = bytes(jni.get(args[0], "[B")["value"])
        return byte_array(public_key(record["fields"]["key"]).encrypt(data, padding.PKCS1v15()))

    register("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
                 lambda obj, args: jni.object("javax/crypto/Cipher", value=jni.text(args[0])),
                 static=True)
    register("javax/crypto/Cipher", "init", "(ILjava/security/Key;)V", cipher_init)
    register("javax/crypto/Cipher", "init",
                 "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", cipher_init)
    register("javax/crypto/Cipher", "doFinal", "([B)[B", cipher_do_final)

    def update_data(obj, args):
        data = jni.get(obj)["fields"]["data"]
        raw = jni.get(args[0], "[B")["value"]
        start, length = args[1:3] if len(args) == 3 else (0, len(raw))
        if min(start, length) < 0 or start + length > len(raw) or len(data) + length > 16 << 20:
            raise ArtifactError("invalid or excessive digest input")
        data.extend(raw[start:start + length])

    def signature_get_instance(obj, args):
        return jni.object("java/security/Signature", value=jni.text(args[0]))

    def signature_init_verify(obj, args):
        record = jni.get(obj)
        record["fields"]["key"] = args[0]
        record["fields"]["data"] = bytearray()
        return None

    def signature_verify(obj, args):
        _, _, padding, hashes = rsa_backend()
        from cryptography.exceptions import InvalidSignature
        record = jni.get(obj)
        names = {"SHA256WITHRSA": hashes.SHA256, "SHA384WITHRSA": hashes.SHA384,
                 "SHA512WITHRSA": hashes.SHA512}
        algorithm = names.get(record["value"].upper().replace("-", ""))
        if not algorithm:
            raise Unsupported("unsupported Signature algorithm")
        fields = record["fields"]
        key = public_key(fields["key"])
        try:
            key.verify(bytes(jni.get(args[0], "[B")["value"]), bytes(fields["data"]),
                       padding.PKCS1v15(), algorithm())
            return 1
        except InvalidSignature:
            return 0
        finally:
            fields["data"].clear()

    register("java/security/Signature", "getInstance", "(Ljava/lang/String;)Ljava/security/Signature;",
                 signature_get_instance, static=True)
    register("java/security/Signature", "initVerify", "(Ljava/security/PublicKey;)V",
                 signature_init_verify)
    register("java/security/Signature", "update", "([B)V", update_data)
    register("java/security/Signature", "update", "([BII)V", update_data)
    register("java/security/Signature", "verify", "([B)Z", signature_verify)
    register("java/security/Signature", "getAlgorithm", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(jni.get(obj)["value"]))

    def message_digest_get_instance(obj, args):
        handle = jni.object("java/security/MessageDigest", value=jni.text(args[0]))
        jni.objects[handle]["fields"]["data"] = bytearray()
        return handle

    def message_digest_digest(obj, args):
        record = jni.get(obj)
        name = record["value"].lower().replace("-", "")
        if name not in ("sha1", "sha256", "sha384", "sha512", "md5"):
            raise Unsupported("unsupported MessageDigest algorithm")
        if args:
            update_data(obj, args)
        data = record["fields"]["data"]
        result = hashlib.new(name, data).digest()
        data.clear()
        return byte_array(result)

    register("java/security/MessageDigest", "getInstance",
                 "(Ljava/lang/String;)Ljava/security/MessageDigest;", message_digest_get_instance,
                 static=True)
    register("java/security/MessageDigest", "update", "([B)V", update_data)
    register("java/security/MessageDigest", "update", "([BII)V", update_data)
    register("java/security/MessageDigest", "digest", "()[B", message_digest_digest)
    register("java/security/MessageDigest", "digest", "([B)[B", message_digest_digest)

    # ---- small collection/object helpers ----
    def hashmap_contains(obj, args):
        return int(jni._map_key(args[0]) in jni.get(obj)["value"])

    def hashmap_remove(obj, args):
        return jni.get(obj)["value"].pop(jni._map_key(args[0]), 0)

    register("java/util/HashMap", "containsKey", "(Ljava/lang/Object;)Z", hashmap_contains)
    register("java/util/HashMap", "isEmpty", "()Z", lambda obj, args: int(not jni.get(obj)["value"]))
    register("java/util/HashMap", "remove", "(Ljava/lang/Object;)Ljava/lang/Object;", hashmap_remove)
    register("java/util/HashMap", "toString", "()Ljava/lang/String;",
                 lambda obj, args: jni.string(str({str(k[1] if isinstance(k, tuple) else k):
                                                    jni.describe_handle(v) if type(v) is int and v in jni.objects else v
                                                    for k, v in jni.get(obj)["value"].items()})))
    register("java/util/ArrayList", "<init>", "()V", lambda obj, args: jni.get(obj).__setitem__("value", []))
    register("java/util/ArrayList", "<init>", "(I)V", lambda obj, args: jni.get(obj).__setitem__("value", []))
    register("java/util/ArrayList", "add", "(Ljava/lang/Object;)Z",
                 lambda obj, args: jni.get(obj)["value"].append(args[0]) is None)
    register("java/util/ArrayList", "size", "()I", lambda obj, args: len(jni.get(obj)["value"]))
    register("java/util/ArrayList", "get", "(I)Ljava/lang/Object;",
                 lambda obj, args: jni.get(obj)["value"][int(args[0])])
    register("java/util/ArrayList", "clear", "()V", lambda obj, args: jni.get(obj)["value"].clear())

    from .preferences import install_preferences
    install_preferences(android, jni, register, data_dir)
    return state
