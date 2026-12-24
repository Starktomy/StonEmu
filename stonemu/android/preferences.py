"""Typed SharedPreferences in the guest VFS. No host files or background writes."""
import json
import posixpath
import struct
from xml.etree import ElementTree as ET

from ..errors import ArtifactError, ExecutionError
from .jni import BOXED_PRIMITIVES, signed
from .memory import read_file, trim_cache, write_cache

PREF = "android/content/SharedPreferences"
EDITOR = PREF + "$Editor"
TYPES = {"string": "Ljava/lang/String;", "int": "I", "long": "J", "float": "F", "boolean": "Z"}
LIMIT = 1 << 20


def _value(kind, raw):
    if kind == "boolean" and raw in ("true", "false"):
        return raw == "true"
    if kind == "string":
        return raw
    if kind in ("int", "long"):
        n = int(raw)
        if signed(n, 32 if kind == "int" else 64) == n:
            return n
    if kind == "float":
        return struct.unpack("<f", struct.pack("<f", float(raw)))[0]
    raise ValueError("unsupported preference value")


def _parse(record):
    if record is None:
        return {}
    size = len(record["content"])
    if size > LIMIT:
        raise ArtifactError("SharedPreferences file exceeds 1 MiB")
    try:
        text = bytes(read_file(record, 0, size)).decode("utf-8-sig")
        result = {}
        if text.lstrip().startswith("{"):
            # Read older StonEMU JSON fixtures. New commits always use Android XML.
            for key, value in json.loads(text).items():
                kind = {str: "string", bool: "boolean", int: "int", float: "float"}.get(type(value))
                if kind == "int" and signed(value, 32) != value:
                    kind = "long"
                if not kind:
                    raise ValueError("unsupported preference type")
                raw = str(value).lower() if kind == "boolean" else str(value)
                result[key] = (kind, _value(kind, raw))
            return result
        if "<!" in text:
            raise ValueError("unsupported XML declaration")
        root = ET.fromstring(text)
        if root.tag != "map":
            raise ValueError("missing map")
        for entry in root:
            key = entry.get("name")
            if key is None or key in result or len(entry) or entry.tag not in TYPES:
                raise ValueError("invalid preference entry")
            raw = (entry.text or "") if entry.tag == "string" else entry.attrib["value"]
            result[key] = (entry.tag, _value(entry.tag, raw))
        return result
    except (KeyError, ValueError, OverflowError, ET.ParseError, RecursionError) as error:
        raise ArtifactError("invalid or unsupported SharedPreferences file") from error


def _serialize(values):
    root = ET.Element("map")
    used = 0
    for key, (kind, value) in sorted(values.items()):
        text = str(value)
        used += len(text) + len(key) + 16
        if used > LIMIT:
            raise ExecutionError("SharedPreferences payload exceeds 1 MiB")
        entry = ET.SubElement(root, kind, name=key)
        if kind == "string":
            entry.text = text
        else:
            entry.set("value", text.lower() if kind == "boolean" else text)
    data = ET.tostring(root, encoding="utf-8", xml_declaration=True).replace(b"\r", b"&#13;")
    if len(data) > LIMIT:
        raise ExecutionError("SharedPreferences payload exceeds 1 MiB")
    try:
        ET.fromstring(data)
    except ET.ParseError as error:
        raise ExecutionError("invalid SharedPreferences XML text") from error
    return data


def install_preferences(android, jni, register, data_dir, on_main, target_sdk):
    def open_prefs(obj, args):
        name = jni.text(args[0]) if args[0] else "null"
        if not name or "/" in name or name in (".", "..") or "\0" in name or len(name) > 128:
            raise ArtifactError("invalid SharedPreferences name")
        path = posixpath.join(data_dir, "shared_prefs", name + ".xml")
        handles = jni.builtin_state.setdefault("shared_prefs_handles", {})
        if path not in handles:
            values = _parse(android.vfs.lookup(path))
            handle = jni.object(PREF, values, model="shared_prefs")
            jni.get(handle)["fields"].update(path=jni.string(path), name=jni.string(name))
            handles[path] = handle
        return handles[path]

    def get(obj, args, kind):
        item = jni.get(obj, PREF)["value"].get(jni.text(args[0]))
        if item is None:
            return args[1]
        if item[0] != kind:
            jni.pending_exception = jni.object("java/lang/ClassCastException", item[0] + " to " + kind)
            return 0
        return jni.string(item[1]) if kind == "string" else item[1]

    def get_all(obj, args):
        values = {}
        for key, (kind, value) in jni.get(obj, PREF)["value"].items():
            handle = jni.string(value) if kind == "string" else jni.object(BOXED_PRIMITIVES[TYPES[kind]], value)
            values["string", key] = handle
        return jni.object("java/util/HashMap", values)

    def editor(obj):
        return jni.get(obj, EDITOR)["value"]

    def change(obj, args, kind=None):
        item = None
        if kind is not None and (kind != "string" or args[1]):
            value = args[1]
            if kind == "string":
                value = jni.text(value)
            elif kind in ("int", "long"):
                value = signed(value, 32 if kind == "int" else 64)
            elif kind == "boolean":
                value = bool(value & 255)
            item = (kind, value)
        editor(obj)["pending"][jni.text(args[0])] = item
        return obj

    def clear(obj, args):
        editor(obj)["clear"] = True
        return obj

    def commit(obj, args):
        edits = editor(obj)
        prefs = jni.get(edits["prefs"], PREF)
        path = jni.text(prefs["fields"]["path"])
        record = android.vfs.lookup(path)
        if (android.vfs.protected(path) or android.vfs.is_dir(path) or
                record and (record.get("device") or not record["mode"] & 0o222)):
            android.m.substitute("shared-preferences-write-denied", path=path)
            return 0
        cleared = edits["clear"] and bool(prefs["value"])
        changed = [None] if cleared and target_sdk >= 30 else []
        values = {} if edits["clear"] else prefs["value"].copy()
        for key, item in edits["pending"].items():
            if values.get(key) == item:
                continue
            changed.append(key)
            if item is None:
                values.pop(key, None)
            else:
                values[key] = item
        data = _serialize(values)
        if record is None:
            android.vfs.add_file(path, data, mode=0o100600)
        else:
            trim_cache(record, len(data))
            write_cache(record, 0, data)
            record.update(content=data, mtime=android.now // 10**9)
        prefs["value"] = values
        edits["pending"].clear()
        edits["clear"] = False
        listeners = tuple(prefs.get("listeners", ()))
        if listeners:
            for key in changed:
                args = (edits["prefs"], jni.string(key) if key is not None else 0)
                for listener in listeners:
                    on_main(listener, ("onSharedPreferenceChanged", f"(L{PREF};Ljava/lang/String;)V", args))
                    if jni.pending_exception:
                        return 1
        return 1

    def listen(obj, args, add):
        listener = args[0]
        jni.get(listener)
        listeners = jni.get(obj, PREF).setdefault("listeners", {})
        if add:
            listeners[listener] = None
        else:
            listeners.pop(listener, None)

    register("android/content/Context", "getSharedPreferences", f"(Ljava/lang/String;I)L{PREF};", open_prefs)
    register(PREF, "contains", "(Ljava/lang/String;)Z",
             lambda obj, args: int(jni.text(args[0]) in jni.get(obj, PREF)["value"]))
    register(PREF, "getAll", "()Ljava/util/Map;", get_all)
    register(PREF, "edit", f"()L{EDITOR};", lambda obj, args: jni.object(
        EDITOR, {"prefs": obj, "pending": {}, "clear": False}, model="shared_prefs_editor"))
    for kind, desc in TYPES.items():
        register(PREF, "get" + kind.capitalize(), f"(Ljava/lang/String;{desc}){desc}",
                 lambda obj, args, k=kind: get(obj, args, k))
        register(EDITOR, "put" + kind.capitalize(), f"(Ljava/lang/String;{desc})L{EDITOR};",
                 lambda obj, args, k=kind: change(obj, args, k))
    register(EDITOR, "remove", f"(Ljava/lang/String;)L{EDITOR};", change)
    register(EDITOR, "clear", f"()L{EDITOR};", clear)
    register(EDITOR, "commit", "()Z", commit)
    register(EDITOR, "apply", "()V", lambda obj, args: (commit(obj, args), None)[1])
    for op in ("register", "unregister"):
        register(PREF, op + "OnSharedPreferenceChangeListener",
                 f"(L{PREF}$OnSharedPreferenceChangeListener;)V",
                 lambda obj, args, op=op: listen(obj, args, op == "register"))
