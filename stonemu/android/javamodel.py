"""Declarative Java/JNI boundary models; no ART bytecode is executed here.

Specs bind method signatures to explicit symbolic results. The core does not
contain application class names; each build/workspace supplies its own model.
"""
from __future__ import annotations

from graphlib import CycleError, TopologicalSorter
import math
from pathlib import Path
import struct

from ..errors import ArtifactError
from ..io import digest, load_json, read_bytes

MAX_ARRAY_VALUES = 65536
ARRAY_DESCRIPTORS = {"bytes": "[B", "int_array": "[I", "long_array": "[J", "class_array": "[Ljava/lang/Class;"}


def _check_descriptor(kind, descriptor):
    if kind in ("float", "double"):
        if descriptor != ("F" if kind == "float" else "D"):
            raise ArtifactError(kind + " value does not match Java descriptor " + descriptor)
    elif isinstance(kind, str) and kind in ARRAY_DESCRIPTORS:
        if descriptor not in (ARRAY_DESCRIPTORS[kind], "Ljava/lang/Object;", "Ljava/lang/Cloneable;",
                              "Ljava/io/Serializable;") and not (
                              kind == "class_array" and descriptor == "[Ljava/lang/Object;"):
            raise ArtifactError(kind + " value does not match Java descriptor " + descriptor)


def _finite_float(value, label, *, binary32=False):
    if type(value) not in (int, float):
        raise ArtifactError(label + " must be a finite number")
    try:
        result = float(value)
    except OverflowError as error:
        raise ArtifactError(label + " outside binary64 range") from error
    if not math.isfinite(result):
        raise ArtifactError(label + " must be a finite number")
    if binary32:
        try:
            result = struct.unpack("<f", struct.pack("<f", result))[0]
        except OverflowError as error:
            raise ArtifactError(label + " outside binary32 range") from error
        if not math.isfinite(result):
            raise ArtifactError(label + " outside binary32 range")
    return result


def _validate_class_name(value, label):
    if (not isinstance(value, str) or not value or len(value) > 1024 or
            any(c.isspace() for c in value)):
        raise ArtifactError(label + " must be a bounded nonspace class name")


def _validate_array_values(values, label, lo, hi):
    if (not isinstance(values, list) or len(values) > MAX_ARRAY_VALUES or
            any(type(item) is not int or not lo <= item <= hi for item in values)):
        raise ArtifactError(label + f" must be a bounded list of {lo}..{hi} integers")


def validate_value(value, objects, label):
    """Validate one declarative Java model value (fields/static fields)."""
    if type(value) in (int, bool):
        if not -(1 << 63) <= int(value) < 1 << 64:
            raise ArtifactError(label + " integer value out of range")
        return
    if not isinstance(value, dict):
        raise ArtifactError(label + " unsupported Java object field value")
    kind = value.get("type")
    if kind == "string":
        if not isinstance(value.get("value"), str) or len(value["value"]) > 1024 * 1024:
            raise ArtifactError(label + " string value must be bounded")
        return
    if kind == "object":
        if not isinstance(value.get("object"), str) or value["object"] not in objects:
            raise ArtifactError(label + " references unknown object")
        return
    if kind == "bytes":
        if (set(value) != {"type", "value"} or not isinstance(value.get("value"), str) or
                len(value["value"]) > 2 * 1024 * 1024 or len(value["value"]) % 2):
            raise ArtifactError(label + " bytes value must be bounded even-length hex")
        try:
            raw = bytes.fromhex(value["value"])
        except ValueError as error:
            raise ArtifactError(label + " bytes value must be valid hex") from error
        if len(raw) > 1024 * 1024:
            raise ArtifactError(label + " bytes value exceeds 1 MiB")
        return
    if kind == "object_array":
        if (set(value) != {"type", "objects"} or not isinstance(value.get("objects"), list) or
                not 1 <= len(value["objects"]) <= 4096 or
                any(not isinstance(name, str) or name not in objects for name in value["objects"])):
            raise ArtifactError(label + " object_array value must reference declared objects")
        return
    if kind == "float":
        if set(value) != {"type", "value"}:
            raise ArtifactError(label + " float value needs exactly type and value")
        _finite_float(value.get("value"), label, binary32=True)
        return
    if kind == "double":
        if set(value) != {"type", "value"}:
            raise ArtifactError(label + " double value needs exactly type and value")
        _finite_float(value.get("value"), label, binary32=False)
        return
    if kind == "int_array":
        if set(value) != {"type", "values"}:
            raise ArtifactError(label + " int_array value needs exactly type and values")
        _validate_array_values(value.get("values"), label, -(1 << 31), (1 << 31) - 1)
        return
    if kind == "long_array":
        if set(value) != {"type", "values"}:
            raise ArtifactError(label + " long_array value needs exactly type and values")
        _validate_array_values(value.get("values"), label, -(1 << 63), (1 << 63) - 1)
        return
    raise ArtifactError(label + " unsupported Java object field value")


def _validate_when(raw, params, label):
    if not isinstance(raw, list) or not 1 <= len(raw) <= 16:
        raise ArtifactError(label + " when must be a bounded nonempty condition list")
    for index, condition in enumerate(raw):
        clabel = f"{label} when[{index}]"
        if not isinstance(condition, dict):
            raise ArtifactError(clabel + " must be an object")
        if set(condition) not in ({"index", "equals"}, {"index", "in"}):
            raise ArtifactError(clabel + " needs exact index and equals/in fields")
        position = condition["index"]
        if type(position) is not int or not 0 <= position < len(params):
            raise ArtifactError(clabel + " index out of range")
        param = params[position]
        values = condition["equals"] if "equals" in condition else condition["in"]
        if "in" in condition:
            if not isinstance(values, list) or not 1 <= len(values) <= 64:
                raise ArtifactError(clabel + " in must be a bounded list")
        else:
            values = [values]
        if param == "Ljava/lang/String;":
            if any(not isinstance(value, str) or len(value) > 1024 * 1024 for value in values):
                raise ArtifactError(clabel + " string condition values must be bounded strings")
        elif param in ("Z", "B", "C", "S", "I", "J"):
            if any(type(value) not in (int, bool) or
                   not -(1 << 63) <= int(value) < 1 << 64 or
                   (param == "Z" and type(value) is int and value not in (0, 1)) for value in values):
                raise ArtifactError(clabel + " integer condition values out of range")
        elif param in ("F", "D"):
            for value in values:
                _finite_float(value, clabel + " floating condition", binary32=param == "F")
        else:
            raise ArtifactError(clabel + " supports only primitive numeric or Ljava/lang/String; parameters")


def validate_model(document):
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ArtifactError("Java model schema must be 1")
    if not isinstance(document.get("source"), str) or not document["source"].strip():
        raise ArtifactError("Java model needs a provenance source")
    stack_trace = document.get("stack_trace")
    if stack_trace is not None:
        if not isinstance(stack_trace, dict):
            raise ArtifactError("Java model stack_trace must be an object")
        if not set(stack_trace) <= {"class", "method", "file", "line"}:
            raise ArtifactError("invalid Java model stack_trace field")
        for key in ("class", "method", "file"):
            value = stack_trace.get(key)
            if (not isinstance(value, str) or not value or len(value) > 1024 or
                    any(c.isspace() for c in value)):
                raise ArtifactError("Java model stack_trace needs bounded " + key)
        line = stack_trace.get("line", -2)
        if type(line) is not int or not -(1 << 31) <= line < (1 << 31):
            raise ArtifactError("Java model stack_trace line out of range")
    # Local import avoids a module cycle with jni.py, which owns signature().
    from .jni import signature

    hierarchy = document.get("class_hierarchy", {})
    if not isinstance(hierarchy, dict) or len(hierarchy) > 4096:
        raise ArtifactError("Java model class_hierarchy must be a bounded dictionary")
    for child, parents in hierarchy.items():
        _validate_class_name(child, "Java model class_hierarchy key")
        if not isinstance(parents, list) or not 1 <= len(parents) <= 64:
            raise ArtifactError("Java model class_hierarchy parents must be a unique nonempty list")
        for parent in parents:
            _validate_class_name(parent, "Java model class_hierarchy parent")
            if parent == child:
                raise ArtifactError("Java model class_hierarchy self-reference: " + child)
        if len(set(parents)) != len(parents):
            raise ArtifactError("duplicate Java model class_hierarchy parent")
    try:
        TopologicalSorter(hierarchy).prepare()
    except CycleError as error:
        raise ArtifactError("Java model class_hierarchy cycle at " + error.args[1][0]) from error
    objects = document.get("objects", {})
    if not isinstance(objects, dict) or len(objects) > 4096:
        raise ArtifactError("Java model objects must be a bounded dictionary")
    for key, item in objects.items():
        if (not isinstance(key, str) or not key or not isinstance(item, dict) or
                not isinstance(item.get("class"), str) or not item["class"] or
                any(c.isspace() for c in item["class"])):
            raise ArtifactError("invalid Java model object: " + str(key))
        if item.get("model", "plain") not in ("class_loader", "plain"):
            raise ArtifactError("unknown Java object model for " + key)
        fields = item.get("fields", {})
        if not isinstance(fields, dict) or len(fields) > 4096:
            raise ArtifactError("Java object fields must be a bounded dictionary: " + key)
        for field_name, value in fields.items():
            if not isinstance(field_name, str) or not field_name or any(c.isspace() for c in field_name):
                raise ArtifactError("invalid Java object field name: " + str(field_name))
            validate_value(value, objects, "Java object field " + field_name)
    methods = document.get("methods", [])
    if not isinstance(methods, list) or len(methods) > 4096:
        raise ArtifactError("Java model methods must be a bounded list")
    static_fields = document.get("static_fields", [])
    if not isinstance(static_fields, list) or len(static_fields) > 4096:
        raise ArtifactError("Java model static_fields must be a bounded list")
    static_keys = set()
    for item in static_fields:
        if not isinstance(item, dict):
            raise ArtifactError("Java model static field must be an object")
        cls, field_name, descriptor = item.get("class"), item.get("name"), item.get("signature")
        if (not isinstance(cls, str) or not cls or any(c.isspace() for c in cls) or
                not isinstance(field_name, str) or not field_name or any(c.isspace() for c in field_name) or
                not isinstance(descriptor, str) or not descriptor or any(c.isspace() for c in descriptor)):
            raise ArtifactError("invalid Java model static field identity")
        key = (cls, field_name)
        if key in static_keys:
            raise ArtifactError("duplicate Java model static field: " + repr(key))
        static_keys.add(key)
        value = item.get("value")
        validate_value(value, objects, "Java model static field " + repr(key))
        params, _ = signature("(" + descriptor + ")V")
        if len(params) != 1:
            raise ArtifactError("invalid Java model static field descriptor")
        if isinstance(value, dict):
            _check_descriptor(value["type"], descriptor)
    unconditional = set()
    for item in methods:
        if not isinstance(item, dict):
            raise ArtifactError("Java model method must be an object")
        cls, name, descriptor = item.get("class"), item.get("name"), item.get("signature")
        static = item.get("static")
        if (not isinstance(cls, str) or not cls or any(c.isspace() for c in cls) or
                not isinstance(name, str) or not name or any(c.isspace() for c in name) or
                not isinstance(static, bool)):
            raise ArtifactError("invalid Java model method identity")
        params, result = signature(descriptor)
        key = (cls, name, descriptor, static)
        when = item.get("when")
        if when is not None:
            _validate_when(when, params, "Java model method " + repr(key))
        elif key in unconditional:
            raise ArtifactError("duplicate Java model method: " + repr(key))
        if when is None:
            unconditional.add(key)
        action = item.get("action")
        if not isinstance(action, dict):
            raise ArtifactError("unsupported Java model action for " + repr(key))
        kind = action.get("kind")
        _check_descriptor(kind, result)
        if kind == "return_object":
            if not isinstance(action.get("object"), str) or action["object"] not in objects:
                raise ArtifactError("Java model action references unknown object: " + str(action.get("object")))
        elif kind == "constant":
            value = action.get("value")
            if type(value) not in (int, bool) or not -(1 << 63) <= int(value) < 1 << 64:
                raise ArtifactError("Java model constant must be boolean or 64-bit integer")
        elif kind == "string":
            value = action.get("value")
            if not isinstance(value, str) or len(value) > 1024 * 1024:
                raise ArtifactError("Java model string action needs a bounded string")
        elif kind == "field":
            field_name = action.get("name")
            if not isinstance(field_name, str) or not field_name or any(c.isspace() for c in field_name):
                raise ArtifactError("Java model field action needs a field name")
        elif kind == "store_fields":
            params, _ = signature(descriptor)
            mapping = action.get("fields")
            if (not isinstance(mapping, dict) or not mapping or len(mapping) > 64 or any(
                    not isinstance(name, str) or not name or any(c.isspace() for c in name) or
                    type(index) is not int or not 0 <= index < len(params) for name, index in mapping.items())):
                raise ArtifactError("Java model store_fields action needs valid parameter indices")
        elif kind == "class_array":
            classes = action.get("classes")
            if (not isinstance(classes, list) or not 1 <= len(classes) <= 4096 or any(
                    not isinstance(value, str) or not value or len(value) > 1024 or any(c.isspace() for c in value)
                    for value in classes)):
                raise ArtifactError("Java model class_array action needs bounded class names")
        elif kind == "parameter":
            params, _ = signature(descriptor)
            if set(action) != {"kind", "index"} or type(action.get("index")) is not int or not 0 <= action["index"] < len(params):
                raise ArtifactError("Java model parameter action needs a valid parameter index")
        elif kind == "bytes":
            value = action.get("value")
            if (set(action) != {"kind", "value"} or not isinstance(value, str) or
                    len(value) > 2 * 1024 * 1024 or len(value) % 2):
                raise ArtifactError("Java model bytes action needs a bounded even-length hex string")
            try:
                bytes.fromhex(value)
            except ValueError as error:
                raise ArtifactError("Java model bytes action needs valid hex") from error
        elif kind in ("int_array", "long_array"):
            if set(action) != {"kind", "values"}:
                raise ArtifactError("Java model " + kind + " action needs exactly kind and values")
            lo, hi = (-(1 << 31), (1 << 31) - 1) if kind == "int_array" else (-(1 << 63), (1 << 63) - 1)
            _validate_array_values(action.get("values"), "Java model " + kind + " action", lo, hi)
        else:
            raise ArtifactError("unsupported Java model action for " + repr(key))
    return document


def load_model(path):
    path = Path(path)
    raw = read_bytes(path)
    document = load_json(path)
    validate_model(document)
    return {"document": document, "sha256": digest(raw), "name": path.name}
