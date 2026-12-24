"""JNI 1.6 boundary model with signature-bound Java methods and strict fallbacks.

It is not ART: unregistered application methods stop research rather than inventing
objects or returning successful zeroes. Table indices follow jni.h, not target offsets.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
import math
import struct

from unicorn import arm64_const as a

from ..errors import ArtifactError, ExecutionError, Unsupported
from ..interfaces import JavaBridge
from ..mode import COMPAT, MODES, STRICT
from .formatting import Arguments

MASK = (1 << 64) - 1
DEFAULT_STACK_TRACE = {"class": "synthetic/NativeEntry", "method": "invoke",
                       "file": "NativeEntry.java", "line": -2}
BOXED_PRIMITIVES = {"Z": "java/lang/Boolean", "B": "java/lang/Byte", "C": "java/lang/Character",
                    "S": "java/lang/Short", "I": "java/lang/Integer", "J": "java/lang/Long",
                    "F": "java/lang/Float", "D": "java/lang/Double"}
PRIMITIVE_LIMITS = {"B": (-(1 << 7), (1 << 7) - 1), "S": (-(1 << 15), (1 << 15) - 1),
                    "I": (-(1 << 31), (1 << 31) - 1), "J": (-(1 << 63), (1 << 63) - 1)}
JNI = {"GetVersion": 4, "FindClass": 6, "Throw": 13, "ThrowNew": 14,
       "ExceptionOccurred": 15, "ExceptionDescribe": 16, "ExceptionClear": 17,
       "FatalError": 18, "PushLocalFrame": 19, "PopLocalFrame": 20,
       "NewGlobalRef": 21, "DeleteGlobalRef": 22, "DeleteLocalRef": 23,
       "IsSameObject": 24, "NewLocalRef": 25, "EnsureLocalCapacity": 26,
       "AllocObject": 27, "NewObject": 28, "NewObjectV": 29, "NewObjectA": 30,
       "IsAssignableFrom": 11, "GetObjectClass": 31, "IsInstanceOf": 32, "GetMethodID": 33,
       "GetFieldID": 94, "GetStaticMethodID": 113,
       "GetStaticFieldID": 144, "NewString": 163, "GetStringLength": 164,
       "GetStringChars": 165, "ReleaseStringChars": 166, "NewStringUTF": 167,
       "GetStringUTFLength": 168, "GetStringUTFChars": 169, "ReleaseStringUTFChars": 170,
       "GetArrayLength": 171, "NewObjectArray": 172, "GetObjectArrayElement": 173,
       "SetObjectArrayElement": 174, "RegisterNatives": 215, "UnregisterNatives": 216,
       "MonitorEnter": 217, "MonitorExit": 218, "GetJavaVM": 219,
       "GetStringRegion": 220, "GetStringUTFRegion": 221,
       "GetPrimitiveArrayCritical": 222, "ReleasePrimitiveArrayCritical": 223,
       "GetStringCritical": 224, "ReleaseStringCritical": 225,
       "NewWeakGlobalRef": 226, "DeleteWeakGlobalRef": 227, "ExceptionCheck": 228,
       "NewDirectByteBuffer": 229, "GetDirectBufferAddress": 230,
       "GetDirectBufferCapacity": 231, "GetObjectRefType": 232}
TYPES = ("Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double", "Void")
for i, typ in enumerate(TYPES):
    for j, suffix in enumerate(("", "V", "A")):
        JNI["Call" + typ + "Method" + suffix] = 34 + i * 3 + j
        JNI["CallNonvirtual" + typ + "Method" + suffix] = 64 + i * 3 + j
        JNI["CallStatic" + typ + "Method" + suffix] = 114 + i * 3 + j
for i, typ in enumerate(TYPES[:-1]):
    JNI["Get" + typ + "Field"] = 95 + i
    JNI["Set" + typ + "Field"] = 104 + i
    JNI["GetStatic" + typ + "Field"] = 145 + i
    JNI["SetStatic" + typ + "Field"] = 154 + i
ARRAY_TYPES = (("Boolean", "Z", 1), ("Byte", "B", 1), ("Char", "C", 2), ("Short", "S", 2),
               ("Int", "I", 4), ("Long", "J", 8), ("Float", "F", 4), ("Double", "D", 8))
PRIMITIVE_ARRAYS = {"[" + descriptor for _, descriptor, _ in ARRAY_TYPES}
REF_TYPES = {"LocalRef": 1, "GlobalRef": 2, "WeakGlobalRef": 3}
for i, (typ, _, _) in enumerate(ARRAY_TYPES):
    JNI["New" + typ + "Array"] = 175 + i
    JNI["Get" + typ + "ArrayElements"] = 183 + i
    JNI["Release" + typ + "ArrayElements"] = 191 + i
    JNI["Get" + typ + "ArrayRegion"] = 199 + i
    JNI["Set" + typ + "ArrayRegion"] = 207 + i
INVERSE = {value: key for key, value in JNI.items()}


def modified_utf8(text):
    result = bytearray()
    raw = text.encode("utf-16-le", "surrogatepass")
    for (value,) in struct.iter_unpack("<H", raw):
        if 0 < value < 128:
            result.append(value)
        elif value < 2048:
            result += bytes((0xC0 | value >> 6, 0x80 | value & 63))
        else:
            result += bytes((0xE0 | value >> 12, 0x80 | value >> 6 & 63, 0x80 | value & 63))
    return bytes(result)


def decode_modified(raw):
    # Modified UTF8 encodes UTF16 surrogate units independently and NUL as C0 80.
    text = raw.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def signature(text):
    def take(pos, allow_void=False):
        start = pos
        while pos < len(text) and text[pos] == "[":
            pos += 1
        if pos >= len(text):
            raise ArtifactError("truncated JNI descriptor")
        if text[pos] == "L":
            end = text.find(";", pos)
            if end < 0 or end == pos + 1:
                raise ArtifactError("invalid JNI object descriptor")
            pos = end + 1
        elif text[pos] in ("ZBCSIJFDV" if allow_void and start == pos else "ZBCSIJFD"):
            pos += 1
        else:
            raise ArtifactError("invalid JNI primitive descriptor")
        return text[start:pos], pos
    if not isinstance(text, str) or not text.startswith("("):
        raise ArtifactError("JNI method descriptor must start with '('")
    params, pos = [], 1
    while pos < len(text) and text[pos] != ")":
        value, pos = take(pos)
        params.append(value)
        if len(params) > 64:
            raise ArtifactError("JNI parameter limit")
    if pos >= len(text):
        raise ArtifactError("JNI descriptor missing ')'")
    result, pos = take(pos + 1, True)
    if pos != len(text):
        raise ArtifactError("trailing JNI descriptor")
    return params, result


def signed(value, width):
    """Interpret the low bits of a JNI argument as a signed Java integer."""
    sign = 1 << (width - 1)
    return (int(value) + sign) % (2 * sign) - sign


class Jni(JavaBridge):
    def __init__(self, machine, *, single_thread=False, mode=STRICT):
        if not isinstance(mode, str) or mode not in MODES:
            raise ArtifactError("mode must be 'strict' or 'compat'")
        self.m, self.single_thread, self.mode = machine, single_thread, mode
        self.objects, self.methods, self.fields = {}, {}, {}
        self._method_ids, self._method_signatures = {}, {}
        self.initializers = {}
        self.instance_descriptors = {}
        self.classes, self.handlers, self.natives = {}, {}, {}
        self._handler_cache = {}
        self.buffers = {}
        self.references = {}
        self.static_descriptors = {}
        self.static_fields = {}
        self.named_objects = {}
        self.object_specs = {}
        self.class_hierarchy = {}
        self.known_classes = set()
        self.model_meta = None
        self.stack_trace_spec = dict(DEFAULT_STACK_TRACE)
        self.stack_trace = None
        self.pending_exception = 0
        self.dispatch_listeners = []
        self.main_thread = None
        self.envs = set()
        self.thread_env_stack = []
        self.explicit_methods = set()
        self.table = machine.alloc(233 * 8)
        self.env = machine.alloc(struct.pack("<Q", self.table))
        self.vm_table = machine.alloc(8 * 8)
        self.vm = machine.alloc(struct.pack("<Q", self.vm_table))
        with machine.batch_updates():
            self._install_tables(machine)
        self._standard_methods()

    def _install_tables(self, machine):
        entries = [("JNI." + INVERSE.get(i, f"unmodeled-slot-{i}"),
                    lambda m, name=INVERSE.get(i, f"unmodeled-slot-{i}"): self.dispatch(name))
                   for i in range(4, 233)]
        addresses = machine.stub_table(entries, provenance="JNI 1.6 table model")
        machine.write(self.table + 4 * 8, struct.pack(f"<{len(entries)}Q", *addresses))
        vm_names = ["DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread",
                    "GetEnv", "AttachCurrentThreadAsDaemon"]
        vm_entries = [("JavaVM." + name, lambda m, name=name: self.vm_call(name))
                      for name in vm_names]
        addresses = machine.stub_table(vm_entries, provenance="JavaVM invocation ABI")
        machine.write(self.vm_table + 3 * 8, struct.pack(f"<{len(addresses)}Q", *addresses))
        self.envs.add(self.env)

    def add_dispatch_listener(self, callback):
        """Observe every dynamic JNI table dispatch with the current registers intact."""
        if not callable(callback):
            raise ArtifactError("JNI dispatch listener must be callable")
        if callback not in self.dispatch_listeners:
            self.dispatch_listeners.append(callback)
        return callback

    def remove_dispatch_listener(self, callback):
        if callback in self.dispatch_listeners:
            self.dispatch_listeners.remove(callback)

    def clear_exception(self):
        previous = self.pending_exception
        self.pending_exception = 0
        return previous

    @contextmanager
    def exception_scope(self):
        """Save/restore pending_exception around independent boundary calls."""
        saved = self.pending_exception
        try:
            yield self
        finally:
            self.pending_exception = saved

    def new_env_cell(self):
        """Allocate an independent JNIEnv pointer cell sharing the JNI function table."""
        cell = self.m.alloc(struct.pack("<Q", self.table))
        self.envs.add(cell)
        return cell

    def object(self, class_name, value=None, *, model=None):
        handle = self.m.alloc(16)
        self.objects[handle] = {"class": class_name, "value": value, "fields": {}}
        if model is not None:
            self.objects[handle]["model"] = model
        if class_name in self.initializers:
            self.initializers[class_name](handle)
        return handle

    def _action_handler(self, action):
        kind = action.get("kind")
        if kind == "return_object":
            target = action["object"]
            def handler(obj, args, target=target):
                return self.named_object(target)
        elif kind == "constant":
            value = (1 if action["value"] else 0) if type(action["value"]) is bool else action["value"]
            def handler(obj, args, value=value):
                return value
        elif kind == "string":
            value = action["value"]
            def handler(obj, args, value=value):
                return self.string(value)
        elif kind == "field":
            field_name = action["name"]
            def handler(obj, args, field_name=field_name):
                return self.get(obj)["fields"][field_name]
        elif kind == "store_fields":
            mapping = dict(action["fields"])
            def handler(obj, args, mapping=mapping):
                record = self.get(obj)
                for field_name, index in mapping.items():
                    record["fields"][field_name] = args[index]
                return None
        elif kind == "class_array":
            classes = list(action["classes"])
            def handler(obj, args, classes=classes):
                return self.object("[Ljava/lang/Class;", [self.class_handle(name) for name in classes])
        elif kind == "parameter":
            index = action["index"]
            def handler(obj, args, index=index):
                return args[index]
        elif kind == "bytes":
            raw = bytes.fromhex(action["value"])
            def handler(obj, args, raw=raw):
                handle = self.object("[B", bytearray(raw))
                self.objects[handle]["width"] = 1
                return handle
        elif kind in ("int_array", "long_array"):
            descriptor, width, fmt = ("[I", 4, "<i") if kind == "int_array" else ("[J", 8, "<q")
            values = list(action["values"])
            raw = b"".join(struct.pack(fmt, value) for value in values)
            def handler(obj, args, descriptor=descriptor, width=width, raw=raw):
                handle = self.object(descriptor, bytearray(raw))
                self.objects[handle]["width"] = width
                return handle
        else:
            raise ArtifactError("unsupported Java model action")
        return handler

    def _decode_model_value(self, raw):
        if type(raw) is bool:
            return int(raw)
        if type(raw) is int:
            return raw
        if not isinstance(raw, dict):
            raise ArtifactError("unsupported Java model value")
        kind = raw.get("type")
        if kind == "string":
            return self.string(raw["value"])
        if kind == "object":
            return self.named_object(raw["object"])
        if kind == "bytes":
            handle = self.object("[B", bytearray.fromhex(raw["value"]))
            self.objects[handle]["width"] = 1
            return handle
        if kind == "object_array":
            return self.object_array([self.named_object(name) for name in raw["objects"]])
        if kind in ("int_array", "long_array"):
            descriptor, width, fmt = ("[I", 4, "<i") if kind == "int_array" else ("[J", 8, "<q")
            handle = self.object(descriptor, bytearray(b"".join(struct.pack(fmt, value) for value in raw["values"])))
            self.objects[handle]["width"] = width
            return handle
        if kind == "float":
            return struct.unpack("<f", struct.pack("<f", float(raw["value"])))[0]
        if kind == "double":
            return float(raw["value"])
        raise ArtifactError("unsupported Java model value")

    def _condition_matches(self, param, actual, values):
        if param == "Ljava/lang/String;":
            if not actual:
                return False
            record = self.objects.get(actual)
            if not record or record.get("class") != "java/lang/String":
                return False
            return record.get("value") in values
        if param in ("Z", "B", "C", "S", "I"):
            if not isinstance(actual, int):
                return False
            normalized = actual & 0xFFFFFFFF
            return any(normalized == (int(value) & 0xFFFFFFFF) for value in values)
        if param == "J":
            if not isinstance(actual, int):
                return False
            normalized = actual & ((1 << 64) - 1)
            return any(normalized == (int(value) & ((1 << 64) - 1)) for value in values)
        if param in ("F", "D"):
            if type(actual) not in (int, float):
                return False
            current = float(actual)
            if param == "F":
                current = struct.unpack("<f", struct.pack("<f", current))[0]
            for value in values:
                expected = float(value)
                if param == "F":
                    expected = struct.unpack("<f", struct.pack("<f", expected))[0]
                if current == expected:
                    return True
            return False
        return False

    def load_model(self, document):
        """Install a validated declarative Java method boundary model."""
        from .javamodel import validate_model
        validate_model(document)
        frame = document.get("stack_trace")
        self.stack_trace_spec = (
            {"class": frame["class"], "method": frame["method"],
             "file": frame["file"], "line": frame.get("line", -2)}
            if frame else dict(DEFAULT_STACK_TRACE)
        )
        self.stack_trace = None
        self._handler_cache = {}
        self.object_specs = dict(document.get("objects", {}))
        self.named_objects = {}
        hierarchy = document.get("class_hierarchy", {})
        self.class_hierarchy = {child: tuple(parents) for child, parents in hierarchy.items()}
        self.known_classes = set(self.class_hierarchy)
        for parents in self.class_hierarchy.values():
            self.known_classes.update(parents)
        self.static_fields = {}
        self.static_descriptors = {}
        self.explicit_methods = set()
        for item in document.get("static_fields", []):
            self.static_descriptors[(item["class"], item["name"])] = item["signature"]
            self.static_fields[(item["class"], item["name"])] = self._decode_model_value(item["value"])
        grouped, order = {}, []
        for item in document.get("methods", []):
            key = (item["class"], item["name"], item["signature"], item["static"])
            params, _ = signature(item["signature"])
            conditions = []
            for condition in item.get("when") or []:
                position = condition["index"]
                values = condition["in"] if "in" in condition else [condition["equals"]]
                conditions.append((position, params[position], list(values)))
            if key not in grouped:
                grouped[key] = []
                order.append(key)
            grouped[key].append((conditions, self._action_handler(item["action"])))
        for key in order:
            entries = grouped[key]
            ordered = [entry for entry in entries if entry[0]] + [entry for entry in entries if not entry[0]]
            _, result_descriptor = signature(key[2])
            def handler(obj, args, ordered=ordered, key=key, result_descriptor=result_descriptor):
                for conditions, action in ordered:
                    if all(self._condition_matches(param, args[position], values)
                           for position, param, values in conditions):
                        return action(obj, args)
                if self.mode == COMPAT:
                    self.m.substitute("compat-java-condition-default", class_name=key[0], method=key[1],
                                      signature=key[2], static=key[3])
                    return self._compat_default(result_descriptor)
                raise ExecutionError("Java model method has no matching condition: " + repr(key))
            self.register(key[0], key[1], key[2], handler, static=key[3])
            self.explicit_methods.add(key)
        self.model_meta = {"source": document["source"], "objects": len(self.object_specs),
                           "methods": len(document.get("methods", [])),
                           "class_hierarchy": len(self.class_hierarchy)}

    def named_object(self, name):
        if name not in self.object_specs:
            raise ExecutionError("unknown named Java object: " + str(name))
        if name not in self.named_objects:
            spec = self.object_specs[name]
            handle = self.object(spec["class"], model=spec.get("model"))
            self.named_objects[name] = handle
            for field_name, raw in spec.get("fields", {}).items():
                self.objects[handle]["fields"][field_name] = self._decode_model_value(raw)
        return self.named_objects[name]

    def is_assignable(self, source, target):
        """Return whether source can be cast to target using declared hierarchy."""
        while source.startswith("[") and target.startswith("["):
            source, target = source[1:], target[1:]
            if len(source) == 1 or len(target) == 1:
                return source == target
            if source.startswith("L") and source.endswith(";"):
                source = source[1:-1]
            if target.startswith("L") and target.endswith(";"):
                target = target[1:-1]
        if source == target or target == "java/lang/Object":
            return True
        if source.startswith("["):
            return target in ("java/lang/Cloneable", "java/io/Serializable")
        if source == "java/lang/Object" or target.startswith("["):
            return False
        if source not in self.known_classes:
            raise Unsupported("JNI class hierarchy not supplied for " + source + " vs " + target)
        stack, seen = [source], set()
        while stack:
            current = stack.pop()
            if current == target:
                return True
            if current in seen:
                continue
            seen.add(current)
            stack.extend(self.class_hierarchy.get(current, ()))
        return False

    def get(self, handle, cls=None):
        if handle not in self.objects or cls is not None and self.objects[handle]["class"] != cls:
            raise ExecutionError("invalid JNI handle or object type")
        return self.objects[handle]

    def string(self, text):
        return self.object("java/lang/String", text)

    def text(self, handle):
        return self.get(handle, "java/lang/String")["value"]

    def class_handle(self, name):
        if name not in self.classes:
            self.classes[name] = self.object("java/lang/Class", name)
        return self.classes[name]

    def object_array(self, values):
        return self.object("[Ljava/lang/Object;", list(values))

    def _canonical(self, handle):
        return self.references.get(handle, (handle, 1))[0]

    def _copy_buffer(self, kind, data):
        m = self.m
        pointer = m.alloc(data)
        self.buffers[pointer] = (self._canonical(m.reg(1)), kind)
        if m.reg(2):
            m.write(m.reg(2), b"\1")
        return pointer

    def _release_buffer(self, kind, array=None):
        m = self.m
        pointer = m.reg(2)
        if self.buffers.get(pointer) != (self._canonical(m.reg(1)), kind):
            raise ExecutionError("release of mismatched JNI buffer: " + kind)
        if array is not None:
            mode = m.reg(3)
            if mode not in (0, 1, 2):
                raise ExecutionError("invalid JNI array release mode")
            if mode != 2:  # JNI_ABORT
                array[:] = m.read(pointer, len(array))
            if mode == 1:  # JNI_COMMIT keeps the copy alive.
                return 0
        del self.buffers[pointer]
        m.free(pointer)
        return 0

    def method(self, cls, name, desc, *, static=False):
        if not isinstance(desc, str):
            raise ArtifactError("JNI method descriptor must be a string")
        key = (cls, name, desc, static)
        if key in self._method_ids:
            return self._method_ids[key]
        params, result = signature(desc)
        handle = self.m.alloc(16)
        self.methods[handle] = key
        self._method_ids[key] = handle
        self._method_signatures[handle] = tuple(params), result
        return handle

    def field(self, cls, name, desc, *, static=False):
        if not static and self.instance_descriptors.get((cls, name), desc) != desc:
            raise ArtifactError("JNI instance field descriptor differs from Java model")
        if static and self.static_descriptors.get((cls, name), desc) != desc:
            raise ArtifactError("JNI static field descriptor differs from Java model")
        params, result = signature("(" + desc + ")V")
        if len(params) != 1 or result != "V":
            raise ArtifactError("invalid JNI field descriptor")
        key = (cls, name, desc, static)
        for pointer, value in self.fields.items():
            if value == key:
                return pointer
        handle = self.m.alloc(16)
        self.fields[handle] = key
        return handle

    def _field_access(self, pointer, static, kind, receiver):
        if pointer not in self.fields:
            raise ExecutionError("unknown JNI fieldID")
        owner, member, desc, field_static = self.fields[pointer]
        if static != field_static:
            raise ExecutionError("JNI static/instance field mismatch")
        expected = "Object" if desc[0] in "[L" else dict(zip("ZBCSIJFD", TYPES[1:]))[desc]
        if kind != expected:
            raise ExecutionError("JNI field access does not match descriptor")
        actual = self.get(receiver, "java/lang/Class")["value"] if static else self.get(receiver)["class"]
        if not self.is_assignable(actual, owner):
            raise ExecutionError("JNI field receiver mismatch")
        return owner, member

    def _fp_bits(self, kind):
        if kind == "Float":
            return self.m.backend.reg_read(a.UC_ARM64_REG_S0)
        return self.m.backend.reg_read(a.UC_ARM64_REG_D0)

    def _set_fp_result(self, kind, value):
        if kind == "Float":
            encoded = struct.pack("<f", float(value))
            self.m.backend.reg_write(a.UC_ARM64_REG_S0, int.from_bytes(encoded, "little"))
        else:
            encoded = struct.pack("<d", float(value))
            self.m.backend.reg_write(a.UC_ARM64_REG_D0, int.from_bytes(encoded, "little"))

    def register(self, cls, name, desc, function, *, static=False):
        signature(desc)
        self.handlers[(cls, name, desc, static)] = function
        self._handler_cache.clear()

    def _standard_methods(self):
        self.register("java/util/HashMap", "<init>", "()V", lambda obj, args: self.get(obj).__setitem__("value", {}))
        self.register("java/util/HashMap", "<init>", "(I)V", lambda obj, args: self.get(obj).__setitem__("value", {}))

        def current_thread(obj, args):
            if getattr(self, "main_thread", None) is None:
                self.main_thread = self.object("java/lang/Thread", value=None)
                self.objects[self.main_thread]["fields"].update({"name": self.string("main"), "id": 1})
            return self.main_thread
        self.register("java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", current_thread, static=True)
        self.register("java/lang/Thread", "getName", "()Ljava/lang/String;",
                      lambda obj, args: self.get(obj)["fields"].get("name", 0))
        self.register("java/lang/Thread", "setName", "(Ljava/lang/String;)V",
                      lambda obj, args: self.get(obj)["fields"].__setitem__("name", args[0]))
        self.register("java/lang/Thread", "getId", "()J",
                      lambda obj, args: self.get(obj)["fields"].get("id", 1))

        def thread_stack_trace(obj, args):
            if getattr(self, "stack_trace", None) is None:
                spec = getattr(self, "stack_trace_spec", DEFAULT_STACK_TRACE)
                element = self.object("java/lang/StackTraceElement")
                self.objects[element]["fields"] = {
                    "class_name": self.string(spec["class"]),
                    "method_name": self.string(spec["method"]),
                    "file_name": self.string(spec["file"]),
                    "line_number": spec["line"],
                }
                self.stack_trace = self.object_array([element])
            return self.stack_trace
        self.register("java/lang/Thread", "getStackTrace", "()[Ljava/lang/StackTraceElement;", thread_stack_trace)
        self.register("java/lang/StackTraceElement", "getFileName", "()Ljava/lang/String;",
                      lambda obj, args: self.get(obj)["fields"].get("file_name", 0))
        self.register("java/lang/StackTraceElement", "getClassName", "()Ljava/lang/String;",
                      lambda obj, args: self.get(obj)["fields"].get("class_name", 0))
        self.register("java/lang/StackTraceElement", "getMethodName", "()Ljava/lang/String;",
                      lambda obj, args: self.get(obj)["fields"].get("method_name", 0))
        self.register("java/lang/StackTraceElement", "getLineNumber", "()I",
                      lambda obj, args: self.get(obj)["fields"].get("line_number", 0))
        self.register("java/lang/Thread", "getPriority", "()I", lambda obj, args: 5)
        self.register("java/util/HashMap", "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", self._map_put)
        self.register("java/util/HashMap", "get", "(Ljava/lang/Object;)Ljava/lang/Object;", lambda obj, args: self.get(obj)["value"].get(self._map_key(args[0]), 0))
        self.register("java/util/HashMap", "size", "()I", lambda obj, args: len(self.get(obj)["value"]))
        self.register("java/lang/String", "length", "()I", lambda obj, args: len(self.text(obj).encode("utf-16-le", "surrogatepass")) // 2)
        for cls, descriptor, value_method in (("Boolean", "Z", "booleanValue"), ("Byte", "B", "byteValue"),
                                              ("Short", "S", "shortValue"), ("Character", "C", "charValue"),
                                              ("Integer", "I", "intValue"), ("Long", "J", "longValue"),
                                              ("Float", "F", "floatValue"), ("Double", "D", "doubleValue")):
            class_name = "java/lang/" + cls
            def init(obj, args, class_name=class_name):
                self.get(obj, class_name)["value"] = args[0] if args else 0
                return None
            self.register(class_name, "<init>", "(" + descriptor + ")V", init)
            self.register(class_name, "valueOf", "(" + descriptor + ")L" + class_name + ";",
                          lambda obj, args, class_name=class_name: self.object(class_name, args[0]), static=True)
            self.register(class_name, value_method, "()" + descriptor, lambda obj, args: self.get(obj)["value"])

    def _map_key(self, handle):
        if handle and self.get(handle)["class"] == "java/lang/String":
            return ("string", self.text(handle))
        return ("handle", self._canonical(handle))

    def _map_put(self, obj, args):
        values = self.get(obj)["value"]
        key = self._map_key(args[0])
        old = values.get(key, 0)
        values[key] = args[1]
        return old

    def current_env(self):
        return self.thread_env_stack[-1] if self.thread_env_stack else self.env

    def vm_call(self, name):
        m = self.m
        if m.reg(0) != self.vm:
            raise ExecutionError("JavaVM pointer does not match this harness")
        m.substitute("JavaVM", method=name)
        attached = self.single_thread or bool(self.thread_env_stack)
        if name == "GetEnv":
            version = m.reg(2)
            if version not in (0x10001, 0x10002, 0x10004, 0x10006):
                m.wq(m.reg(1), 0)
                return -3
            m.wq(m.reg(1), self.current_env())
            return 0
        if name in ("AttachCurrentThread", "AttachCurrentThreadAsDaemon") and attached:
            m.wq(m.reg(1), self.current_env())
            return 0
        if name == "DetachCurrentThread" and attached:
            return 0
        raise Unsupported("JavaVM lifecycle not modeled: " + name)

    def _args(self, method, mode, *, first=3):
        params, _ = self._method_signatures[method]
        if mode == "A":
            pointer = self.m.reg(first)
            result = []
            for i, param in enumerate(params):
                bits = self.m.rq(pointer + i * 8)
                if param == "F":
                    result.append(struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0])
                elif param == "D":
                    result.append(struct.unpack("<d", struct.pack("<Q", bits))[0])
                else:
                    result.append(bits)
            return result
        # C varargs promote jfloat to double. Only the jvalue[] form uses a float slot.
        source = Arguments(self.m, first=first, va_list=self.m.reg(first) if mode == "V" else None)
        result = []
        for param in params:
            value = source.take(param in ("F", "D"))
            if param == "F":
                value = struct.unpack("<f", struct.pack("<f", value))[0]
            result.append(value)
        return result

    def dispatch(self, name):
        m = self.m
        m.substitute("JNI", method=name)
        for listener in tuple(self.dispatch_listeners):
            listener(self, name)
        if m.reg(0) not in self.envs or (self.thread_env_stack and m.reg(0) != self.current_env()):
            raise ExecutionError("JNIEnv pointer does not match this harness")
        if name == "GetVersion":
            return 0x10006
        if name == "FindClass":
            class_name = m.cstr(m.reg(1)).decode()
            m.event("find-class", class_name=class_name)
            return self.class_handle(class_name)
        if name == "GetJavaVM":
            m.wq(m.reg(1), self.vm)
            return 0
        if name == "ExceptionOccurred":
            return self.pending_exception
        if name == "ExceptionCheck":
            return int(bool(self.pending_exception))
        if name == "ExceptionClear":
            self.pending_exception = 0
            return 0
        if name == "ExceptionDescribe":
            m.event("java-exception-describe", handle=hex(self.pending_exception))
            return 0
        if name in ("Throw", "ThrowNew"):
            if name == "Throw":
                handle = m.reg(1)
                if not handle:
                    raise ExecutionError("JNI Throw with null exception")
                record = self.get(handle)
                class_name = record["class"]
            else:
                class_name = self.get(m.reg(1), "java/lang/Class")["value"]
                message = decode_modified(m.cstr(m.reg(2))) if m.reg(2) else None
                handle = self.object(class_name, value=message)
            self.pending_exception = handle
            m.event("java-exception", class_name=class_name, handle=hex(handle), source="JNI " + name)
            m.substitute("JNI-exception", method=name, class_name=class_name)
            return 0
        if name == "FatalError":
            raise ExecutionError("JNI FatalError called by target")
        if name in ("NewGlobalRef", "NewLocalRef", "NewWeakGlobalRef"):
            if not m.reg(1):
                return 0
            record = self.get(m.reg(1))
            handle = m.alloc(16)
            self.objects[handle] = record
            self.references[handle] = (self._canonical(m.reg(1)), REF_TYPES[name[3:]])
            return handle
        if name in ("DeleteGlobalRef", "DeleteLocalRef", "DeleteWeakGlobalRef"):
            handle = m.reg(1)
            if handle in self.references:
                if self.references[handle][1] != REF_TYPES[name[6:]]:
                    raise ExecutionError("JNI reference type mismatch")
                del self.references[handle], self.objects[handle]
                m.free(handle)
            return 0  # The underlying session object stays alive.
        if name in ("EnsureLocalCapacity", "PushLocalFrame"):
            return 0
        if name == "GetObjectRefType":
            handle = m.reg(1)
            return self.references.get(handle, (handle, 1))[1] if handle in self.objects else 0
        if name == "PopLocalFrame":
            return m.reg(1)
        if name == "IsSameObject":
            return int(self._canonical(m.reg(1)) == self._canonical(m.reg(2)))
        if name == "GetObjectClass":
            return self.class_handle(self.get(m.reg(1))["class"])
        if name == "IsInstanceOf":
            cls = self.get(m.reg(2), "java/lang/Class")["value"]
            if not m.reg(1):
                return 1
            actual = self.get(m.reg(1))["class"]
            return int(self.is_assignable(actual, cls))
        if name == "IsAssignableFrom":
            first = self.get(m.reg(1), "java/lang/Class")["value"]
            second = self.get(m.reg(2), "java/lang/Class")["value"]
            return int(self.is_assignable(first, second))
        if name in ("GetMethodID", "GetStaticMethodID"):
            cls_name = self.get(m.reg(1), "java/lang/Class")["value"]
            member = m.cstr(m.reg(2)).decode()
            desc = m.cstr(m.reg(3)).decode()
            static = name.startswith("GetStatic")
            m.event("java-method-id", class_name=cls_name, method=member, signature=desc, static=static)
            return self.method(cls_name, member, desc, static=static)
        if name in ("AllocObject", "NewObject", "NewObjectV", "NewObjectA"):
            cls = self.get(m.reg(1), "java/lang/Class")["value"]
            if name == "AllocObject":
                return self.object(cls)
            method = m.reg(2)
            key = self.methods.get(method)
            if not key or key[:2] != (cls, "<init>") or key[3] or self._method_signatures[method][1] != "V":
                raise ExecutionError("NewObject requires a matching instance constructor")
            obj = self.object(cls)
            self._invoke(method, obj, self._args(method, name[-1] if name[-1] in "VA" else ""))
            return 0 if self.pending_exception else obj
        if name in ("GetFieldID", "GetStaticFieldID"):
            cls_name = self.get(m.reg(1), "java/lang/Class")["value"]
            member = m.cstr(m.reg(2)).decode()
            desc = m.cstr(m.reg(3)).decode()
            static = name.startswith("GetStatic")
            m.event("java-field-id", class_name=cls_name, field=member, signature=desc, static=static)
            return self.field(cls_name, member, desc, static=static)
        if name in ("GetObjectField", "GetBooleanField", "GetByteField", "GetCharField",
                    "GetShortField", "GetIntField", "GetLongField", "GetFloatField", "GetDoubleField",
                    "GetStaticObjectField", "GetStaticBooleanField", "GetStaticByteField", "GetStaticCharField",
                    "GetStaticShortField", "GetStaticIntField", "GetStaticLongField", "GetStaticFloatField",
                    "GetStaticDoubleField"):
            static = name.startswith("GetStatic")
            kind = name[len("GetStatic" if static else "Get"):-len("Field")]
            pointer = m.reg(2)
            cls_name, member = self._field_access(pointer, static, kind, m.reg(1))
            if static:
                value = self.static_fields.get((cls_name, member), 0)
            else:
                value = self.get(m.reg(1))["fields"].get(member, 0)
            if value is None:
                value = 0
            if kind in ("Float", "Double"):
                self._set_fp_result(kind, value)
                return None
            if kind == "Boolean":
                return value & 1
            if kind == "Byte":
                return value & 0xFF
            if kind in ("Char", "Short"):
                return value & 0xFFFF
            if kind == "Int":
                return value & 0xFFFFFFFF
            return value & ((1 << 64) - 1)
        if name in ("SetObjectField", "SetBooleanField", "SetByteField", "SetCharField",
                    "SetShortField", "SetIntField", "SetLongField", "SetFloatField", "SetDoubleField",
                    "SetStaticObjectField", "SetStaticBooleanField", "SetStaticByteField", "SetStaticCharField",
                    "SetStaticShortField", "SetStaticIntField", "SetStaticLongField", "SetStaticFloatField",
                    "SetStaticDoubleField"):
            static = name.startswith("SetStatic")
            kind = name[len("SetStatic" if static else "Set"):-len("Field")]
            pointer = m.reg(2)
            cls_name, member = self._field_access(pointer, static, kind, m.reg(1))
            if kind == "Object":
                value = self._canonical(m.reg(3))
                if value:
                    self.get(value)
            elif kind in ("Float", "Double"):
                bits = self._fp_bits(kind)
                value = struct.unpack("<f" if kind == "Float" else "<d", struct.pack("<I" if kind == "Float" else "<Q", bits))[0]
            else:
                value = m.reg(3)
                if kind == "Boolean":
                    value = int(bool(value & 1))
                elif kind == "Byte":
                    value &= 0xFF
                    value = value - 256 if value & 0x80 else value
                elif kind == "Char":
                    value &= 0xFFFF
                elif kind == "Short":
                    value &= 0xFFFF
                    value = value - 0x10000 if value & 0x8000 else value
                elif kind == "Int":
                    value &= 0xFFFFFFFF
                    value = value - 0x100000000 if value & 0x80000000 else value
            if static:
                self.static_fields[(cls_name, member)] = value
            else:
                self.get(m.reg(1))["fields"][member] = value
            return None
        if name.startswith("Call"):
            nonvirtual = name.startswith("CallNonvirtual")
            if name.startswith("CallStatic"):
                static, prefix = True, "CallStatic"
            elif nonvirtual:
                static, prefix = False, "CallNonvirtual"
            else:
                static, prefix = False, "Call"
            method = m.reg(3 if nonvirtual else 2)
            if method not in self.methods:
                raise ExecutionError("unknown JNI methodID")
            key = self.methods[method]
            if static != key[3]:
                raise ExecutionError("JNI static/instance mismatch")
            descriptor = self._method_signatures[method][1]
            expected_type = "Object" if descriptor.startswith(("L", "[")) else {
                "Z": "Boolean", "B": "Byte", "C": "Char", "S": "Short", "I": "Int", "J": "Long", "F": "Float", "D": "Double", "V": "Void"}[descriptor]
            call_type = name[len(prefix):].split("Method", 1)[0]
            if call_type != expected_type:
                raise ExecutionError("JNI call return type does not match method descriptor")
            if nonvirtual:
                owner = self.get(m.reg(2), "java/lang/Class")["value"]
                if owner != key[0] or not self.is_assignable(self.get(m.reg(1))["class"], owner):
                    raise ExecutionError("JNI nonvirtual declaring class mismatch")
            first = 4 if nonvirtual else 3
            result = self._invoke(method, m.reg(1),
                                  self._args(method, name[-1] if name[-1] in "VA" else "", first=first),
                                  nonvirtual=nonvirtual)
            if descriptor in ("F", "D"):
                encoded = struct.pack("<f" if descriptor == "F" else "<d", float(result))
                m.backend.reg_write(a.UC_ARM64_REG_S0 if descriptor == "F" else a.UC_ARM64_REG_D0, int.from_bytes(encoded, "little"))
                return None
            return result
        if name == "NewStringUTF":
            return self.string(decode_modified(m.cstr(m.reg(1))))
        if name == "NewString":
            n = m.reg(2)
            if n > 1024 * 1024:
                raise ExecutionError("JNI string budget")
            return self.string(m.read(m.reg(1), n * 2).decode("utf-16-le", "surrogatepass"))
        if name in ("GetStringLength", "GetStringUTFLength"):
            value = self.text(m.reg(1))
            return len(modified_utf8(value)) if "UTF" in name else len(value.encode("utf-16-le", "surrogatepass")) // 2
        if name in ("GetStringChars", "GetStringUTFChars", "GetStringCritical"):
            value = self.text(m.reg(1))
            raw = modified_utf8(value) + b"\0" if "UTF" in name else value.encode("utf-16-le", "surrogatepass") + b"\0\0"
            return self._copy_buffer(name[3:], raw)
        if name in ("ReleaseStringChars", "ReleaseStringUTFChars", "ReleaseStringCritical"):
            return self._release_buffer(name[7:])
        if name in ("GetStringRegion", "GetStringUTFRegion"):
            raw = self.text(m.reg(1)).encode("utf-16-le", "surrogatepass")
            start, size = m.reg(2), m.reg(3)
            if start > len(raw) // 2 or size > len(raw) // 2 - start:
                raise ExecutionError("JNI string region out of bounds")
            raw = raw[start * 2:(start + size) * 2]
            if "UTF" in name:
                raw = modified_utf8(raw.decode("utf-16-le", "surrogatepass"))
            m.write(m.reg(4), raw)
            return 0
        if name == "NewObjectArray":
            n = m.reg(1)
            if n > 100000:
                raise ExecutionError("JNI object array budget")
            component = self.get(m.reg(2), "java/lang/Class")["value"]
            descriptor = "[" + component if component.startswith("[") else "[L" + component + ";"
            return self.object(descriptor, [self._canonical(m.reg(3))] * n)
        if name == "GetArrayLength":
            record = self.get(m.reg(1))
            if not record["class"].startswith("["):
                raise ExecutionError("GetArrayLength on non-array")
            return len(record["value"]) // record.get("width", 1)
        if name in ("GetObjectArrayElement", "SetObjectArrayElement"):
            record = self.get(m.reg(1))
            if not record["class"].startswith(("[L", "[[")):
                raise ExecutionError("object array operation on non-object array")
            values = record["value"]
            if m.reg(2) >= len(values):
                raise ExecutionError("JNI object index out of bounds")
            if name == "GetObjectArrayElement":
                return values[m.reg(2)]
            values[m.reg(2)] = self._canonical(m.reg(3))
            return 0
        for typ, descriptor, width in ARRAY_TYPES:
            if name == "New" + typ + "Array":
                n = m.reg(1)
                if n > 1024 * 1024:
                    raise ExecutionError("JNI primitive array budget")
                obj = self.object("[" + descriptor, bytearray(n * width))
                self.objects[obj]["width"] = width
                return obj
            if name in ("Get" + typ + "ArrayRegion", "Set" + typ + "ArrayRegion"):
                raw = self.get(m.reg(1), "[" + descriptor)["value"]
                start, count = m.reg(2), m.reg(3)
                if start > len(raw) // width or count > len(raw) // width - start:
                    raise ExecutionError("JNI array region out of bounds")
                if name.startswith("Get"):
                    m.write(m.reg(4), raw[start * width:(start + count) * width])
                else:
                    raw[start * width:(start + count) * width] = m.read(m.reg(4), count * width)
                return 0
            if name == "Get" + typ + "ArrayElements":
                return self._copy_buffer(name[3:], self.get(m.reg(1), "[" + descriptor)["value"])
            if name == "Release" + typ + "ArrayElements":
                return self._release_buffer(name[7:], self.get(m.reg(1), "[" + descriptor)["value"])
        if name in ("GetPrimitiveArrayCritical", "ReleasePrimitiveArrayCritical"):
            record = self.get(m.reg(1))
            if record["class"] not in PRIMITIVE_ARRAYS:
                raise ExecutionError(name + " on non-primitive array")
            if name.startswith("Get"):
                return self._copy_buffer("PrimitiveArrayCritical", record["value"])
            return self._release_buffer("PrimitiveArrayCritical", record["value"])
        if name == "NewDirectByteBuffer":
            address, capacity = m.reg(1), m.reg(2)
            if capacity > 1 << 30:
                raise ExecutionError("direct buffer bounds")
            if not address or not m.contains(address, max(1, capacity), 0):
                raise ExecutionError("direct buffer memory is not mapped")
            handle = self.object("java/nio/DirectByteBuffer")
            self.objects[handle]["direct_buffer"] = {"address": address, "capacity": capacity}
            return handle
        if name in ("GetDirectBufferAddress", "GetDirectBufferCapacity"):
            record = self.get(m.reg(1))
            info = record.get("direct_buffer")
            if info is None:
                return 0 if name == "GetDirectBufferAddress" else -1
            return info["address"] if name == "GetDirectBufferAddress" else info["capacity"]
        if name == "RegisterNatives":
            cls = self.get(m.reg(1), "java/lang/Class")["value"]
            table, count = m.reg(2), m.reg(3)
            if count > 4096:
                raise ExecutionError("JNI native registration budget")
            for i in range(count):
                n, desc, function = struct.unpack("<QQQ", m.read(table + i * 24, 24))
                key = (cls, m.cstr(n).decode(), m.cstr(desc).decode())
                signature(key[2])
                if not m.contains(function, 4, 4):
                    raise ExecutionError("RegisterNatives non-executable target")
                self.natives[key] = function
            return 0
        if name in ("MonitorEnter", "MonitorExit") and self.single_thread:
            self.get(m.reg(1))
            return 0
        raise Unsupported("unmodeled JNI operation: " + name)

    def _compat_default(self, descriptor):
        if descriptor in ("F", "D"):
            return 0.0
        if descriptor in ("Z", "B", "C", "S", "I", "J"):
            return 0
        return 0

    def _builtin_invoke(self, key, obj, args):
        cls_name, name, desc, static = key
        if not static:
            record = self.get(obj)
            if record.get("model") == "class_loader" and name in ("loadClass", "findClass") and desc in (
                    "(Ljava/lang/String;)Ljava/lang/Class;", "(Ljava/lang/String;Z)Ljava/lang/Class;"):
                requested = self.text(args[0])
                if not isinstance(requested, str) or not 0 < len(requested) <= 1024 or any(c.isspace() for c in requested):
                    raise ExecutionError("invalid class name requested from ClassLoader")
                internal = requested.replace(".", "/")
                self.m.substitute("java-classloader", class_name=internal, method=name,
                                  resolution="symbolic class handle; no DEX initializer executed")
                return self.class_handle(internal)
            if cls_name == "java/lang/Object" and name == "getClass" and desc == "()Ljava/lang/Class;":
                return self.class_handle(record["class"])
            if cls_name in ("java/lang/Object", "java/lang/Class") and name == "getName" and desc == "()Ljava/lang/String;":
                return self.string(record["class"] if cls_name == "java/lang/Object" else self.get(obj, "java/lang/Class")["value"])
        if self.mode == COMPAT:
            self.m.substitute("compat-java-default", class_name=cls_name, method=name,
                              signature=desc, static=static)
            return self._compat_default(signature(desc)[1])
        raise Unsupported("Java method not supplied: " + repr(key))

    def encode_argument(self, descriptor, spec):
        """Encode one declared Java value for a JNI descriptor without guessing."""
        if descriptor in ("Z", "B", "C", "S", "I", "J", "F", "D"):
            return self._encode_primitive(descriptor, spec)
        if descriptor == "V" or not (descriptor.startswith("L") and descriptor.endswith(";") or descriptor.startswith("[")):
            raise ArtifactError("invalid JNI argument descriptor: " + str(descriptor))
        return self._encode_reference(spec, 0, descriptor)

    def _encode_primitive(self, descriptor, spec):
        if descriptor == "Z":
            if type(spec) is bool:
                return int(spec)
            if type(spec) is int and spec in (0, 1):
                return spec
            raise ArtifactError("boolean JNI argument needs bool or 0/1")
        if descriptor == "C":
            if type(spec) is not int or not 0 <= spec <= 0xFFFF:
                raise ArtifactError("char JNI argument needs int 0..65535")
            return spec
        if descriptor in PRIMITIVE_LIMITS:
            lo, hi = PRIMITIVE_LIMITS[descriptor]
            if type(spec) is not int or not lo <= spec <= hi:
                raise ArtifactError(f"{descriptor} JNI argument outside signed {lo}..{hi}")
            return spec
        if descriptor in ("F", "D"):
            if type(spec) not in (int, float):
                raise ArtifactError("floating JNI argument needs int or float")
            try:
                value = float(spec)
            except OverflowError as error:
                raise ArtifactError("floating JNI argument outside binary64 range") from error
            if not math.isfinite(value):
                raise ArtifactError("non-finite floating JNI argument")
            if descriptor == "F":
                try:
                    value = struct.unpack("<f", struct.pack("<f", value))[0]
                except OverflowError as error:
                    raise ArtifactError("float JNI argument outside binary32 range") from error
            return value
        raise ArtifactError("unsupported JNI primitive descriptor: " + str(descriptor))

    def _encode_reference(self, spec, depth, descriptor="Ljava/lang/Object;"):
        if spec is None:
            return 0
        if not isinstance(spec, dict) or len(spec) != 1:
            raise ArtifactError("Java reference argument must be null or a single-key object spec")
        (tag, payload), = spec.items()
        if tag == "string":
            if not isinstance(payload, str) or len(payload) > 1024 * 1024:
                raise ArtifactError("string argument needs a bounded string")
            return self.string(payload)
        if tag == "object":
            if not isinstance(payload, str) or not payload:
                raise ArtifactError("object argument needs a named object from the Java model")
            return self.named_object(payload)
        if tag == "handle":
            if type(payload) is int:
                handle = payload
            elif isinstance(payload, str) and len(payload) <= 20:
                try:
                    handle = int(payload, 16) if payload.lower().startswith("0x") else int(payload, 10)
                except ValueError as error:
                    raise ArtifactError("handle argument needs an integer or hex string") from error
            else:
                raise ArtifactError("handle argument needs an integer or hex string")
            if handle not in self.objects:
                raise ArtifactError("handle argument references an unknown Java object")
            expected = descriptor[1:-1] if descriptor.startswith("L") else descriptor
            actual = self.get(handle)["class"]
            try:
                valid = self.is_assignable(actual, expected)
            except Unsupported:
                valid = False
            if not valid:
                raise ArtifactError(f"handle type {actual} is not assignable to {expected}")
            return self._canonical(handle)
        if tag == "class":
            if not isinstance(payload, str) or not 0 < len(payload) <= 1024 or any(c.isspace() for c in payload):
                raise ArtifactError("class argument needs an internal class name")
            return self.class_handle(payload)
        if tag == "boxed":
            if not isinstance(payload, dict) or set(payload) != {"type", "value"}:
                raise ArtifactError("boxed argument needs exactly type and value")
            kind = payload["type"]
            if kind not in BOXED_PRIMITIVES:
                raise ArtifactError("unsupported boxed primitive type: " + str(kind))
            return self.object(BOXED_PRIMITIVES[kind], self._encode_primitive(kind, payload["value"]))
        if tag == "array":
            if not isinstance(payload, list) or len(payload) > 100000:
                raise ArtifactError("array argument needs a bounded list")
            if depth >= 4:
                raise ArtifactError("Java array argument nesting limit")
            component = descriptor[1:] if descriptor.startswith("[") else "Ljava/lang/Object;"
            return self.object_array([self._encode_reference(item, depth + 1, component) for item in payload])
        if tag == "bytes":
            if (not isinstance(payload, str) or len(payload) > 2 * 1024 * 1024 or len(payload) % 2):
                raise ArtifactError("bytes argument needs bounded even-length hex")
            try:
                raw = bytes.fromhex(payload)
            except ValueError as error:
                raise ArtifactError("bytes argument needs valid hex") from error
            if len(raw) * 2 != len(payload):
                raise ArtifactError("bytes argument needs contiguous hex")
            if len(raw) > 1024 * 1024:
                raise ArtifactError("bytes argument exceeds 1 MiB")
            handle = self.object("[B", bytearray(raw))
            self.objects[handle]["width"] = 1
            return handle
        raise ArtifactError("unknown Java reference argument tag: " + str(tag))

    def _json_float(self, value):
        return value if math.isfinite(value) else {"float": repr(value)}

    def describe_handle(self, handle, depth=0):
        """Return a bounded JSON-safe description of a symbolic Java object."""
        if not handle:
            return None
        record = self.get(handle)
        if depth >= 4:
            return {"handle": hex(handle), "class": record["class"], "truncated": "depth limit"}
        info = {"handle": hex(handle), "class": record["class"]}
        if record.get("model"):
            info["model"] = record["model"]
        value = record.get("value")
        if record["class"] == "java/lang/String":
            text = value if len(value) <= 4096 else value[:4096]
            info["text"], info["length"] = text, len(value)
        elif record["class"] == "java/lang/Class":
            info["name"] = value
        elif isinstance(value, dict):
            info["map_entries"] = len(value)
            entries = {}
            for key in sorted(value, key=str)[:64]:
                item = value[key]
                label = key[1] if isinstance(key, tuple) and len(key) == 2 and key[0] == "string" else str(key)
                if isinstance(item, tuple) and len(item) == 2 and record["class"] in (
                        "android/os/Bundle", "android/content/SharedPreferences"):
                    kind, payload = item
                    if kind.startswith(("L", "[")):
                        payload = self.describe_handle(payload, depth + 1)
                    elif isinstance(payload, float):
                        payload = self._json_float(payload)
                    elif isinstance(payload, str):
                        payload = payload[:4096]
                    entries[str(label)] = {"type": kind, "value": payload}
                elif type(item) is int and item in self.objects:
                    entries[str(label)] = self.describe_handle(item, depth + 1)
                elif isinstance(item, (bool, int, str, float)) or item is None:
                    entries[str(label)] = item if not isinstance(item, float) else self._json_float(item)
            if entries:
                info["entries"] = entries
        elif isinstance(value, (list, bytearray)):
            info["length"] = len(value)
        elif isinstance(value, float):
            info["value"] = self._json_float(value)
        elif value is None or isinstance(value, (bool, int, str)):
            info["value"] = value
        fields = record.get("fields") or {}
        if fields:
            described = {}
            for name, item in sorted(fields.items()):
                if type(item) is int and item in self.objects:
                    described[name] = self.describe_handle(item, depth + 1)
                elif isinstance(item, float):
                    described[name] = self._json_float(item)
                elif item is None or isinstance(item, (bool, int, str)):
                    described[name] = item
                else:
                    described[name] = "<unprintable field>"
            info["fields"] = described
        return info

    def _summarize_argument(self, descriptor, value):
        if descriptor in ("F", "D"):
            return self._json_float(value)
        if descriptor in ("Z", "B", "C", "S", "I", "J"):
            return value
        return None if not value else self.describe_handle(value)

    def _decode_native_return(self, descriptor, x0, d0=None):
        if descriptor == "V":
            return None
        if descriptor == "Z":
            return bool(x0 & 0xFF)
        if descriptor == "B":
            value = x0 & 0xFF
            return value - 256 if value & 0x80 else value
        if descriptor == "C":
            return x0 & 0xFFFF
        if descriptor == "S":
            value = x0 & 0xFFFF
            return value - 0x10000 if value & 0x8000 else value
        if descriptor == "I":
            value = x0 & 0xFFFFFFFF
            return value - (1 << 32) if value & 0x80000000 else value
        if descriptor == "J":
            return x0 - (1 << 64) if x0 & (1 << 63) else x0
        if descriptor == "F":
            bits = (self.m.backend.reg_read(a.UC_ARM64_REG_S0) if d0 is None else d0) & 0xFFFFFFFF
            return self._json_float(struct.unpack("<f", struct.pack("<I", bits))[0])
        if descriptor == "D":
            bits = (self.m.backend.reg_read(a.UC_ARM64_REG_D0) if d0 is None else d0) & MASK
            return self._json_float(struct.unpack("<d", struct.pack("<Q", bits))[0])
        if x0 == 0:
            return None
        handle = x0 & MASK
        if handle not in self.objects:
            raise ExecutionError(f"native returned unknown JNI handle: {handle:#x}")
        return self.describe_handle(handle)

    def call_native(self, class_name, method, descriptor, args=(), *, target=None, timeout=10, max_instructions=1_000_000):
        """Call one registered JNI native with declarative Java-level arguments.

        target=None passes a symbolic jclass (static native); a reference spec
        passes an explicit receiver object instead. FP arguments use v0..v7 and
        GP/object arguments use x2..x7 after JNIEnv/jclass per AAPCS64; arguments
        beyond the register banks are written to ascending stack slots at SP.
        """
        if not isinstance(class_name, str) or not class_name or not isinstance(method, str) or not method:
            raise ArtifactError("invalid JNI native method identity")
        params, result = signature(descriptor)
        key = (class_name, method, descriptor)
        if key not in self.natives:
            raise ExecutionError("JNI native not registered: " + repr(key))
        args = list(args)
        if len(args) != len(params):
            raise ArtifactError(f"JNI native expects {len(params)} arguments, got {len(args)}")
        target_handle = self.class_handle(class_name) if target is None else self._encode_reference(target, 0, f"L{class_name};")
        registers = {a.UC_ARM64_REG_X0: self.current_env(), a.UC_ARM64_REG_X1: target_handle}
        encoded, stack, gp, fp = [], [], 2, 0
        for param, spec in zip(params, args):
            value = self.encode_argument(param, spec)
            encoded.append((param, value))
            if param in ("F", "D"):
                if fp < 8:
                    if param == "F":
                        bits = int.from_bytes(struct.pack("<f", value), "little")
                        registers[getattr(a, "UC_ARM64_REG_S" + str(fp))] = bits
                    else:
                        registers[getattr(a, "UC_ARM64_REG_D" + str(fp))] = int.from_bytes(struct.pack("<d", value), "little")
                    fp += 1
                else:
                    stack.append(int.from_bytes(struct.pack("<f" if param == "F" else "<d", float(value)), "little"))
            else:
                if gp < 8:
                    registers[getattr(a, "UC_ARM64_REG_X" + str(gp))] = value & MASK
                    gp += 1
                else:
                    stack.append(value & MASK)
        entry = self.natives[key]
        if self.m._running:
            nested_sp = self.m.nested_stack_pointer(len(stack) * 8)
            self.m.call_nested(
                entry, [], timeout=timeout, max_instructions=max_instructions,
                stack_pointer=nested_sp, registers=registers,
                reset_registers=True, stack_values=stack)
            report = self.m.last_nested_report
        else:
            if stack:
                sp = self.m.stack + self.m.stack_size - 0x10000
                raw = struct.pack(f"<{len(stack)}Q", *stack)
                if not self.m.contains(sp, len(raw), 2):
                    raise ExecutionError("JNI native stack arguments exceed harness stack window")
                with self.m.batch_updates():
                    self.m.write(sp, raw)
            self.m.call(entry, [], timeout=timeout, max_instructions=max_instructions,
                        registers=registers)
            report = self.m.last_report
        x0 = int(report["return_value"], 16)
        return {
            "ok": bool(report["ok"]),
            "class": class_name, "method": method, "signature": descriptor,
            "native_address": hex(entry),
            "arguments": [self._summarize_argument(param, value) for param, value in encoded],
            "return_descriptor": result,
            "return_value": self._decode_native_return(result, x0, int(report["return_d0"], 16)
                                                       if "return_d0" in report else None),
            "pending_exception": self.describe_handle(self.pending_exception) if self.pending_exception else None,
            "machine_report": report,
        }

    def _event_argument(self, value, param):
        if value is None or isinstance(value, (bool, int, float)):
            if param.startswith(("L", "[")) and type(value) is int and value in self.objects:
                record = self.objects[value]
                if record["class"] == "java/lang/String":
                    return {"class": "java/lang/String", "text": record["value"][:120]}
                if record["class"] == "java/lang/Class":
                    return {"class": "java/lang/Class", "name": record["value"]}
                return {"class": record["class"], "handle": hex(value)}
            if isinstance(value, float):
                return self._json_float(value)
            return value
        if isinstance(value, str):
            return value if len(value) <= 120 else value[:120] + "..."
        return repr(value)

    def _resolve_handler_key(self, key):
        """Resolve an inherited Java instance method through declared hierarchy."""
        if key in self.handlers:
            return key
        cached = self._handler_cache.get(key, self)
        if cached is not self:
            return cached
        cls_name, name, desc, static = key
        if static or name in ("<init>", "<clinit>"):
            return None
        pending = deque(self.class_hierarchy.get(cls_name, ()))
        seen = {cls_name}
        result = None
        while pending:
            current = pending.popleft()
            if current in seen:
                continue
            seen.add(current)
            candidate = (current, name, desc, False)
            if candidate in self.handlers:
                result = candidate
                break
            pending.extend(self.class_hierarchy.get(current, ()))
        if len(self._handler_cache) >= 8192:
            self._handler_cache.clear()
        self._handler_cache[key] = result
        return result

    def _invoke(self, method, obj, args, *, nonvirtual=False):
        if method not in self.methods:
            raise ExecutionError("JNI unknown methodID")
        key = self.methods[method]
        if not key[3]:
            self.get(obj)
        params, result_type = self._method_signatures[method]
        if len(params) != len(args):
            raise ExecutionError("JNI argument count does not match method descriptor")
        if self.references:
            obj = self._canonical(obj)
            args = [self._canonical(value) if param.startswith(("L", "[")) else value
                    for param, value in zip(params, args)]
        self.m.event("java-call", class_name=key[0], method=key[1], signature=key[2], static=key[3],
                     arguments=[self._event_argument(arg, param) for param, arg in zip(params, args)])
        lookup = key
        if not key[3] and not nonvirtual and key[1] != "<init>":
            actual = self.get(obj)["class"]
            if actual in self.known_classes and self.is_assignable(actual, key[0]):
                lookup = (actual, *key[1:])
        handler_key = self._resolve_handler_key(lookup)
        if handler_key is not None:
            result = self.handlers[handler_key](obj, args)
        else:
            result = self._builtin_invoke(key, obj, args)
        return 0 if result is None or result_type == "V" else result
