"""Typed Android Bundle and Intent values for the optional Java bridge."""
from .jni import BOXED_PRIMITIVES, signed

BUNDLE = "android/os/Bundle"
INTENT = "android/content/Intent"
STRING = "Ljava/lang/String;"
KINDS = {"String": STRING, "Boolean": "Z", "Int": "I", "Long": "J", "ByteArray": "[B",
         "Bundle": "Landroid/os/Bundle;"}


def install_intents(jni, register, package_name, meta_handle):
    # ComponentName
    def class_name_from_handle(handle):
        record = jni.objects.get(handle)
        if not record:
            return ""
        if record.get("class") == "java/lang/Class":
            return str(record.get("value", "")).replace("/", ".")
        return record.get("class", "").replace("/", ".")

    def component_set(obj, package, name):
        record = jni.get(obj)
        record["value"] = (package, name)
        record["fields"]["mPackage"] = jni.string(package)
        record["fields"]["mClass"] = jni.string(name)
        return None

    def component_init_pp(obj, args):
        return component_set(obj, jni.text(args[0]), jni.text(args[1]))

    def component_init_cs(obj, args):
        return component_set(obj, package_name, jni.text(args[1]))

    def component_init_cc(obj, args):
        return component_set(obj, package_name, class_name_from_handle(args[1]))

    def component_tuple(obj):
        record = jni.get(obj)
        value = record.get("value")
        if isinstance(value, tuple) and len(value) == 2:
            return value
        return "", ""

    register("android/content/ComponentName", "<init>", "(Ljava/lang/String;Ljava/lang/String;)V",
             component_init_pp)
    register("android/content/ComponentName", "<init>", "(Landroid/content/Context;Ljava/lang/String;)V",
             component_init_cs)
    register("android/content/ComponentName", "<init>", "(Landroid/content/Context;Ljava/lang/Class;)V",
             component_init_cc)
    register("android/content/ComponentName", "getPackageName", "()Ljava/lang/String;",
             lambda obj, args: jni.string(component_tuple(obj)[0]))
    register("android/content/ComponentName", "getClassName", "()Ljava/lang/String;",
             lambda obj, args: jni.string(component_tuple(obj)[1]))
    register("android/content/ComponentName", "flattenToString", "()Ljava/lang/String;",
             lambda obj, args: jni.string("/".join(component_tuple(obj))))

    def short_name(obj, args):
        package, name = component_tuple(obj)
        if name.startswith(package + "."):
            name = name[len(package):]
        return jni.string(package + "/" + name)

    register("android/content/ComponentName", "flattenToShortString", "()Ljava/lang/String;", short_name)
    register("android/content/ComponentName", "toString", "()Ljava/lang/String;",
             lambda obj, args: jni.string("ComponentInfo{" + "/".join(component_tuple(obj)) + "}"))
    register("android/content/ComponentName", "equals", "(Ljava/lang/Object;)Z",
             lambda obj, args: int(bool(args[0]) and args[0] in jni.objects and
                                   jni.objects[args[0]]["class"] == "android/content/ComponentName" and
                                   component_tuple(obj) == component_tuple(args[0])))

    # Keep the JVM descriptor with each value. Integer payloads can coincide with handles.
    def bundle(obj):
        record = jni.get(obj, BUNDLE)
        if not isinstance(record["value"], dict):
            record["value"] = {}
        return record["value"]

    def metadata_item(value):
        if isinstance(value, bool):
            return "Z", int(value)
        if isinstance(value, int):
            return ("I" if signed(value, 32) == value else "J"), value
        if isinstance(value, float):
            return "F", value
        return STRING, jni.string(value) if value is not None else 0

    meta = bundle(meta_handle)
    meta.update({key: metadata_item(value) for key, value in meta.items()})

    def intent(obj):
        state = jni.get(obj)
        if not isinstance(state["value"], dict):
            state["value"] = {}
        return state["value"]

    def put(values, args, desc):
        key, value = jni.text(args[0]), args[1]
        if desc in ("I", "J"):
            value = signed(value, 32 if desc == "I" else 64)
        elif desc == "Z":
            value = int(bool(value & 255))
        elif value:
            jni.get(value, desc[1:-1] if desc.startswith("L") else desc)
        values[key] = desc, value

    def get(values, args, desc):
        item = values.get(jni.text(args[0]))
        if item is None or item[0] != desc or (desc == STRING and not item[1]):
            return args[1] if len(args) > 1 else 0
        return item[1]

    def get_object(obj, args):
        item = bundle(obj).get(jni.text(args[0]))
        if not item:
            return 0
        desc, value = item
        return jni.object(BOXED_PRIMITIVES[desc], value) if desc in BOXED_PRIMITIVES else value

    def extras(obj):
        return intent(obj).get("extras", {})

    def put_extra(obj, args, desc):
        put(intent(obj).setdefault("extras", {}), args, desc)
        return obj

    def get_extras(obj, args):
        return jni.object(BUNDLE, extras(obj).copy()) if "extras" in intent(obj) else 0

    def remove_extra(obj, args):
        values = extras(obj)
        values.pop(jni.text(args[0]), None)
        if not values:
            intent(obj).pop("extras", None)

    def init_bundle(obj, args):
        jni.get(obj)["value"] = bundle(args[0]).copy() if args else {}

    register(BUNDLE, "<init>", "()V", init_bundle)
    register(BUNDLE, "<init>", "(Landroid/os/Bundle;)V", init_bundle)
    register(BUNDLE, "get", f"({STRING})Ljava/lang/Object;", get_object)
    register(BUNDLE, "containsKey", f"({STRING})Z", lambda obj, args: int(jni.text(args[0]) in bundle(obj)))
    register(BUNDLE, "putAll", "(Landroid/os/Bundle;)V", lambda obj, args: bundle(obj).update(bundle(args[0])))
    register(BUNDLE, "size", "()I", lambda obj, args: len(bundle(obj)))
    register(BUNDLE, "isEmpty", "()Z", lambda obj, args: int(not bundle(obj)))
    register(BUNDLE, "remove", f"({STRING})V", lambda obj, args: bundle(obj).pop(jni.text(args[0]), None))
    register(BUNDLE, "clear", "()V", lambda obj, args: bundle(obj).clear())
    for kind, desc in KINDS.items():
        register(BUNDLE, "put" + kind, f"({STRING}{desc})V", lambda obj, args, d=desc: put(bundle(obj), args, d))
        register(BUNDLE, "get" + kind, f"({STRING}){desc}", lambda obj, args, d=desc: get(bundle(obj), args, d))
        if desc in ("I", "J", "Z", STRING):
            register(BUNDLE, "get" + kind, f"({STRING}{desc}){desc}",
                     lambda obj, args, d=desc: get(bundle(obj), args, d))
        register(INTENT, "putExtra", f"({STRING}{desc})L{INTENT};",
                 lambda obj, args, d=desc: put_extra(obj, args, d))
        default = desc if desc in ("I", "J", "Z") else ""
        register(INTENT, f"get{kind}Extra", f"({STRING}{default}){desc}",
                 lambda obj, args, d=desc: get(extras(obj), args, d))

    def set_component(obj, package, name):
        component = jni.object("android/content/ComponentName")
        component_set(component, package, name)
        intent(obj)["component"] = component
        return obj

    def set_class(obj, args):
        return set_component(obj, package_name, class_name_from_handle(args[1]))

    def init_intent(obj, args):
        jni.get(obj)["value"] = {}
        if len(args) == 1:
            intent(obj)["action"] = args[0]
        elif args:
            set_class(obj, args)

    def set_value(obj, key, value):
        intent(obj)[key] = value
        return obj

    def add_flags(obj, args):
        return set_value(obj, "flags", (intent(obj).get("flags", 0) | args[0]) & 0xffffffff)

    result = f"L{INTENT};"
    context = "Landroid/content/Context;"
    for params in ("", STRING, context + "Ljava/lang/Class;"):
        register(INTENT, "<init>", f"({params})V", init_intent)
    register(INTENT, "getExtras", "()Landroid/os/Bundle;", get_extras)
    register(INTENT, "hasExtra", f"({STRING})Z", lambda obj, args: int(jni.text(args[0]) in extras(obj)))
    register(INTENT, "removeExtra", f"({STRING})V", remove_extra)
    for key, desc in (("action", STRING), ("package", STRING), ("component", "Landroid/content/ComponentName;")):
        register(INTENT, "set" + key.capitalize(), f"({desc}){result}",
                 lambda obj, args, k=key: set_value(obj, k, args[0]))
        register(INTENT, "get" + key.capitalize(), f"(){desc}", lambda obj, args, k=key: intent(obj).get(k, 0))
    register(INTENT, "setClass", f"({context}Ljava/lang/Class;){result}", set_class)
    register(INTENT, "setClassName", f"({context}{STRING}){result}",
             lambda obj, args: set_component(obj, package_name, jni.text(args[1])))
    register(INTENT, "setClassName", f"({STRING}{STRING}){result}",
             lambda obj, args: set_component(obj, jni.text(args[0]), jni.text(args[1])))
    register(INTENT, "setFlags", f"(I){result}", lambda obj, args: set_value(obj, "flags", args[0] & 0xffffffff))
    register(INTENT, "addFlags", f"(I){result}", add_flags)
    register(INTENT, "getFlags", "()I", lambda obj, args: intent(obj).get("flags", 0))
    register(INTENT, "toString", "()Ljava/lang/String;",
             lambda obj, args: jni.string("Intent{action=%s flags=0x%x}" % (
                 jni.text(intent(obj)["action"]) if intent(obj).get("action") else None, intent(obj).get("flags", 0))))
