"""Collection, Activity and Fragment models for the optional JNI bridge."""
from bisect import bisect_left

from ..errors import ArtifactError
from .javamodel import validate_model
from .jni import signed

MANAGER = "android/app/FragmentManager"
TX = "android/app/FragmentTransaction"
FRAGMENT = "android/app/Fragment"


def install_ui(jni, register, context_handle, package_manager, package_name, options, object_text, on_main):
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

    def at(values, index, sparse=False):
        index = signed(index, 32)
        if not 0 <= index < len(values):
            error = "ArrayIndexOutOfBoundsException" if sparse else "IndexOutOfBoundsException"
            jni.pending_exception = jni.object("java/lang/" + error, str(index))
            return 0
        return values[index]

    for cls in ("java/util/ArrayList", "java/util/List", "java/util/Map"):
        register(cls, "size", "()I", lambda obj, args: len(jni.get(obj)["value"]))
        register(cls, "isEmpty", "()Z", lambda obj, args: int(not jni.get(obj)["value"]))
    for cls in ("java/util/ArrayList", "java/util/List"):
        register(cls, "get", "(I)Ljava/lang/Object;", lambda obj, args: at(jni.get(obj)["value"], args[0]))
    register("java/util/ArrayList", "clear", "()V", lambda obj, args: jni.get(obj)["value"].clear())
    register("java/util/Map", "containsKey", "(Ljava/lang/Object;)Z", hashmap_contains)
    register("java/util/Map", "get", "(Ljava/lang/Object;)Ljava/lang/Object;",
             lambda obj, args: jni.get(obj)["value"].get(jni._map_key(args[0]), 0))

    register("android/text/TextUtils", "isEmpty", "(Ljava/lang/CharSequence;)Z",
             lambda obj, args: int(not args[0] or not object_text(args[0])), static=True)
    register("android/text/TextUtils", "equals", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Z",
             lambda obj, args: int(args[0] == args[1] or bool(args[0] and args[1]) and
                                   object_text(args[0]) == object_text(args[1])), static=True)

    # SparseArray
    def sparse_value(obj):
        record = jni.get(obj)
        if not isinstance(record.get("value"), dict):
            record["value"] = {}
        return record["value"]

    def sparse_init(obj, args):
        jni.get(obj)["value"] = {}
        return None

    def sparse_put(obj, args):
        sparse_value(obj)[signed(args[0], 32)] = args[1]
        return None

    def sparse_remove(obj, args):
        sparse_value(obj).pop(signed(args[0], 32), None)
        return None

    register("android/util/SparseArray", "<init>", "()V", sparse_init)
    register("android/util/SparseArray", "<init>", "(I)V", sparse_init)
    register("android/util/SparseArray", "put", "(ILjava/lang/Object;)V", sparse_put)
    register("android/util/SparseArray", "append", "(ILjava/lang/Object;)V", sparse_put)
    register("android/util/SparseArray", "get", "(I)Ljava/lang/Object;",
             lambda obj, args: sparse_value(obj).get(signed(args[0], 32), 0))
    register("android/util/SparseArray", "get", "(ILjava/lang/Object;)Ljava/lang/Object;",
             lambda obj, args: sparse_value(obj).get(signed(args[0], 32), args[1]))
    register("android/util/SparseArray", "remove", "(I)V", sparse_remove)
    register("android/util/SparseArray", "delete", "(I)V", sparse_remove)
    register("android/util/SparseArray", "size", "()I", lambda obj, args: len(sparse_value(obj)))
    register("android/util/SparseArray", "clear", "()V",
             lambda obj, args: sparse_value(obj).clear())
    register("android/util/SparseArray", "contains", "(I)Z",
             lambda obj, args: int(signed(args[0], 32) in sparse_value(obj)))

    def index_of_key(obj, args):
        keys = sorted(sparse_value(obj))
        key = signed(args[0], 32)
        i = bisect_left(keys, key)
        return i if i < len(keys) and keys[i] == key else ~i

    register("android/util/SparseArray", "indexOfKey", "(I)I", index_of_key)
    register("android/util/SparseArray", "keyAt", "(I)I",
             lambda obj, args: at(sorted(sparse_value(obj)), args[0], True))
    register("android/util/SparseArray", "valueAt", "(I)Ljava/lang/Object;",
             lambda obj, args: at([v for k, v in sorted(sparse_value(obj).items())], args[0], True))

    def fragment_manager(owner):
        fields = jni.get(owner)["fields"]
        if not fields.get("fragmentManager"):
            fields["fragmentManager"] = jni.object(
                MANAGER, dict(owner=owner, active=[], pending=[], back=[], next_id=0))
        return fields["fragmentManager"]

    def find(obj, key, index):
        if key is None:
            return 0
        active = jni.get(obj)["value"]["active"]
        return next((entry[2] for entry in reversed(active) if entry[index] == key), 0)

    def fail(message):
        jni.pending_exception = jni.object("java/lang/IllegalStateException", message)
        return 0

    def operation(obj, args, kind):
        tx = jni.get(obj)["value"]
        if tx["committed"]:
            return fail("transaction already committed")
        container, fragment, tag = args
        jni.get(fragment)
        container = signed(container, 32)
        if container == -1 or (kind == "replace" and not container):
            jni.pending_exception = jni.object("java/lang/IllegalArgumentException", "invalid container")
            return 0
        tx["ops"].append((kind, container, jni.text(tag) if tag else None, fragment))
        return obj

    def update(manager, active):
        for _, _, fragment in manager["active"]:
            jni.get(fragment)["fields"]["activity"] = 0
        manager["active"] = active
        for container, tag, fragment in active:
            jni.get(fragment)["fields"].update(activity=manager["owner"], container=container, tag=tag)

    def execute(manager, tx):
        active = manager["active"].copy()
        for kind, container, tag, fragment in tx["ops"]:
            owner = jni.get(fragment)["fields"].get("activity")
            if owner and owner != manager["owner"]:
                return fail("fragment belongs to another activity")
            if kind == "remove":
                active = [row for row in active if row[2] != fragment]
                continue
            if kind == "replace":
                active = [row for row in active if row[0] != container]
            if any(row[2] == fragment for row in active):
                return fail("fragment already added")
            active.append((container, tag, fragment))
        if tx["back"]:
            # Save only entries changed by this transaction. Later unrelated adds survive a pop.
            before = manager["active"]
            manager["back"].append(([row for row in active if row not in before],
                                    [(i, row) for i, row in enumerate(before) if row not in active]))
        update(manager, active)
        return 1

    def execute_pending(obj, args):
        manager = jni.get(obj)["value"]
        ran = 0
        while manager["pending"]:
            if not execute(manager, manager["pending"].pop(0)):
                break
            ran = 1
        return ran

    def pop(obj, args):
        execute_pending(obj, [])
        manager = jni.get(obj)["value"]
        if jni.pending_exception or not manager["back"]:
            return 0
        added, removed = manager["back"].pop()
        active = [row for row in manager["active"] if row not in added]
        for i, row in removed:
            if not any(item[2] == row[2] for item in active):
                active.insert(i, row)
        update(manager, active)
        return 1

    def back_stack(obj, args):
        tx = jni.get(obj)["value"]
        if tx["committed"]:
            return fail("transaction already committed")
        tx["back"] = True
        return obj

    def commit(obj, args, now):
        tx = jni.get(obj)["value"]
        if tx["committed"] or now and tx["back"]:
            return fail("already committed or commitNow with back stack")
        manager = jni.get(tx["manager"])["value"]
        tx["committed"] = True
        if now:
            execute(manager, tx)
            return
        manager["pending"].append(tx)
        if not tx["back"]:
            return -1
        manager["next_id"] += 1
        return manager["next_id"] - 1

    register(MANAGER, "findFragmentByTag", f"(Ljava/lang/String;)L{FRAGMENT};",
             lambda obj, args: find(obj, jni.text(args[0]) if args[0] else None, 1))
    register(MANAGER, "findFragmentById", f"(I)L{FRAGMENT};",
             lambda obj, args: find(obj, signed(args[0], 32), 0))
    register(MANAGER, "executePendingTransactions", "()Z", execute_pending)
    register(MANAGER, "popBackStackImmediate", "()Z", pop)
    register(MANAGER, "getBackStackEntryCount", "()I", lambda obj, args: len(jni.get(obj)["value"]["back"]))
    register(MANAGER, "beginTransaction", f"()L{TX};",
             lambda obj, args: jni.object(TX, dict(manager=obj, ops=[], committed=False, back=False)))
    register(TX, "add", f"(L{FRAGMENT};Ljava/lang/String;)L{TX};",
             lambda obj, args: operation(obj, [0, *args], "add"))
    for kind in ("add", "replace"):
        register(TX, kind, f"(IL{FRAGMENT};Ljava/lang/String;)L{TX};",
                 lambda obj, args, kind=kind: operation(obj, args, kind))
        register(TX, kind, f"(IL{FRAGMENT};)L{TX};",
                 lambda obj, args, kind=kind: operation(obj, [*args, 0], kind))
    register(TX, "remove", f"(L{FRAGMENT};)L{TX};",
             lambda obj, args: operation(obj, [0, args[0], 0], "remove"))
    register(TX, "addToBackStack", f"(Ljava/lang/String;)L{TX};", back_stack)
    for suffix in ("", "AllowingStateLoss"):
        register(TX, "commit" + suffix, "()I", lambda obj, args: commit(obj, args, False))
        register(TX, "commitNow" + suffix, "()V", lambda obj, args: commit(obj, args, True))

    def fragment_init(obj, args):
        record = jni.get(obj)
        record.setdefault("value", None)
        record["fields"].setdefault("retained", 0)
        return None

    register("android/app/Fragment", "<init>", "()V", fragment_init)
    register("android/app/Fragment", "setRetainInstance", "(Z)V",
             lambda obj, args: jni.get(obj)["fields"].__setitem__("retained", int(bool(args[0]))))
    register("android/app/Fragment", "getRetainInstance", "()Z",
             lambda obj, args: int(bool(jni.get(obj)["fields"].get("retained", 0))))
    register("android/app/Fragment", "getActivity", "()Landroid/app/Activity;",
             lambda obj, args: jni.get(obj)["fields"].get("activity", 0))
    register("android/app/Fragment", "onActivityResult",
             "(IILandroid/content/Intent;)V", lambda obj, args: None)
    register("android/app/Fragment", "onCreate", "(Landroid/os/Bundle;)V",
             lambda obj, args: None)
    register(FRAGMENT, "setArguments", "(Landroid/os/Bundle;)V",
             lambda obj, args: jni.get(obj)["fields"].__setitem__("arguments", args[0]))
    register("android/app/Fragment", "getArguments", "()Landroid/os/Bundle;",
             lambda obj, args: jni.get(obj)["fields"].get("arguments", 0))
    register("android/app/Fragment", "startActivityForResult",
             "(Landroid/content/Intent;I)V", lambda obj, args: None)

    def activity_fragment_manager(obj, args):
        return fragment_manager(obj)

    def activity_run_on_ui_thread(obj, args):
        on_main(args[0])

    def activity_start_activity(obj, args):
        intent = args[0] if args else 0
        jni.builtin_state.setdefault("started_activities", []).append(intent)
        jni.m.substitute("android-activity-startActivity",
                         intent=jni.describe_handle(intent) if intent else None)
        return None

    def activity_get_intent(obj, args):
        record = jni.get(obj)
        existing = record["fields"].get("intent")
        if not existing:
            existing = jni.object("android/content/Intent")
            record["fields"]["intent"] = existing
        return existing

    register("android/app/Activity", "<init>", "()V", lambda obj, args: None)
    register("android/app/Activity", "getFragmentManager", "()Landroid/app/FragmentManager;",
             activity_fragment_manager)
    register("android/app/Activity", "getApplicationContext", "()Landroid/content/Context;",
             lambda obj, args: context_handle)
    register("android/app/Activity", "getPackageManager", "()Landroid/content/pm/PackageManager;",
             lambda obj, args: package_manager)
    register("android/app/Activity", "getPackageName", "()Ljava/lang/String;",
             lambda obj, args: jni.string(package_name))
    register("android/app/Activity", "runOnUiThread", "(Ljava/lang/Runnable;)V",
             activity_run_on_ui_thread)
    register("android/app/Activity", "startActivity", "(Landroid/content/Intent;)V",
             activity_start_activity)
    register("android/app/Activity", "startActivity",
             "(Landroid/content/Intent;Landroid/os/Bundle;)V", activity_start_activity)
    register("android/app/Activity", "getIntent", "()Landroid/content/Intent;", activity_get_intent)
    register("android/app/Activity", "isFinishing", "()Z",
             lambda obj, args: int(bool(jni.get(obj)["fields"].get("finishing", 0))))
    register("android/app/Activity", "finish", "()V",
             lambda obj, args: jni.get(obj)["fields"].__setitem__("finishing", 1))

    # PackageManager queryIntentActivities / Proxy / List
    def query_intent_activities(obj, args):
        configured = jni.builtin_state.get("query_intent_results")
        if configured is None:
            configured = options.get("query_intent_results", [])
        if not isinstance(configured, (tuple, list)) or len(configured) > 4096 or any(
                type(handle) is not int or handle not in jni.objects for handle in configured):
            raise ArtifactError("query_intent_results requires a bounded list of Java handles")
        return jni.object("java/util/ArrayList", list(configured))

    register("android/content/pm/PackageManager", "queryIntentActivities",
             "(Landroid/content/Intent;I)Ljava/util/List;", query_intent_activities)
    register("java/lang/reflect/Proxy", "isProxyClass", "(Ljava/lang/Class;)Z",
             lambda obj, args: int(bool(args[0]) and args[0] in jni.objects and
                                   (jni.get(args[0], "java/lang/Class")["value"] == "com/sun/proxy/$Proxy0" or
                                    bool(jni.objects[args[0]].get("fields", {}).get("proxy")))),
             static=True)
    register("java/lang/reflect/Proxy", "getProxyClass",
             "(Ljava/lang/ClassLoader;[Ljava/lang/Class;)Ljava/lang/Class;",
             lambda obj, args: jni.class_handle("com/sun/proxy/$Proxy0"), static=True)

    # Built-in Android class hierarchy entries; probes may extend via options.
    hierarchy = {
        "android/app/Activity": ("android/content/ContextWrapper",),
        "android/content/ContextWrapper": ("android/content/Context",),
        "android/content/Context": ("java/lang/Object",),
        "android/app/Fragment": ("java/lang/Object",),
        "android/content/Intent": ("java/lang/Object",),
        "android/content/ComponentName": ("java/lang/Object",),
        "android/content/SharedPreferences": ("java/lang/Object",),
        "android/content/SharedPreferences$Editor": ("java/lang/Object",),
        "android/net/ConnectivityManager": ("java/lang/Object",),
        "android/net/NetworkInfo": ("java/lang/Object",),
        "android/hardware/SensorManager": ("java/lang/Object",),
        "android/hardware/Sensor": ("java/lang/Object",),
        "android/os/SystemClock": ("java/lang/Object",),
        "android/app/FragmentManager": ("java/lang/Object",),
        "android/os/HandlerThread": ("java/lang/Thread",),
        "java/lang/Thread": ("java/lang/Object", "java/lang/Runnable"),
        "java/lang/String": ("java/lang/Object", "java/lang/CharSequence"),
        "java/lang/StringBuilder": ("java/lang/Object", "java/lang/CharSequence"),
        "java/util/ArrayList": ("java/util/List",),
        "java/util/List": ("java/util/Collection",),
        "java/util/Collection": ("java/lang/Object",),
        "java/util/HashMap": ("java/util/Map",),
        "java/util/Map": ("java/lang/Object",),
        "java/lang/reflect/Proxy": ("java/lang/Object",),
    }
    extra_hierarchy = options.get("class_hierarchy", {})
    if not isinstance(extra_hierarchy, dict):
        raise ArtifactError("builtin model class_hierarchy must be a dictionary")
    for child, parents in extra_hierarchy.items():
        if isinstance(parents, str):
            parents = (parents,)
        if not isinstance(child, str) or not isinstance(parents, (list, tuple)) or not all(
                isinstance(parent, str) for parent in parents):
            raise ArtifactError("invalid builtin model class_hierarchy entry")
        if not 1 <= len(parents) <= 64 or len(set(parents)) != len(parents):
            raise ArtifactError("invalid builtin model class_hierarchy parents")
        hierarchy[child] = tuple(dict.fromkeys((*parents, *hierarchy.get(child, ()))))
    merged = {child: list(parents) for child, parents in jni.class_hierarchy.items()}
    for child, parents in hierarchy.items():
        merged[child] = list(dict.fromkeys((*merged.get(child, ()), *parents)))
    validate_model({"schema": 1, "source": "builtin models", "class_hierarchy": merged})
    jni.class_hierarchy = {child: tuple(parents) for child, parents in merged.items()}
    jni.known_classes.update(merged)
    for parents in merged.values():
        jni.known_classes.update(parents)
    jni._handler_cache.clear()
