"""Android NDK asset handles backed by the selected APK set."""
from ..errors import ExecutionError

CLASS = "android/content/res/AssetManager"
OFFSETS = "_ZN7android20gAssetManagerOffsetsE"
RUNTIME_HASH = "c24c4c96756ff5f137341dd2cc1380a1f6a49fe0daca936a414f9c63ee859f67"


def bind_asset_field(android):
    """Model only the API 33 mObject field registration on a recognized provider."""
    jni = android.jni
    jni.instance_descriptors[CLASS, "mObject"] = "J"
    slots = []
    if OFFSETS in android._data_symbol_addresses:
        spec = android.data_symbol_models[OFFSETS]
        if spec["size"] >= 8 and spec.get("provider") == "libandroid_runtime.so":
            slots.append((android._data_symbol_addresses[OFFSETS], "data-symbol-model"))
    for image in getattr(android.loader, "images", {}).values():
        if image.elf.soname == "libandroid_runtime.so" and image.elf.sha256 == RUNTIME_HASH:
            slots.append((image.address(OFFSETS), image.key))
    for pointer, owner in slots:
        if android.m.rq(pointer) == 0:
            field = jni.field(CLASS, "mObject", "J")
            android.m.wq(pointer, field)
            android._asset_fields[pointer] = field
            android.m.substitute("asset-manager-field", provider=owner, field_id=hex(field))


class Assets:
    def __init__(self, android, apk):
        self.android = android
        self.apk = apk
        self.handles = {}
        self.managers = {}
        self.contexts = {}
        self.size = 0

    def install(self, *, sdk_libandroid=False):
        a = self.android
        symbols = {"AAssetManager_fromJava": self.from_java, "AAssetManager_open": self.open,
                   "AAsset_close": self.close, "AAsset_read": self.read, "AAsset_getBuffer": self.buffer}
        for suffix in ("", "64"):
            symbols.update({"AAsset_getLength" + suffix: self.length, "AAsset_seek" + suffix: self.seek,
                            "AAsset_getRemainingLength" + suffix: self.remaining})
        self.symbols = frozenset(symbols)
        for name, fn in symbols.items():
            a._sub(name, fn)
        # A synthetic library handle would shadow a later SDK dlopen.
        if "libandroid.so" not in self.apk.libraries and (
                not sdk_libandroid or "libandroid.so" in a.model_libraries):
            a.model_libraries["libandroid.so"] = a.model_libraries.get("libandroid.so", frozenset()).union(symbols)

    def bind_java(self, jni):
        jni.initializers[CLASS] = self.initialize
        for handle, record in list(jni.objects.items()):
            if record["class"] == CLASS:
                self.initialize(handle)
        jni.register("android/content/Context", "getAssets", "()Landroid/content/res/AssetManager;",
                     self.get_assets)
        jni.register(CLASS, "close", "()V", self.close_manager)

    def initialize(self, obj):
        jni = self.android.jni
        obj = jni._canonical(obj)
        fields = jni.get(obj, CLASS)["fields"]
        if "mObject" not in fields or (fields.get("mOpen") and fields["mObject"] not in self.managers):
            token = self.android.m.alloc(16)
            self.managers[token] = obj
            fields["mObject"] = token
            fields["mOpen"] = 1

    def get_assets(self, obj, args):
        jni = self.android.jni
        key = jni._canonical(obj)
        if key not in self.contexts or not jni.get(self.contexts[key])["fields"]["mOpen"]:
            self.contexts[key] = jni.object(CLASS)
        return self.contexts[key]

    def close_manager(self, obj, args):
        jni = self.android.jni
        fields = jni.get(obj, CLASS)["fields"]
        token = fields.get("mObject")
        if self.managers.get(token) == jni._canonical(obj):
            del self.managers[token]
        fields.update(mObject=0, mOpen=0)

    def from_java(self, m):
        jni = self.android.jni
        if not jni or m.reg(0) != jni.current_env() or not m.reg(1):
            return 0
        obj = jni._canonical(m.reg(1))
        token = jni.get(obj, CLASS)["fields"].get("mObject", 0)
        return token if self.managers.get(token) == obj else 0

    def open(self, m):
        if m.reg(0) not in self.managers or m.reg(2) > 3:
            return 0
        name = m.cstr(m.reg(1), 4097).decode()
        data = self.apk.asset(name)
        if data is None:
            return 0
        if len(self.handles) >= 1024 or self.size + len(data) > 64 * 1024 * 1024:
            raise ExecutionError("open assets exceed memory budget")
        handle = m.alloc(16)
        self.handles[handle] = {"data": data, "pos": 0, "buffer": 0}
        self.size += len(data)
        return handle

    def entry(self, m):
        if m.reg(0) not in self.handles:
            raise ExecutionError("unknown or closed AAsset handle")
        return self.handles[m.reg(0)]

    def length(self, m):
        return len(self.entry(m)["data"])

    def remaining(self, m):
        return self.length(m) - self.entry(m)["pos"]

    def buffer(self, m):
        record = self.entry(m)
        if not record["buffer"]:
            record["buffer"] = m.alloc(record["data"] or b"\0")
        return record["buffer"]

    def read(self, m):
        record = self.entry(m)
        start = record["pos"]
        data = record["data"][start:start + m.reg(2)]
        if data:
            m.write(m.reg(1), data)
            record["pos"] += len(data)
        return len(data)

    def seek(self, m):
        record = self.entry(m)
        offset, whence = m.reg(1), m.reg(2)
        if whence > 2:
            return -1
        if offset >= 1 << 63:
            offset -= 1 << 64
        target = (0, record["pos"], len(record["data"]))[whence] + offset
        if not 0 <= target <= len(record["data"]):
            return -1
        record["pos"] = target
        return target

    def close(self, m):
        record = self.entry(m)
        if record["buffer"]:
            m.free(record["buffer"])
        self.size -= len(record["data"])
        del self.handles[m.reg(0)]
        m.free(m.reg(0))
        return 0
