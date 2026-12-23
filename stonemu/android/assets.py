"""Android NDK asset handles backed by the selected APK set."""
from ..errors import ExecutionError


class Assets:
    def __init__(self, android, apk):
        self.android = android
        self.apk = apk
        self.handles = {}
        self.manager = 0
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

    def from_java(self, m):
        jni = self.android.jni
        if not jni or m.reg(0) != jni.env or not m.reg(1):
            return 0
        jni.get(m.reg(1), "android/content/res/AssetManager")
        if not self.manager:
            self.manager = m.alloc(16)
        return self.manager

    def open(self, m):
        if not self.manager or self.manager != m.reg(0) or m.reg(2) > 3:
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
