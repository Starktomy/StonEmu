import struct
import unittest

from stonemu.android.runtime import Android
from stonemu.core.elf import Elf
from stonemu.core.loader import Loader
from stonemu.core.machine import Machine, MASK64
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.snapshot import RuntimeCheckpoint
from .fixtures import elf_image


def provider():
    raw, at = elf_image(soname="libthread.so", export="value", relative=False)
    buf = bytearray(raw)
    struct.pack_into("<H", buf, 56, 4)
    struct.pack_into("<IIQQQQQQ", buf, 64 + 3 * 56, 7, 4, 0x1900,
                     at["data"] + 0x900, at["data"] + 0x900, 8, 16, 8)
    struct.pack_into("<BBHQQ", buf, 0x1A00 + 24 + 4, 0x16, 0, 1, 4, 4)
    buf[0x1900:0x1908] = b"TLSVALUE"
    return Elf(bytes(buf))


def consumer(kind, addend=0):
    raw, at = elf_image(soname="use.so", imports=["value"], relative=False, kind=kind)
    buf = bytearray(raw)
    buf[0x1A00 + 24 + 4] = 0x16
    struct.pack_into("<q", buf, 0x1C10, addend)
    return Elf(bytes(buf)), at["got"]


class TlsTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.a = Android(self.m, {"single_thread": True})
        self.a.loader = self.loader = Loader(self.m, self.a)

    def test_cross_module_static_relocations(self):
        m, loader = self.m, self.loader
        image = loader.add("libthread.so", provider(), 0x10000000)
        slots = {}
        for i, kind in enumerate((1028, 1029, 1030, 1031), 2):
            elf, got = consumer(kind)
            slots[kind] = loader.add(str(kind), elf, i * 0x10000000).base + got
        loader.relocate()
        self.assertEqual(m.rq(slots[1028]), 1)
        self.assertEqual(m.rq(slots[1029]), 4)
        self.assertEqual(m.rq(slots[1030]), image.tls_offset + 4)
        self.assertEqual(m.call(m.rq(slots[1031]), [slots[1031]]), image.tls_offset + 4)
        self.assertEqual(m.rq(m.dtv + 8), m.tls + image.tls_offset)
        self.assertEqual(m.rq(m.dtv - 16), 1)
        self.a._dl_iterate_prepare(m)
        info = self.a._dl_phdr_cache["libthread.so"][0]
        self.assertEqual(struct.unpack("<QQ", m.read(info + 48, 16)), (1, m.tls + image.tls_offset))
        self.assertEqual(m.read(loader.resolve("value")[0], 4), b"ALUE")
        with self.assertRaises(ExecutionError):
            loader.tls_address(1, 16)

    def test_lazy_tlsdesc_and_worker_isolation(self):
        m, a, loader = self.m, self.a, self.loader
        first = loader.add("static", provider(), 0x10000000)
        loader.relocate()
        checkpoint = RuntimeCheckpoint(loader)
        elf, got = consumer(1031)
        late = provider()
        # Resolve the descriptor against the late module, not the initial export.
        late = Elf(late.data.replace(b"value", b"other"))
        elf = Elf(elf.data.replace(b"value", b"other"))
        loader._drive(loader.load_more([("late", late, "late"), ("consumer", elf, "use")]))
        desc = loader.images["consumer"].base + got
        self.assertEqual(m.rq(m.dtv + 16), 0)
        addr = (m.tls + m.call(m.rq(desc), [desc])) & MASK64
        self.assertEqual(m.rq(m.dtv + 16), addr - 4)
        self.assertEqual(m.read(addr, 12), b"ALUE" + bytes(8))
        idx = m.alloc(struct.pack("<QQ", 2, 4))
        self.assertEqual(m.call(a.resolve("__tls_get_addr"), [idx]), addr)
        self.assertEqual(m.call(a.resolve("dlsym"), [0, m.alloc(b"other\0")]), addr)
        m.write(addr, b"MAIN")
        m.write(m.tls + first.tls_offset, b"main")
        seen = []
        def worker(m):
            ptr = loader.tls_address(2, 4)
            seen.append((ptr, m.read(ptr, 4), m.read(m.tls + first.tls_offset, 4)))
            m.write(ptr, b"CHLD")
            return ptr
        out = m.alloc(8)
        start = m.stub("tls.worker", worker)
        for _ in range(2):
            self.assertEqual(m.call(a.resolve("pthread_create"), [out, 0, start, 0]), 0)
            self.assertEqual(m.call(a.resolve("pthread_join"), [m.rq(out), 0]), 0)
            self.assertEqual(len(loader.tls_threads), 1)
            self.assertNotEqual(seen[-1][0], addr)
            self.assertEqual(seen[-1][1:], (b"ALUE", b"TLSV"))
        self.assertEqual(m.read(addr, 4), b"MAIN")
        checkpoint.restore()
        self.assertEqual(len(loader.tls_modules), 1)
        self.assertEqual(m.rq(m.dtv + 16), 0)
        self.assertFalse(loader.tls_descriptors)

    def test_invalid_tls_offset(self):
        elf, _ = consumer(1031, 12)
        self.loader.add("provider", provider(), 0x10000000)
        self.loader.add("consumer", elf, 0x20000000)
        with self.assertRaisesRegex(ArtifactError, "outside module"):
            self.loader.relocate()
