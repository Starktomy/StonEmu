import unittest
from unittest.mock import patch

from stonemu.android import ashmem
from stonemu.android.runtime import Android
from stonemu.core.machine import Machine, PAGE
from stonemu.errors import ExecutionError


class MappingTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.android = Android(self.m)

    def raw(self, number, *args):
        self.m.set_reg(8, number)
        for i in range(6):
            self.m.set_reg(i, args[i] if i < len(args) else 0)
        return self.android.syscall(self.m)

    def test_failed_mmap_keeps_cursor_and_reservation_index(self):
        m = self.m
        base = m.mmap_next
        self.assertIsNone(m._reservation(base, PAGE))
        m.max_memory = sum(r.size for r in m.regions)
        self.assertEqual(self.raw(222, 0, PAGE, 3, 0x22, -1), -12)
        self.assertEqual(m.mmap_next, base)
        self.assertIsNone(m._reservation(base, PAGE))
        m.max_memory += PAGE
        with patch.object(m.backend, "mem_map", side_effect=ExecutionError("backend")):
            self.assertEqual(self.raw(222, 0, PAGE, 3, 0x22, -1), -12)
        self.assertEqual(m.mmap_next, base)
        self.assertEqual(m.reservations, [])
        self.assertEqual(m.mmap_anonymous(PAGE, 3), base)

    def test_munmap_cuts_sparse_reservation_without_reviving_released_pages(self):
        m = self.m
        size = 1 << 40
        base = m.mmap_anonymous(size, 0)
        m.protect(base, 3 * PAGE, 3)
        m.write(base + 2 * PAGE, b"right")
        self.assertEqual(self.raw(215, base + PAGE, PAGE), 0)
        self.assertEqual(self.raw(226, base + PAGE, PAGE, 3), -12)
        self.assertIsNone(m._reservation(base, size))
        self.assertIsNone(m._reservation(base + PAGE, PAGE))
        self.assertEqual(m._reservation(base, PAGE)["size"], PAGE)
        self.assertEqual(m._reservation(base + 2 * PAGE, PAGE)["size"], size - 2 * PAGE)
        self.assertEqual(m.read(base + 2 * PAGE, 5), b"right")
        m.protect(base + size - PAGE, PAGE, 3)
        self.assertEqual(m.rq(base + size - PAGE), 0)
        m.unmap(base, PAGE)
        m.unmap(base + 2 * PAGE, size - 2 * PAGE)
        self.assertEqual(m.reservations, [])

    def test_guest_store_observes_mprotect_immediately_inside_one_call(self):
        m = self.m
        m.map(0x100000, PAGE, 5, "store-protect-store")
        # str x3,[x4] / mov x8,#226 / svc #0 / str x5,[x4] / ret
        m.write(0x100000, bytes.fromhex("830000f9481c80d2010000d4850000f9c0035fd6"), force=True)
        data = m.mmap_anonymous(PAGE, 3)
        with patch.object(m.backend, "flush_tb", wraps=m.backend.flush_tb) as flush:
            with self.assertRaisesRegex(ExecutionError, "invalid memory access"):
                m.call(0x100000, [data, PAGE, 1, 17, data, 41])
            self.assertEqual(m.rq(data), 17)
            self.assertFalse(m.contains(data, PAGE, 2))
            m.protect(data, PAGE, 3)
            self.assertEqual(m.call(0x100000, [data, PAGE, 3, 17, data, 41]), 0)
            self.assertEqual(m.rq(data), 41)
            flush.assert_not_called()
            m.protect(data, PAGE, 5)
            m.protect(data, PAGE, 5)
            m.protect(data, PAGE, 1)
            self.assertEqual(flush.call_count, 2)

    def test_protection_index_preserves_reservations_after_splits_and_merges(self):
        m = self.m
        base = m.mmap_anonymous(6 * PAGE, 3)
        other = m.mmap_anonymous(2 * PAGE, 3)
        for start, count, prot in ((2, 3, 1), (1, 5, 0), (0, 8, 1), (4, 3, 3), (0, 8, 3)):
            m.protect(base + start * PAGE, count * PAGE, prot)
            indexed, regions = m._indexed_regions()
            self.assertEqual(indexed, sorted(r.address for r in m.regions))
            self.assertEqual(regions, sorted(m.regions, key=lambda r: r.address))
            for r in regions:
                self.assertTrue(m.contains(r.address, r.size, r.permissions))
                self.assertFalse(m.contains(r.address, r.size, 7 ^ r.permissions))
        self.assertEqual([(r.address, r.size) for r in m.mapped_spans(base, 8 * PAGE)],
                         [(base, 6 * PAGE), (other, 2 * PAGE)])

    def test_prot_none_file_keeps_initial_data_and_obeys_budget(self):
        m = self.m
        self.android.add_file("/data", b"contents")
        fd = self.android._open("/data", 0)
        m.max_memory = sum(r.size for r in m.regions)
        self.assertEqual(self.raw(222, 0, 8, 0, 2, fd), -12)
        self.assertEqual(self.android.file_mmaps, [])
        m.max_memory += PAGE
        base = self.raw(222, 0, 8, 0, 2, fd)
        self.assertGreater(base, 0)
        self.assertFalse(m.contains(base, 1, 1))
        self.assertEqual(m._reservation(base, PAGE)["backing"], "vfs")
        m.protect(base, PAGE, 1)
        self.assertEqual(m.read(base, 9), b"contents\0")

    def test_fixed_replacement_splits_backing_and_preserves_ashmem_aliases(self):
        m = self.m
        fd = 42
        self.android.fds[fd] = {"file": {"ashmem": ashmem.new_area()}}
        self.assertEqual(self.raw(29, fd, 0x40087703, 3 * PAGE), 0)
        addr = self.raw(222, 0, 3 * PAGE, 3, 1, fd)
        alias = self.raw(222, 0, 3 * PAGE, 3, 1, fd)
        m.wq(addr + PAGE, 19)
        m.mmap_fixed(addr + PAGE, PAGE, 3)
        self.assertEqual(m._reservation(addr + PAGE, PAGE)["backing"], "anonymous")
        self.assertEqual(m._reservation(addr + 2 * PAGE, PAGE)["backing"], "ashmem")
        self.assertEqual(m.rq(addr + PAGE), 0)
        self.assertEqual(m.rq(alias + PAGE), 19)
        for pos in (0, 2 * PAGE):
            m.wq(alias + pos, 25)
            self.assertEqual(m.rq(addr + pos), 25)
