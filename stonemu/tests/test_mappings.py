import unittest
from unittest.mock import patch

from unicorn.arm64_const import UC_ARM64_REG_X8

from stonemu.android import ashmem
from stonemu.android.runtime import Android
from stonemu.core.machine import MASK64, Machine, PAGE
from stonemu.core.loader import Loader
from stonemu.snapshot import RuntimeCheckpoint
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

    def test_mincore_reports_committed_pages_and_rejects_holes(self):
        m = self.m
        base = m.mmap_anonymous(2 * PAGE, 0)
        vec = m.alloc(bytes(4))
        self.assertEqual(self.raw(232, base, PAGE, vec), -12)
        self.assertEqual(self.raw(226, base, PAGE, 3), 0)
        self.assertEqual(self.raw(232, base + 1, PAGE, vec), -22)
        self.assertEqual(self.raw(232, base, PAGE, 0), -14)
        self.assertEqual(self.raw(232, base, PAGE, vec), 0)
        self.assertEqual(m.read(vec, 1), b"\x01")
        self.assertEqual(self.raw(232, base, PAGE, vec + 1), 0)
        self.assertEqual(m.read(vec + 1, 1), b"\x01")
        self.assertEqual(self.raw(232, base, 2 * PAGE, m.alloc(bytes(4))), -12)
        self.assertEqual(self.raw(232, base, 0, 0), 0)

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

    def test_partial_unmap_and_fixed_replacement_write_back_only_file_views(self):
        m = self.m
        self.android.add_file("/multi", b"." * (5 * PAGE))
        fd = self.android._open("/multi", 2)
        base = self.raw(222, 0, 3 * PAGE + 8, 3, 1, fd, PAGE)
        self.assertGreater(base, 0)
        m.write(base + PAGE, b"B")
        m.write(base + 2 * PAGE, b"C")
        self.assertEqual(self.raw(215, base + PAGE, 1), 0)
        self.assertEqual(self.raw(222, base + 2 * PAGE, PAGE, 3, 0x32, -1), base + 2 * PAGE)
        m.write(base + 2 * PAGE, b"X")
        m.write(base, b"A")
        m.write(base + 3 * PAGE, b"D")
        self.assertEqual([(r["offset"], r["length"]) for r in self.android.file_mmaps],
                         [(PAGE, PAGE), (4 * PAGE, 8)])
        self.assertEqual(self.android._close(fd), 0)
        self.assertEqual(self.android.files["/multi"]["content"][::PAGE], b".ABCD")
        m.write(base + 3 * PAGE, b"E")
        self.assertEqual(self.raw(215, base + 3 * PAGE, 8), 0)
        self.assertEqual(self.android.files["/multi"]["content"][::PAGE], b".ABCE")

    def test_fixed_pages_never_write_back_into_replaced_file(self):
        self.android.add_file("/mapped", b"o" * PAGE)
        fd = self.android._open("/mapped", 2)
        base = self.raw(222, 0, PAGE, 3, 1, fd)
        self.m.write(base, b"original")
        self.assertEqual(self.raw(222, base, PAGE, 3, 0x32, -1), base)
        self.m.write(base, b"replaced")
        self.assertEqual(self.android._close(fd), 0)
        self.assertEqual(self.android.files["/mapped"]["content"][:8], b"original")
        self.assertEqual(self.android.file_mmaps, [])

    def test_guest_can_map_oat_segments_at_low_reserved_addresses(self):
        m = self.m
        svc = 0x60000
        m.map(svc, PAGE, 5, "svc")
        m.write(svc, bytes.fromhex("010000d4c0035fd6"), force=True)

        def call(number, *args):
            return m.call(svc, args, registers={UC_ARM64_REG_X8: number})

        self.android.add_file("/boot.oat", b"a" * PAGE + b"b" * PAGE + b"data")
        fd = call(56, -100, m.alloc(b"/boot.oat\0"), 0)
        self.assertLess(fd, 100)
        start = 0x70000000
        self.assertEqual(call(222, start, 5 * PAGE, 0, 0x22, -1, 0), start)
        self.assertEqual(call(222, start + PAGE, PAGE, 1, 0x12, fd, 0), start + PAGE)
        self.assertEqual(call(222, start + 2 * PAGE, 4, 3, 0x12, fd, 2 * PAGE), start + 2 * PAGE)
        self.assertEqual(m.mmap_next, m.mmap_base)
        self.assertEqual(m.read(start + PAGE, 8), b"a" * 8)
        self.assertEqual(m.read(start + 2 * PAGE, 8), b"data" + bytes(4))
        m.write(start + 2 * PAGE, b"copy")
        self.assertEqual(self.android.files["/boot.oat"]["content"][-4:], b"data")
        self.assertEqual(call(215, start, 5 * PAGE), 0)
        self.assertIsNone(m._reservation(start + PAGE, PAGE))
        self.assertEqual(self.android.file_mmaps, [])

    def test_failed_file_map_fixed_restores_replaced_shared_view(self):
        m, android = self.m, self.android
        android.add_file("/shared", b"a" * (3 * PAGE))
        android.add_file("/replacement", b"b" * PAGE)
        fd = android._open("/shared", 2)
        other = android._open("/replacement", 0)
        base = self.raw(222, 0, 3 * PAGE, 3, 1, fd)
        alias = self.raw(222, 0, PAGE, 1, 1, fd, PAGE)
        m.write(base + PAGE, b"old")
        with patch.object(m.backend, "mem_map", side_effect=ExecutionError("allocation failed")):
            self.assertEqual(self.raw(222, base + PAGE, PAGE, 1, 0x12, other), -12)
        self.assertEqual(m.read(base + PAGE, 3), b"old")
        self.assertEqual(m.read(alias, 3), b"old")
        self.assertIsNotNone(m._reservation(base, 3 * PAGE))
        self.assertEqual(self.raw(222, base + PAGE, PAGE, 1, 0x12, other), base + PAGE)
        self.assertEqual(m.read(base + PAGE, 3), b"bbb")
        self.assertEqual(m.read(alias, 3), b"old")
        self.assertEqual(m._reservation(base + 2 * PAGE, PAGE)["offset"], 2 * PAGE)

    def test_shared_file_aliases_read_write_checkpoint_growth_and_truncate(self):
        m, a = self.m, self.android
        a.add_file("/shared", b"." * (2 * PAGE))
        fd = a._open("/shared", 2)
        alias = a._open("/shared", 2)
        first = self.raw(222, 0, 2 * PAGE, 3, 1, fd)
        second = self.raw(222, 0, PAGE, 1, 1, alias, PAGE)
        private = self.raw(222, 0, PAGE, 3, 2, fd, PAGE)
        m.wq(first + PAGE, 87)
        self.assertEqual(m.rq(second), 87)
        out = m.alloc(8)
        self.assertEqual(self.raw(67, alias, out, 8, PAGE), 8)
        self.assertEqual(m.rq(out), 87)
        self.assertEqual(m.read(private, 8), b"." * 8)
        self.assertEqual(self.raw(46, fd, 3 * PAGE), 0)
        third = self.raw(222, 0, 3 * PAGE, 3, 1, fd)
        checkpoint = RuntimeCheckpoint(Loader(m, a))
        for _ in range(2):
            self.assertEqual(self.raw(62, alias, PAGE, 0), PAGE)
            self.assertEqual(self.raw(64, alias, m.alloc(b"test"), 4), 4)
            self.assertEqual(m.read(second, 4), b"test")
            self.assertEqual(m.read(third + PAGE, 4), b"test")
            self.assertEqual(self.raw(57, fd), 0)
            self.assertEqual(self.raw(46, alias, PAGE), 0)
            self.assertEqual(m.rq(second), 0)
            self.assertEqual(self.raw(215, first, 2 * PAGE), 0)
            self.assertEqual(self.raw(215, second, PAGE), 0)
            self.assertEqual(self.raw(215, third, 3 * PAGE), 0)
            self.assertNotIn("mapped", a.files["/shared"])
            checkpoint.restore()
            self.assertEqual(m.rq(second), 87)

    def test_final_file_page_survives_short_mapping_and_zero_fills_growth(self):
        m, a = self.m, self.android
        a.add_file("/partial", b"12345678")
        fd = a._open("/partial", 2)
        shared = self.raw(222, 0, 1, 3, 1, fd)
        private = self.raw(222, 0, 1, 3, 2, fd)
        self.assertEqual(m.read(private, 8), b"12345678")
        m.write(shared + 7, b"Z")
        m.write(shared + 8, b"tail")
        self.assertEqual(self.raw(227, shared, 1, 4), 0)
        self.assertEqual(a.files["/partial"]["content"], b"1234567Z")
        self.assertEqual(self.raw(46, fd, 12), 0)
        self.assertEqual(m.read(shared + 8, 4), bytes(4))
        alias = self.raw(222, 0, PAGE, 3, 1, fd)
        self.assertGreater(alias, 0)
        self.assertEqual(m.read(alias + 7, 5), b"Z" + bytes(4))
        self.assertEqual(self.raw(215, alias, PAGE), 0)
        m.write(shared + 11, b"x")
        self.assertEqual(self.raw(215, shared, 1), 0)
        self.assertEqual(a.files["/partial"]["content"], b"1234567Z" + bytes(3) + b"x")

    def test_partial_msync_and_file_shrink_after_close(self):
        m = self.m
        self.android.add_file("/shared", b"." * (3 * PAGE))
        fd = self.android._open("/shared", 2)
        base = self.raw(222, 0, 3 * PAGE, 1, 1, fd)
        self.assertEqual(self.android._close(fd), 0)
        self.assertEqual(self.raw(226, base, 3 * PAGE, 3), 0)
        for i in range(3):
            m.write(base + i * PAGE, bytes([65 + i]))
        self.assertEqual(self.raw(226, base + PAGE, 1, 0), 0)
        self.assertEqual(self.raw(227, base, PAGE, 5), -22)
        self.assertEqual(self.raw(227, base + 1, PAGE, 4), -22)
        self.assertEqual(self.raw(227, base, 3 * PAGE, 1), 0)
        self.assertEqual(self.android.files["/shared"]["content"][::PAGE], b"...")
        self.assertEqual(self.raw(227, base + PAGE, 1, 4), 0)
        self.assertEqual(self.android.files["/shared"]["content"][::PAGE], b".B.")
        self.assertEqual(self.raw(216, base, 3 * PAGE, PAGE, 0), base)
        self.assertEqual(self.android.files["/shared"]["content"][::PAGE], b".BC")
        self.assertEqual(self.raw(227, base, 3 * PAGE, 4), -12)
        self.assertEqual(self.android.files["/shared"]["content"][::PAGE], b"ABC")
        self.assertEqual(len(self.android.file_mmaps), 1)
        self.assertEqual(self.android.file_mmaps[0]["size"], PAGE)

    def test_write_permissions_follow_descriptor_and_ashmem_mask(self):
        self.android.add_file("/source", b"text")
        fd = self.android._open("/source", 0)
        self.assertEqual(self.raw(222, 0, 4, 3, 1, fd), -13)
        shared = self.raw(222, 0, 4, 1, 1, fd)
        private = self.raw(222, 0, 4, 3, 2, fd)
        for advice in (1, 2):
            self.assertEqual(self.raw(233, shared, PAGE, advice), 0)
            self.assertEqual(self.m.read(shared, 4), b"text")
        self.assertEqual(self.raw(226, shared, PAGE, 3), -13)
        self.assertEqual(self.raw(226, shared, 2 * PAGE, 3), -13)
        self.assertEqual(self.raw(233, shared, PAGE, 4), -95)
        self.m.write(private, b"copy")
        self.assertEqual(self.raw(227, private, PAGE, 4), 0)
        self.assertEqual(self.android.files["/source"]["content"], b"text")
        self.android.fds[70] = {"file": {"ashmem": dict(ashmem.new_area(), size=PAGE, mask=1)}}
        alias = self.raw(222, 0, PAGE, 1, 1, 70)
        self.assertGreater(alias, 0)
        self.assertEqual(self.raw(226, alias, PAGE, 3), -13)
        self.assertEqual(self.raw(233, alias, PAGE, 4), -95)

    def test_tagged_sparse_discard_rounding_and_invalid_ranges(self):
        m = self.m
        size = 1 << 40
        base = self.raw(222, 0, size, 0, 0x22, 0)
        tagged = base | 0xAA << 56
        self.assertEqual(self.raw(226, tagged, 1, 3), 0)
        self.assertEqual(self.raw(226, tagged + 1, 1, 3), -22)
        self.assertEqual(self.raw(226, tagged, PAGE, 8), -22)
        self.assertEqual(self.raw(226, tagged, 0, 3), 0)
        m.wq(base, 55)
        self.assertEqual(self.raw(226, tagged, PAGE, 0), 0)
        self.assertEqual(self.raw(233, tagged, size, 4), 0)
        self.assertFalse(m.contains(base + PAGE))
        self.assertEqual(self.raw(226, tagged, PAGE, 1), 0)
        self.assertEqual(m.rq(base), 0)
        self.assertEqual(self.raw(215, tagged, 1), 0)
        self.assertIsNone(m._reservation(base, PAGE))

    def test_madvise_validates_the_guest_int_before_the_range(self):
        m = self.m
        entry = 0x100000
        m.map(entry, PAGE, 5, "madvise-svc")
        m.write(entry, bytes.fromhex("010000d4c0035fd6"), force=True)
        address = m.mmap_anonymous(PAGE, 3)
        registers = {UC_ARM64_REG_X8: 233}
        for args in ((address, PAGE, -1), (address, PAGE, 0xFFFFFFFF), (0, 0, 7)):
            self.assertEqual(m.call(entry, args, registers=registers), (-22) & MASK64)
        self.assertEqual(m.call(entry, (address, PAGE, 0x100000001), registers=registers), 0)

    def test_madvise_wipe_on_fork_follows_anonymous_mapping_lifetime(self):
        m = self.m
        entry = 0x100000
        m.map(entry, PAGE, 5, "madvise-svc")
        m.write(entry, bytes.fromhex("010000d4c0035fd6"), force=True)

        def syscall(number, *args):
            return m.call(entry, args, registers={UC_ARM64_REG_X8: number})

        base = syscall(222, 0, 3 * PAGE, 3, 0x22, -1, 0)
        middle = base + PAGE
        m.wq(middle, 19)
        self.assertEqual(syscall(233, middle, PAGE, 18), 0)
        self.assertEqual(m.rq(middle), 19)
        self.assertTrue(m._reservation(middle, PAGE)["wipe_on_fork"])
        self.assertFalse(m._reservation(base, PAGE).get("wipe_on_fork"))
        moved = syscall(216, middle, PAGE, 2 * PAGE, 1, 0)
        self.assertTrue(m._reservation(moved, 2 * PAGE)["wipe_on_fork"])
        self.assertEqual(m.rq(moved), 19)
        self.assertEqual(syscall(222, moved, PAGE, 3, 0x32, -1, 0), moved)
        self.assertFalse(m._reservation(moved, PAGE).get("wipe_on_fork"))
        self.assertTrue(m._reservation(moved + PAGE, PAGE)["wipe_on_fork"])
        self.assertEqual(syscall(233, moved + PAGE, PAGE, 19), 0)
        self.assertFalse(m._reservation(moved + PAGE, PAGE)["wipe_on_fork"])

    def test_tight_layout_reuses_holes_without_releasing_non_guest_mappings(self):
        m = self.m
        base = 0x30000000
        self.android = Android(m, {"mmap": {"base": base, "limit": base + 5 * PAGE}})
        m.map(base + 2 * PAGE, PAGE, 3, "external")
        m.wq(base + 2 * PAGE, 999)
        self.assertEqual(m.mmap_anonymous(2 * PAGE, 0), base)
        self.assertEqual(m.mmap_anonymous(2 * PAGE, 3), base + 3 * PAGE)
        m.unmap(base, 2 * PAGE)
        with patch.object(m.backend, "mem_map", side_effect=ExecutionError("backend")):
            self.assertEqual(self.raw(222, 0, PAGE, 3, 0x22, -1), -12)
        self.assertEqual(m.mmap_next, m.mmap_limit)
        for _ in range(4):
            self.assertEqual(m.mmap_anonymous(2 * PAGE, 3), base)
            self.assertEqual(self.raw(222, 0, PAGE, 0, 0x22, -1), -12)
            self.assertEqual(self.raw(215, base, 5 * PAGE), -22)
            self.assertTrue(m.contains(base, 2 * PAGE))
            self.assertEqual(m.rq(base + 2 * PAGE), 999)
            m.unmap(base, 2 * PAGE)

    def test_shared_file_and_ashmem_remap_aliases_after_close(self):
        m = self.m
        self.android.add_file("/pages", b"A" * (5 * PAGE))
        self.android.fds[80] = {"file": {"ashmem": dict(ashmem.new_area(), size=5 * PAGE)}}
        for fd in (80, self.android._open("/pages", 2)):
            start = self.raw(222, 0, PAGE, 3, 1, fd, PAGE)
            self.assertEqual(self.raw(216, start, PAGE, 2 * PAGE, 0), start)
            m.wq(start + PAGE, 11)
            self.assertEqual(self.raw(57, fd), 0)
            alias = self.raw(216, start + PAGE, 0, PAGE, 1)
            self.assertEqual(m.rq(alias), 11)
            moved = self.raw(216, start, 2 * PAGE, 3 * PAGE, 1)
            self.assertGreater(moved, alias)
            self.assertFalse(m.contains(start))
            m.wq(moved + PAGE, 42)
            self.assertEqual(m.rq(alias), 42)
            fixed = m.mmap_anonymous(3 * PAGE, 3)
            self.assertEqual(self.raw(216, moved, 3 * PAGE, 3 * PAGE, 7, fixed), fixed)
            m.wq(fixed + PAGE, 55)
            self.assertEqual(m.rq(alias), 55)
            self.assertEqual(m.rq(moved + PAGE), 55)
            self.assertEqual(self.raw(215, moved, PAGE), 0)
            self.assertEqual(self.raw(216, moved + PAGE, 2 * PAGE, PAGE, 3, fixed), fixed)
            self.assertEqual(m.rq(fixed), 55)
            self.assertEqual(self.raw(227, fixed, PAGE, 4), 0)
        self.assertEqual(self.android.files["/pages"]["content"][2 * PAGE], 55)

    def test_private_file_and_ashmem_moves_preserve_private_prefix(self):
        self.android.add_file("/pages", b"B" * (3 * PAGE))
        self.android.fds[80] = {"file": {"ashmem": dict(ashmem.new_area(), size=3 * PAGE)}}
        for fd in (80, self.android._open("/pages", 2)):
            alias = self.raw(222, 0, 3 * PAGE, 3, 1, fd)
            self.m.wq(alias, 13)
            self.m.wq(alias + PAGE, 14)
            start = self.raw(222, 0, PAGE, 3, 2, fd)
            self.m.wq(start, 17)
            self.assertEqual(self.raw(216, start, 0, PAGE, 1), -22)
            self.assertEqual(self.raw(216, start, PAGE, 2 * PAGE, 1), start)
            self.assertEqual(self.m.rq(start + PAGE), 14)
            dup = self.raw(216, start, 2 * PAGE, 2 * PAGE, 5)
            self.assertEqual(self.m.rq(dup), 17)
            self.assertEqual(self.m.rq(start), 13)
            self.m.wq(dup, 22)
            self.assertEqual(self.m.rq(alias), 13)

    def test_large_move_has_bounded_copy_buffers(self):
        import tracemalloc
        m = self.m
        size = 16 << 20
        start = m.mmap_anonymous(size, 3)
        m.wq(start + size - 8, 42)
        m.mmap_anonymous(PAGE, 0)
        tracemalloc.start()
        try:
            dest = self.raw(216, start, size, size * 2, 1)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 6 << 20)
        self.assertEqual(m.rq(dest + size - 8), 42)

    def test_large_private_rebind_protection_split_and_checkpoint(self):
        m, size = self.m, 10 << 20
        base = m.mmap_anonymous(size, 3)
        m.protect(base + PAGE, PAGE, 1)
        m.protect(base + PAGE, PAGE, 3)
        m.wq(base + PAGE, 77)
        m.wq(base + size - 8, 88)
        blocker = m.mmap_anonymous(PAGE, 3)
        with patch.object(m, "_copy_mapping", side_effect=AssertionError("unexpected payload copy")):
            target = self.raw(216, base + PAGE, size - PAGE, size, 1)
        self.assertGreater(target, blocker)
        self.assertEqual((m.rq(target), m.rq(target + size - PAGE - 8)), (77, 88))
        self.assertEqual(m.rq(target + size - PAGE), 0)
        self.assertFalse(m.contains(base + PAGE))
        self.assertTrue(m.contains(base))
        checkpoint = RuntimeCheckpoint(Loader(m, self.android))
        m.wq(target, 5)
        checkpoint.restore()
        self.assertEqual(m.rq(target), 77)
        self.assertEqual(self.raw(215, target, size), 0)
        self.assertEqual(self.raw(215, base, PAGE), 0)
        self.assertFalse(m.backend._private)

    def test_large_fixed_failure_restores_destination_without_payload_copy(self):
        m, size = self.m, 8 << 20
        source, dest = m.mmap_anonymous(size, 3), m.mmap_anonymous(size, 3)
        m.wq(source, 42)
        m.wq(dest, 81)
        raw, count = m.backend.raw, 0
        original = raw.mem_map_ptr
        def fail_second(*args):
            nonlocal count
            count += 1
            if count == 2:
                raise MemoryError()
            return original(*args)
        with patch.object(raw, "mem_map_ptr", side_effect=fail_second):
            self.assertEqual(self.raw(216, source, size, size, 3, dest), -12)
        self.assertEqual((m.rq(source), m.rq(dest)), (42, 81))
        self.assertEqual(self.raw(216, source, size, size, 3, dest), dest)
        self.assertEqual(m.rq(dest), 42)
        self.assertFalse(m.contains(source))

    def test_munmap_spans_reservations_holes_and_file_boundaries(self):
        m = self.m
        base = m.mmap_anonymous(2 * PAGE, 0)
        self.android.add_file("/data", b"0000")
        fd = self.android._open("/data", 2)
        mapped = self.raw(222, 0, 4, 3, 1, fd)
        m.write(mapped, b"data")
        last = m.mmap_anonymous(3 * PAGE, 3)
        self.assertEqual(self.raw(215, last, PAGE), 0)
        self.assertEqual(self.raw(215, base + PAGE, 4 * PAGE), 0)
        self.assertEqual(self.raw(215, base + PAGE, 4 * PAGE), 0)
        self.assertEqual(self.android.file_mmaps, [])
        self.assertEqual(self.android.files["/data"]["content"], b"data")
        self.assertEqual(len(m.reservations), 2)
        self.assertEqual(m._reservation(base, PAGE)["size"], PAGE)
        self.assertEqual(m._reservation(last + 2 * PAGE, PAGE)["size"], PAGE)
