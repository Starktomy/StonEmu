from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from stonemu.android import ashmem
from stonemu.android.runtime import Android
from stonemu.batch import timer_period
from stonemu.core.loader import Loader
from stonemu.core.machine import MASK64, Machine, PAGE
from stonemu.errors import ExecutionError
from stonemu.snapshot import RuntimeCheckpoint
from stonemu.workspace import Workspace, create
from .fixtures import elf_image


class RemapTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.android = Android(self.m)

    def remap(self, address, old, new, flags=0, target=0):
        self.m.set_reg(8, 216)
        for i, value in enumerate((address, old, new, flags, target)):
            self.m.set_reg(i, value)
        return self.android.syscall(self.m)

    def test_bionic_export_grows_and_reports_errno(self):
        with tempfile.TemporaryDirectory() as temp, timer_period(sys.platform == "win32"):
            path = Path(temp)
            source = path / "main.so"
            source.write_bytes(elf_image(needed=["libc.so"])[0])
            create(path / "work", source)
            m, android, loader = Workspace(path / "work", strict_elf=True).build()
            loader.initialize("primary")
            libc = loader.images["libc.so"]
            base = m.call(libc.address("mmap"), [0, PAGE, 3, 0x22, -1, 0])
            self.assertNotEqual(base, MASK64)
            m.wq(base, 42)
            for size in (PAGE, 2 * PAGE):
                self.assertEqual(m.call(libc.address("mprotect"), [base, size, 1]), 0)
                self.assertEqual(m.call(libc.address("mprotect"), [base, size, 3]), 0)
                self.assertEqual(m.call(libc.address("mremap"), [base, size, size * 2, 1]), base)
                self.assertEqual(m.rq(base), 42)
                self.assertEqual(m.rq(base + size), 0)
            self.assertEqual(m.call(libc.address("mremap"), [base + 1, PAGE, PAGE, 0]), MASK64)
            self.assertEqual(int.from_bytes(m.read(android.errno, 4), "little"), 22)
            self.assertEqual(m.call(libc.address("munmap"), [base, 4 * PAGE]), 0)

    def test_in_place_rounding_tag_and_shrink(self):
        m = self.m
        addr = m.mmap_anonymous(PAGE, 3)
        m.wq(addr, 123)
        self.assertEqual(self.remap(addr | 0xAB << 56, 42, PAGE + 1), addr)
        self.assertEqual(m.mmap_next, addr + 2 * PAGE)
        self.assertEqual(m.rq(addr), 123)
        self.assertEqual(m.rq(addr + PAGE), 0)
        m.wq(addr + PAGE, 88)
        self.assertEqual(self.remap(addr, 2 * PAGE, PAGE - 1, 1), addr)
        self.assertIsNone(m._reservation(addr + PAGE, 1))
        self.assertFalse(m.contains(addr + PAGE))
        self.assertEqual(self.remap(addr, PAGE, 2 * PAGE), addr)
        self.assertEqual(m.rq(addr + PAGE), 0)
        self.assertEqual(self.remap(addr, 2 * PAGE, 2 * PAGE), addr)

    def test_syscall_import_shifts_arguments_and_sets_errno(self):
        m = self.m
        base = m.mmap_anonymous(PAGE, 3)
        syscall = self.android.resolve("syscall")
        self.assertEqual(m.call(syscall, [216, base, PAGE, 2 * PAGE, 1]), base)
        self.assertEqual(m.call(syscall, [216, base, PAGE, 0, 0]), MASK64)
        self.assertEqual(int.from_bytes(m.read(self.android.errno, 4), "little"), 22)

    def test_executable_fixed_move_invalidates_previous_translation(self):
        m = self.m
        src = m.mmap_anonymous(PAGE, 5)
        dst = m.mmap_anonymous(PAGE, 5)
        m.write(src, bytes.fromhex("e0038052c0035fd6"), force=True)  # mov w0, #31 / ret
        m.write(dst, bytes.fromhex("c0038052c0035fd6"), force=True)
        self.assertEqual(m.call(dst), 30)
        self.assertEqual(self.remap(src, PAGE, PAGE, 3, dst), dst)
        self.assertEqual(m.call(dst), 31)
        self.assertFalse(m.contains(dst, PAGE, 2))

    def test_move_read_only_range_with_exact_budget_and_checkpoint(self):
        m = self.m
        base = m.mmap_anonymous(PAGE, 3)
        m.wq(base, 73)
        m.protect(base, PAGE, 1)
        blocker = m.mmap_anonymous(PAGE, 0)
        cursor = m.mmap_next
        m.max_memory = sum(r.size for r in m.regions)
        self.assertEqual(self.remap(base, PAGE, 2 * PAGE), -12)
        self.assertEqual(self.remap(base, PAGE, 2 * PAGE, 1), -12)
        self.assertEqual(m.mmap_next, cursor)
        self.assertEqual(m.rq(base), 73)
        m.max_memory += PAGE
        checkpoint = RuntimeCheckpoint(Loader(m))
        for _ in range(2):
            self.assertEqual(self.remap(base, PAGE, 2 * PAGE, 1), cursor)
            self.assertEqual(m.rq(cursor), 73)
            self.assertEqual(m.rq(cursor + PAGE), 0)
            self.assertFalse(m.contains(cursor, PAGE, 2))
            self.assertFalse(m.contains(base))
            self.assertIsNone(m._reservation(base, PAGE))
            self.assertIsNotNone(m._reservation(blocker, PAGE))
            checkpoint.restore()
            self.assertEqual(m.rq(base), 73)
            self.assertFalse(m.contains(cursor))

    def test_fixed_shrink_preserves_neighbours_and_rolls_back_map_failure(self):
        m = self.m
        base = m.mmap_anonymous(5 * PAGE, 3)
        for i in range(5):
            m.wq(base + i * PAGE, i + 1)
        target = base + 3 * PAGE
        with patch.object(m.backend, "mem_map", wraps=m.backend.mem_map) as mapper:
            def fail_once(*args):
                mapper.side_effect = None
                raise ExecutionError("backend")
            mapper.side_effect = fail_once
            self.assertEqual(self.remap(base, 2 * PAGE, PAGE, 3, target), -12)
        self.assertEqual([m.rq(base + i * PAGE) for i in range(5)], [1, 2, 3, 4, 5])
        self.assertIsNotNone(m._reservation(base, 5 * PAGE))
        self.assertEqual(self.remap(base, 2 * PAGE, PAGE, 3, target), target)
        self.assertFalse(m.contains(base))
        self.assertEqual([m.rq(base + i * PAGE) for i in range(2, 5)], [3, 1, 5])

    def test_dontunmap_retains_zero_filled_source_without_aliasing(self):
        m = self.m
        addr = m.mmap_anonymous(PAGE, 3)
        m.wq(addr, 41)
        m.max_memory = sum(r.size for r in m.regions)
        self.assertEqual(self.remap(addr, PAGE, PAGE, 5), -12)
        target = m.mmap_anonymous(PAGE, 0)
        m.max_memory += PAGE
        self.assertEqual(self.remap(addr, PAGE, PAGE, 7, target), target)
        self.assertEqual(m.rq(target), 41)
        self.assertEqual(m.rq(addr), 0)
        m.wq(addr, 123)
        self.assertEqual(m.rq(target), 41)

    def test_sparse_move_preserves_inaccessible_data_without_materializing_holes(self):
        m = self.m
        size = 1 << 39
        addr = m.mmap_anonymous(size, 0)
        m.protect(addr + PAGE, PAGE, 3)
        m.wq(addr + PAGE, 42)
        m.protect(addr + PAGE, PAGE, 0)
        m.mmap_anonymous(PAGE, 0)
        dest = m.mmap_next
        self.assertEqual(self.remap(addr, size, 2 * size, 1), dest)
        self.assertFalse(m.contains(dest))
        self.assertFalse(m.contains(dest + PAGE, PAGE, 1))
        self.assertFalse(m.contains(dest + size))
        m.protect(dest + PAGE, PAGE, 1)
        self.assertEqual(m.rq(dest + PAGE), 42)

    def test_invalid_bounds_and_permissions_have_no_side_effects(self):
        m = self.m
        addr = m.mmap_anonymous(2 * PAGE, 3)
        m.protect(addr, PAGE, 1)
        for args in ((addr + 1, PAGE, PAGE), (addr, 0, PAGE), (addr, PAGE, 0),
                     (addr, PAGE, MASK64), (addr, PAGE, PAGE, 2),
                     (addr, PAGE, PAGE, 4), (addr, PAGE, 42, 5), (addr, PAGE, PAGE, 8),
                     (addr, PAGE, PAGE, 3, addr), (addr, PAGE, PAGE, 3, addr + 1),
                     (addr, PAGE, PAGE, 3, (1 << 60) + addr + PAGE)):
            self.assertEqual(self.remap(*args), -22, args)
        self.assertEqual(self.remap(m.heap, PAGE, 2 * PAGE), -14)
        self.assertEqual(self.remap(addr, 2 * PAGE, 3 * PAGE, 1), -14)
        self.assertEqual(self.remap(addr, PAGE, PAGE, 3, m.stack), -12)
        m.mmap_limit = m.mmap_next
        self.assertEqual(self.remap(addr + PAGE, PAGE, 2 * PAGE, 1), -12)
        self.assertTrue(m.contains(addr, PAGE, 1))
        self.assertTrue(m.contains(addr + PAGE, PAGE, 3))

    def test_backed_mapping_bounds_and_deliberate_fixed_replacement(self):
        m = self.m
        self.android.add_file("/data", b"file")
        fd = self.android._open("/data", 0)
        self.android.fds[70] = {"file": {"ashmem": dict(ashmem.new_area(), size=PAGE)}}
        for handle, flags in ((fd, 2), (70, 1), (70, 2)):
            anon = m.mmap_anonymous(PAGE, 3)
            m.wq(anon, 123)
            for i, value in enumerate((0, 4, 1, flags, handle, 0)):
                m.set_reg(i, value)
            m.set_reg(8, 222)
            addr = self.android.syscall(m)
            self.assertGreater(addr, 0)
            self.assertEqual(self.remap(addr, PAGE, 2 * PAGE, 1), -95)
            self.assertEqual(m.read(addr, 4), b"file" if handle == fd else bytes(4))
            self.assertEqual(self.remap(anon, PAGE, PAGE, 3, addr), addr)
            self.assertEqual(m.rq(addr), 123)
            self.assertEqual(m._reservation(addr, PAGE)["backing"], "anonymous")
            self.assertEqual(self.android.file_mmaps, [])

    def test_fixed_and_maymove_use_free_ranges_inside_the_layout(self):
        m = self.m
        base = m.mmap_base
        m.mmap_limit = base + 5 * PAGE
        addr = m.mmap_anonymous(PAGE, 3)
        m.wq(addr, 87)
        top = base + 4 * PAGE
        self.assertEqual(self.remap(addr, PAGE, PAGE, 3, base - PAGE), -12)
        self.assertEqual(self.remap(addr, PAGE, PAGE, 3, top), top)
        self.assertEqual(m.rq(top), 87)
        self.assertEqual(m.mmap_next, m.mmap_limit)
        self.assertEqual(self.remap(top, PAGE, 4 * PAGE, 1), base)
        self.assertEqual(m.rq(base), 87)
        self.assertFalse(m.contains(top))
        self.assertEqual(m.mmap_anonymous(PAGE, 3), top)
        self.assertEqual(m.rq(top), 0)
