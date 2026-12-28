import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest

from stonemu.core.elf import Elf, android_rela
from stonemu.core.loader import MAX_IMAGES, Loader
from stonemu.core.machine import Machine, PAGE, Region
from stonemu.android.runtime import Android
from stonemu.runtime_patches import apply_library_patches, validate_library_patches
from stonemu.errors import ArtifactError, ExecutionError, Unsupported
from stonemu.io import child_path, digest, integer, load_json, write_json
from stonemu.snapshot import capture, restore
from stonemu.workspace import Workspace, create
from .fixtures import elf_image, sleb


class ElfTests(unittest.TestCase):
    def test_libdl_publishes_guest_shadow_on_late_load(self):
        # AArch64 __cfi_init stores the table address in its writable page and returns the slot.
        code = struct.pack("<IIII", 0xB0000028, 0xF9000100, 0xAA0803E0, 0xD65F03C0)
        raw, at = elf_image(export="__cfi_init", soname="libdl.so", code=code)
        m = Machine()
        loader = Loader(m)
        libdl = loader.add("libdl.so", Elf(raw), 0x40000000)
        loader.relocate()
        self.assertIsNone(loader.cfi_shadow)
        raw, at = elf_image(export="__cfi_check", soname="late.so")
        raw = bytearray(raw)
        struct.pack_into("<Q", raw, 0x1A00 + 24 + 8, 0x2000)
        loader._drive(loader.load_more([("late", Elf(bytes(raw)), "/system/lib64/late.so")]))
        shadow = loader.cfi_shadow
        self.assertEqual(m.rq(libdl.base + at["data"]), shadow)
        self.assertFalse(m.contains(libdl.base + at["data"], 8, 2))
        late = loader.images["late"]
        slot = shadow + (late.base >> 18) * 2
        value = struct.unpack("<H", m.read(slot, 2))[0]
        self.assertEqual(late.base + (1 << 18) - ((value - 2) << 12), late.address("__cfi_check"))
        self.assertEqual(m.read(slot + 2, 2), b"\0\0")
        self.assertFalse(m.contains(slot, 2, 2))

    def test_different_layouts_and_biases(self):
        for layout, bias in ((0, 0x1000000), (1, 0x60000000), (2, 0x123400000)):
            with self.subTest(layout=layout):
                raw, addresses = elf_image(layout=layout)
                elf = Elf(raw)
                m = Machine()
                loader = Loader(m)
                image = loader.add("main", elf, bias)
                loader.relocate()
                self.assertEqual(elf.file_offset(addresses["entry"]), 0x400)
                self.assertEqual(m.rq(bias + addresses["reloc"]), bias + addresses["entry"])
                self.assertEqual(m.read(bias + addresses["data"] + 0x2000, 64), bytes(64))
                self.assertEqual(m.call(image.address("add_one"), [41]), 42)
                with self.assertRaises(ArtifactError):
                    loader.relocate()

    def test_constructor_budgets_and_diagnostics(self):
        raw, at = elf_image(constructors=True, code=bytes.fromhex("00000014"))  # b .
        m = Machine()
        loader = Loader(m)
        image = loader.add("spin", Elf(raw), 0x10000000)
        loader.relocate()
        for reason, opts in (("instruction_budget", dict(max_instructions=64)),
                             ("timeout", dict(timeout=0.005, max_instructions=500_000_000)),
                             ("initialization_timeout", dict(total_timeout=1e-10))):
            with self.assertRaises(ExecutionError) as caught:
                loader.initialize("spin", **opts)
            report = loader.initialization_reports[-1]
            self.assertEqual(report, caught.exception.report)
            self.assertEqual(report["stop_reason"], reason)
            self.assertEqual(report["image"], "spin")
            self.assertEqual(report["rva"], hex(at["entry"]))
            self.assertFalse(image.initializing or image.initialized)
            self.assertNotIn("elapsed_ms", report)
        m.write(image.base + at["entry"], bytes.fromhex("c0035fd6"), force=True)
        m.flush()
        loader.initialize("spin", profile=True)
        report = loader.initialization_reports[-1]
        self.assertEqual(report["stop_reason"], "return")
        self.assertGreaterEqual(report["elapsed_ms"], 0)
        self.assertEqual(len(loader.initialization_reports), 4)

    def test_multi_library_resolution(self):
        main, ma = elf_image(imports=["provider"], needed=["dep.so"])
        dep, da = elf_image(layout=1, export="provider", soname="dep.so", gnu_hash=True)
        m = Machine()
        loader = Loader(m)
        loader.add("main", Elf(main), 0x10000000)
        provider = loader.add("dep", Elf(dep), 0x20000000)
        loader.relocate()
        self.assertEqual(m.rq(0x10000000 + ma["got"]), provider.address("provider"))
        self.assertEqual(loader.missing_dependencies, [])
        self.assertEqual(m.call(m.rq(0x10000000 + ma["got"]), [7]), 8)

    def test_strict_unresolved_import_and_data(self):
        raw, at = elf_image(imports=["unknown"])
        m = Machine()
        runtime = Android(m)
        loader = Loader(m, runtime)
        loader.add("main", Elf(raw), 0x10000000)
        loader.relocate()
        with self.assertRaisesRegex(ExecutionError, "unmodeled import: unknown"):
            m.call(m.rq(0x10000000 + at["got"]))
        self.assertFalse(m.last_report["ok"])
        changed = bytearray(raw)
        struct.pack_into("<B", changed, 0x1A00 + 24 + 4, 0x11)
        loader = Loader(Machine(), runtime)
        loader.add("bad", Elf(bytes(changed)), 0x30000000)
        with self.assertRaisesRegex(Unsupported, "data symbol"):
            loader.relocate()

    def test_unsupported_relocation_and_ifunc(self):
        raw, _ = elf_image(imports=["x"], kind=1033)
        m = Machine()
        loader = Loader(m, Android(m))
        loader.add("x", Elf(raw), 0x10000000)
        with self.assertRaisesRegex(Unsupported, "1033"):
            loader.relocate()
        raw, _ = elf_image(ifunc=True)
        loader = Loader(Machine())
        image = loader.add("x", Elf(raw), 0x20000000)
        with self.assertRaisesRegex(Unsupported, "IFUNC"):
            image.address("add_one")

    def test_bad_headers_ranges(self):
        raw, _ = elf_image()
        for size in (0, 7, 63, 100, 4096):
            with self.subTest(size=size), self.assertRaises(ArtifactError):
                Elf(raw[:size])
        elf = Elf(raw)
        self.assertFalse(elf.contains(-1, 0))
        with self.assertRaises(ArtifactError):
            elf.at(0x2000, -1)
        with self.assertRaises(ArtifactError):
            elf.at(0x7000 + 0x2000, 1)
        relro = bytearray(raw)
        struct.pack_into("<H", relro, 56, 4)
        struct.pack_into("<IIQQQQQQ", relro, 64 + 3 * 56, 0x6474E552, 4,
                         len(relro) - 16, 0, 0, 64, 64, 1)
        parsed = Elf(bytes(relro))
        self.assertTrue(any(s.kind == 0x6474E552 and s.offset + s.filesz > len(relro)
                            for s in parsed.segments))
        bad_load = bytearray(raw)
        struct.pack_into("<Q", bad_load, 64 + 8, len(bad_load) - 8)
        with self.assertRaisesRegex(ArtifactError, "outside artifact"):
            Elf(bytes(bad_load))

    def test_provider_index_cache_weak_precedence_and_add_invalidation(self):
        weak, _ = elf_image(export="provider")
        changed = bytearray(weak)
        struct.pack_into("<B", changed, 0x1A00 + 24 + 4, 0x22)  # STB_WEAK | STT_FUNC
        m = Machine()
        loader = Loader(m)
        self.assertIsNone(loader._find_provider("provider"))
        loader.add("weak", Elf(bytes(changed)), 0x10000000)
        self.assertEqual(loader._find_provider("provider")[0].key, "weak")
        strong, _ = elf_image(layout=1, export="provider")
        loader.add("strong", Elf(strong), 0x20000000)
        self.assertEqual(loader._find_provider("provider")[0].key, "strong")

    def test_android_aps2(self):
        info = 1027
        packed = b"APS2" + b"".join(sleb(i) for i in (3, 0x1000, 2, 15, 8, info, 42, 1, 8, 8, info, -2))
        rows = android_rela(packed)
        self.assertEqual([(r.offset, r.addend) for r in rows], [(0x1008, 42), (0x1010, 42), (0x1018, 40)])
        for invalid in (b"APS2", packed[:-1], packed + b"\0", b"APS2" + b"\x80" * 11):
            with self.subTest(raw=invalid), self.assertRaises(ArtifactError):
                android_rela(invalid)

    def test_symbol_version_matching(self):
        def versions(raw, at, *, defined):
            changed = bytearray(raw)
            names = b"\0provider\0dep.so\0VER_A\0VER_B\0"
            changed[0x1800:0x1800 + len(names)] = names
            struct.pack_into("<I", changed, 0x1A00 + 24, 1)
            tags = [(5, at["data"] + 0x800), (10, len(names)), (6, at["data"] + 0xA00), (11, 24),
                    (4, at["data"] + 0x600), (14, 10), (0x6FFFFFF0, at["data"] + 0x700)]
            if defined:
                tags += [(0x6FFFFFFC, at["data"] + 0x720), (0x6FFFFFFD, 1)]
                struct.pack_into("<HHHHIII", changed, 0x1720, 1, 0, 2, 1, 0, 20, 0)
                struct.pack_into("<II", changed, 0x1734, 17, 0)
                struct.pack_into("<HH", changed, 0x1700, 0, 2)
            else:
                tags += [(0x6FFFFFFE, at["data"] + 0x720), (0x6FFFFFFF, 1),
                         (7, at["data"] + 0xC00), (8, 24), (9, 24)]
                struct.pack_into("<HHIII", changed, 0x1720, 1, 1, 10, 16, 0)
                struct.pack_into("<IHHII", changed, 0x1730, 0, 0, 2, 17, 0)
                struct.pack_into("<HHH", changed, 0x1700, 0, 2, 0)
                struct.pack_into("<QQq", changed, 0x1C00, at["got"], (1 << 32) | 1026, 0)
            tags.append((0, 0))
            struct.pack_into("<QQ", changed, 176 + 32, len(tags) * 16, len(tags) * 16)
            for i, pair in enumerate(tags):
                struct.pack_into("<qQ", changed, at["dynamic_offset"] + i * 16, *pair)
            return bytes(changed)
        main, ma = elf_image(imports=["provider"], relative=False)
        dep, da = elf_image(layout=1, export="provider", relative=False)
        main, dep = Elf(versions(main, ma, defined=False)), Elf(versions(dep, da, defined=True))
        m = Machine()
        loader = Loader(m)
        loader.add("main", main, 0x10000000)
        image = loader.add("dep", dep, 0x20000000)
        loader.relocate()
        self.assertEqual(m.rq(0x10000000 + ma["got"]), image.address("provider"))
        self.assertIsNone(loader.resolve("provider", version={"name": "VER_B"})[0])

        m = Machine()
        loader = Loader(m)
        loader.add("main", main, 0x10000000)
        different = Elf(elf_image(export="provider", soname="other.so")[0])
        loader.add("other", different, 0x20000000)
        version = {"name": "VER_A", "library": "dep.so"}
        self.assertIsNone(loader.resolve("provider", version=version)[0])
        plain = Elf(elf_image(export="provider", soname="dep.so")[0])
        image = loader.add("dep", plain, 0x30000000)
        loader.relocate()
        self.assertEqual(m.rq(0x10000000 + ma["got"]), image.address("provider"))
        self.assertIsNone(loader.resolve("provider", version={"name": "VER_A"})[0])
        self.assertIn("unversioned-provider", [b.get("resolution") for b in loader.bindings])

        # The defining DSO can have a version table and still export a global
        # symbol without a version, as the Android 13 libz does for adler32.
        raw = bytearray(versions(elf_image(layout=1, export="provider", relative=False)[0], da, defined=True))
        struct.pack_into("<H", raw, 0x1702, 1)
        m = Machine()
        loader = Loader(m)
        image = loader.add("dep", Elf(bytes(raw)), 0x20000000)
        self.assertIsNone(loader.resolve("provider", version=version)[0])
        self.assertEqual(loader.resolve("provider", version={"name": "VER_B", "library": "dep.so"})[0],
                         image.address("provider"))

    def test_ifunc_resolver_relocation(self):
        raw, at = elf_image(imports=["provider"], export="provider", ifunc=True)
        fixed = bytearray(raw)
        # Resolver returns absolute target base+0x2300 from an inline literal.
        fixed[0x400:0x410] = struct.pack("<IIQ", 0x58000040, 0xD65F03C0, 0x10002300)
        fixed[0x300:0x308] = bytes.fromhex("001c0091c0035fd6")  # add x0,x0,#7; ret
        m = Machine()
        loader = Loader(m)
        loader.add("ifunc", Elf(bytes(fixed)), 0x10000000)
        loader.relocate()
        got = m.rq(0x10000000 + at["got"])
        self.assertEqual(got, 0x10002300)
        self.assertEqual(m.call(got, [10]), 17)
        self.assertEqual(loader.resolve("provider")[0], 0x10002300)
        self.assertEqual(len(loader.ifunc_cache), 1)

    def test_ifunc_resolver_relocation_with_addend(self):
        dep, _ = elf_image(export="provider", soname="dep.so", ifunc=True, relative=False)
        fixed = bytearray(dep)
        # IFUNC resolver for provider returns absolute target 0x20002300.
        fixed[0x400:0x410] = struct.pack("<IIQ", 0x58000040, 0xD65F03C0, 0x20002300)
        # Target function at base 0x20000000 + code_va 0x2000 + file offset 0x300:
        # add x0, x0, #7 ; ret
        fixed[0x300:0x308] = bytes.fromhex("001c0091c0035fd6")
        main, ma = elf_image(imports=["provider"], needed=["dep.so"], relative=False)
        changed_main = bytearray(main)
        # GLOB_DAT/JUMP_SLOT relocation with a non-zero addend.
        struct.pack_into("<QQq", changed_main, 0x1C00, ma["got"], (1 << 32) | 1026, 0x10)
        m = Machine()
        loader = Loader(m)
        loader.add("main", Elf(bytes(changed_main)), 0x10000000)
        loader.add("dep", Elf(bytes(fixed)), 0x20000000)
        loader.relocate()
        self.assertEqual(m.rq(0x10000000 + ma["got"]), 0x20002310)
        self.assertEqual(m.call(0x20002300, [10]), 17)
        bindings = [b for b in loader.bindings if b.get("ifunc_addend")]
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["ifunc_value"], hex(0x20002310))

    def test_ifunc_relative_relocations_use_place_and_signed_range(self):
        for kind, width in ((260, 8), (261, 4)):
            with self.subTest(kind=kind):
                raw, at = elf_image(imports=["provider"], export="provider", ifunc=True,
                                    relative=False, kind=kind)
                fixed = bytearray(raw)
                base = 0x140000000
                fixed[0x400:0x410] = struct.pack("<IIQ", 0x58000040, 0xD65F03C0, base + 0x2300)
                struct.pack_into("<q", fixed, 0x1C10, -16)
                m = Machine()
                loader = Loader(m)
                loader.add("ifunc", Elf(bytes(fixed)), base)
                loader.relocate()
                value = int.from_bytes(m.read(base + at["got"], width), "little", signed=True)
                self.assertEqual(value, 0x2300 - 16 - at["got"])

    def test_static_tls_relocation_and_initial_image(self):
        raw, at = elf_image(relative=False, imports=["unused"])
        changed = bytearray(raw)
        struct.pack_into("<H", changed, 56, 4)
        struct.pack_into("<IIQQQQQQ", changed, 64 + 3 * 56, 7, 4, 0x1900,
                         at["data"] + 0x900, at["data"] + 0x900, 8, 16, 8)
        changed[0x1900:0x1908] = b"TLSVALUE"
        struct.pack_into("<QQq", changed, 0x1C00, at["data"] + 0xE00, 1030, 0)
        m = Machine()
        loader = Loader(m)
        image = loader.add("tls", Elf(bytes(changed)), 0x10000000)
        loader.relocate()
        self.assertEqual(image.tls_offset, 0x3040)
        self.assertEqual(m.read(m.tls + 0x3040, 16), b"TLSVALUE" + bytes(8))
        self.assertEqual(m.rq(0x10000000 + at["data"] + 0xE00), 0x3040)

    def test_relr_bitmap(self):
        raw, at = elf_image(relative=False)
        changed = bytearray(raw)
        tags = [(36, at["data"] + 0xC00), (35, 16), (37, 8), (0, 0)]
        for i, row in enumerate(tags):
            struct.pack_into("<qQ", changed, at["dynamic_offset"] + i * 16, *row)
        struct.pack_into("<QQ", changed, 0x1C00, at["data"] + 0xE00, 0b1011)
        for off in (0x1E00, 0x1E08, 0x1E18):
            struct.pack_into("<Q", changed, off, 7)
        m = Machine()
        loader = Loader(m)
        loader.add("relr", Elf(bytes(changed)), 0x10000000)
        loader.relocate()
        self.assertEqual([m.rq(0x10000000 + at["data"] + n) for n in (0xE00, 0xE08, 0xE18)], [0x10000007] * 3)


class MachineTests(unittest.TestCase):
    def setUp(self):
        self.m = Machine()
        self.m.map(0x100000, 4096, 5, "code")

    def test_short_pt_dynamic_filesz_tolerates_bionic_overrun_and_records_it(self):
        raw, _ = elf_image(needed=["libdl.so"])
        changed = bytearray(raw)
        dynamic_phdr = 64 + 2 * 56
        struct.pack_into("<Q", changed, dynamic_phdr + 32, 16)  # p_filesz covers only one entry
        with self.assertRaisesRegex(ArtifactError, "unterminated dynamic table"):
            Elf(bytes(changed), strict_dynamic=True)
        elf = Elf(bytes(changed))
        self.assertIsNotNone(elf.dynamic_overrun)
        self.assertEqual(elf.dynamic_overrun["declared_filesz"], 16)
        self.assertGreater(elf.dynamic_overrun["actual_size"], 16)
        self.assertGreaterEqual(elf.dynamic_overrun["extra_entries"], 1)
        self.assertIn("libdl.so", elf.needed)
        m = Machine()
        loader = Loader(m)
        loader.add("short", elf, 0x10000000)
        self.assertEqual(m.substitutions[-1]["kind"], "dynamic-table-overrun")
        self.assertEqual(m.substitutions[-1]["declared_filesz"], 16)
        struct.pack_into("<Q", changed, dynamic_phdr + 32, elf.dynamic_overrun["actual_size"] - 1)
        self.assertEqual(Elf(bytes(changed)).summary()["dynamic_overrun"]["extra_entries"], 1)
        with self.assertRaisesRegex(ArtifactError, "truncated PT_DYNAMIC"):
            Elf(bytes(changed), strict_dynamic=True)
        struct.pack_into("<Q", changed, dynamic_phdr + 16, 0x8100)
        with self.assertRaisesRegex(ArtifactError, "unterminated dynamic table"):
            Elf(bytes(changed))

    def test_dynamic_scan_respects_entry_limit_and_load_end(self):
        raw, at = elf_image()
        for count, limit in ((65536, 65537), (4, 4)):
            changed = bytearray(raw)
            start = at["dynamic_offset"]
            changed[start:] = struct.pack("<qQ", 42, 1) * count + bytes(16)
            size = start - 0x1000 + limit * 16
            struct.pack_into("<QQ", changed, 120 + 32, size, size)
            struct.pack_into("<Q", changed, 176 + 32, 16)
            with self.assertRaisesRegex(ArtifactError, "unterminated dynamic table"):
                Elf(bytes(changed))

    def test_event_overflow_aggregates_outside_call_budget(self):
        m = Machine(max_events=2)
        m.map(0x100000, PAGE, 5, "code")
        m.write(0x100000, bytes.fromhex("c0035fd6"), force=True)  # ret
        stub = m.stub("stub", lambda machine: None)
        m.event("a")
        m.event("b")
        m.event("a")
        m.event("c")
        self.assertEqual([event["kind"] for event in m.events], ["a", "b"])
        self.assertEqual(m.event_overflow, {"a": 1, "c": 1})
        self.assertEqual(m.event_total, 4)
        m.call(stub)
        self.assertEqual(m.last_report["events"], [])
        self.assertEqual(m.last_report["events_overflow"], {"import": 1})

    def test_call_nested_stack_and_typed_float_arguments(self):
        m = self.m
        sp = m.stack + m.stack_size - 0x10000
        # ldr x0,[sp,#8]; add x0,x0,x1; ret
        m.write(0x100000, bytes.fromhex("e00740f90000018bc0035fd6"), force=True)
        result = m.call_nested(0x100000, list(range(1, 9)) + [100, 200],
                               stack_pointer=sp, max_instructions=10)
        self.assertEqual(result, 202)
        # ldr x0,[sp]; ret -- reads a spilled double bit pattern.
        m.write(0x100000, bytes.fromhex("e00340f9c0035fd6"), force=True)
        args = [("d", i + 0.5) for i in range(9)]
        result = m.call_nested(0x100000, args, stack_pointer=sp, max_instructions=10)
        self.assertEqual(result, struct.unpack("<Q", struct.pack("<d", 8.5))[0])
        for bad in ([("q", 1)], [("x", "no")], [("f", float("inf"))],
                    [("f", 1e100)], [("d", 10**400)], [1] * 65):
            with self.subTest(bad=str(bad)[:24]), self.assertRaises(ArtifactError):
                m.call_nested(0x100000, bad, stack_pointer=sp, max_instructions=10)

    def test_timeout_invalid_read_and_bad_branch(self):
        self.m.write(0x100000, bytes.fromhex("00000014"), force=True)
        with self.assertRaisesRegex(ExecutionError, "budget|timeout"):
            self.m.call(0x100000, max_instructions=50)
        self.m.write(0x100000, bytes.fromhex("000040f9c0035fd6"), force=True)
        with self.assertRaisesRegex(ExecutionError, "invalid memory"):
            self.m.call(0x100000, [0x1234])
        self.m.write(0x100000, bytes.fromhex("00001fd6"), force=True)
        with self.assertRaisesRegex(ExecutionError, "invalid memory"):
            self.m.call(0x100000, [0x1234])

    def test_call_event_budget_is_scoped_and_restored(self):
        m = Machine()
        m.map(0x100000, PAGE, 5, "code")
        m.write(0x100000, bytes.fromhex("c0035fd6"), force=True)
        old_limit = m.max_events
        emitted = []

        def callback(machine, address):
            emitted.append(1)
            machine.event("probe-event")
            machine.event("probe-event-2")

        m.add_probe(0x100000, callback)
        with self.assertRaisesRegex(ExecutionError, "event budget exceeded"):
            m.call(0x100000, event_budget=1)
        self.assertEqual(m.max_events, old_limit)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(sum(1 for e in m.events if e.get("kind") == "probe-event"), 1)
        for bad in (0, -1, True, 1.5, "3"):
            with self.assertRaises(ArtifactError):
                m.call(0x100000, event_budget=bad)

    def test_patch_and_probe_flush(self):
        self.m.write(0x100000, bytes.fromhex("00040091c0035fd6"), force=True)
        self.assertEqual(self.m.call(0x100000, [4]), 5)
        seen = []
        callback = lambda m, address: seen.append(address)
        self.m.add_probe(0x100000, callback)
        self.m.write(0x100000, bytes.fromhex("00080091c0035fd6"), force=True)
        self.assertEqual(self.m.call(0x100000, [4]), 6)
        self.assertEqual(seen, [0x100000])
        self.m.remove_probe(0x100000, callback)
        self.m.call(0x100000)
        self.assertEqual(len(seen), 1)

    def test_trace_mode_probe_and_report(self):
        m = Machine(trace=True)
        m.map(0x100000, 4096, 5, "code")
        m.write(0x100000, bytes.fromhex("00040091c0035fd6"), force=True)
        seen = []
        m.add_probe(0x100000, lambda machine, address: seen.append(address))
        self.assertEqual(m.call(0x100000, [4], max_instructions=100), 5)
        self.assertEqual(seen, [0x100000])
        self.assertTrue(m.last_report["trace_enabled"])
        self.assertEqual(m.last_report["instructions"], 2)
        self.assertEqual(len(m.last_report["recent"]), 2)

    def test_call_nested_inside_stub_runs_isolated_and_propagates_memory(self):
        from unicorn import arm64_const as arm
        m = self.m
        m.map(0x110000, PAGE, 3, "data")
        # str x1,[x0]; mov w0,#42; ret
        m.write(0x100000, bytes.fromhex("010000f940058052c0035fd6"), force=True)
        # stp x29,x30,[sp,#-16]!; mov w0,#1; blr x1; ldp x29,x30,[sp],#16; add w0,w0,#1; ret
        m.write(0x100200, bytes.fromhex("fd7bbfa92000805220003fd6fd7bc1a800040011c0035fd6"), force=True)
        calls = []

        def callback(machine):
            sp = machine.backend.reg_read(arm.UC_ARM64_REG_SP)
            value = machine.call_nested(0x100000, [0x110000, 0x99], max_instructions=50,
                                        stack_pointer=(sp - 0x800) & ~0xF)
            calls.append(value)
            return value

        stub = m.stub("nested-test", callback)
        result = m.call(0x100200, registers={arm.UC_ARM64_REG_X1: stub}, max_instructions=100)
        self.assertEqual(result, 43)
        self.assertEqual(calls, [42])
        self.assertEqual(m.rq(0x110000), 0x99)
        self.assertTrue(m.last_report["ok"])
        self.assertNotIn("isolated", m.last_report)
        self.assertEqual(m.nested_reports[-1]["return_value"], "0x2a")
        self.assertTrue(m.nested_reports[-1]["isolated"])
        self.assertIs(m.last_nested_report, m.nested_reports[-1])

    def test_add_code_hook_flushes_translation_cache_and_remove(self):
        m = self.m
        m.write(0x100000, bytes.fromhex("00040091c0035fd6"), force=True)
        self.assertEqual(m.call(0x100000, [4]), 5)
        hits = []
        handle = m.add_code_hook(lambda uc, address, size, user: hits.append(address),
                                 begin=0x100000, end=0x100000)
        self.assertEqual(m.call(0x100000, [4]), 5)
        self.assertEqual(hits, [0x100000])
        m.remove_hook(handle)
        hits.clear()
        self.assertEqual(m.call(0x100000, [4]), 5)
        self.assertEqual(hits, [])
        with self.assertRaises(ArtifactError):
            m.add_code_hook(None)

    def test_nested_protection_changes_and_hidden_contents(self):
        from unicorn import arm64_const as arm
        m = self.m
        page = m.mmap_anonymous(PAGE, 3)
        m.wq(page, 19)
        m.protect(page, PAGE, 0)

        def child(machine):
            machine.protect(page, PAGE, 3)
            machine.wq(page, machine.rq(page) + 1)
            machine.protect(page, PAGE, 1)
            return 9

        entry = m.stub("child", child)
        outer = m.stub("parent", lambda vm: vm.call_nested(
            entry, stack_pointer=vm.backend.reg_read(arm.UC_ARM64_REG_SP) - 4096))
        self.assertEqual(m.call(outer), 9)
        self.assertEqual(m.rq(page), 20)
        self.assertFalse(m.contains(page, PAGE, 2))

    def test_suppressed_events_still_consume_explicit_budget(self):
        m = self.m
        m.configure_events(mute_kinds="import", aggregate_kinds="other")
        entry = m.stub("muted", lambda machine: machine.event("other"))
        with self.assertRaisesRegex(ExecutionError, "event budget"):
            m.call(entry, event_budget=1)

    def test_enable_trace_recent_ring_and_capacity(self):
        m = Machine(trace=False)
        m.map(0x100000, PAGE, 5, "code")
        m.write(0x100000, bytes.fromhex("00040091c0035fd6"), force=True)
        self.assertEqual(m.call(0x100000, [4]), 5)
        self.assertFalse(m.last_report["trace_enabled"])
        m.enable_trace(max_recent=1)
        self.assertEqual(m.call(0x100000, [4]), 5)
        self.assertTrue(m.last_report["trace_enabled"])
        self.assertEqual(m.last_report["instructions"], 2)
        self.assertEqual(len(m.recent), 1)
        m.set_recent_capacity(8)
        self.assertEqual(m.recent.maxlen, 8)
        with self.assertRaises(ArtifactError):
            m.enable_trace(max_recent=0)
        with self.assertRaises(ArtifactError):
            m.set_recent_capacity(-1)

    def test_event_mute_and_aggregate_policy(self):
        m = self.m
        m.write(0x100000, bytes.fromhex("c0035fd6"), force=True)
        stub = m.stub("free", lambda machine: None)
        m.configure_events(mute_imports=("free",), aggregate_kinds=("probe-event",))
        m.event("probe-event", detail=1)
        m.call(stub)
        report = m.last_report
        self.assertEqual(report["event_aggregates"], {"import:free": 1})
        self.assertEqual([event for event in report["events"] if event["kind"] == "import"], [])
        self.assertEqual(m.event_aggregates["event:probe-event"], 1)
        self.assertEqual([event for event in m.events if event["kind"] == "probe-event"], [])
        m.configure_events(mute_kinds=("probe-event",))
        m.event("probe-event")
        self.assertEqual(m.event_aggregates["event:probe-event"], 2)
        with self.assertRaises(ArtifactError):
            m.configure_events(mute_kinds=("",))

    def test_bionic_tls_slots_and_thread_fields(self):
        m = self.m
        m.configure_thread(4321)
        self.assertEqual(m.uc.reg_read(__import__("unicorn").arm64_const.UC_ARM64_REG_TPIDR_EL0), m.tls)
        self.assertEqual(m.rq(m.tls - 8), m.bionic_tls)
        self.assertEqual(m.rq(m.tls), m.dtv)
        self.assertEqual(m.rq(m.tls + 8), m.thread)
        self.assertEqual(m.rq(m.tls + 0x28), 0xF123456789ABCDEF)
        self.assertEqual(m.rq(m.thread + 0x2F8), m.bionic_tls)
        self.assertEqual(struct.unpack("<II", m.read(m.thread + 0x10, 8)), (4321, 4321))
        with self.assertRaises(ArtifactError):
            m.configure_thread(-1)

    def test_sparse_mmap_reservation_commit_protect_unmap(self):
        m = Machine()
        base = m.mmap_anonymous(0x210000000, 0)
        self.assertFalse(m.contains(base, 0x1000))
        m.protect(base, 0x2000, 0)  # no-op on a PROT_NONE reservation
        self.assertFalse(m.contains(base, PAGE))
        m.protect(base, 0x2000, 3)
        self.assertTrue(m.contains(base, 0x2000, 3))
        self.assertFalse(m.contains(base + 0x2000, PAGE))
        m.write(base, b"mmap")
        self.assertEqual(m.read(base, 4), b"mmap")
        m.protect(base, 0x2000, 1)
        self.assertEqual(m.read(base, 4), b"mmap")
        with self.assertRaises(ExecutionError):
            m.write(base, b"x")
        m.unmap(base, PAGE)
        self.assertFalse(m.contains(base, PAGE))
        self.assertTrue(m.contains(base + PAGE, PAGE, 1))
        with self.assertRaises(ExecutionError):
            m.unmap(0x100000, PAGE)

    def test_region_index_adjacent_regions_and_invalidation(self):
        m = Machine()
        m.map(0x500000, PAGE, 1, "read")
        m.map(0x501000, PAGE, 3, "rw")
        self.assertTrue(m.contains(0x500000, 2 * PAGE, 1))
        self.assertTrue(m.contains(0x500000, 2 * PAGE))
        self.assertFalse(m.contains(0x500000, 2 * PAGE, 2))
        m.protect(0x500000, PAGE, 3)
        self.assertTrue(m.contains(0x500000, 2 * PAGE, 2))
        m.protect(0x500000, PAGE, 0)
        self.assertFalse(m.contains(0x500000, PAGE, 1))

    def test_heap_and_permissions(self):
        ptr = self.m.alloc(b"hello\0")
        self.assertEqual(self.m.cstr(ptr), b"hello")
        self.m.free(ptr)
        with self.assertRaises(ExecutionError):
            self.m.free(ptr)
        self.assertEqual(self.m.alloc(6), ptr)
        with self.assertRaises(ExecutionError):
            self.m.alloc(1 << 40)
        with self.assertRaises(ExecutionError):
            self.m.write(0x100000, b"x")
        with self.assertRaises(ArtifactError):
            self.m.map(0x100000, 4096, 3, "collision")

    def test_import_stub_tail_call(self):
        m = Machine()
        m.map(0x200000, PAGE, 5, "target")
        m.write(0x200000, bytes.fromhex("e0038052c0035fd6"), force=True)  # mov w0,#31; ret
        stub = m.stub("proxy", lambda machine: machine.tail_call(0x200000))
        self.assertEqual(m.call(stub, [5]), 31)

    def test_discard_pages_inside_reservation(self):
        m = Machine()
        base = m.mmap_anonymous(0x2000, 0)
        m.protect(base, 0x2000, 3)
        m.write(base, b"ABCDEFGH")
        m.discard_pages(base, PAGE)
        self.assertEqual(m.read(base, 8), bytes(8))
        with self.assertRaises(ExecutionError):
            m.discard_pages(PAGE, PAGE)

    def test_library_patch_validation_apply_and_mismatch(self):
        raw, _ = elf_image()
        elf = Elf(raw)
        m = Machine()
        loader = Loader(m)
        loader.add("lib", elf, 0x10000000)
        loader.relocate()
        patches = [{
            "library_sha256": elf.sha256, "soname": "test.so", "source": "fixture",
            "reason": "test patch",
            "replacements": [{"rva": "0x2400", "expected": "00040091", "replacement": "1f2003d5"}],
        }]
        validate_library_patches(patches)
        apply_library_patches(m, loader, patches)
        self.assertEqual(m.read(0x10002400, 4).hex(), "1f2003d5")
        self.assertEqual(m.substitutions[-1]["kind"], "runtime-code-patch")
        bad = [dict(patches[0], replacements=[{"rva": "0x2400", "expected": "ffffffff",
                                                "replacement": "1f2003d5"}])]
        loader2 = Loader(Machine())
        loader2.add("lib", elf, 0x10000000)
        loader2.relocate()
        with self.assertRaisesRegex(ArtifactError, "bytes mismatch"):
            apply_library_patches(loader2.machine, loader2, bad)
        with self.assertRaises(ArtifactError):
            validate_library_patches([{"library_sha256": "0" * 64}])


class BundleTests(unittest.TestCase):
    def test_workspace_image_limit_extended_beyond_64(self):
        self.assertEqual(MAX_IMAGES, 512)
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            primary = root / "main.so"
            primary.write_bytes(elf_image(export="main_export")[0])
            deps = []
            for index in range(65):
                path = root / f"dep{index}.so"
                path.write_bytes(elf_image(soname=f"dep{index}.so", export=f"export_{index}")[0])
                deps.append(path)
            doc = create(root / "work", primary, dependencies=deps)
            self.assertEqual(len(doc["images"]), 66)
            self.assertEqual(Workspace(root / "work").doc["images"][-1]["key"], "dep64.so")

    def test_workspace_strict_elf_switch_rejects_short_dynamic_table(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            raw, _ = elf_image()
            changed = bytearray(raw)
            struct.pack_into("<Q", changed, 64 + 2 * 56 + 32, 16)
            source = root / "short.so"
            source.write_bytes(bytes(changed))
            create(root / "work", source)
            loader = Workspace(root / "work")
            self.assertIsNotNone(loader.main_elf.dynamic_overrun)
            with self.assertRaisesRegex(ArtifactError, "unterminated dynamic table"):
                Workspace(root / "work", strict_elf=True)

    def test_java_model_workspace_identity(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            source = root / "fixture.so"
            source.write_bytes(elf_image()[0])
            model = root / "java.json"
            model.write_text(json.dumps({"schema": 1, "source": "test model",
                "objects": {"loader": {"class": "java/lang/ClassLoader"}}, "methods": []}), encoding="utf-8")
            directory = root / "with-java"
            create(directory, source, java_model=model)
            work = Workspace(directory)
            self.assertEqual(work.java_model["document"]["source"], "test model")
            (directory / "java-model.json").write_text('{"schema":1}', encoding="utf-8")
            with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
                Workspace(directory)

    def test_workspace_vfs_file_identity_and_conflicts(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            source = root / "test.so"
            source.write_bytes(elf_image()[0])
            payload = b"PK\x05\x06" + bytes(18) + b"workspace-vfs"
            host = root / "base.bin"
            host.write_bytes(payload)
            directory = root / "work"
            create(directory, source, vfs_files=[("/data/app/demo/base.apk", host)])
            work = Workspace(directory)
            self.assertEqual(work.vfs_files[0]["path"], "/data/app/demo/base.apk")
            self.assertEqual(work.vfs_files[0]["sha256"], digest(payload))
            _, android, _ = work.build(environment={"files": {}})
            self.assertEqual(bytes(android.files["/data/app/demo/base.apk"]["content"]), payload)
            self.assertIn("/data/app/demo", android.directories)
            with self.assertRaises(ArtifactError):
                create(root / "dup", source, vfs_files=[("/a", host), ("/a", host)])
            with self.assertRaisesRegex(ArtifactError, "both environment and workspace"):
                work.build(environment={"files": {"/data/app/demo/base.apk": {"text": "x"}}})
            timed = root / "timed"
            create(timed, source, vfs_files=[("/data/app/demo/base.apk", host, 1796283221)])
            _, timed_android, _ = Workspace(timed).build(environment={"files": {}})
            self.assertEqual(timed_android.files["/data/app/demo/base.apk"]["mtime"], 1796283221)
            with self.assertRaises(ArtifactError):
                create(root / "bad-time", source, vfs_files=[("/a", host, -1)])
            artifact = directory / work.doc["vfs_files"][0]["file"]
            artifact.write_bytes(payload + b"\0")
            with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
                Workspace(directory)

    def test_workspace_identity(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            root = Path(temp)
            source = root / "test.so"
            raw, _ = elf_image()
            source.write_bytes(raw)
            directory = root / "work"
            create(directory, source)
            work = Workspace(directory)
            m, _, loader = work.build()
            self.assertEqual(m.call(loader.images["primary"].address("add_one"), [8]), 9)
            artifact = directory / work.doc["images"][0]["file"]
            artifact.write_bytes(raw[:-1])
            with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
                Workspace(directory)

    def test_snapshot_identity_permissions_fixups_and_corruption(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            m = Machine()
            loader = Loader(m)
            raw, at = elf_image()
            loader.add("main", Elf(raw), 0x10000000)
            loader.relocate()
            m.map(0x60000000, 4096, 3, "captured")
            m.wq(0x60000000, 123)
            directory = Path(temp) / "snap"
            capture(directory, loader, [m.regions[-1]], provenance="synthetic fixture")
            fresh = Machine()
            target = Loader(fresh)
            target.add("main", Elf(raw), 0x10000000)
            target.relocate()
            with self.assertRaisesRegex(ArtifactError, "unverified"):
                restore(directory / "manifest.json", target)
            manifest = json.loads((directory / "manifest.json").read_text())
            manifest["regions"][0]["fixups"] = [{"offset": 0, "expected": 123, "value": 456, "reason": "test known pointer fixup"}]
            (directory / "manifest.json").write_text(json.dumps(manifest))
            restore(directory / "manifest.json", target, allow_unverified=True)
            self.assertEqual(fresh.rq(0x60000000), 456)
            other = Loader(Machine())
            other.add("main", Elf(raw), 0x20000000)
            with self.assertRaisesRegex(ArtifactError, "mismatch"):
                restore(directory / "manifest.json", other, allow_unverified=True)
            (directory / "region-0000.bin").write_bytes(bytes(4096))
            other = Loader(Machine())
            other.add("main", Elf(raw), 0x10000000)
            with self.assertRaisesRegex(ArtifactError, "identity mismatch"):
                restore(directory / "manifest.json", other, allow_unverified=True)

    def test_path_json_and_integers(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            path = Path(temp) / "sample.json"
            path.write_text('{"a":1,"a":2}')
            with self.assertRaises(ArtifactError):
                load_json(path)
            with self.assertRaises(ArtifactError):
                child_path(temp, "../escape")
            with self.assertRaises(FileExistsError):
                write_json(path, {})
        for invalid in (None, True, -1, 1 << 64, "nope"):
            with self.subTest(value=invalid), self.assertRaises(ArtifactError):
                integer(invalid)

    def test_snapshot_elf_overlay_and_preflight(self):
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            raw, at = elf_image()
            first = Loader(Machine())
            first.add("main", Elf(raw), 0x10000000)
            first.relocate()
            address = 0x10000000 + at["reloc"]
            first.machine.wq(address, 0x12345678)
            directory = Path(temp) / "snap"
            capture(directory, first, [Region(address, 8, 3, "segment-bounded overlay")], provenance="test ELF overlay")
            second = Loader(Machine())
            second.add("main", Elf(raw), 0x10000000)
            second.relocate()
            restore(directory / "manifest.json", second, allow_unverified=True)
            self.assertEqual(second.machine.rq(address), 0x12345678)
            manifest = json.loads((directory / "manifest.json").read_text())
            manifest["regions"][0]["permissions"] = 7
            (directory / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ArtifactError, "permissions"):
                restore(directory / "manifest.json", second, allow_unverified=True)
