import copy
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from stonemu.vm.handlers import import_table, verify_table, scan_dispatch, from_dispatch
from stonemu.vm.module import Module, discover, link
from stonemu.core.elf import Elf
from stonemu.errors import ArtifactError
from stonemu.io import write_json
from .fixtures import elf_image, module_image


class ModuleTests(unittest.TestCase):
    def test_compact_tables_and_link(self):
        module = Module(module_image())
        self.assertEqual(module.export_offsets(), [0x20])
        self.assertEqual(module.hashes(True), [bytes(range(16)).hex()])
        self.assertEqual(link({"test": module}), {"test": []})
        self.assertEqual(module.expanded_candidates(), [])

    def test_expanded_candidate_only(self):
        module = Module(module_image(prefix=0x100, expanded=True, opcode=0x24C))
        rows = module.expanded_candidates()
        self.assertEqual(rows, [{"file_offset": 0x200, "hits": 1, "probes": 1}])

    def test_discovery_including_other_zlib_levels(self):
        raw = module_image()
        found = discover(b"prefix" + zlib.compress(raw, level=1) + b"suffix")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["module"].data, raw)
        self.assertEqual(found[0]["source_offset"], 6)

    def test_reject_invalid_module_geometry(self):
        raw = bytearray(module_image())
        struct.pack_into("<I", raw, 8, 0x100000)
        with self.assertRaises(ArtifactError):
            Module(raw)
        with self.assertRaises(ArtifactError):
            Module(b"\0" * 100)

    def test_handler_import_byte_validation_and_missing_text(self):
        raw, at = elf_image()
        elf = Elf(raw)
        with tempfile.TemporaryDirectory(prefix="stonemu-") as temp:
            source = Path(temp) / "source.json"
            write_json(source, {"1": {"handler": hex(at["entry"]), "ops": ["add x0, x0, #1", "ret"]},
                                "2": {"handler": hex(at["entry"] + 4), "ops": []}})
            table = import_table(source, elf)
            self.assertEqual(len(verify_table(table, elf)), 2)
            self.assertFalse(table["handlers"]["2"]["source_disassembly_complete"])
            changed = copy.deepcopy(table)
            changed["handlers"]["1"]["bytes"] = "00000000"
            with self.assertRaises(ArtifactError):
                verify_table(changed, elf)
            changed = copy.deepcopy(table)
            changed["elf_sha256"] = "0" * 64
            with self.assertRaises(ArtifactError):
                verify_table(changed, elf)

    def test_dispatch_candidate_and_explicit_table(self):
        raw, at = elf_image()
        raw = bytearray(raw)
        for i in range(40):
            struct.pack_into("<Q", raw, 0x2000 + i * 8, at["entry"])
        elf = Elf(bytes(raw))
        candidates = scan_dispatch(elf)
        self.assertEqual(candidates[0]["entries"], 40)
        table = from_dispatch(elf, at["data"] + 0x1000, 40, vpc_register=21, source="synthetic fixture")
        self.assertEqual(len(verify_table(table, elf)), 40)
        self.assertTrue(all(row["step"] is None for row in table["handlers"].values()))
        adjusted = from_dispatch(elf, at["data"] + 0x1000, 40, vpc_register=21, source="synthetic fixture", adjustments=[
            {"first": 0, "count": 1, "delta": 4, "source": "synthetic adjustment"}])
        self.assertEqual(adjusted["handlers"]["0"]["rva"], at["entry"] + 4)
        with self.assertRaisesRegex(ArtifactError, "overlapping"):
            from_dispatch(elf, at["data"] + 0x1000, 40, vpc_register=21, source="synthetic fixture", adjustments=[
                {"first": 0, "count": 2, "delta": 4, "source": "one"},
                {"first": 1, "count": 2, "delta": 4, "source": "two"}])
