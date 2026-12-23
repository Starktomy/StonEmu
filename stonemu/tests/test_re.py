import io
import struct
import unittest
import zipfile
from types import SimpleNamespace

from unicorn import arm64_const as a

from stonemu.android.runtime import Android
from stonemu.core.elf import Elf
from stonemu.core.machine import Machine
from stonemu.errors import ArtifactError, ExecutionError
from stonemu.reversing import (diff_elfs, extract_strings, native_disasm, pattern_scan,
                             summarize_report, xrefs)
from stonemu.runtime_hooks import RuntimeHooks, _build_entry_view, install_runtime_hooks, validate_runtime_hooks
from .fixtures import elf_image


def _word(value):
    return value.to_bytes(4, "little")


def _adrp(rd, pages):
    imm = pages & 0x1FFFFF
    return 0x90000000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd


def _add(rd, rn, imm):
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def _ldr(rt, rn, disp):
    return 0xF9400000 | ((disp // 8) << 10) | (rn << 5) | rt


def _bl(offset_words):
    return 0x94000000 | (offset_words & 0x03FFFFFF)


class ReversingTests(unittest.TestCase):
    def setUp(self):
        code = b"".join(_word(word) for word in (
            _adrp(1, 5),          # PC 0x2400 -> page 0x7000
            _add(1, 1, 0x10),     # 0x7010
            _ldr(0, 1, 0x20),     # memory 0x7030
            _bl(-3),              # 0x240c -> 0x2400
            0xD65F03C0,           # ret
        ))
        raw, at = elf_image(code=code)
        self.elf = Elf(raw, "fixture.so")
        self.at = at

    def test_strings_bounded_and_mapped(self):
        result = extract_strings(self.elf, min_length=4, max_count=20)
        self.assertTrue(any(row["text"] == "test.so" for row in result["strings"]))
        self.assertLessEqual(result["count"], 20)
        with self.assertRaises(ArtifactError):
            extract_strings(self.elf, min_length=0)

    def test_native_disasm_exact_bytes(self):
        result = native_disasm(self.elf, 0x2400, 2)
        self.assertTrue(result["executable"])
        self.assertEqual(result["instructions"][0]["mnemonic"], "adrp")
        self.assertEqual(result["instructions"][1]["mnemonic"], "add")
        self.assertTrue(result["instructions"][0]["bytes"])

    def test_xrefs_branch_adrp_add_and_memory(self):
        add_hits = xrefs(self.elf, 0x7010)["xrefs"]
        self.assertIn("adrp-add", [row["kind"] for row in add_hits])
        mem_hits = xrefs(self.elf, 0x7030)["xrefs"]
        self.assertIn("adrp-mem", [row["kind"] for row in mem_hits])
        branch_hits = xrefs(self.elf, 0x2400)["xrefs"]
        self.assertIn("branch", [row["kind"] for row in branch_hits])

    def test_pattern_scan_wildcards(self):
        expected = _add(1, 1, 0x10).to_bytes(4, "little")
        result = pattern_scan(self.elf, f"{expected[0]:02x} ?? {expected[2]:02x} {expected[3]:02x}", maximum=4)
        self.assertGreaterEqual(result["count"], 1)
        self.assertIn("0x404", [row["file_offset"] for row in result["hits"]])
        self.assertEqual(result["hits"][0]["rva"], "0x2404")
        with self.assertRaises(ArtifactError):
            pattern_scan(self.elf, "?? ??")
        with self.assertRaises(ArtifactError):
            pattern_scan(self.elf, "zz")

    def test_diff_and_report_summary(self):
        other = Elf(elf_image(export="add_two", needed=["libm.so"])[0], "other.so")
        diff = diff_elfs(self.elf, other)
        self.assertIn("add_two", diff["exports"]["added"])
        self.assertTrue(diff["imports"]["added"] == [] and diff["imports"]["removed"] == [])
        self.assertEqual(diff["needed"]["added"], ["libm.so"])
        summary = summarize_report({
            "ok": True, "mode": "native", "calls": [{"label": "c", "ok": True, "seconds": 0.1, "return_value": "0x1"}],
            "events": [{"kind": "import", "name": "malloc", "provenance": "model"},
                       {"kind": "java-call", "class_name": "A", "method": "m", "signature": "()V"}],
            "substitutions": [{"kind": "syscall", "number": 63}], "deferred_threads": []})
        self.assertEqual(summary["calls"][0]["return_value"], "0x1")
        self.assertEqual(summary["event_kinds"]["import"], 1)
        self.assertIn("A.m()V", summary["java_calls"])
        self.assertEqual(summary["substitutions"]["syscall"], 1)


class RuntimeHookTests(unittest.TestCase):
    def test_boundary_alloc_free_audit_and_strict_unknown_free(self):
        m = Machine()
        boundary = m.alloc_boundary(b"owned\0", "test:boundary")
        self.assertIn(boundary, m.allocations)
        m.free(boundary)
        self.assertIn(boundary, m.allocations)
        self.assertEqual(m.events[-1]["kind"], "boundary-free-ignored")
        ordinary = m.alloc(b"ordinary")
        m.free(ordinary)
        with self.assertRaisesRegex(ExecutionError, "unknown or already freed"):
            m.free(ordinary)
        with self.assertRaises(ArtifactError):
            m.alloc_boundary(b"x", "")

    def _adapter(self, elf):
        def entry(handler_rva, data):
            return {"handler_rva": handler_rva, "handler_bytes": data.hex()}
        code_bytes = bytes.fromhex("c0035fd6")
        return {
            "schema": 1, "elf_sha256": elf.sha256,
            "runtime_hooks": {
                "schema": 1, "source": "synthetic hook fixture",
                "vm_call_rewrites": [{
                    **entry("0x2400", code_bytes), "name": "test-rewrite",
                    "match_vregs": {"8": 1, "9": 6, "10": 58},
                    "replace_vregs": {"10": 40}, "context_vreg": 12,
                    "context_string_env": "package_code_path", "once": True,
                }],
                "vm_enter_actions": [{
                    **entry("0x2404", code_bytes), "name": "test-view", "kind": "apk-entry-view",
                    "module": {"magic": "1a0825b2", "total": "0x100"},
                    "offsets": ["0x20"], "restore_offsets": ["0x30"],
                    "vfs_path": "/data/app/demo/base.apk",
                    "entry": "keep.txt", "once": False,
                }],
            },
        }

    def test_checkpoint_restores_activated_hook_state(self):
        from stonemu.core.loader import Loader
        from stonemu.snapshot import RuntimeCheckpoint
        raw, _ = elf_image(code=bytes.fromhex("c0035fd6c0035fd6"))
        m = Machine()
        android = Android(m, {"package_code_path": "/data/app/demo/base.apk"})
        loader = android.loader = Loader(m, android)
        image = loader.add("primary", Elf(raw), 0x100000)
        loader.relocate()
        hooks = android.runtime_hooks = install_runtime_hooks(m, android, image, self._adapter(image.elf))
        hooks.activate("test-rewrite")
        vregs = m.alloc(bytes(0x100))
        m.write(vregs + 64, struct.pack("<QQQ", 1, 6, 58))
        checkpoint = RuntimeCheckpoint(loader)
        for _ in range(2):
            m.call(0x102400, registers={a.UC_ARM64_REG_X25: vregs})
            self.assertEqual(m.rq(vregs + 80), 40)
            checkpoint.restore()
            self.assertEqual(m.rq(vregs + 80), 58)

    def test_helper_rewrite_context_and_activation(self):
        raw, _ = elf_image(code=bytes.fromhex("c0035fd6c0035fd6"))
        elf = Elf(raw, "fixture.so")
        adapter = self._adapter(elf)
        validate_runtime_hooks(adapter, elf)
        bad = self._adapter(elf)
        bad["runtime_hooks"]["vm_call_rewrites"][0]["handler_bytes"] = "ffffffff"
        with self.assertRaisesRegex(ArtifactError, "evidence bytes mismatch"):
            validate_runtime_hooks(bad, elf)
        m = Machine()
        android = Android(m, {"package_code_path": "/data/app/demo/base.apk"})
        m.map(0x100000, 0x4000, 5, "fixture.image")
        m.write(0x102400, bytes.fromhex("c0035fd6c0035fd6"), force=True)
        image = SimpleNamespace(base=0x100000, elf=elf)
        hooks = install_runtime_hooks(m, android, image, adapter)
        self.assertEqual(hooks.names(), ["test-rewrite", "test-view"])
        self.assertEqual(m.address_hooks, {})
        hooks.activate("test-rewrite")
        self.assertIn(0x102400, m.address_hooks)
        vregs = m.alloc(bytes(0x100))
        m.wq(vregs + 8 * 8, 1)
        m.wq(vregs + 9 * 8, 6)
        m.wq(vregs + 10 * 8, 58)
        m.call(0x102400, registers={a.UC_ARM64_REG_X25: vregs})
        self.assertEqual(m.rq(vregs + 10 * 8), 40)
        context = m.rq(vregs + 12 * 8)
        self.assertEqual(m.cstr(m.rq(context)), b"/data/app/demo/base.apk")
        self.assertEqual([item["kind"] for item in m.substitutions].count("runtime-helper-rewrite"), 1)
        m.wq(vregs + 10 * 8, 58)
        m.call(0x102400, registers={a.UC_ARM64_REG_X25: vregs})
        self.assertEqual(m.rq(vregs + 10 * 8), 58)
        self.assertEqual([item["kind"] for item in m.substitutions].count("runtime-helper-rewrite"), 1)
        with self.assertRaisesRegex(ArtifactError, "unknown runtime hook"):
            hooks.activate("missing")

    def test_apk_entry_view_activation_and_module_lookup(self):
        raw, _ = elf_image(code=bytes.fromhex("c0035fd6c0035fd6"))
        elf = Elf(raw, "fixture.so")
        adapter = self._adapter(elf)
        bad = self._adapter(elf)
        bad["runtime_hooks"]["vm_enter_actions"][0]["restore_offsets"] = ["0x20"]
        with self.assertRaisesRegex(ArtifactError, "restore_offsets must be disjoint"):
            validate_runtime_hooks(bad, elf)
        m = Machine()
        android = Android(m)
        source = io.BytesIO()
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("keep.txt", b"kept-data")
            archive.writestr("drop.txt", b"removed-data")
        original = source.getvalue()
        android.add_file("/data/app/demo/base.apk", original)
        module = m.alloc(b"\x1a\x08\x25\xb2\x00\x04\x04\x00" + struct.pack("<I", 0x100) + bytes(16))
        m.map(0x100000, 0x4000, 5, "fixture.image")
        m.write(0x102404, bytes.fromhex("c0035fd6"), force=True)
        image = SimpleNamespace(base=0x100000, elf=elf)
        hooks = install_runtime_hooks(m, android, image, adapter)
        hooks.activate("test-view")
        self.assertIn(0x102404, m.address_hooks)
        m.call(0x102404, registers={a.UC_ARM64_REG_X21: module + 0x20})
        view = bytes(android.files["/data/app/demo/base.apk"]["content"])
        self.assertLess(len(view), len(original))
        with zipfile.ZipFile(io.BytesIO(view)) as archive:
            self.assertEqual(archive.namelist(), ["keep.txt"])
            self.assertEqual(archive.read("keep.txt"), b"kept-data")
        self.assertIn("runtime-vfs-view-switch", [item["kind"] for item in m.substitutions])
        self.assertEqual(android.files["/data/app/demo/base.apk"]["content"], bytearray(view))
        m.call(0x102404, registers={a.UC_ARM64_REG_X21: module + 0x30})
        self.assertEqual(bytes(android.files["/data/app/demo/base.apk"]["content"]), original)
        self.assertIn("runtime-vfs-view-restore", [item["kind"] for item in m.substitutions])
        m.call(0x102404, registers={a.UC_ARM64_REG_X21: module + 0x20})
        self.assertEqual(bytes(android.files["/data/app/demo/base.apk"]["content"]), view)
        self.assertEqual([item["kind"] for item in m.substitutions].count("runtime-vfs-view-switch"), 2)

    def test_vm_helper_external_response_provider(self):
        raw, _ = elf_image(code=bytes.fromhex("c0035fd6c0035fd6"))
        elf = Elf(raw, "fixture.so")
        adapter = self._adapter(elf)
        adapter["runtime_hooks"]["vm_helper_provider"] = {
            "handler_rva": "0x2400", "handler_bytes": "c0035fd6", "helper": 2,
            "module": {"magic": "1a0825b2", "total": "0x100"},
            "argument_vregs": [8, 9, 10], "result_vreg": 8,
            "source": "synthetic helper provider fixture",
        }
        validate_runtime_hooks(adapter, elf)
        bad = self._adapter(elf)
        bad["runtime_hooks"]["vm_helper_provider"] = dict(adapter["runtime_hooks"]["vm_helper_provider"])
        bad["runtime_hooks"]["vm_helper_provider"]["handler_bytes"] = "ffffffff"
        with self.assertRaisesRegex(ArtifactError, "evidence bytes mismatch"):
            validate_runtime_hooks(bad, elf)
        bad = self._adapter(elf)
        bad["runtime_hooks"]["vm_helper_provider"] = dict(adapter["runtime_hooks"]["vm_helper_provider"])
        bad["runtime_hooks"]["vm_helper_provider"]["argument_vregs"] = [8, 8]
        with self.assertRaisesRegex(ArtifactError, "unique"):
            validate_runtime_hooks(bad, elf)
        m = Machine()
        m.map(0x100000, 0x4000, 5, "fixture.image")
        m.write(0x102400, bytes.fromhex("c0035fd6c0035fd6"), force=True)
        m.map(0x200000, 0x4000, 3, "fixture.module")
        m.write(0x200570, b"\x1a\x08\x25\xb2\x00\x04\x04\x00" + struct.pack("<I", 0x100) + bytes(16))
        image = SimpleNamespace(base=0x100000, elf=elf)
        android = Android(m, {"vm_helper_responses": [
            {"arguments": [7, 1, 7], "result": 2, "source": "synthetic integer response"},
            {"arguments": [7, 1, 0x23], "result": {"string": "alpha"}, "source": "synthetic string response"},
        ]})
        install_runtime_hooks(m, android, image, adapter)
        self.assertIn(0x102400, m.address_hooks)
        vregs = m.alloc(bytes(0x100))
        registers = {a.UC_ARM64_REG_X2: 2, a.UC_ARM64_REG_X25: vregs, a.UC_ARM64_REG_X21: 0x200600}
        m.wq(vregs + 8 * 8, 7)
        m.wq(vregs + 9 * 8, 1)
        m.wq(vregs + 10 * 8, 7)
        m.call(0x102400, registers=registers)
        self.assertEqual(m.rq(vregs + 8 * 8), 2)
        self.assertEqual(m.reg(0), 0)
        responses = [row for row in m.substitutions if row["kind"] == "vm-helper-response"]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["arguments"], [7, 1, 7])
        self.assertEqual(responses[0]["result_kind"], "integer")
        self.assertEqual(responses[0]["result"], "0x2")
        self.assertEqual(responses[0]["source"], "synthetic integer response")
        m.wq(vregs + 8 * 8, 7)
        m.wq(vregs + 10 * 8, 0x23)
        m.call(0x102400, registers=registers)
        pointer = m.rq(vregs + 8 * 8)
        self.assertNotEqual(pointer, 7)
        self.assertEqual(m.cstr(pointer), b"alpha")
        responses = [row for row in m.substitutions if row["kind"] == "vm-helper-response"]
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[-1]["result_kind"], "string")
        self.assertEqual(responses[-1]["result"], "alpha")
        self.assertEqual(responses[-1]["result_pointer"], hex(pointer))
        m.wq(vregs + 8 * 8, 7)
        m.wq(vregs + 10 * 8, 0x23)
        bad_register = {**registers, a.UC_ARM64_REG_X21: 0x100600}
        m.call(0x102400, registers=bad_register)
        self.assertEqual(m.rq(vregs + 8 * 8), 7)
        m.call(0x102400, registers={**registers, a.UC_ARM64_REG_X2: 3})
        self.assertEqual(m.rq(vregs + 8 * 8), 7)
        self.assertEqual(len([row for row in m.substitutions if row["kind"] == "vm-helper-response"]), 2)
        for invalid, message in (
                ({"arguments": [7, 1], "result": 1}, "provider argument vregs"),
                ({"arguments": [7, 1, 7], "result": 1}, "duplicates"),
                ({"arguments": [7, 1, 8], "result": 1, "extra": 0}, "needs arguments"),
                ({"arguments": [7, 1, 8], "result": {"string": "a\0b"}}, "NUL-free"),
                ({"arguments": [7, 1, 8], "result": -1}, "result outside")):
            env = {"vm_helper_responses": [{"arguments": [7, 1, 7], "result": 2}, invalid] if "duplicates" in message else [invalid]}
            with self.subTest(message=message), self.assertRaisesRegex(ArtifactError, message):
                probe = Machine()
                probe.map(0x100000, 0x4000, 5, "fixture.image")
                probe.write(0x102400, bytes.fromhex("c0035fd6c0035fd6"), force=True)
                install_runtime_hooks(probe, Android(probe, env), image, adapter)
        with self.assertRaisesRegex(ArtifactError, "requires adapter"):
            probe = Machine()
            probe.map(0x100000, 0x4000, 5, "fixture.image")
            probe.write(0x102400, bytes.fromhex("c0035fd6c0035fd6"), force=True)
            install_runtime_hooks(probe, Android(probe, {"vm_helper_responses": [
                {"arguments": [7, 1, 7], "result": 2}]}), image, self._adapter(elf))

    def test_entry_view_builder_is_deterministic_and_bounded(self):
        source = io.BytesIO()
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("keep.txt", b"abc")
            archive.writestr("other.txt", b"def")
        first = _build_entry_view(source.getvalue(), "keep.txt")
        second = _build_entry_view(source.getvalue(), "keep.txt")
        self.assertEqual(first, second)
        with zipfile.ZipFile(io.BytesIO(first)) as archive:
            self.assertEqual(archive.namelist(), ["keep.txt"])
        with self.assertRaisesRegex(ExecutionError, "entry unavailable"):
            _build_entry_view(source.getvalue(), "missing.txt")


if __name__ == "__main__":
    unittest.main()
