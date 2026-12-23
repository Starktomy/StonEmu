import json
from pathlib import Path
import tempfile
import unittest

from stonemu.android.jni import Jni
from stonemu.android.runtime import Android
from stonemu.android.vfs import MemoryVFS
from stonemu.core.backend import UnicornBackend
from stonemu.core.elf import Elf
from stonemu.core.machine import Machine
from stonemu.debugger import ProbeDebugger
from stonemu.errors import ArtifactError
from stonemu.interfaces import Backend, Debugger, JavaBridge, Profile, SyscallHandler, VFSProvider
from stonemu.profile import AdapterProfile, load_profile
from .fixtures import elf_image


class InterfaceContractTests(unittest.TestCase):
    def test_machine_backend_and_debugger(self):
        machine = Machine()
        self.assertIsInstance(machine.backend, Backend)
        self.assertIsInstance(machine.backend, UnicornBackend)
        self.assertIsInstance(machine.debugger, Debugger)
        self.assertIsInstance(machine.debugger, ProbeDebugger)
        self.assertTrue({"execute", "memory", "registers", "hooks", "context"} <= machine.backend.capabilities())
        self.assertIs(machine.uc, machine.backend.raw)

    def test_android_syscall_and_vfs_contracts(self):
        machine = Machine()
        android = Android(machine, {"directories": ["/data/user/0/com.example.app"]})
        self.assertIsInstance(android, SyscallHandler)
        self.assertIsInstance(android.vfs, VFSProvider)
        android.add_file("/data/user/0/com.example.app/a.bin", b"abc", inode=17)
        self.assertTrue(android.vfs.exists("/data/user/0/com.example.app/a.bin"))
        self.assertEqual(android.vfs.stat_info("/data/user/0/com.example.app/a.bin")["inode"], 17)
        self.assertEqual(bytes(android.files["/data/user/0/com.example.app/a.bin"]["content"]), b"abc")

    def test_memory_vfs_provider(self):
        vfs = MemoryVFS(now=1700000000000000000)
        self.assertIsInstance(vfs, VFSProvider)
        vfs.add_file("/a/b.txt", b"hi", inode=7, mtime=123)
        self.assertTrue(vfs.exists("/a/b.txt"))
        self.assertTrue(vfs.is_file("/a/b.txt"))
        self.assertTrue(vfs.is_dir("/a"))
        self.assertFalse(vfs.exists("/missing"))
        info = vfs.stat_info("/a/b.txt")
        self.assertEqual((info["kind"], info["size"], info["inode"], info["mtime"]), ("file", 2, 7, 123))
        self.assertEqual(vfs.list_children("/a"), [("b.txt", False)])
        self.assertTrue(vfs.mkdir("/a/sub"))
        self.assertEqual(vfs.list_children("/a"), [("b.txt", False), ("sub", True)])
        self.assertTrue(vfs.rename("/a/b.txt", "/a/c.txt"))
        self.assertFalse(vfs.exists("/a/b.txt"))
        self.assertTrue(vfs.is_file("/a/c.txt"))
        self.assertTrue(vfs.unlink("/a/c.txt"))
        self.assertFalse(vfs.exists("/a/c.txt"))

    def test_java_bridge_contract(self):
        machine = Machine()
        jni = Jni(machine)
        self.assertIsInstance(jni, JavaBridge)
        self.assertEqual(jni.mode, "strict")
        jni.register("test/Bridge", "echo", "(I)I", lambda obj, args: args[0] + 1, static=True)
        mid = jni.method("test/Bridge", "echo", "(I)I", static=True)
        self.assertEqual(jni._invoke(mid, None, [41]), 42)

    def test_profile_contract(self):
        raw, _ = elf_image()
        elf = Elf(raw, "synthetic.so")
        with tempfile.TemporaryDirectory(prefix="stonemu-profile-") as temp:
            path = Path(temp) / "profile.json"
            path.write_text(json.dumps({"schema": 1, "name": "synthetic-arm64", "elf_sha256": elf.sha256}), encoding="utf-8")
            profile = load_profile(path, elf)
            self.assertIsInstance(profile, Profile)
            self.assertIsInstance(profile, AdapterProfile)
            self.assertEqual(profile.name, "synthetic-arm64")
            self.assertEqual(profile.elf_sha256, elf.sha256)
            self.assertEqual(profile.document["schema"], 1)
            profile.validate(elf)
            bad = AdapterProfile({"schema": 1, "name": "wrong", "elf_sha256": "0" * 64})
            with self.assertRaises(ArtifactError):
                bad.validate(elf)


if __name__ == "__main__":
    unittest.main()
