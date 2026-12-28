"""Generate proc records from this guest only. Each open gets a stable byte view."""
from __future__ import annotations

from ..errors import ArtifactError
from .mounts import proc_mounts


def _maps(android):
    images = android.loader.images
    lines = []
    for region in sorted(android.m.regions, key=lambda r: r.address):
        start = region.address
        bits = "".join(c if region.permissions & bit else "-" for c, bit in zip("rwx", (1, 2, 4)))
        label, offset, shared = region.label, 0, False
        image = images.get(label)
        if image:
            label = getattr(image, "guest_path", image.elf.name)
            for seg in image.elf.loads:
                delta = start - image.base - seg.vaddr
                if -(seg.vaddr % 4096) <= delta < seg.memsz:
                    offset = max(0, seg.offset + delta)
                    break
        elif label.startswith("ashmem:"):
            shared = any(lo <= start < hi for lo, hi, _, _ in android.m.shared_views)
            label = "/dev/ashmem/" + label[7:].rsplit("@", 1)[0]
        elif label.startswith("vfs-mmap:"):
            label = label[9:]
            for row in android.file_mmaps:
                if row["address"] <= start < row["address"] + row["size"]:
                    offset = row["offset"] + start - row["address"]
                    shared = row["shared"]
                    break
        else:
            label = {"harness.stack": "[stack]", "harness.heap": "[heap]"}.get(label, f"[anon:{label}]")
        label = label.replace("\n", "\\012")
        lines.append(f"{start:012x}-{start + region.size:012x} {bits}{'s' if shared else 'p'} "
                     f"{offset:08x} 00:00 {android.inodes.get(label, 0)} {label}\n")
    return "".join(lines).encode()


class ProcFS:
    def __init__(self, android):
        self.android = android
        name = android.env.get("process_name", next(iter(android.loader.images.values())).elf.name)
        if not isinstance(name, str) or not name or len(name) > 4096 or any(c in name for c in "\0\n"):
            raise ArtifactError("invalid guest process_name")
        self.name = name
        android.thread_name = name.encode()[:15]
        self.roots = ("/proc/self", f"/proc/{android.pid}")
        self.nodes = {"/proc/stat", "/proc/uptime", "/proc/meminfo", "/proc/cpuinfo", "/proc/mounts",
                      "/sys/devices/system/cpu/online"}
        self.threads = {android.pid}
        for root in self.roots:
            self.nodes.update((root + "/mountinfo", root + "/mounts"))
            for base in (root, root + f"/task/{android.pid}"):
                android.directories.update((base, base + "/fd"))
                self.nodes.update(base + "/" + key for key in
                                  ("maps", "cmdline", "stat", "status", "comm", "exe"))
            android.directories.add(root + "/task")
        android.directories.update(("/proc", "/sys", "/sys/devices", "/sys/devices/system",
                                    "/sys/devices/system/cpu"))
        for index in range(android.cpus):
            android.directories.add(f"/sys/devices/system/cpu/cpu{index}")

    def add_thread(self, tid):
        if not isinstance(tid, int) or tid <= 0 or tid in self.threads:
            return
        self.threads.add(tid)
        a = self.android
        for root in self.roots:
            base = root + f"/task/{tid}"
            a.directories.update((base, base + "/fd"))
            self.nodes.update(base + "/" + key for key in
                              ("maps", "cmdline", "stat", "status", "comm", "exe"))

    def remove_thread(self, tid):
        if tid not in self.threads or tid == self.android.pid:
            return
        self.threads.discard(tid)
        a = self.android
        for root in self.roots:
            base = root + f"/task/{tid}"
            for key in ("maps", "cmdline", "stat", "status", "comm", "exe"):
                self.nodes.discard(base + "/" + key)
            a.directories.discard(base + "/fd")
            a.directories.discard(base)

    def fd(self, path):
        base, _, number = path.rpartition("/")
        if base.endswith("/fd") and base in self.android.directories and base.startswith("/proc/"):
            if number.isascii() and number.isdigit() and len(number) <= 10:
                return self.android.fds.get(int(number))
        return None

    def link(self, path):
        if path == "/proc/self":
            return str(self.android.pid)
        if path in self.nodes and path.endswith("/exe"):
            return "/system/bin/app_process64"
        entry = self.fd(path)
        if entry:
            return entry.get("path", "pipe:[0]" if "pipe" in entry else "socket:[0]")

    def read(self, path):
        a = self.android
        pid, uid, n = a.pid, a.uid, a.cpus
        parts = path.split("/")
        if "task" in parts:
            position = parts.index("task")
            if position + 1 < len(parts) and parts[position + 1].isascii() and parts[position + 1].isdigit():
                pid = int(parts[position + 1])
        thread_name = a.thread_name if pid == a._active_tid else a._thread_names.get(pid, self.name.encode()[:15])
        key = path.rsplit("/", 1)[1]
        if key in ("mounts", "mountinfo"):
            return proc_mounts(a.vfs, key == "mountinfo")
        uptime = a.clocks.get(7, a.clocks.get(1, 0)) / 1e9
        if key == "maps":
            return _maps(a)
        if key == "cmdline":
            return self.name.encode() + b"\0"
        if key == "comm":
            return thread_name + b"\n"
        if key == "uptime":
            return f"{uptime:.2f} {uptime*n:.2f}\n".encode()
        if key == "online":
            return ("0\n" if n == 1 else f"0-{n-1}\n").encode()
        if key == "cpuinfo":
            return "".join(f"processor\t: {i}\nCPU architecture: 8\n\n" for i in range(n)).encode()
        if path == "/proc/stat":
            ticks = int(uptime * a.auxv.get(17, 100))
            return "".join(f"cpu{i} 0 0 0 {ticks if i != '' else ticks*n} 0 0 0 0 0 0\n"
                           for i in ("", *range(n))).encode()
        used = sum(r.size for r in a.m.regions)
        if key == "meminfo":
            free = max(0, a.m.max_memory - used) // 1024
            return f"MemTotal: {a.m.max_memory//1024} kB\nMemFree: {free} kB\nMemAvailable: {free} kB\n".encode()
        comm = thread_name.decode(errors="replace")
        if key == "status":
            return (f"Name:\t{comm}\nState:\tR (running)\nTgid:\t{a.pid}\nPid:\t{pid}\nPPid:\t0\n"
                    f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                    f"Threads:\t{len(self.threads)}\nVmSize:\t{used//1024} kB\n").encode()
        if key == "stat":
            fields = ["0"] * 52
            fields[:3] = [str(pid), f"({comm})", "R"]
            fields[19], fields[22], fields[23] = str(len(self.threads)), str(used), str(used // 4096)
            fields[27] = str(a.m.stack + a.m.stack_size)
            return (" ".join(fields) + "\n").encode()
        return b""
