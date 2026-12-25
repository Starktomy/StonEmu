"""Explicit read-only ADB export for the offline Android 13 ARM64 ART importer."""
import argparse
from collections import deque
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
from tempfile import TemporaryDirectory
from datetime import datetime, timezone
from xml.etree import ElementTree

from .art import ART_ELF, ART_ROOT, CLASSPATHS, HEX_SHA256, LINKER_CONFIG, MAX_PLATFORM_FILES, ROOTS, SONAME, guest_path
from ..core.elf import Elf
from ..errors import ArtifactError
from ..io import child_path, digest, load_json, read_bytes, write_json


APEX_INFO = "/apex/apex-info-list.xml"
RUNTIME = "/apex/com.android.runtime"
I18N = "/apex/com.android.i18n"
TZDATA = "/apex/com.android.tzdata"
CONSCRYPT = "/apex/com.android.conscrypt"
PROPERTIES = (
    "ro.build.id", "ro.build.version.sdk", "ro.build.version.release", "ro.build.fingerprint",
    "ro.build.version.codename", "ro.build.version.all_codenames", "ro.build.version.known_codenames",
    "ro.build.version.incremental", "ro.build.version.release_or_codename",
    "ro.build.version.release_or_preview_display", "ro.build.version.preview_sdk",
    "ro.build.version.preview_sdk_fingerprint", "ro.build.version.security_patch", "ro.product.first_api_level",
    "ro.product.cpu.abi", "ro.product.cpu.abilist", "ro.product.cpu.abilist32", "ro.product.cpu.abilist64",
    "ro.zygote", "ro.debuggable", "ro.config.low_ram",
    "debug.atrace.tags.enableflags", "dalvik.vm.heapstartsize", "dalvik.vm.heapgrowthlimit",
    "dalvik.vm.heapsize", "dalvik.vm.heaptargetutilization", "dalvik.vm.heapminfree", "dalvik.vm.heapmaxfree",
)
GLOBS = (
    ART_ROOT + "/lib64/*.so", RUNTIME + "/lib64/bionic/*.so",
    I18N + "/lib64/*.so",
    "/system/framework/arm64/boot*.art", "/system/framework/arm64/boot*.oat", "/system/framework/arm64/boot*.vdex",
    ART_ROOT + "/javalib/arm64/boot*.art", ART_ROOT + "/javalib/arm64/boot*.oat", ART_ROOT + "/javalib/arm64/boot*.vdex",
    I18N + "/etc/icu/*.dat", TZDATA + "/etc/icu/*.dat", TZDATA + "/etc/tz/*",
)
SEARCH_DIRS = (
    ART_ROOT + "/lib64", RUNTIME + "/lib64/bionic", I18N + "/lib64", CONSCRYPT + "/lib64",
    "/system/lib64", "/apex/com.android.os.statsd/lib64", "/apex/com.android.adbd/lib64",
)
PUBLIC_LIST = "/system/etc/public.libraries.txt"


def _preload_names(text):
    names = set()
    for line in text.splitlines():
        parts = line.partition("#")[0].split()
        if not parts or "nopreload" in parts or "32" in parts:
            continue
        if not SONAME.fullmatch(parts[0]):
            raise ArtifactError("invalid Android public library name")
        names.add(parts[0])
    return names


class Device:
    def __init__(self, executable, serial):
        self.command = [str(executable), "-s", serial]

    def shell(self, command):
        return subprocess.run([*self.command, "shell", command], check=True, capture_output=True,
                              encoding="utf-8", timeout=60).stdout.strip()

    def pull(self, path, destination, *, shell_transfer=False):
        if shell_transfer:
            with destination.open("xb") as out:
                subprocess.run([*self.command, "exec-out", "cat", path], check=True,
                               stdout=out, stderr=subprocess.PIPE, timeout=180)
            return
        subprocess.run([*self.command, "pull", path, str(destination)], check=True,
                       capture_output=True, timeout=180)

    def hashes(self, paths):
        hashes = {}
        paths = sorted(set(map(guest_path, paths)))
        for offset in range(0, len(paths), 48):
            args = " ".join(paths[offset:offset + 48])
            for line in self.shell("sha256sum " + args).splitlines():
                sha, path = line.split()
                if not HEX_SHA256.fullmatch(sha):
                    raise ArtifactError("ADB returned an invalid file hash")
                hashes[guest_path(path)] = sha
        if set(hashes) != set(paths):
            raise ArtifactError("ADB hash output is missing platform paths")
        return hashes


def _properties(device):
    queries = ["printf '%s=%s\\n' " + name + ' "$(getprop ' + name + ')"' for name in PROPERTIES]
    values = dict(line.split("=", 1) for line in device.shell("; ".join(queries)).splitlines())
    return {name: values[name] for name in PROPERTIES if values[name]}


def _apex_info(device):
    contents = device.shell("cat " + APEX_INFO)
    versions = {row.attrib["moduleName"]: row.attrib["versionCode"] for row in ElementTree.fromstring(contents)
                if row.get("isActive") == "true"}
    if "com.android.art" not in versions:
        raise ArtifactError("device has no active ART APEX")
    return versions


def _reuse_files(directory, *, framework=False):
    if directory is None:
        return {}
    directory = Path(directory)
    manifest = load_json(directory / ("dependencies.json" if framework else "manifest.json"))
    rows = manifest["libraries" if framework else "files"]
    return {row["sha256"]: child_path(directory, row["file"] if framework else
                                     "rootfs" + guest_path(row["guest_path"])) for row in rows}


def _rlimits(device):
    stack_soft, stack_hard, file_soft, file_hard = device.shell("ulimit -Ss; ulimit -Hs; ulimit -Sn; ulimit -Hn").splitlines()

    def bound(value, unit):
        return (1 << 64) - 1 if value == "unlimited" else int(value) * unit

    return {"3": [bound(value, 1024) for value in (stack_soft, stack_hard)],
            "7": [bound(value, 1) for value in (file_soft, file_hard)]}


def collect(directory, *, serial, adb="adb", reuse=None, framework_cache=None, shell_transfer=False):
    directory = Path(directory)
    if directory.exists():
        raise ArtifactError("ART export must use a new directory")
    if not serial:
        raise ArtifactError("select the Android device serial explicitly")
    device = Device(adb, serial)
    props = _properties(device)
    fingerprint = props.get("ro.build.fingerprint")
    if props.get("ro.build.version.sdk") != "33" or props.get("ro.product.cpu.abi") != "arm64-v8a" or not fingerprint:
        raise ArtifactError("ART export requires an Android 13 ARM64 device")
    pagesize = int(device.shell("getconf PAGESIZE"))
    if pagesize != 4096:
        raise ArtifactError("ART export requires 4 KiB pages")
    versions = _apex_info(device)
    environ = {name: device.shell('printf "%s" "$' + name + '"') for name in CLASSPATHS + ROOTS}
    if environ["ANDROID_ART_ROOT"] != ART_ROOT or environ["ANDROID_ROOT"] != "/system":
        raise ArtifactError("unsupported Android ART and system mount paths")
    classpaths = {name: [guest_path(path) for path in environ[name].split(":")] for name in CLASSPATHS}
    command = 'for p in ' + " ".join(GLOBS) + '; do if [ -f "$p" ]; then printf "%s\\n" "$p"; fi; done'
    required = [ART_ELF, RUNTIME + "/bin/linker64", APEX_INFO, LINKER_CONFIG, "/system/framework/framework-res.apk"]
    if CONSCRYPT + "/javalib/conscrypt.jar" in classpaths["BOOTCLASSPATH"]:
        required.append(CONSCRYPT + "/lib64/libjavacrypto.so")
    optional = (
        ART_ROOT + "/bin/dalvikvm64", PUBLIC_LIST, "/system/lib64/libartpalette-system.so",
        *(CONSCRYPT + "/lib64/" + name for name in ("libcrypto.so", "libssl.so", "libc++.so")),
        *(root + "/apex_manifest.pb" for root in (ART_ROOT, RUNTIME, I18N, TZDATA, CONSCRYPT)),
    )
    command += '; for p in ' + " ".join(optional) + '; do if [ -f "$p" ]; then printf "%s\\n" "$p"; fi; done'
    paths = set(required + device.shell(command).splitlines() + classpaths["BOOTCLASSPATH"] +
                classpaths["DEX2OATBOOTCLASSPATH"])
    device_hashes = device.hashes(paths)
    candidates = _reuse_files(framework_cache, framework=True)
    candidates.update(_reuse_files(reuse))
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".stonemu-collect-", dir=directory.parent) as temp:
        stage = Path(temp) / "bundle"
        root = stage / "rootfs"
        records, links, used = {}, {}, set()
        pending = deque(sorted(paths))
        parsed = set()
        by_name = {PurePosixPath(path).name for path in paths if path.endswith(".so")}

        def find_libraries(names):
            names = sorted(set(names) - by_name)
            if len(names) > 256:
                raise ArtifactError("ART dependency budget exceeded")
            if not names:
                return
            for name in names:
                if not SONAME.fullmatch(name):
                    raise ArtifactError("invalid dependency name on device: " + name)
            roots = " ".join(SEARCH_DIRS)
            found = device.shell('for n in ' + " ".join(names) + '; do for d in ' + roots +
                                '; do if [ -f "$d/$n" ]; then printf "%s\\n" "$d/$n"; break; fi; done; done')
            paths = [guest_path(path) for path in found.splitlines()]
            if any(PurePosixPath(p).parent.as_posix() not in SEARCH_DIRS or PurePosixPath(p).name not in names
                   for p in paths):
                raise ArtifactError("unexpected platform library path from device")
            missing = sorted(set(names) - {PurePosixPath(p).name for p in paths})
            if missing:
                raise ArtifactError("ART dependencies are missing on device: " + ", ".join(missing))
            device_hashes.update(device.hashes(paths))
            pending.extend(paths)
            by_name.update(names)

        if PUBLIC_LIST in device_hashes:
            find_libraries(_preload_names(device.shell("cat " + PUBLIC_LIST)))

        while pending:
            path = pending.popleft()
            if path in records:
                continue
            if len(records) >= MAX_PLATFORM_FILES:
                raise ArtifactError("ART platform file budget exceeded")
            sha = device_hashes[path]
            output = child_path(root, path[1:])
            output.parent.mkdir(parents=True, exist_ok=True)
            candidate = candidates.get(sha)
            if candidate is not None and candidate.is_file() and digest(read_bytes(candidate)) == sha:
                shutil.copyfile(candidate, output)
            else:
                resolved = guest_path(device.shell("readlink -f " + path))
                device.pull(resolved, output, shell_transfer=shell_transfer)
            data = read_bytes(output)
            if digest(data) != sha:
                raise ArtifactError("copied platform file differs from the device inventory: " + path)
            candidates[sha] = output
            records[path] = {"guest_path": path, "sha256": sha, "size": len(data)}
            used.add(sha)
            if not path.endswith(".so") or sha in parsed:
                continue
            parsed.add(sha)
            elf = Elf(data, PurePosixPath(path).name)
            find_libraries(elf.needed)

        sorted_paths = sorted(records)
        for offset in range(0, len(sorted_paths), 48):
            batch = " ".join(sorted_paths[offset:offset + 48])
            result = device.shell('for p in ' + batch + '; do if [ -L "$p" ]; then '
                                  'printf "%s %s %s\\n" "$p" "$(readlink "$p")" "$(readlink -f "$p")"; fi; done')
            for line in result.splitlines():
                path, target, canonical = line.split()
                links[path] = {"target": target, "canonical": guest_path(canonical)}
        if (_properties(device).get("ro.build.fingerprint") != fingerprint
                or _apex_info(device) != versions or device.hashes(records) != device_hashes):
            raise ArtifactError("device platform changed during ART export")
        manifest = {
            "schema": 1, "collected_utc": datetime.now(timezone.utc).isoformat(), "properties": props,
            "kernel": device.shell("uname -r"), "pagesize": pagesize, "active_apex_versions": versions,
            "environment": environ, "boot_classpath": classpaths["BOOTCLASSPATH"],
            "dex2oat_boot_classpath": classpaths["DEX2OATBOOTCLASSPATH"], "symlinks": links,
            "rlimits": _rlimits(device),
            "files": [records[path] for path in sorted_paths],
        }
        write_json(stage / "manifest.json", manifest)
        if directory.exists():
            raise ArtifactError("export directory appeared during collection")
        stage.rename(directory)
    return {"ok": True, "manifest": str(directory / "manifest.json"), "files": len(records),
            "unique_files": len(used), "art_apex_version": versions["com.android.art"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    from . import ANDROID_API33_ART

    parser.add_argument("directory", nargs="?", type=Path, default=ANDROID_API33_ART,
                        help="export directory (default: the installed API 33 ART resources)")
    parser.add_argument("--serial", required=True, help="serial of the Android 13 ARM64 device to read")
    parser.add_argument("--adb", default="adb", help="ADB executable")
    parser.add_argument("--shell-transfer", action="store_true", help="copy files through adb exec-out cat")
    parser.add_argument("--reuse", type=Path, help="reuse matching bytes from an older ART export")
    parser.add_argument("--framework-cache", type=Path, help="reuse matching bytes from a framework dependency cache")
    args = parser.parse_args(argv)
    try:
        result = collect(args.directory, serial=args.serial, adb=args.adb, reuse=args.reuse,
                         framework_cache=args.framework_cache, shell_transfer=args.shell_transfer)
    except (ArtifactError, OSError, ValueError, KeyError, subprocess.SubprocessError, ElementTree.ParseError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            detail = error.stderr or error.stdout or "ADB command failed"
            detail = detail.decode(errors="replace") if isinstance(detail, bytes) else detail
            error = ArtifactError(detail.strip())
        result = {"ok": False, "error": str(error)}
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
