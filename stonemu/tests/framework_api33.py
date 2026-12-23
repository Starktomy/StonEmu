"""Optional offline constructor regression with explicitly supplied API 33 ARM64 libraries."""
import argparse
from collections import Counter
import gc
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time

from ..batch import timer_period
from ..core.backend import UnicornBackend
from ..errors import ResearchError
from ..io import write_json
from ..runtime import library_path
from ..workspace import Workspace, create


BASE = ("libxml2.so", "libpowermanager.so")
POWER = "android.hardware.power-V3-cpp.so"
GRAPHICS = (POWER, "android.hardware.graphics.allocator-V1-ndk.so",
            "android.hardware.graphics.mapper@2.0.so", "android.hardware.graphics.mapper@3.0.so",
            "android.hardware.graphics.mapper@4.0.so")
COMMON = ("libbinder_ndk.so", "libbinder.so", "libbase.so", "libcutils.so")
MEDIA = ("libmedia.so", "libhidlbase.so", "audioflinger-aidl-cpp.so", "libinput.so",
         "libmedia_helper.so", "libaudiopolicy.so", "libaudiofoundation.so",
         "audioclient-types-aidl-cpp.so", "av-types-aidl-cpp.so",
         "android.media.audio.common.types-V1-cpp.so", "libcamera_client.so",
         "libcamera_metadata.so", "libbinder.so", "shared-file-region-aidl-cpp.so",
         "audiopolicy-types-aidl-cpp.so")
PROFILES = {
    "sdk": (),
    "basic": (*BASE, POWER, "libinput.so"),
    "graphics": (*BASE, "libui.so", "libgui.so", *GRAPHICS, "libhidlbase.so", *COMMON),
    "runtime": (*BASE, "libui.so", "libgui.so", "libandroid_runtime.so", *GRAPHICS,
                *MEDIA, "libbinder_ndk.so", "libbase.so", "libcutils.so"),
}
ASSET = "_ZN7android20gAssetManagerOffsetsE"
LAYER = "_ZTVN7android13LayerMetadataE"
SYMBOLS = (ASSET, LAYER, "xmlFree", "_ZN7android6Region14INVALID_REGIONE",
           "_ZN7android2os22IThermalStatusListener10descriptorE")
EXPECTED_MODELS = {"sdk": set(SYMBOLS), "basic": {ASSET, LAYER}, "graphics": {ASSET}, "runtime": set()}


class CountingBackend(UnicornBackend):
    flushes = 0

    def flush_tb(self):
        self.flushes += 1
        super().flush_tb()


def measure(workspace, profile):
    backend = CountingBackend()
    machine, _, loader = workspace.build(backend=backend)
    backend.flushes = 0
    start = time.perf_counter()
    loader.initialize("primary")
    elapsed = time.perf_counter() - start
    providers = {b["name"]: b["provider"] for b in loader.bindings
                 if b["image"] == "primary" and b["name"] in SYMBOLS}
    models = {b["symbol"] for b in machine.substitutions if b["kind"] == "data-symbol-model"}
    moves = [s for s in machine.substitutions if s["kind"] == "mremap"]
    calls = Counter(s["number"] for s in machine.substitutions if s["kind"] == "syscall")
    missing = sorted({item["needed"] for item in loader.missing_dependencies})
    traps = [b for b in loader.bindings if b["provider"] == "unresolved-trap"]
    unresolved = {b["name"] for b in traps}
    primary = sorted({b["name"] for b in traps if b["image"] == "primary"})
    asset_field = None
    if providers.get(ASSET) in loader.images:
        asset_field = hex(machine.rq(loader.images[providers[ASSET]].address(ASSET)))
    expected_moves = [("0x1000", "0x2000"), ("0x2000", "0x4000")] if profile in ("graphics", "runtime") else []
    ok = (all(i.initialized for i in loader.images.values()) and set(providers) == set(SYMBOLS)
          and models == EXPECTED_MODELS[profile] and not machine.event_overflow
          and [(row["old_length"], row["new_length"]) for row in moves] == expected_moves
          and all(row["result"] == row["address"] for row in moves))
    return dict(ok=ok, seconds=elapsed, constructors=len(loader.initialization_reports),
                images=len(loader.images), providers=providers, placeholders=sorted(models),
                asset_manager_field_id=asset_field, missing_libraries=missing,
                unresolved_function_count=len(unresolved), primary_unresolved=primary,
                syscalls=dict(calls), mremap=moves,
                translation_flushes=backend.flushes, event_overflow=machine.event_overflow)


def run(profile, lib_dir, repeat):
    deps = [lib_dir / name for name in PROFILES[profile]]
    with tempfile.TemporaryDirectory() as folder, timer_period(sys.platform == "win32"):
        root = Path(folder) / "work"
        create(root, library_path("libandroid.so"), dependencies=deps)
        workspace = Workspace(root, strict_elf=True)
        hashes = {key: elf.sha256 for key, elf, _ in workspace.images}
        results = []
        for _ in range(repeat):
            gc.collect()
            results.append(measure(workspace, profile))
        return dict(ok=all(r["ok"] for r in results), profile=profile, sha256=hashes,
                    median_seconds=statistics.median(r["seconds"] for r in results), results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="sdk")
    parser.add_argument("--lib-dir", type=Path, help="Local directory for the selected optional libraries")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.profile != "sdk" and not args.lib_dir:
        parser.error("optional profiles require --lib-dir")
    if not 1 <= args.repeat <= 20:
        parser.error("--repeat must be between 1 and 20")
    if args.report and args.report.exists():
        parser.error("report destination already exists")
    try:
        report = run(args.profile, args.lib_dir, args.repeat)
    except (ResearchError, OSError) as exc:
        report = dict(ok=False, profile=args.profile, error=str(exc))
    if args.report:
        write_json(args.report, report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
