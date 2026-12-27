from __future__ import annotations

import argparse
from importlib import metadata
import json
from pathlib import Path
import sys
from typing import NamedTuple, TYPE_CHECKING

from . import __version__
from .errors import ArtifactError, ExecutionError, ResearchError
from .io import digest, integer, load_json, read_bytes, write_json
from .runtime.platform import DEFAULT_RUNTIME, RUNTIMES
from .runtime.art import ART_TIMEOUT, ART_INSTRUCTIONS

if TYPE_CHECKING:
    from .android.runtime import Android
    from .core.loader import Loader
    from .core.machine import Machine
    from .workspace import Workspace


class _Session(NamedTuple):
    work: Workspace
    machine: Machine
    android: Android
    loader: Loader
    initial: dict


def _art_execution_options(command):
    command.add_argument("--vm-option", action="append", help="replace the defaults with JNI VM options")
    command.add_argument("--timeout", type=float, default=ART_TIMEOUT)
    command.add_argument("--instructions", type=int, default=ART_INSTRUCTIONS)
    command.add_argument("--report", type=Path)
    command.add_argument("--environment", type=Path, help="override ART workspace environment fields")
    command.add_argument("--main-messages", type=int, default=0,
                         help="dispatch at most this many ready main Looper messages after startup")
    command.add_argument("--loop-ms", type=int, help="run the Android main Looper with this guest time budget in milliseconds")
    activity = command.add_mutually_exclusive_group()
    activity.add_argument("--activity", nargs="?", const="launcher", help="launch the manifest launcher or a named Activity")
    activity.add_argument("--application-only", action="store_true", help="bind the Application without launching an Activity")
    command.add_argument("--activity-action", choices=("restart", "recreate", "destroy"), action="append", default=[],
                         help="run a lifecycle action after resume; repeat to exercise a sequence")
    command.add_argument("--entry", help="execute an APK's static ()I method, for example demo.Main#run")
    command.add_argument("--expect", type=int, help="expected signed integer from the APK entry")
    command.add_argument("--quiet", action="store_true", help="print a summary when writing a report")


def parser():
    root = argparse.ArgumentParser(description="StonEMU: hash-bound offline ARM64 / VM research; no device or production I/O")
    sub = root.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", help="check package versions, the Android SDK bundle and ARM64 execution")
    inspect = sub.add_parser("inspect", help="inspect an ELF or VM artifact, without executing it")
    inspect.add_argument("artifact", type=Path)
    inspect.add_argument("--modules", action="store_true", help="discover embedded raw/zlib VM images")
    init = sub.add_parser("init", help="create a new portable, hash-bound workspace")
    init.add_argument("directory", type=Path)
    source = init.add_mutually_exclusive_group(required=True)
    source.add_argument("--so", type=Path)
    source.add_argument("--library", help="primary library name inside the supplied APKs")
    init.add_argument("--apk", type=Path, help="base APK with arm64-v8a libraries and assets")
    init.add_argument("--split-apk", action="append", default=[], type=Path)
    init.add_argument("--package-name", default="stonemu", help="guest path under /data/app (default: stonemu)")
    init.add_argument("--dependency", action="append", default=[], type=Path)
    init.add_argument("--runtime", choices=RUNTIMES, default=DEFAULT_RUNTIME,
                      help="resolve Android platform dependencies from DT_NEEDED (default: api33)")
    init.add_argument("--module", action="append", default=[], type=Path)
    init.add_argument("--handler-source", type=Path, help="optional old-format metadata; adapter dispatch decoding is preferred")
    init.add_argument("--adapter", type=Path)
    init.add_argument("--java-model", type=Path, help="hash-bound declarative JNI/Java boundary spec")
    init.add_argument("--vfs-file", action="append", default=[], metavar="VFS_PATH=HOST_PATH",
                      help="repeatable hash-bound workspace VFS file mapping")
    art_init = sub.add_parser("art-init", help="prepare an offline Android 13 ARM64 ART workspace")
    art_init.add_argument("directory", type=Path)
    art_init.add_argument("--bundle", type=Path, help="override the installed API 33 ART export")
    art_init.add_argument("--framework-cache", type=Path, help="matching platform library cache, when required by the bundle")
    art_init.add_argument("--apk", type=Path, help="base APK for headless execution")
    art_init.add_argument("--split-apk", type=Path, action="append", default=[])
    art_install = sub.add_parser("art-install", help="install a verified export into the API 33 SDK resources")
    art_install.add_argument("bundle", type=Path, help="complete local ART export with manifest.json and rootfs")
    art_probe = sub.add_parser("art-probe", help="call the guest ART VM APIs and check the real JNI function table")
    art_probe.add_argument("workspace", type=Path)
    art_probe.add_argument("--query-only", action="store_true", help="initialize ELF and query existing VM count")
    art_probe.add_argument("--framework", action="store_true", help="register guest Framework natives and prepare the main Looper")
    art_probe.add_argument("--start-application", action="store_true", help="bind the APK, initialize providers and call Application.onCreate")
    _art_execution_options(art_probe)
    apk_run = sub.add_parser("run", help="cold-start an Android 13 ARM64 APK in a local headless process")
    apk_run.add_argument("apk", type=Path)
    apk_run.add_argument("--headless", action="store_true", help="select headless execution (default)")
    apk_run.add_argument("--bundle", type=Path, help="override the installed API 33 ART export")
    apk_run.add_argument("--split-apk", type=Path, action="append", default=[])
    apk_run.add_argument("--framework-cache", type=Path)
    apk_run.add_argument("--workspace", type=Path, help="retain the prepared inputs in a new workspace")
    _art_execution_options(apk_run)
    ipc = sub.add_parser("art-ipc", help="exercise real Binder communication between two prepared ART APK processes")
    ipc.add_argument("server", type=Path)
    ipc.add_argument("client", type=Path)
    ipc.add_argument("--service", required=True)
    ipc.add_argument("--server-entry", required=True, help="static class#method returning IBinder")
    ipc.add_argument("--client-entry", required=True, help="static class#method accepting IBinder and returning int")
    ipc.add_argument("--expect", type=int)
    ipc.add_argument("--timeout", type=float, default=ART_TIMEOUT)
    ipc.add_argument("--instructions", type=int, default=ART_INSTRUCTIONS)
    ipc.add_argument("--server-environment", type=Path)
    ipc.add_argument("--client-environment", type=Path)
    ipc.add_argument("--report", type=Path)
    ipc.add_argument("--quiet", action="store_true")
    handler = sub.add_parser("handlers", help="validate/import original handler disassembly against an ELF")
    handler.add_argument("--so", type=Path, required=True)
    handler.add_argument("--source", type=Path, required=True)
    handler.add_argument("--output", type=Path, required=True)
    handler.add_argument("--vpc-register", type=int, default=21, help="observed VPC register, default is only the legacy convention")
    dispatch = sub.add_parser("handlers-from-dispatch", help="build handler metadata from an explicitly confirmed dispatch table")
    dispatch.add_argument("artifact", type=Path)
    dispatch.add_argument("--table-rva", required=True)
    dispatch.add_argument("--count", required=True, type=int)
    dispatch.add_argument("--vpc-register", required=True, type=int)
    dispatch.add_argument("--source", required=True, help="evidence confirming opcode-to-table indexing")
    dispatch.add_argument("--output", required=True, type=Path)
    dispatch.add_argument("--adapter", type=Path, help="hash-bound table decoding adjustments, if this build encodes its pointers")
    scan = sub.add_parser("scan-dispatch", help="locate candidate contiguous native handler pointers; never selects an adapter")
    scan.add_argument("artifact", type=Path)
    scan.add_argument("--minimum", type=int, default=32)
    extract = sub.add_parser("extract", help="extract discovered compact VM images to a new hash-indexed directory")
    extract.add_argument("artifact", type=Path)
    extract.add_argument("directory", type=Path)
    verify = sub.add_parser("verify-artifacts", help="run an external artifact-regression plugin against a hash-bound workspace")
    verify.add_argument("workspace", type=Path)
    verify.add_argument("--regression", type=Path, required=True, help="external Python plugin defining verify(workspace)")
    verify.add_argument("--report", type=Path)
    for name in ("native", "boot", "vm", "jni-call"):
        run = sub.add_parser(name, help={
            "native": "execute a symbol or explicit RVA / JSON plan",
            "boot": "strict constructors/JNI diagnostic, not an automatic full Android environment",
            "vm": "execute original ARM64 VM handlers with an explicit adapter",
            "jni-call": "constructors + JNI_OnLoad + declarative plan calling registered JNI natives"}[name])
        run.add_argument("workspace", type=Path)
        run.add_argument("--timeout", type=float, default=30)
        run.add_argument("--instructions", type=int, default=1_000_000)
        run.add_argument("--constructor-timeout", type=float, help="seconds per startup constructor")
        run.add_argument("--constructor-instructions", type=int, help="instructions per startup constructor")
        run.add_argument("--initialization-timeout", type=float, help="total seconds for startup constructors")
        run.add_argument("--profile-constructors", action="store_true", help="include wall times in reports")
        run.add_argument("--report", type=Path)
        run.add_argument("--report-format", choices=("compact", "legacy"), default="compact",
                         help="store substitution history once, or repeat it for legacy consumers")
        run.add_argument("--quiet", action="store_true", help="skip duplicate stdout JSON when writing a report")
        run.add_argument("--timer-1ms", action="store_true", help="request a temporary 1 ms Windows timer period")
        run.add_argument("--snapshot", type=Path)
        run.add_argument("--accept-unverified-snapshot", action="store_true")
        run.add_argument("--constructors", action="store_true")
        run.add_argument("--environment", type=Path, help="replace workspace settings and override the selected SDK defaults")
        run.add_argument("--strict-elf", action="store_true",
                         help="reject PT_DYNAMIC tables whose declared filesz omits DT_NULL (default: bionic-compatible scan)")
        run.add_argument("--java-model", type=Path, help="explicit declarative Java boundary spec for --jni")
        run.add_argument("--builtin-models", action="store_true",
                         help="install optional built-in Android/Java boundary models (VFS File, Build, Base64, JCA, ...)")
        run.add_argument("--jni", action="store_true")
        run.add_argument("--trace", action="store_true", help="enable per-instruction Python hooks and recent-PC tracing (slower)")
        run.add_argument("--logcat", action="store_true", help="include up to 256 guest log messages in the report")
        if name in ("native", "jni-call"):
            run.add_argument("--jobs", type=int, default=1, help="workers for independent --plan files")
            run.add_argument("--plan", type=Path, action="append", required=name == "jni-call",
                             help="repeat for independent plans, calls within one plan share state")
        if name == "native":
            run.add_argument("--symbol")
            run.add_argument("--rva")
            run.add_argument("--args", default="[]", help="JSON integers or explicit text/hex/size argument buffers")
        elif name == "vm":
            run.add_argument("--probe-mode", choices=("auto", "point", "range"), default="auto")
            run.add_argument("--vm-full-trace", action="store_true", help="include all VM steps in the report")
            run.add_argument("--module", required=True)
            run.add_argument("--offset", required=True)
            run.add_argument("--data-base", required=True, help="verified module DATA file offset; never guessed")
            run.add_argument("--args", default="[]")
            run.add_argument("--boundaries", type=Path)
            run.add_argument("--allow-integer-fp-bookkeeping", action="store_true")
    functions = sub.add_parser("disasm", help="bounded VM slot/native handler inspection; unknown steps stop")
    functions.add_argument("artifact", type=Path)
    functions.add_argument("--handlers", type=Path, required=True)
    functions.add_argument("--offset", required=True)
    functions.add_argument("--count", type=int, default=32)
    snapshot = sub.add_parser("snapshot-import", help="convert a legacy bundle with unverified provenance, not automatic compatibility")
    snapshot.add_argument("manifest", type=Path)
    snapshot.add_argument("output", type=Path)
    snapshot.add_argument("--so", type=Path, required=True)
    strings = sub.add_parser("strings", help="extract bounded printable strings with file offset/RVA")
    strings.add_argument("artifact", type=Path)
    strings.add_argument("--min-length", type=int, default=4)
    strings.add_argument("--max-count", type=int, default=2000)
    native = sub.add_parser("native-disasm", help="linear AArch64 native disassembly with exact bytes")
    native.add_argument("artifact", type=Path)
    native.add_argument("--rva")
    native.add_argument("--symbol")
    native.add_argument("--count", type=int, default=32)
    xref = sub.add_parser("xrefs", help="find direct and ADRP-based code references to an ELF address")
    xref.add_argument("artifact", type=Path)
    xref.add_argument("--target", required=True)
    xref.add_argument("--maximum", type=int, default=512)
    scan_pattern = sub.add_parser("scan-pattern", help="scan an artifact with a hex/wildcard byte pattern")
    scan_pattern.add_argument("artifact", type=Path)
    scan_pattern.add_argument("--pattern", required=True)
    scan_pattern.add_argument("--maximum", type=int, default=64)
    diff = sub.add_parser("diff", help="compare two ELF builds: metadata, needed libs, imports and exports")
    diff.add_argument("first", type=Path)
    diff.add_argument("second", type=Path)
    diff.add_argument("--maximum", type=int, default=1000)
    trace = sub.add_parser("trace-summary", help="summarize calls, imports, substitutions and Java calls in a JSON report")
    trace.add_argument("report", type=Path)
    trace.add_argument("--maximum-imports", type=int, default=128)
    return root


def emit(document, path=None):
    if path is not None:
        write_json(path, document)
    print(json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False))


def doctor():
    versions = {}
    for name in ("unicorn", "capstone"):
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    expected = {"unicorn": "2.1.4", "capstone": "5.0.9"}
    result = {"ok": versions == expected, "version": __version__, "python": sys.version.split()[0],
              "packages": versions, "expected": expected, "device_access": False, "production_requests": 0}
    from .runtime import verify_bundle
    try:
        manifest = verify_bundle()
        result["runtime"] = {"name": DEFAULT_RUNTIME, "api_level": manifest["api_level"], "abi": manifest["abi"],
                             "libraries": [row["soname"] for row in manifest["libraries"]]}
    except (OSError, ResearchError) as error:
        result["runtime"] = {"name": DEFAULT_RUNTIME, "error": str(error)}
        result["ok"] = False
    if result["ok"]:
        from unicorn.arm64_const import UC_ARM64_REG_X8
        from .android.runtime import Android
        from .core.machine import Machine
        m = Machine()
        android = Android(m)
        m.map(0x100000, 4096, 5, "doctor.synthetic")
        m.write(0x100000, bytes.fromhex("00040091c0035fd6"), force=True)  # add x0,x0,#1; ret
        result["arm64_add"] = m.call(0x100000, [41]) == 42
        m.write(0x100010, bytes.fromhex("010000d4c0035fd6"), force=True)  # svc #0; ret
        pid = m.call(0x100010, registers={UC_ARM64_REG_X8: 172})
        result["kernel"] = {"backend": "rust", "getpid": pid == android.pid and android.kernel.stats().get(172) == 1}
        result["ok"] &= result["arm64_add"] and result["kernel"]["getpid"]
    return result


def run(args):
    from .batch import run_plans
    if args.report and args.report.exists():
        raise ArtifactError("report destination already exists; choose a new path")
    report = run_plans(args)
    if args.report and args.quiet:
        write_json(args.report, report)
    else:
        emit(report, args.report)
    return 0 if report["ok"] else 1


def _prepare(args):
    if getattr(args, "builtin_models", False) and not (args.jni or args.command == "jni-call"):
        raise ArtifactError("--builtin-models requires --jni or jni-call")
    from .workspace import Workspace
    work = Workspace(args.workspace, strict_elf=getattr(args, "strict_elf", False))
    machine, android, loader = work.build(environment=load_json(args.environment) if args.environment else None,
                                          trace=args.trace, compact_reports=args.report_format == "compact")
    image = loader.images[work.target]
    report = {"ok": False, "mode": args.command, "workspace_elf": image.elf.sha256,
              "environment_complete": False, "production_requests": 0, "calls": [],
              "workspace_vfs_files": [{"path": row["path"], "sha256": row["sha256"],
                                       "size": row.get("size"), "source_name": row.get("source_name")}
                                      for row in work.vfs_files],
              "environment_sha256": digest(json.dumps(android.env, sort_keys=True, allow_nan=False).encode())}
    if machine.compact_reports:
        report["report_schema"] = 2
    if "runtime" in work.doc:
        report["runtime"] = work.runtime
    if args.logcat:
        report["logcat"] = []
    java_model = None
    if args.java_model:
        from .android.javamodel import load_model
        java_model = load_model(args.java_model)
    elif work.java_model:
        java_model = work.java_model
    try:
        if args.snapshot:
            from .snapshot import restore
            restore(args.snapshot, loader, allow_unverified=args.accept_unverified_snapshot)
        if args.constructors or args.command in ("boot", "jni-call"):
            timeout = getattr(args, "constructor_timeout", None)
            count = getattr(args, "constructor_instructions", None)
            loader.initialize(work.target, timeout=args.timeout if timeout is None else timeout,
                              max_instructions=args.instructions if count is None else count,
                              total_timeout=getattr(args, "initialization_timeout", None),
                              profile=getattr(args, "profile_constructors", False))
        if args.jni or args.command == "jni-call":
            from .android.jni import Jni
            jni = Jni(machine, single_thread=android.env.get("single_thread", False), mode=android.mode)
            android.jni = jni
            if java_model is not None:
                jni.load_model(java_model["document"])
                report["java_model"] = {"sha256": java_model["sha256"], "source": java_model["document"]["source"],
                                        **jni.model_meta}
            if getattr(args, "builtin_models", False):
                from .android.builtin_models import install_builtin_models
                install_builtin_models(machine, android, jni)
                report["builtin_models"] = True
            value = machine.call(image.address("JNI_OnLoad"), [jni.vm, 0], timeout=args.timeout, max_instructions=args.instructions)
            report["calls"].append(dict(machine.last_report, label="JNI_OnLoad"))
            if value not in (0x10002, 0x10004, 0x10006):
                raise ExecutionError("JNI_OnLoad returned an unsupported JNI version")
            report["registered_natives"] = [{"class": key[0], "method": key[1], "signature": key[2],
                                             "address": hex(address)} for key, address in jni.natives.items()]
            if jni.pending_exception:
                report["jni_onload_pending_exception"] = jni.describe_handle(jni.pending_exception)
                raise ExecutionError("JNI_OnLoad left a pending Java exception")
    except ResearchError as error:
        _record_error(report, error)
    return _Session(work, machine, android, loader, report)


def _record_error(report, error):
    if isinstance(error, ExecutionError) and error.report is not None:
        report["calls"].append(error.report)
    report["error"] = str(error)


def _run_plan(args, session, plan_path):
    from .probes import arguments, add_native_probes
    work, machine, android, loader, initial = session
    image = loader.images[work.target]
    jni = android.jni
    report = dict(initial, calls=list(initial["calls"]))
    buffers = {}
    try:
        if "error" in initial:
            return _finish_report(report, machine, android, loader)
        if args.command == "native":
            plan = load_json(plan_path) if plan_path else {"schema": 1, "calls": [{"symbol": args.symbol, "rva": args.rva, "args": json.loads(args.args)}]}
            if not isinstance(plan, dict) or plan.get("schema") != 1 or not isinstance(plan.get("calls"), list) or not 1 <= len(plan["calls"]) <= 1000:
                raise ArtifactError("native plan must contain 1..1000 calls")
            add_native_probes(machine, image, plan.get("probes", []))
            for call in plan["calls"]:
                if not isinstance(call, dict) or bool(call.get("symbol")) == bool(call.get("rva") is not None):
                    raise ArtifactError("supply exactly one symbol or RVA")
                entry = image.address(call["symbol"]) if call.get("symbol") else image.base + integer(call["rva"])
                value = machine.call(entry, arguments(machine, call.get("args", []), buffers), timeout=args.timeout, max_instructions=args.instructions)
                if "save_return" in call:
                    buffers[call["save_return"]] = value
                report["calls"].append(machine.last_report)
            report["buffers"] = {name: hex(address) for name, address in buffers.items()}
            report["memory_outputs"] = []
            for output in plan.get("outputs", []):
                if not isinstance(output, dict) or output.get("buffer") not in buffers:
                    raise ArtifactError("output buffer not found")
                size = integer(output.get("size"), "output size", maximum=1024 * 1024)
                address = buffers[output["buffer"]] + integer(output.get("offset", 0))
                report["memory_outputs"].append({"buffer": output["buffer"], "hex": machine.read(address, size).hex()})
        elif args.command == "jni-call":
            plan = load_json(plan_path)
            if (not isinstance(plan, dict) or plan.get("schema") != 1 or not isinstance(plan.get("calls"), list)
                    or not 1 <= len(plan["calls"]) <= 1000):
                raise ArtifactError("JNI call plan must contain 1..1000 calls")
            if "source" in plan and (not isinstance(plan["source"], str) or not plan["source"].strip()):
                raise ArtifactError("JNI call plan source must be a nonempty string")
            report["jni_plan"] = {"sha256": digest(read_bytes(plan_path)), "calls": len(plan["calls"]),
                                  "source": plan.get("source")}
            for call in plan["calls"]:
                if (not isinstance(call, dict) or
                        any(k not in ("class", "method", "signature", "args", "target", "activate_runtime_hooks",
                                      "set_wall_time_ns")
                            for k in call)
                        or not all(isinstance(call.get(k), str) and call[k] for k in ("class", "method", "signature"))
                        or not isinstance(call.get("args", []), list)):
                    raise ArtifactError("JNI call plan entry needs class, method, signature and optional "
                                        "args/target/activate_runtime_hooks/set_wall_time_ns")
                if "set_wall_time_ns" in call:
                    boundary_time = call["set_wall_time_ns"]
                    if type(boundary_time) is not int or not 0 <= boundary_time < 1 << 63:
                        raise ArtifactError("JNI call plan set_wall_time_ns must be an integer in 0..2^63-1")
                    android.set_wall_time_ns(boundary_time, source="jni-call plan entry")
                requested_hooks = call.get("activate_runtime_hooks", [])
                if (not isinstance(requested_hooks, list) or len(requested_hooks) > 16 or
                        any(not isinstance(name, str) or not name for name in requested_hooks)):
                    raise ArtifactError("activate_runtime_hooks must be a bounded list of hook names")
                if requested_hooks:
                    hooks = getattr(android, "runtime_hooks", None)
                    if hooks is None:
                        raise ArtifactError("plan requests runtime hooks but the workspace adapter exposes none")
                    for name in requested_hooks:
                        hooks.activate(name)
                if jni.pending_exception:
                    # Deliberate harness boundary between independent research calls.
                    jni.m.event("jni-plan", action="clear-pending-exception",
                                class_name=call["class"], method=call["method"])
                    jni.pending_exception = 0
                result = jni.call_native(call["class"], call["method"], call["signature"], call.get("args", []),
                                         target=call.get("target"), timeout=args.timeout,
                                         max_instructions=args.instructions)
                report["calls"].append({**result["machine_report"], "label": "jni-call",
                                        "jni": {k: v for k, v in result.items() if k != "machine_report"}})
        elif args.command == "vm":
            from .vm.runner import Vm
            from .probes import bind_vm
            if not work.adapter or not work.handlers:
                raise ArtifactError("VM execution needs this ELF's adapter and validated handler table")
            module, _ = work.module(args.module)
            vm = Vm(machine, image, module, work.handlers, work.adapter, data_base=integer(args.data_base),
                    probe_mode=args.probe_mode, full_trace=args.vm_full_trace,
                    allow_fp_bookkeeping=args.allow_integer_fp_bookkeeping)
            if args.boundaries:
                bind_vm(vm, load_json(args.boundaries))
            try:
                value = vm.call(integer(args.offset), arguments(machine, json.loads(args.args), buffers),
                                timeout=args.timeout, max_instructions=args.instructions)
            finally:
                if args.vm_full_trace:
                    report["vm_trace"] = vm.trace
            report["calls"].append(machine.last_report)
            report["vm_return_value"] = hex(value)
        report["ok"] = True
    except (ResearchError, OSError, ValueError, KeyError, TypeError) as error:
        _record_error(report, error)
    return _finish_report(report, machine, android, loader)


def _finish_report(report, machine, android, loader):
    if "logcat" in report:
        report["logcat"] = list(android.logcat.records)
    report["loader"] = loader.summary()
    report["constructors"] = loader.initialization_reports
    report["events"] = machine.events
    if machine.event_overflow:
        report["events_overflow"] = dict(machine.event_overflow)
    report["substitutions"] = machine.substitutions
    report["deferred_threads"] = [
        {**item, "handle": hex(item["handle"]), "start_routine": hex(item["start_routine"]),
         "arg": hex(item["arg"]), "attr": hex(item["attr"])} for item in android.deferred_threads]
    return report


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "doctor":
            result = doctor()
            emit(result)
            return 0 if result["ok"] else 1
        if args.command == "inspect":
            from .core.elf import Elf
            from .vm.module import MAGIC, Module, discover, link
            raw = read_bytes(args.artifact)
            if raw.startswith(b"\x7fELF"):
                result = Elf(raw, args.artifact.name).summary()
                if args.modules:
                    rejected = []
                    modules = discover(raw, rejected=rejected)
                    result["vm"] = [{"source_offset": row["source_offset"], "encoding": row["encoding"], **row["module"].summary()} for row in modules]
                    result["links"] = link({row["module"].sha256[:16]: row["module"] for row in modules})
                    result["unsupported_candidates"] = rejected
            else:
                result = Module(raw).summary()
            emit({"ok": True, **result})
        elif args.command == "init":
            from .workspace import create
            vfs_files = []
            for spec in args.vfs_file:
                if "=" not in spec:
                    raise ArtifactError("--vfs-file must have the form VFS_PATH=HOST_PATH")
                vfs_path, host_path = spec.split("=", 1)
                if not vfs_path or not host_path:
                    raise ArtifactError("--vfs-file must have both VFS_PATH and HOST_PATH")
                vfs_files.append((vfs_path, Path(host_path)))
            result = create(args.directory, args.so, dependencies=args.dependency, modules=args.module,
                            handler_source=args.handler_source, adapter=args.adapter, java_model=args.java_model,
                            vfs_files=vfs_files, runtime=args.runtime, apk=args.apk, splits=args.split_apk,
                            library=args.library, package_name=args.package_name)
            emit({"ok": True, "manifest": str(args.directory / "workspace.json"), "images": len(result["images"]),
                  "runtime": result["runtime"],
                  "apk_paths": result.get("apk_paths", []),
                  "modules": len(result["modules"]), "vfs_files": len(result.get("vfs_files", [])),
                  "has_adapter": "adapter" in result, "has_handlers": "handlers" in result})
        elif args.command == "art-install":
            from .runtime.art import install_bundle
            emit(install_bundle(args.bundle))
        elif args.command == "art-init":
            from .runtime.art import prepare
            result = prepare(args.directory, args.bundle, args.framework_cache, apk=args.apk, splits=args.split_apk)
            emit({"ok": True, "manifest": str(args.directory / "workspace.json"),
                  "initial_images": len(result["images"]),
                  "catalog_libraries": len(result["art_bundle"]["libraries"]),
                  "platform_files": len(result["vfs_files"]),
                  "art_apex_version": result["art_bundle"]["art_apex_version"],
                  "apk": result.get("apk_metadata")})
        elif args.command == "art-ipc":
            from .runtime.ipc import probe_ipc
            if args.report is not None and args.report.exists():
                raise ArtifactError("report must be a new file")
            result = probe_ipc(args.server, args.client, service=args.service, server_entry=args.server_entry,
                               client_entry=args.client_entry, expected=args.expect, timeout=args.timeout,
                               instructions=args.instructions,
                               server_environment=load_json(args.server_environment) if args.server_environment else None,
                               client_environment=load_json(args.client_environment) if args.client_environment else None)
            if args.report is not None and args.quiet:
                write_json(args.report, result)
                emit({"ok": result["ok"], "service": result["service"],
                      "server": result["server"].get("ipc_server"), "client": result["client"].get("ipc_client"),
                      "errors": [row["error"] for row in (result["server"], result["client"]) if "error" in row]})
            else:
                emit(result, args.report)
            return 0 if result["ok"] else 1
        elif args.command in ("art-probe", "run"):
            from .runtime.art import probe, run_apk
            if args.report is not None and args.report.exists():
                raise ArtifactError("report must be a new file")
            options = dict(timeout=args.timeout, instructions=args.instructions, vm_options=args.vm_option,
                           environment=load_json(args.environment) if args.environment else None,
                           entry=args.entry, expected=args.expect, main_messages=args.main_messages,
                           activity_actions=args.activity_action, loop_ms=args.loop_ms)
            if args.application_only or args.activity is not None:
                options["activity"] = False if args.application_only else args.activity
            if args.command == "run":
                result = run_apk(args.apk, args.bundle, splits=args.split_apk, workspace=args.workspace,
                                 framework_cache=args.framework_cache, **options)
            else:
                result = probe(args.workspace, query_only=args.query_only, framework=args.framework,
                               start_application=args.start_application, **options)
            if args.report is not None and args.quiet:
                write_json(args.report, result)
                emit({key: result[key] for key in ("ok", "stage", "vm_created", "framework", "application", "activity", "main_loop", "entry",
                                                   "error", "java_exception_text")
                      if key in result})
            else:
                emit(result, args.report)
            return 0 if result["ok"] else 1
        elif args.command == "handlers":
            from .core.elf import Elf
            from .vm.handlers import import_table
            doc = import_table(args.source, Elf.open(args.so), vpc_register=args.vpc_register)
            write_json(args.output, doc)
            emit({"ok": True, "handlers": len(doc["handlers"]), "elf_sha256": doc["elf_sha256"]})
        elif args.command == "scan-dispatch":
            from .core.elf import Elf
            from .vm.handlers import scan_dispatch
            elf = Elf.open(args.artifact)
            emit({"ok": True, "elf_sha256": elf.sha256, "candidates": scan_dispatch(elf, minimum=args.minimum),
                  "adapter_selected": False, "boundary": "candidates only, dynamic/generated tables may not exist in the file"})
        elif args.command == "handlers-from-dispatch":
            from .core.elf import Elf
            from .vm.handlers import from_dispatch
            elf = Elf.open(args.artifact)
            adjustments = []
            if args.adapter:
                from .profile import load_adapter
                adapter = load_adapter(args.adapter, elf)
                dispatch = adapter.get("dispatch", {})
                if (integer(dispatch.get("table_rva")) != integer(args.table_rva) or
                        dispatch.get("count") != args.count or adapter["vm"]["registers"]["vpc"] != args.vpc_register):
                    raise ArtifactError("adapter dispatch geometry differs from command")
                adjustments = dispatch.get("adjustments", [])
            document = from_dispatch(elf, integer(args.table_rva), args.count,
                                     vpc_register=args.vpc_register, source=args.source, adjustments=adjustments)
            write_json(args.output, document)
            emit({"ok": True, "handlers": len(document["handlers"]), "elf_sha256": document["elf_sha256"],
                  "steps_known": sum(row["step"] is not None for row in document["handlers"].values())})
        elif args.command == "extract":
            from .vm.module import discover, link
            raw = read_bytes(args.artifact)
            rejected = []
            modules = discover(raw, rejected=rejected)
            if args.directory.exists():
                raise ArtifactError("extraction destination must be new")
            if not modules:
                raise ArtifactError("no supported compact VM images found")
            args.directory.mkdir(parents=True)
            index = []
            for item in modules:
                module = item["module"]
                filename = module.sha256 + ".bin"
                with (args.directory / filename).open("xb") as stream:
                    stream.write(module.data)
                index.append({"file": filename, "source_offset": item["source_offset"], "encoding": item["encoding"], **module.summary()})
            doc = {"schema": 1, "source_sha256": digest(raw), "modules": index, "unsupported_candidates": rejected,
                   "links": link({item["module"].sha256: item["module"] for item in modules})}
            write_json(args.directory / "index.json", doc)
            emit({"ok": True, "modules": len(modules), "unsupported_candidates": len(rejected), "index": str(args.directory / "index.json")})
        elif args.command == "verify-artifacts":
            from .workspace import Workspace
            from .verify import run_regression_plugin
            emit(run_regression_plugin(Workspace(args.workspace), args.regression), args.report)
        elif args.command in ("native", "boot", "vm", "jni-call"):
            return run(args)
        elif args.command == "snapshot-import":
            from .core.elf import Elf
            from .snapshot import convert_legacy
            result = convert_legacy(args.manifest, args.output, Elf.open(args.so))
            emit({"ok": True, "regions": len(result["regions"]), "provenance_status": result["provenance_status"]})
        elif args.command == "strings":
            from .core.elf import Elf
            from .reversing import extract_strings
            emit({"ok": True, **extract_strings(Elf.open(args.artifact), min_length=args.min_length,
                                                 max_count=args.max_count)})
        elif args.command == "native-disasm":
            from .core.elf import Elf
            from .reversing import native_disasm
            elf = Elf.open(args.artifact)
            if bool(args.rva) == bool(args.symbol):
                raise ArtifactError("supply exactly one of --rva or --symbol")
            if args.symbol:
                symbol = next((row for row in elf.symbols if row.name == args.symbol and row.defined), None)
                if symbol is None:
                    raise ArtifactError("defined symbol not found: " + args.symbol)
                rva = symbol.value
            else:
                rva = integer(args.rva, "disassembly RVA")
            emit({"ok": True, **native_disasm(elf, rva, args.count)})
        elif args.command == "xrefs":
            from .core.elf import Elf
            from .reversing import xrefs
            emit({"ok": True, **xrefs(Elf.open(args.artifact), integer(args.target, "xref target"),
                                      maximum=args.maximum)})
        elif args.command == "scan-pattern":
            from .core.elf import Elf
            from .reversing import pattern_scan
            emit({"ok": True, **pattern_scan(Elf.open(args.artifact), args.pattern, maximum=args.maximum)})
        elif args.command == "diff":
            from .core.elf import Elf
            from .reversing import diff_elfs
            emit({"ok": True, **diff_elfs(Elf.open(args.first), Elf.open(args.second), maximum=args.maximum)})
        elif args.command == "trace-summary":
            from .reversing import summarize_report
            doc = load_json(args.report, limit=128 * 1024 * 1024)
            emit({"ok": True, **summarize_report(doc, maximum_imports=args.maximum_imports)})
        elif args.command == "disasm":
            from .vm.module import Module
            module = Module(read_bytes(args.artifact))
            table = load_json(args.handlers)
            if not isinstance(table, dict) or table.get("schema") != 1 or not isinstance(table.get("handlers"), dict):
                raise ArtifactError("invalid handler metadata")
            offset = integer(args.offset)
            if not 1 <= args.count <= 10000:
                raise ArtifactError("disassembly count limit")
            rows = []
            for _ in range(args.count):
                if offset + 16 > len(module.data):
                    break
                opcode = int.from_bytes(module.data[offset:offset + 2], "little")
                item = table["handlers"].get(str(opcode))
                step = item.get("step") if item else None
                if step is not None and (type(step) is not int or not 16 <= step <= 4096 or step % 16):
                    raise ArtifactError("invalid VM instruction step")
                if offset + (step or 16) > len(module.data):
                    raise ArtifactError("truncated multi-slot VM instruction")
                rows.append({"file_offset": hex(offset), "opcode": hex(opcode), "handler_rva": hex(item["rva"]) if item else None,
                             "step": step, "raw": module.data[offset:offset + (step or 16)].hex(),
                             "semantic": "original handler bytes, no guessed high-level meaning"})
                if step is None:
                    break
                offset += step
            emit({"ok": True, "module_sha256": module.sha256, "metadata_elf_sha256": table.get("elf_sha256"),
                  "cross_version_semantics_verified": False, "instructions": rows,
                  "stop_on_unknown_step": True})
        return 0
    except (ResearchError, OSError, ValueError, KeyError, TypeError) as error:
        emit({"ok": False, "error_type": type(error).__name__, "error": str(error), "production_requests": 0})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
