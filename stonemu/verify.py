"""Run the complete offline self-check; optionally require an external artifact regression plugin."""
from __future__ import annotations

import argparse
import ast
import importlib.util
from pathlib import Path
import unittest

from .cli import doctor, emit
from .errors import ResearchError
from .io import write_json


def load_regression_plugin(path):
    path = Path(path)
    if not path.is_file():
        raise ResearchError("regression plugin not found: " + str(path))
    spec = importlib.util.spec_from_file_location("stonemu_external_regression", path)
    if spec is None or spec.loader is None:
        raise ResearchError("cannot load regression plugin: " + str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    verify = getattr(module, "verify", None)
    if not callable(verify):
        raise ResearchError("regression plugin must define verify(workspace): " + str(path))
    return verify


def run_regression_plugin(workspace, regression_path):
    return load_regression_plugin(regression_path)(workspace)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, help="workspace passed to an external regression plugin")
    parser.add_argument("--regression", type=Path, help="external Python plugin defining verify(workspace)")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    if bool(args.workspace) != bool(args.regression):
        parser.error("--workspace and --regression must be supplied together")
    if args.report and args.report.exists():
        parser.error("report destination already exists")
    root = Path(__file__).resolve().parent
    sources = sorted(root.glob("*.py")) + sorted(root.glob("core/*.py")) + sorted(root.glob("android/*.py")) + sorted(root.glob("vm/*.py")) + sorted(root.glob("tests/*.py"))
    for source in sources:
        ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    environment = doctor()
    if not environment["ok"]:
        emit(environment, args.report)
        return 1
    suite = unittest.defaultTestLoader.discover(str(root / "tests"), top_level_dir=str(root.parent))
    tests = unittest.TextTestRunner(verbosity=2).run(suite)
    result = {"ok": tests.wasSuccessful() and not tests.skipped, "sources_parsed": len(sources), "doctor": environment,
              "tests": {"run": tests.testsRun, "failures": len(tests.failures), "errors": len(tests.errors), "skipped": len(tests.skipped)},
              "artifact_regression": "not requested", "production_requests": 0, "device_access": False}
    if args.workspace:
        try:
            from .workspace import Workspace
            result["artifact_regression"] = run_regression_plugin(Workspace(args.workspace), args.regression)
            result["regression_plugin"] = str(args.regression)
        except Exception as error:
            result["ok"] = False
            result["artifact_regression"] = {"ok": False, "error": str(error)}
    emit(result, args.report)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
