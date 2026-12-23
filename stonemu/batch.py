"""Independent plan execution. Each process owns its backend and initialized checkpoint."""
from __future__ import annotations

from contextlib import contextmanager
import sys
import warnings

from .errors import ArtifactError


@contextmanager
def timer_period(enabled=True):
    """Temporarily request a process-scoped Windows timer resolution for short calls."""
    if not enabled:
        yield
        return
    if sys.platform != "win32" or sys.getwindowsversion().build < 19041:
        warnings.warn("1 ms process timer unavailable, keeping default resolution", RuntimeWarning)
        yield
        return
    import ctypes
    try:
        timer = ctypes.WinDLL("winmm")
        requested = timer.timeBeginPeriod(1) == 0
    except (OSError, AttributeError):
        requested = False
    if not requested:
        warnings.warn("1 ms timer request failed, keeping default resolution", RuntimeWarning)
    try:
        yield
    finally:
        if requested and timer.timeEndPeriod(1):
            warnings.warn("failed to release 1 ms timer request", RuntimeWarning)


def _run_group(args, indexed_plans):
    from .cli import _prepare, _run_plan
    from .snapshot import RuntimeCheckpoint

    with timer_period(args.timer_1ms):
        session = _prepare(args)
        checkpoint = None
        if len(indexed_plans) > 1 and "error" not in session.initial:
            checkpoint = RuntimeCheckpoint(session.loader)
        results = []
        for index, plan in indexed_plans:
            if results and checkpoint is not None:
                checkpoint.restore()
            results.append((index, _run_plan(args, session, plan)))
        return results


def run_plans(args):
    plans = list(enumerate(getattr(args, "plan", None) or [None]))
    jobs = getattr(args, "jobs", 1)
    if jobs < 1:
        raise ArtifactError("--jobs must be positive")
    workers = min(jobs, len(plans))
    if workers == 1:
        results = _run_group(args, plans)
    else:
        from concurrent.futures import ProcessPoolExecutor
        from concurrent.futures.process import BrokenProcessPool
        from multiprocessing import get_context

        if sys.platform == "win32" and workers > 61:
            raise ArtifactError("Windows process pools support up to 61 workers")
        try:
            with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn")) as pool:
                futures = [pool.submit(_run_group, args, plans[i::workers]) for i in range(workers)]
                results = [item for future in futures for item in future.result()]
        except BrokenProcessPool as error:
            raise ArtifactError("plan worker terminated unexpectedly") from error
    if len(results) == 1:
        return results[0][1]
    runs = [report for _, report in sorted(results)]
    return {"mode": "batch", "ok": all(report["ok"] for report in runs), "runs": runs}
