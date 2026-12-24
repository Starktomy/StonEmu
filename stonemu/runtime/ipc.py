"""Run two isolated Android ART application processes on one guest Binder domain."""
from concurrent.futures import ThreadPoolExecutor
import re
from threading import Event

from ..errors import ArtifactError, ExecutionError, ResearchError
from ..kernel.binder import BinderDomain
from .application import _FrameworkJNI
from .art import ART_TIMEOUT, ART_INSTRUCTIONS, probe


def _entry(j, loader, entry, signature, *args, kind):
    if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.]*#[A-Za-z_$][A-Za-z0-9_$]*", entry):
        raise ArtifactError("IPC entry must be class#staticMethod")
    name, method = entry.split("#")
    clazz = j.call(j.cls("java/lang/ClassLoader"), loader, "loadClass",
                   "(Ljava/lang/String;)Ljava/lang/Class;", j.string(name))
    return j.call(clazz, clazz, method, signature, *args, static=True, kind=kind)


def probe_ipc(server, client, *, service, server_entry, client_entry, expected=None,
              timeout=ART_TIMEOUT, instructions=ART_INSTRUCTIONS, server_environment=None, client_environment=None):
    if not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9_.@/-]{1,128}", service):
        raise ArtifactError("invalid guest Binder service name")
    if expected is not None and (type(expected) is not int or not -(1 << 31) <= expected < 1 << 31):
        raise ArtifactError("IPC result must be a signed 32-bit integer")
    domain, ready = BinderDomain(shared=True), Event()
    server_env = {"pid": 2000, "uid": 10000, **(server_environment or {})}
    client_env = {"pid": 3000, "uid": 10001, **(client_environment or {})}
    if server_env["pid"] == client_env["pid"]:
        raise ArtifactError("IPC participants require distinct guest PIDs")

    def publish(android, jni, loader, result):
        j = _FrameworkJNI(android.m, jni, result)
        endpoint = _entry(j, loader, server_entry, "()Landroid/os/IBinder;", kind="Object")
        manager = j.cls("android/os/ServiceManager")
        j.call(manager, manager, "addService", "(Ljava/lang/String;Landroid/os/IBinder;)V",
               j.string(service), endpoint, static=True, kind="Void")
        with domain.lock():
            node = domain.services.get(service, (None, 0))[0]
            if node is None or node.owner is None or node.owner.android is not android:
                raise ExecutionError("guest ServiceManager did not publish " + service)
        result["ipc_server"] = {"service": service, "published": True, "pid": android.pid}
        ready.set()
        binder = j.cls("android/os/Binder")
        j.call(binder, binder, "joinThreadPool", "()V", static=True, kind="Void")

    def invoke(android, jni, loader, result):
        if not ready.wait(timeout * 2) or server_future.done():
            raise ExecutionError("guest Binder server did not reach its service loop")
        j = _FrameworkJNI(android.m, jni, result)
        manager = j.cls("android/os/ServiceManager")
        endpoint = j.call(manager, manager, "checkService", "(Ljava/lang/String;)Landroid/os/IBinder;",
                          j.string(service), static=True)
        value = _entry(j, loader, client_entry, "(Landroid/os/IBinder;)I", endpoint, kind="Int") & 0xFFFFFFFF
        if value >= 1 << 31:
            value -= 1 << 32
        result["ipc_client"] = {"service": service, "pid": android.pid, "return_value": value}
        if expected is not None and value != expected:
            raise ExecutionError(f"IPC entry returned {value}, expected {expected}")

    def run(workspace, environment, callback):
        try:
            return probe(workspace, start_application=True, binder_domain=domain, _after_start=callback,
                         environment=environment, timeout=timeout, instructions=instructions)
        except (ResearchError, OSError) as error:
            return {"ok": False, "error": str(error)}

    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="stonemu-ipc") as pool:
        server_future = pool.submit(run, server, server_env, publish)
        server_future.add_done_callback(lambda _: ready.set())
        client_future = pool.submit(run, client, client_env, invoke)
        try:
            client_result = client_future.result()
        finally:
            domain.stop()
        server_result = server_future.result()
    return {"ok": server_result["ok"] and client_result["ok"], "service": service,
            "server": server_result, "client": client_result, "binder": domain.events}
