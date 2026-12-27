"""Manage headless Android application components through the original Binder clients."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from ..errors import ExecutionError, ResearchError
from ..kernel.binder import BinderDomain, UNKNOWN_TRANSACTION
from ..kernel.binder_parcel import BinderNode, Parcel
from .application import _FrameworkJNI
from .services import ActivityState
from .transactions import ClientTransactions, read_intent, start_binder_pool


@dataclass
class ApplicationClient:
    pid: int
    package: str
    uid: int
    name: str
    transactions: ClientTransactions
    node: BinderNode | None = None
    stack: list = field(default_factory=list)


@dataclass
class ManagedActivity:
    state: ActivityState
    intent: Parcel
    request: int = -1
    who: str | None = None
    result_code: int = 0
    result_data: Parcel = field(default_factory=lambda: Parcel(bytes(4)))
    pending: str | None = "launch"


@dataclass
class ManagedService:
    package: str
    name: str
    pid: int
    uid: int
    token: BinderNode
    intent: Parcel
    filter_key: tuple
    bindings: set = field(default_factory=set)
    endpoint: BinderNode | None = None
    phase: str = "starting"


class ApplicationGroup:
    def __init__(self, directory, options, pool):
        self.directory, self.options, self.pool = directory, options, pool
        self.domain = BinderDomain(shared=True)
        self.domain.application_group = self
        self.clients = {}
        self.activities = {}
        self.services = {}
        self.bindings = {}
        self.process_names = {}
        self.futures = {}
        self.failures = {}
        self.main_pid = None

    def attach(self, process, caller):
        client = self.clients.get(process.android.pid)
        if client is None or client.node is not None or caller is None or caller.owner is not process:
            raise ValueError("invalid IApplicationThread registration")
        client.node = caller
        self.domain.event("application-thread-attached", pid=client.pid)

    def initialize(self, android, jni, definition, report):
        j = _FrameworkJNI(android.m, jni, report)
        client = ApplicationClient(android.pid, android.apk_metadata["package"], android.uid,
                                   android.env["process_name"], ClientTransactions(j))
        with self.domain.lock():
            self.clients[client.pid] = client
            self.process_names[client.uid, client.name] = client.pid
            if self.main_pid is None:
                self.main_pid = client.pid
        with j.local_frame(64):
            thread_class = j.cls("android/app/ActivityThread")
            thread = j.call(thread_class, thread_class, "currentActivityThread", "()Landroid/app/ActivityThread;", static=True)
            caller = j.call(thread_class, thread, "getApplicationThread", "()Landroid/app/ActivityThread$ApplicationThread;")
            # Suppress the HWUI preload that requires a compositor. ViewRootImpl still owns the window.
            renderer = j.cls("android/view/ThreadedRenderer")
            j.set(renderer, renderer, "sRendererEnabled", "Z", 0, static=True)
            manager = j.cls("android/app/ActivityManager")
            service = j.call(manager, manager, "getService", "()Landroid/app/IActivityManager;", static=True)
            j.call(j.cls("android/app/IActivityManager"), service, "attachApplication",
                   "(Landroid/app/IApplicationThread;J)V", caller, 0, kind="Void")
            if client.node is None:
                raise ExecutionError("ActivityManager did not register the guest application thread")
            if definition is not None:
                intent = client.transactions.launcher_intent(j, client.package, definition)
                with self.domain.lock():
                    state = android.system_services.begin_activity(android, definition)
                    activity = self._new_activity(client, state, intent)
                    report["activity"] = {"component": state.component, "class": definition.target or definition.name,
                                          "process": definition.process, "task_id": state.task,
                                          "history": state.history, "dispatch": "ClientTransaction"}
                    self._launch(client, activity)
        start_binder_pool(android)
        with self.domain.lock():
            for service in self.services.values():
                if service.pid == client.pid and service.phase == "starting":
                    self._create_service(client, service)

    def _new_activity(self, client, state, intent, request=-1, who=None):
        state.token = BinderNode(descriptor="android.app.ActivityToken", pinned=True,
                                 handler=lambda *_: Parcel(status=UNKNOWN_TRANSACTION))
        activity = ManagedActivity(state, intent, request, who)
        self.activities[state.token] = activity
        client.stack.append(activity)
        services = self.domain.platform_services
        services.tokens[state.token] = state
        services.activities[state.pid] = state
        return activity

    def _launch(self, client, activity):
        state = activity.state
        services = self.domain.platform_services
        package = services.packages.packages[state.uid // 100000, state.package]
        info = package.activities[state.component, True]
        callback = client.transactions.launch(activity.intent, state.task, info, services.configuration)
        activity.pending = "resume"
        client.transactions.schedule(self.domain, client.node, state.token,
                                     lifecycle="ResumeActivityItem", callbacks=(callback,))

    def _schedule(self, client, activity, lifecycle, callbacks=()):
        activity.pending = {"ResumeActivityItem": "resume", "PauseActivityItem": "pause",
                            "StopActivityItem": "stop", "DestroyActivityItem": "destroy"}[lifecycle]
        client.transactions.schedule(self.domain, client.node, activity.state.token,
                                     lifecycle=lifecycle, callbacks=callbacks)

    def start_activity(self, process, reader):
        client = self.clients.get(process.android.pid)
        caller, package, _ = reader.binder(), reader.string(), reader.string()
        intent, raw = read_intent(reader)
        reader.string()  # resolved type
        result_to, who, request = reader.binder(), reader.string(), reader.int()
        reader.int()  # flags
        if reader.int() or reader.int():
            raise ValueError("Activity profiler and launch options are unavailable")
        component = intent[3]
        if client is None or caller is not client.node or package != client.package or not client.stack:
            return -94  # START_PERMISSION_DENIED
        installed = self.domain.platform_services.packages.packages[process.android.uid // 100000, package]
        definition = installed.definitions.get(component[1]) if component and component[0] == package else None
        if definition is None or not definition.enabled:
            return -92  # START_CLASS_NOT_FOUND
        if definition.process != process.android.env["process_name"]:
            return -96  # START_CANCELED; an Activity in another process is not yet supported.
        previous = client.stack[-1]
        if result_to is not previous.state.token or previous.pending is not None or previous.state.finishing:
            return -96
        state = ActivityState(client.pid, previous.state.uid, package, definition.name, previous.state.task,
                              definition.attributes.get("screenOrientation", -1))
        self._new_activity(client, state, raw, request, who)
        self._schedule(client, previous, "PauseActivityItem")
        return 0  # START_SUCCESS

    def finish_activity(self, state, reader):
        activity = self.activities[state.token]
        client = self.clients[state.pid]
        if client.stack[-1] is not activity:
            return False
        code = reader.int()
        _, data = read_intent(reader, nullable=True)
        finish_task = reader.int()
        if finish_task:
            return False
        if state.finishing:
            return True
        state.finishing = True
        activity.result_code, activity.result_data = code, data
        if activity.pending is None and state.state == "resumed":
            self._schedule(client, activity, "PauseActivityItem")
        return True

    def lifecycle(self, state, lifecycle):
        activity = self.activities[state.token]
        client = self.clients[state.pid]
        if lifecycle == "resumed":
            activity.pending = None
            if state.finishing:
                self._schedule(client, activity, "PauseActivityItem")
        elif lifecycle == "paused":
            self._schedule(client, activity, "StopActivityItem")
        elif lifecycle == "stopped":
            activity.pending = None
            if state.finishing:
                self._schedule(client, activity, "DestroyActivityItem")
            elif client.stack[-1].pending == "launch":
                self._launch(client, client.stack[-1])
        elif lifecycle == "destroyed":
            activity.pending = None
            if client.stack[-1] is not activity:
                raise ValueError("unexpected Activity destruction order")
            client.stack.pop()
            if client.stack:
                previous = client.stack[-1]
                self.domain.platform_services.activities[client.pid] = previous.state
                callbacks = () if activity.request < 0 else (
                    client.transactions.result(activity.who, activity.request, activity.result_code, activity.result_data),)
                self._schedule(client, previous, "ResumeActivityItem", callbacks)
        self.domain.notify()

    def _process(self, uid, name):
        key = uid, name
        if key in self.process_names:
            return self.process_names[key]
        if len(self.process_names) >= 5:
            raise ValueError("headless application process limit reached")
        pid = max(self.process_names.values()) + 1000
        self.process_names[key] = pid
        environment = {**(self.options.get("environment") or {}), "pid": pid, "uid": uid, "process_name": name}
        options = {key: value for key, value in self.options.items() if key != "_after_start"}
        options.update(environment=environment, activity=False, start_application=True)
        future = self.pool.submit(self._run_process, options)
        self.futures[pid] = future
        future.add_done_callback(lambda completed: self._process_exited(pid, completed))
        self.domain.event("application-process-start", pid=pid, uid=uid, process=name)
        return pid

    def _run_process(self, options):
        from .art import probe

        try:
            return probe(self.directory, binder_domain=self.domain, **options)
        except (ResearchError, OSError, ValueError) as error:
            return {"ok": False, "error": str(error)}

    def _process_exited(self, pid, future):
        with self.domain.lock():
            error = future.exception()
            if error is not None:
                self.failures[pid] = str(error)
            elif not future.result()["ok"]:
                self.failures[pid] = future.result().get("error", "ART process failed")
            elif not self.domain.stopped:
                self.failures[pid] = "remote application process exited before the main process"
            self.domain.notify()

    def bind_service(self, process, reader, *, instance):
        client = self.clients.get(process.android.pid)
        caller, token = reader.binder(), reader.binder()
        intent, raw = read_intent(reader)
        reader.string()  # resolved type
        connection, flags = reader.binder(), reader.int()
        instance_name = reader.string() if instance else None
        package, user = reader.string(), reader.int()
        if (client is None or caller is not client.node or connection is None or connection.owner is not process
                or package != client.package or user != client.uid // 100000 or instance_name):
            return -1
        if token is not None and (token not in self.activities or self.activities[token].state.pid != client.pid):
            return -1
        component = intent[3]
        installed = self.domain.platform_services.packages.packages[user, package]
        definition = installed.service_definitions.get(component[1]) if component and component[0] == package else None
        if definition is None or not definition.enabled:
            return 0
        if definition.attributes.get("isolatedProcess", False):
            return -1
        service = self.services.get((package, definition.name))
        if service is None or service.phase == "destroyed":
            if not flags & 1:  # BIND_AUTO_CREATE
                return 0
            pid = self._process(client.uid, definition.process)
            token = BinderNode(descriptor="android.app.ServiceToken", pinned=True,
                               handler=lambda *_: Parcel(status=UNKNOWN_TRANSACTION))
            service = ManagedService(package, definition.name, pid, client.uid, token, raw, intent)
            self.services[package, definition.name] = service
            if pid in self.clients and self.clients[pid].node is not None:
                self._create_service(self.clients[pid], service)

        elif service.filter_key != intent or service.phase in ("unbinding", "stopping"):
            return 0
        service.bindings.add(connection)
        self.bindings[connection] = service
        if service.phase == "bound":
            client.transactions.connected(self.domain, connection, service.package, service.name, service.endpoint)
        return 1

    def _create_service(self, client, service):
        installed = self.domain.platform_services.packages.packages[service.uid // 100000, service.package]
        service.phase = "creating"
        client.transactions.service(self.domain, client.node, "scheduleCreateService", service.token,
                                    info=installed.services[service.name, True])

    def _service_token(self, process, token):
        service = next((row for row in self.services.values() if row.token is token), None)
        if service is None or service.pid != process.android.pid:
            raise ValueError("unknown or foreign Service token")
        return service

    def publish_service(self, process, reader):
        service = self._service_token(process, reader.binder())
        intent, _ = read_intent(reader)
        endpoint = reader.binder()
        if service.phase != "binding" or intent != service.filter_key or endpoint is not None and endpoint.owner is not process:
            raise ValueError("unexpected Service publication")
        service.endpoint, service.phase = endpoint, "bound"
        client = self.clients[service.pid]
        for connection in service.bindings:
            client.transactions.connected(self.domain, connection, service.package, service.name, endpoint)
        if not service.bindings:
            self._unbind(service)

    def service_done(self, process, reader):
        service = self._service_token(process, reader.binder())
        kind, _, _ = reader.int(), reader.int(), reader.int()
        client = self.clients[service.pid]
        if service.phase == "creating" and kind == 0:
            service.phase = "binding"
            client.transactions.service(self.domain, client.node, "scheduleBindService", service.token, intent=service.intent)
        elif service.phase == "unbinding" and kind == 0:
            self._stop(service)
        elif service.phase == "stopping" and kind == 2:
            service.phase = "destroyed"
        self.domain.notify()

    def unbind_service(self, process, reader):
        connection = reader.binder()
        if connection is None or connection.owner is not process:
            return False
        service = self.bindings.pop(connection, None)
        if service is None:
            return False
        service.bindings.discard(connection)
        if not service.bindings and service.phase == "bound":
            self._unbind(service)
        return True

    def _unbind(self, service):
        client = self.clients[service.pid]
        service.phase = "unbinding"
        client.transactions.service(self.domain, client.node, "scheduleUnbindService", service.token, intent=service.intent)

    def unbind_finished(self, process, reader):
        service = self._service_token(process, reader.binder())
        read_intent(reader)
        reader.int()  # rebind requested by the Service
        if service.phase == "unbinding":
            self._stop(service)

    def _stop(self, service):
        client = self.clients[service.pid]
        service.phase = "stopping"
        client.transactions.service(self.domain, client.node, "scheduleStopService", service.token)

    def wait_at_idle(self, pid):
        with self.domain.lock():
            if self.domain.stopped or self.failures:
                return False
            if pid != self.main_pid:
                return True
            return (any(item.pending is not None for client in self.clients.values() for item in client.stack)
                    or any(row.phase not in ("bound", "destroyed") for row in self.services.values())
                    or any(process.driver.queued(None) for process in self.domain.processes if process.android.pid == pid))

    def finish_report(self, report):
        client = self.clients.get(self.main_pid)
        if client is not None:
            root = next((item.state for item in self.activities.values() if item.state.pid == client.pid), None)
            if root is not None and "activity" in report:
                report["activity"]["stage"] = root.state
        report["activities"] = [{"component": item.state.component, "pid": item.state.pid, "task_id": item.state.task,
                                  "history": item.state.history, "stage": item.state.state}
                                 for item in self.activities.values()]
        report["binder"] = list(self.domain.events)
        report["services"] = [{"component": row.name, "pid": row.pid, "stage": row.phase} for row in self.services.values()]
        processes = []
        for pid, future in self.futures.items():
            try:
                data = future.result()
            except Exception as error:
                data = {"ok": False, "error": str(error)}
            report["logcat"].extend(data.get("logcat", []))
            processes.append({key: value for key, value in data.items() if key in (
                "ok", "error", "java_exception_text", "application", "main_loop", "tasks", "committed_guest_bytes")}
                | {"pid": pid})
        report["processes"] = processes
        if self.failures:
            report["ok"] = False
            report.setdefault("error", "; ".join(f"process {pid}: {error}" for pid, error in self.failures.items()))


def run_application_group(directory, **options):
    from .art import probe

    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="stonemu-app") as pool:
        group = ApplicationGroup(directory, options, pool)
        try:
            result = probe(directory, binder_domain=group.domain, **options)
        finally:
            group.domain.stop()
    group.finish_report(result)
    return result
