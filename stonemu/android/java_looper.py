"""Cooperative Java handlers sharing the per-thread NDK Looper and its clock."""
from bisect import insort

from ..errors import ExecutionError
from .events import MAX_TIME
from .jni import signed

LOOPER = "android/os/Looper"
HANDLER = "android/os/Handler"
THREAD = "android/os/HandlerThread"
RUN = ("run", "()V", ())


def invoke_callback(jni, target, name, descriptor, args):
    cls = jni.get(target)["class"]
    key = cls, name, descriptor
    if key in jni.natives and not jni._resolve_handler_key((*key, False)):
        jni.call_native(*key, [{"handle": arg} if arg else None for arg in args], target={"handle": target})
    else:
        jni._invoke(jni.method(*key), target, list(args))


def install_looper(android, jni, register):
    events = android.event_loop
    if android.jni is None:
        android.jni = jni

    def fail(message):
        jni.pending_exception = jni.object("java/lang/IllegalStateException", message)
        return 0

    def current_thread():
        return jni._invoke(jni.method("java/lang/Thread", "currentThread", "()Ljava/lang/Thread;",
                                      static=True), 0, [])

    main_thread = current_thread()

    def bind(tid, thread):
        native = events.prepare_for(tid)
        loop = events.loopers[native]
        if not loop["java"]:
            loop["java"] = jni.object(LOOPER, native)
            jni.get(loop["java"])["fields"].update(thread=thread, tid=tid)
        return loop["java"]

    def main():
        return bind(android.pid, main_thread)

    def current():
        return events.loopers.get(events.current(android.m), {}).get("java", 0)

    def prepare(obj, args, *, main_only=False):
        if current() or (main_only and android._active_tid != android.pid):
            return fail("Only one Looper may be created per thread")
        bind(android._active_tid, current_thread())

    def enqueue(looper, handler, target, delay, callback=RUN):
        jni.get(target)
        native = jni.get(looper, LOOPER)["value"]
        loop = events.loopers.get(native)
        if not loop or loop["quitting"] or len(loop["messages"]) >= 4096:
            return 0
        events.java_serial += 1
        due = min(MAX_TIME, events.now() + max(0, delay) * 1_000_000)
        insort(loop["messages"], (due, events.java_serial, handler, target, *callback))
        return 1

    def on_main(target, callback=RUN):
        if android._active_tid == android.pid:
            invoke_callback(jni, target, *callback)
        elif not enqueue(main(), 0, target, 0, callback):
            raise ExecutionError("main Looper queue full")

    def finish(loop):
        fields = jni.get(loop["java"])["fields"]
        if jni.get(loop["java"])["value"] in events.java_workers:
            jni.get(fields["thread"])["fields"]["alive"] = 0
            events.retire(fields["tid"])

    def dispatch(loop):
        _, _, _, target, name, descriptor, args = loop["messages"].pop(0)
        invoke_callback(jni, target, name, descriptor, args)
        if loop["quitting"] and not loop["messages"]:
            finish(loop)

    events.java_dispatch = dispatch

    def drain(obj, args):
        if not current():
            return fail("Looper.prepare() required")
        loop = events.loopers[events.current(android.m)]
        # Bound a turn even if a Runnable keeps reposting itself.
        for _ in range(256):
            if not loop["messages"] or loop["messages"][0][0] > events.now() or jni.pending_exception:
                break
            dispatch(loop)

    def worker(m):
        loop = events.loopers[events.current(m)]
        thread = jni.get(loop["java"])["fields"]["thread"]
        jni.main_thread = thread
        android.thread_name = jni.text(jni.get(thread)["fields"]["name"]).encode()[:15]
        try:
            drain(0, [])
            if jni.pending_exception:
                raise ExecutionError("uncaught HandlerThread exception: " + jni.get(jni.pending_exception)["class"])
        except Exception:
            finish(loop)
            raise
        return 0

    start_routine = android.m.stub("HandlerThread.dispatch", worker)

    def thread_init(obj, args):
        jni.text(args[0])
        jni.get(obj)["fields"].update(name=args[0], alive=0, looper=0)

    def start(obj, args):
        fields = jni.get(obj)["fields"]
        if fields.get("looper"):
            jni.pending_exception = jni.object("java/lang/IllegalThreadStateException", "already started")
            return
        if len(events.java_workers) >= 256:
            raise ExecutionError("too many active HandlerThreads")
        android._next_tid += 1
        tid = android._next_tid
        looper = bind(tid, obj)
        fields.update(alive=1, id=tid, looper=looper)
        native = jni.get(looper)["value"]
        events.java_workers[native] = dict(handle=native, start_routine=start_routine, arg=obj, looper_tid=tid)

    def thread_looper(obj, args):
        fields = jni.get(obj)["fields"]
        return fields.get("looper", 0) if fields.get("alive") else 0

    def quit(looper, safe):
        if not looper:
            return 0
        record = jni.get(looper, LOOPER)
        if record["fields"]["tid"] == android.pid:
            return fail("Main thread not allowed to quit")
        loop = events.loopers.get(record["value"])
        if not loop or loop["quitting"]:
            return 0
        loop["quitting"] = True
        loop["messages"] = [msg for msg in loop["messages"] if safe and msg[0] <= events.now()]
        if not loop["messages"]:
            finish(loop)
        return 1

    def init(obj, args):
        looper = args[0] if args else current()
        if not looper:
            return fail("Handler requires a prepared Looper")
        jni.get(looper, LOOPER)
        jni.get(obj)["fields"]["looper"] = looper

    def post(obj, args):
        delay = signed(args[1], 64) if len(args) > 1 else 0
        return enqueue(jni.get(obj)["fields"]["looper"], obj, args[0], delay)

    def remove(obj, args):
        looper = jni.get(obj)["fields"]["looper"]
        loop = events.loopers.get(jni.get(looper)["value"])
        if loop:
            loop["messages"] = [item for item in loop["messages"] if item[2:4] != (obj, args[0])]
            if loop["quitting"] and not loop["messages"]:
                finish(loop)

    register(LOOPER, "prepare", "()V", prepare, static=True)
    register(LOOPER, "prepareMainLooper", "()V", lambda obj, args: prepare(obj, args, main_only=True), static=True)
    register(LOOPER, "getMainLooper", f"()L{LOOPER};", lambda obj, args: main(), static=True)
    register(LOOPER, "myLooper", f"()L{LOOPER};", lambda obj, args: current(), static=True)
    register(LOOPER, "loop", "()V", drain, static=True)
    register(LOOPER, "getThread", "()Ljava/lang/Thread;", lambda obj, args: jni.get(obj)["fields"]["thread"])
    register(THREAD, "<init>", "(Ljava/lang/String;)V", thread_init)
    register(THREAD, "<init>", "(Ljava/lang/String;I)V", thread_init)
    register(THREAD, "start", "()V", start)
    register(THREAD, "getLooper", f"()L{LOOPER};", thread_looper)
    register(THREAD, "isAlive", "()Z", lambda obj, args: int(bool(thread_looper(obj, args))))
    register(THREAD, "getName", "()Ljava/lang/String;", lambda obj, args: jni.get(obj)["fields"].get("name", 0))
    for name, safe in (("quit", False), ("quitSafely", True)):
        register(LOOPER, name, "()V", lambda obj, args, safe=safe: quit(obj, safe))
        register(THREAD, name, "()Z", lambda obj, args, safe=safe: quit(thread_looper(obj, args), safe))
    register(HANDLER, "<init>", "()V", init)
    register(HANDLER, "<init>", f"(L{LOOPER};)V", init)
    register(HANDLER, "getLooper", f"()L{LOOPER};", lambda obj, args: jni.get(obj)["fields"]["looper"])
    register(HANDLER, "post", "(Ljava/lang/Runnable;)Z", post)
    register(HANDLER, "postDelayed", "(Ljava/lang/Runnable;J)Z", post)
    register(HANDLER, "removeCallbacks", "(Ljava/lang/Runnable;)V", remove)
    return on_main
