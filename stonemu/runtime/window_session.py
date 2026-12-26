"""Headless IWindowSession replies for Android 13's original ViewRootImpl."""
import struct

from ..errors import ExecutionError
from ..kernel.binder import UNKNOWN_TRANSACTION
from ..kernel.binder_parcel import BinderNode, Parcel, ParcelWriter
from .display_events import event_channel
from .transactions import transaction_codes


DESCRIPTOR = "android.view.IWindowSession"
ADD_DUPLICATE_ADD = -5
ADD_FLAG_APP_VISIBLE = 2
ADD_FLAG_IN_TOUCH_MODE = 1
ADD_METHODS = ("addToDisplay", "addToDisplayAsUser", "addToDisplayWithoutInputChannel")
VOID_METHODS = ("setOnBackInvokedCallbackInfo", "updateRequestedVisibilities", "setInsets",
                "clearTouchableRegion", "reportSystemGestureExclusionChanged", "reportKeepClearAreasChanged",
                "prepareToReplaceWindows", "pokeDrawLock", "finishDrawing")


def _has_compat_scale(j):
    session = j.cls(DESCRIPTOR)
    args = ("(Landroid/view/IWindow;Landroid/view/WindowManager$LayoutParams;III"
            "Landroid/view/InsetsVisibilities;Landroid/view/InputChannel;Landroid/view/InsetsState;"
            "[Landroid/view/InsetsSourceControl;")
    method = j.cstr("addToDisplayAsUser")
    if j.jni("GetMethodID", session, method, j.cstr(args + "Landroid/graphics/Rect;[F)I")):
        return True
    error = j.jni("ExceptionOccurred")
    j.jni("ExceptionClear")
    if not error or not j.checked("IsInstanceOf", error, j.cls("java/lang/NoSuchMethodError"), required=False) & 0xFF:
        raise ExecutionError("could not resolve the API 33 IWindowSession layout")
    j.checked("GetMethodID", session, method, j.cstr(args + ")I"))
    return False


def _output_counts(reader, count):
    data = reader.parcel.data
    offset = len(data) - count * 4
    if offset < reader.offset:
        raise ValueError("missing WindowSession output arrays")
    sizes = struct.unpack_from(f"<{count}i", data, offset)
    if any(not -1 <= size <= 64 for size in sizes):
        raise ValueError("invalid WindowSession output array size")
    return sizes


class WindowSessions:
    def __init__(self, domain, j, display, configuration):
        self.domain = domain
        self.windows = {}
        self.touch_mode = False
        self.compat_scale = _has_compat_scale(j)
        variants = ("relayoutAsync", "cancelDraw") if self.compat_scale else ("updateVisibility", "updateLayout")
        methods = (*ADD_METHODS, "remove", "relayout", "outOfMemory", "getInTouchMode", "setInTouchMode",
                   "performHapticFeedback", *VOID_METHODS, *variants)
        self.methods = {code: name for name, code in transaction_codes(j, DESCRIPTOR, methods).items()}
        rect_class = j.cls("android/graphics/Rect")
        rect = j.new(rect_class, "(IIII)V", 0, 0, display.width, display.height)
        attached = j.new(rect_class, "(IIII)V", 0, 0, -1, -1)
        self.attached_frame = j.parcel_bytes(rect_class, attached)
        insets_class = j.cls("android/view/InsetsState")
        insets = j.new(insets_class)
        j.call(insets_class, insets, "setDisplayFrame", "(Landroid/graphics/Rect;)V", rect, kind="Void")
        self.insets = j.parcel_bytes(insets_class, insets)
        frames_class = j.cls("android/window/ClientWindowFrames")
        frames = j.new(frames_class)
        for name in ("frame", "displayFrame", "parentFrame"):
            field = j.get(frames_class, frames, name, "Landroid/graphics/Rect;")
            j.call(rect_class, field, "set", "(Landroid/graphics/Rect;)V", rect, kind="Void")
        self.frames = j.parcel_bytes(frames_class, frames)
        merged_class = j.cls("android/util/MergedConfiguration")
        merged = j.new(merged_class, "(Landroid/content/res/Configuration;Landroid/content/res/Configuration;)V",
                       configuration, j.new(j.cls("android/content/res/Configuration")))
        self.configuration = j.parcel_bytes(merged_class, merged)

    def open(self, process, reader):
        callback = reader.binder()
        if callback is None or callback.owner is not process:
            raise ValueError("missing or foreign WindowSession callback")

        def dispatch(caller, code, args, flags):
            if caller is not process:
                raise ValueError("foreign WindowSession caller")
            return self._dispatch(caller, code, args)

        return BinderNode(descriptor=DESCRIPTOR, handler=dispatch, pinned=True)

    def _dispatch(self, process, code, reader):
        method = self.methods.get(code)
        if method is None:
            self.domain.event("binder-system-unsupported", service="window_session", code=code, pid=process.android.pid)
            return Parcel(status=UNKNOWN_TRANSACTION)
        self.domain.event("binder-system-call", service="window_session", method=method, pid=process.android.pid)
        response = ParcelWriter()
        if method == "setInTouchMode":
            self.touch_mode = bool(reader.int())
        elif method == "getInTouchMode":
            response.int(self.touch_mode)
        elif method in ("outOfMemory", "performHapticFeedback", "cancelDraw"):
            response.int(0)
        elif method not in VOID_METHODS:
            window = reader.binder()
            if window is None or window.owner is not process:
                raise ValueError("missing or foreign IWindow reference")
            if method in ADD_METHODS:
                return self._add(process, window, method, reader, response)
            if method == "remove":
                self._remove(window)
            elif window not in self.windows:
                return Parcel(status=-22)
            elif method in ("relayout", "updateVisibility"):
                return self._relayout(method, reader, response)
        return response.finish()

    def _add(self, process, window, method, reader, response):
        has_input = method != "addToDisplayWithoutInputChannel"
        suffix = int(has_input) + int(self.compat_scale)
        sizes = _output_counts(reader, suffix) if suffix else ()
        status = ADD_FLAG_APP_VISIBLE | (ADD_FLAG_IN_TOUCH_MODE if self.touch_mode else 0)
        if window in self.windows:
            status = ADD_DUPLICATE_ADD
        response.int(status)
        if status < 0:
            if has_input:
                response.typed(None)
        elif has_input:
            receive, send = event_channel(process.android)
            # AIDL presence and the InputChannel JNI initialization marker precede libinput's payload.
            # Write into the reply itself so Binder retains the token and file descriptor offsets.
            token = BinderNode(handler=lambda *_: Parcel(status=UNKNOWN_TRANSACTION), pinned=True)
            response.int(1).int(1).binder(token).string("StonEMU window").fd(receive)
            self.windows[window] = send
        else:
            self.windows[window] = None
        response.typed(self.insets)
        if has_input:
            self._write_controls(response, sizes[0])
        if self.compat_scale:
            # An invalid attached frame denotes a top-level window. Scale is 1:1.
            response.typed(self.attached_frame).int(sizes[-1])
            for _ in range(sizes[-1]):
                response.float(1.0)
        return response.finish()

    def _relayout(self, method, reader, response):
        controls, = _output_counts(reader, 1)
        response.int(0)
        if method == "relayout":
            response.typed(self.frames)
        response.typed(self.configuration).typed(None).typed(self.insets)
        self._write_controls(response, controls)
        if method == "relayout":
            response.typed(None)  # No sync ID for a headless surface.
        return response.finish()

    @staticmethod
    def _write_controls(response, size):
        response.int(size)
        for _ in range(size):
            response.typed(None)

    def _remove(self, window):
        send = self.windows.pop(window, None)
        if send is not None:
            send["pipe"]["write_closed"] = True

    def close_process(self, android):
        for window in tuple(self.windows):
            if window.owner.android is android:
                self._remove(window)
