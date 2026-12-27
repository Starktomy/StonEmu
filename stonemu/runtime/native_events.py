"""Native Android 13 Vsync Event producer backed by BitTube and a guest thread."""
import struct

from ..errors import ExecutionError


HELPER_LIBRARY = "libstonemu_events.so"
POOL_SIZE = 2
GENERATION = 8
RATE = 12
ONE_SHOT = 16
STOP = 20
INPUT_HEAD = 12
INPUT_TAIL = 16
INPUT_COMMANDS = 24
INPUT_COMMAND_SIZE = 16
INPUT_QUEUE = 64
CHANNEL_FD = 0x20


def _helper(android, names):
    loader = android.loader
    libraries = getattr(getattr(android.linker, "platform_libraries", None), "libraries", {})
    if HELPER_LIBRARY not in libraries:
        return None
    if HELPER_LIBRARY not in loader.images:
        address, _ = loader.resolve("dlopen")
        if address is None:
            return None
        path = android.m.alloc(HELPER_LIBRARY.encode() + b"\0")
        handle = android.m.call(address, [path], timeout=30, max_instructions=100_000_000)
        if not handle:
            raise ExecutionError("ART could not load " + HELPER_LIBRARY)
    functions = {}
    for name in names:
        address, _ = loader.resolve(name)
        if address is None:
            raise ExecutionError("native event helper lacks " + name)
        functions[name] = address
    return functions


class NativeVsyncProducer:
    def __init__(self, machine, android, tube, control, read_file, write_file):
        self.machine = machine
        self.android = android
        self.tube = tube
        self.control = control
        self.read_file = read_file
        self.write_file = write_file
        self.stopped = False

    def configure(self, rate, one_shot=False):
        machine = self.machine
        if self.stopped or machine.scheduler is None or not machine.contains(self.control + STOP, 4, 2):
            return False
        generation, = struct.unpack("<I", machine.read(self.control + GENERATION, 4))
        machine.write(self.control + RATE, struct.pack("<I", rate), force=True)
        machine.write(self.control + ONE_SHOT, struct.pack("<I", int(bool(one_shot))), force=True)
        machine.write(self.control + GENERATION, struct.pack("<I", (generation + 1) & 0xFFFFFFFF), force=True)
        machine.scheduler.wake(self.control + GENERATION, 1, 0xFFFFFFFF)
        return True

    def close(self):
        """Stop the guest worker and close its private event descriptors."""
        if self.stopped:
            return
        machine = self.machine
        if machine.contains(self.control + STOP, 4, 2):
            generation, = struct.unpack("<I", machine.read(self.control + GENERATION, 4))
            machine.write(self.control + STOP, struct.pack("<I", 1), force=True)
            machine.write(self.control + GENERATION, struct.pack("<I", (generation + 1) & 0xFFFFFFFF),
                          force=True)
            if machine.scheduler is not None:
                machine.scheduler.wake(self.control + GENERATION, 1, 0xFFFFFFFF)
        self.android._close_file_record(self.read_file)
        self.android._close_file_record(self.write_file)
        self.stopped = True


class NativeVsyncPool:
    def __init__(self, producers):
        self.producers = producers

    def take(self, android):
        while self.producers:
            producer = self.producers.pop(0)
            if producer.android is android:
                return producer
            producer.close()
        return None

    def close(self, android=None):
        producers, self.producers = self.producers, []
        for producer in producers:
            if android is None or producer.android is android:
                producer.close()
            else:
                self.producers.append(producer)

    @classmethod
    def create(cls, android):
        functions = _helper(android, ("stonemu_vsync_control_size", "stonemu_vsync_init",
                                      "stonemu_vsync_start"))
        if functions is None:
            return None
        size = android.m.call(functions["stonemu_vsync_control_size"], max_instructions=100_000)
        if not 24 <= size <= 256:
            raise ExecutionError("native event helper reported an invalid control size")

        producers = []
        for _ in range(POOL_SIZE):
            tube = android.m.alloc(16)
            control = android.m.alloc(size)
            outputs = android.m.alloc(8)
            status = android.m.call(functions["stonemu_vsync_init"], [tube, outputs],
                                    timeout=20, max_instructions=100_000_000)
            if status:
                break
            receive_fd, send_fd = struct.unpack("<ii", android.m.read(outputs, 8))
            if receive_fd not in android.fds or send_fd not in android.fds:
                raise ExecutionError("native BitTube returned an unknown guest descriptor")
            status = android.m.call(functions["stonemu_vsync_start"], [control, tube],
                                    timeout=20, max_instructions=100_000_000)
            if status:
                raise ExecutionError(f"native Vsync worker creation returned {status}")
            producers.append(NativeVsyncProducer(
                android.m, android, tube, control, android.fds[receive_fd], android.fds[send_fd]))
        if not producers:
            return None
        return cls(producers)


class NativeInputProducer:
    def __init__(self, machine, android, control, publisher, channel):
        self.machine = machine
        self.android = android
        self.control = control
        self.publisher = publisher
        self.channel = channel
        self.attached = False
        self.send_file = None
        self.stopped = False

    def attach(self, send_file):
        if self.attached:
            raise ExecutionError("native InputPublisher is already attached to a window")
        android = self.android
        fd = android.next_fd
        while fd in android.fds:
            fd += 1
        android.next_fd = fd + 1
        android.fds[fd] = send_file
        android.fds.set_flags(fd, 1)
        self.send_file = send_file
        self.machine.write(self.channel + CHANNEL_FD, struct.pack("<i", fd), force=True)
        self.attached = True

    def publish(self, command, event_id, source, value):
        machine = self.machine
        if self.stopped or not self.attached or machine.scheduler is None:
            return False
        head, tail = struct.unpack("<II", machine.read(self.control + INPUT_HEAD, 8))
        if (tail - head) & 0xFFFFFFFF >= INPUT_QUEUE:
            return False
        offset = self.control + INPUT_COMMANDS + (tail % INPUT_QUEUE) * INPUT_COMMAND_SIZE
        machine.write(offset, struct.pack("<IIiI", command, event_id & 0xFFFFFFFF, source,
                                          value & 0xFFFFFFFF), force=True)
        machine.write(self.control + INPUT_TAIL, struct.pack("<I", (tail + 1) & 0xFFFFFFFF), force=True)
        generation, = struct.unpack("<I", machine.read(self.control + GENERATION, 4))
        machine.write(self.control + GENERATION, struct.pack("<I", (generation + 1) & 0xFFFFFFFF), force=True)
        machine.scheduler.wake(self.control + GENERATION, 1, 0xFFFFFFFF)
        return True

    def publish_focus(self, event_id, source, has_focus):
        return self.publish(1, event_id, source, int(bool(has_focus)))

    def publish_touch_mode(self, event_id, source, in_touch_mode):
        return self.publish(2, event_id, source, int(bool(in_touch_mode)))

    def publish_capture(self, event_id, source, captured):
        return self.publish(3, event_id, source, int(bool(captured)))

    def close(self):
        if self.stopped:
            return
        machine = self.machine
        if machine.contains(self.control + STOP, 4, 2):
            generation, = struct.unpack("<I", machine.read(self.control + GENERATION, 4))
            machine.write(self.control + STOP, struct.pack("<I", 1), force=True)
            machine.write(self.control + GENERATION, struct.pack("<I", (generation + 1) & 0xFFFFFFFF),
                          force=True)
            if machine.scheduler is not None:
                machine.scheduler.wake(self.control + GENERATION, 1, 0xFFFFFFFF)
        if self.send_file is not None:
            self.android._close_file_record(self.send_file)
        self.stopped = True


class NativeInputPool:
    def __init__(self, producers):
        self.producers = producers

    def take(self, android):
        while self.producers:
            producer = self.producers.pop(0)
            if producer.android is android:
                return producer
            producer.close()
        return None

    def close(self, android=None):
        producers, self.producers = self.producers, []
        for producer in producers:
            if android is None or producer.android is android:
                producer.close()
            else:
                self.producers.append(producer)

    @classmethod
    def create(cls, android):
        functions = _helper(android, ("stonemu_input_control_size", "stonemu_input_start"))
        if functions is None:
            return None
        size = android.m.call(functions["stonemu_input_control_size"], max_instructions=100_000)
        if not 1048 <= size <= 2048:
            raise ExecutionError("native input helper reported an invalid control size")
        producers = []
        for _ in range(POOL_SIZE):
            control = android.m.alloc(size)
            channel = android.m.alloc(40)
            publisher = android.m.alloc(8)
            android.m.wq(publisher, channel)
            status = android.m.call(functions["stonemu_input_start"], [control, publisher],
                                    timeout=20, max_instructions=100_000_000)
            if status:
                raise ExecutionError(f"native InputPublisher worker creation returned {status}")
            producers.append(NativeInputProducer(android.m, android, control, publisher, channel))
        return cls(producers)


__all__ = ["HELPER_LIBRARY", "NativeInputPool", "NativeInputProducer",
           "NativeVsyncPool", "NativeVsyncProducer"]
