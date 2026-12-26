/* C ABI adapter for Android 13 display and input event producers.
 *
 * Cross-compile as aarch64-linux-android PIC and link libgui.so, libinput.so
 * and libc.so from the pinned API 33 ART rootfs. The wrapper contains no event
 * serialization replacement: it calls the device libraries' original methods.
 */
#include <stdint.h>
#include <stddef.h>

#define FRAME_INTERVAL_NS 16666666LL
#define FRAME_TIMELINES 7
#define VSYNC_EVENT 0x7673796eU
#define FUTEX_WAIT_PRIVATE 128
#define CLOCK_MONOTONIC 1

typedef struct { int64_t tv_sec; int64_t tv_nsec; } timespec_t;

struct header {
    uint32_t type;
    uint32_t padding;
    uint64_t display_id;
    int64_t timestamp;
};

struct frame_timeline {
    int64_t vsync_id;
    int64_t deadline;
    int64_t presentation;
};

struct vsync_data {
    int64_t interval;
    uint32_t preferred;
    uint32_t padding;
    struct frame_timeline timelines[FRAME_TIMELINES];
};

struct vsync {
    uint32_t count;
    uint32_t padding;
    struct vsync_data data;
};

struct display_event {
    struct header header;
    union { struct vsync vsync; unsigned char storage[192]; } payload;
};

_Static_assert(sizeof(struct display_event) == 216, "DisplayEventReceiver::Event ABI changed");

struct control {
    void *tube;
    int32_t generation;
    uint32_t rate;
    uint32_t one_shot;
    uint32_t stop;
};

_Static_assert(offsetof(struct control, generation) == 8, "control.generation offset changed");
_Static_assert(offsetof(struct control, rate) == 12, "control.rate offset changed");
_Static_assert(offsetof(struct control, one_shot) == 16, "control.one_shot offset changed");
_Static_assert(offsetof(struct control, stop) == 20, "control.stop offset changed");

struct input_control {
    void *publisher;
    int32_t generation;
    uint32_t head;
    uint32_t tail;
    uint32_t stop;
    struct input_command {
        uint32_t command;
        uint32_t event_id;
        int32_t source;
        uint32_t value;
    } commands[64];
};

_Static_assert(offsetof(struct input_control, generation) == 8, "input generation offset changed");
_Static_assert(offsetof(struct input_control, head) == 12, "input head offset changed");
_Static_assert(offsetof(struct input_control, tail) == 16, "input tail offset changed");
_Static_assert(offsetof(struct input_control, stop) == 20, "input stop offset changed");
_Static_assert(offsetof(struct input_control, commands) == 24, "input commands offset changed");

extern void bittube_ctor(void *self) __asm__("_ZN7android3gui7BitTubeC1ENS1_15DefaultSizeTypeE");
extern int bittube_receive_fd(const void *self) __asm__("_ZNK7android3gui7BitTube5getFdEv");
extern int bittube_send_fd(const void *self) __asm__("_ZNK7android3gui7BitTube9getSendFdEv");
extern long display_send_events(void *tube, const void *events, size_t count)
        __asm__("_ZN7android20DisplayEventReceiver10sendEventsEPNS_3gui7BitTubeEPKNS0_5EventEm");
extern int publish_touch_mode(void *publisher, uint32_t event_id, int32_t source, int32_t in_touch_mode)
        __asm__("_ZN7android14InputPublisher21publishTouchModeEventEjib");
extern int publish_focus(void *publisher, uint32_t event_id, int32_t source, int32_t has_focus)
        __asm__("_ZN7android14InputPublisher17publishFocusEventEjib");
extern int publish_capture(void *publisher, uint32_t event_id, int32_t source, int32_t captured)
        __asm__("_ZN7android14InputPublisher19publishCaptureEventEjib");

extern long syscall(long number, ...);
extern int clock_gettime(int clock, timespec_t *value);
extern int pthread_create(unsigned long *thread, const void *attributes, void *(*start)(void *), void *argument);

static void build_event(struct display_event *event, int64_t timestamp) {
    unsigned char *raw = (unsigned char *)event;
    for (size_t i = 0; i < sizeof(*event); ++i) raw[i] = 0;
    event->header.type = VSYNC_EVENT;
    event->header.display_id = 0;
    event->header.timestamp = timestamp;
    int64_t frame = timestamp / FRAME_INTERVAL_NS;
    event->payload.vsync.count = (uint32_t)frame;
    event->payload.vsync.data.interval = FRAME_INTERVAL_NS;
    event->payload.vsync.data.preferred = 0;
    for (unsigned i = 0; i < FRAME_TIMELINES; ++i) {
        int64_t presentation = timestamp + (int64_t)(i + 1) * FRAME_INTERVAL_NS;
        event->payload.vsync.data.timelines[i].vsync_id = frame + i;
        event->payload.vsync.data.timelines[i].deadline = presentation - FRAME_INTERVAL_NS / 4;
        event->payload.vsync.data.timelines[i].presentation = presentation;
    }
}

static int64_t monotonic_time(void) {
    timespec_t now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return now.tv_sec * 1000000000LL + now.tv_nsec;
}

static void *vsync_worker(void *argument) {
    struct control *control = (struct control *)argument;
    for (;;) {
        int32_t generation = __atomic_load_n(&control->generation, __ATOMIC_ACQUIRE);
        uint32_t rate = __atomic_load_n(&control->rate, __ATOMIC_ACQUIRE);
        uint32_t one_shot = __atomic_load_n(&control->one_shot, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&control->stop, __ATOMIC_ACQUIRE)) return 0;
        if (!rate && !one_shot) {
            syscall(98, &control->generation, FUTEX_WAIT_PRIVATE, generation, 0, 0, 0);
            continue;
        }

        uint64_t interval = (uint64_t)FRAME_INTERVAL_NS * (rate ? rate : 1);
        uint64_t now = (uint64_t)monotonic_time();
        uint64_t delay = interval - now % interval;
        timespec_t timeout = {(int64_t)(delay / 1000000000ULL), (int64_t)(delay % 1000000000ULL)};
        syscall(98, &control->generation, FUTEX_WAIT_PRIVATE, generation, &timeout, 0, 0);
        if (__atomic_load_n(&control->generation, __ATOMIC_ACQUIRE) != generation) continue;
        if (__atomic_load_n(&control->stop, __ATOMIC_ACQUIRE)) return 0;

        uint32_t requested = __atomic_exchange_n(&control->one_shot, 0, __ATOMIC_ACQ_REL);
        rate = __atomic_load_n(&control->rate, __ATOMIC_ACQUIRE);
        if (requested || rate) {
            struct display_event event;
            int64_t timestamp = (monotonic_time() / FRAME_INTERVAL_NS) * FRAME_INTERVAL_NS;
            build_event(&event, timestamp);
            display_send_events(control->tube, &event, 1);
        }
    }
}

static void *input_worker(void *argument) {
    struct input_control *control = (struct input_control *)argument;
    for (;;) {
        int32_t generation = __atomic_load_n(&control->generation, __ATOMIC_ACQUIRE);
        uint32_t head = __atomic_load_n(&control->head, __ATOMIC_ACQUIRE);
        uint32_t tail = __atomic_load_n(&control->tail, __ATOMIC_ACQUIRE);
        if (head == tail) {
            if (__atomic_load_n(&control->stop, __ATOMIC_ACQUIRE)) return 0;
            syscall(98, &control->generation, FUTEX_WAIT_PRIVATE, generation, 0, 0, 0);
            continue;
        }
        if (__atomic_load_n(&control->stop, __ATOMIC_ACQUIRE)) return 0;
        struct input_command *command = &control->commands[head % 64];
        void *publisher = __atomic_load_n(&control->publisher, __ATOMIC_ACQUIRE);
        if (publisher) {
            uint32_t event_id = command->event_id;
            int32_t source = command->source;
            int32_t value = (int32_t)command->value;
            if (command->command == 1) publish_focus(publisher, event_id, source, value);
            else if (command->command == 2) publish_touch_mode(publisher, event_id, source, value);
            else if (command->command == 3) publish_capture(publisher, event_id, source, value);
        }
        __atomic_store_n(&control->head, head + 1, __ATOMIC_RELEASE);
    }
}

__attribute__((visibility("default"))) unsigned stonemu_vsync_control_size(void) {
    return (unsigned)sizeof(struct control);
}

__attribute__((visibility("default"))) int stonemu_vsync_init(void *tube, int32_t fds[2]) {
    if (!tube || !fds) return -22;
    bittube_ctor(tube);
    fds[0] = bittube_receive_fd(tube);
    fds[1] = bittube_send_fd(tube);
    return fds[0] >= 0 && fds[1] >= 0 ? 0 : fds[0] < 0 ? fds[0] : fds[1];
}

__attribute__((visibility("default"))) int stonemu_vsync_start(void *control_storage, void *tube) {
    struct control *control = (struct control *)control_storage;
    if (!control || !tube) return -22;
    control->tube = tube;
    control->generation = 0;
    control->rate = 0;
    control->one_shot = 0;
    control->stop = 0;
    unsigned long thread = 0;
    return pthread_create(&thread, 0, vsync_worker, control);
}

__attribute__((visibility("default"))) int stonemu_vsync_send_once(void *tube, int64_t timestamp) {
    if (!tube || timestamp < 0) return -22;
    struct display_event event;
    build_event(&event, (timestamp / FRAME_INTERVAL_NS) * FRAME_INTERVAL_NS);
    return (int)display_send_events(tube, &event, 1);
}

__attribute__((visibility("default"))) unsigned stonemu_input_control_size(void) {
    return (unsigned)sizeof(struct input_control);
}

__attribute__((visibility("default"))) int stonemu_input_start(void *control_storage, void *publisher) {
    struct input_control *control = (struct input_control *)control_storage;
    if (!control || !publisher) return -22;
    control->publisher = publisher;
    control->generation = 0;
    control->head = 0;
    control->tail = 0;
    control->stop = 0;
    unsigned long thread = 0;
    return pthread_create(&thread, 0, input_worker, control);
}
