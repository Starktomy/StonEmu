#ifndef STONEMU_KERNEL_CORE_H
#define STONEMU_KERNEL_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct stonemu_kernel_core stonemu_kernel_core;

typedef struct stonemu_kernel_event {
    int32_t fd;
    uint32_t events;
    uint64_t data;
} stonemu_kernel_event;

uint32_t stonemu_kernel_core_abi_version(void);
stonemu_kernel_core *stonemu_kernel_core_create(void);
void stonemu_kernel_core_destroy(stonemu_kernel_core *core);

int32_t stonemu_kernel_fd_open(stonemu_kernel_core *, uint32_t kind, uint32_t flags);
int32_t stonemu_kernel_fd_dup(stonemu_kernel_core *, int32_t fd);
int32_t stonemu_kernel_fd_close(stonemu_kernel_core *, int32_t fd);
int64_t stonemu_kernel_fd_get_offset(stonemu_kernel_core *, int32_t fd);
int32_t stonemu_kernel_fd_set_offset(stonemu_kernel_core *, int32_t fd, uint64_t offset);
int32_t stonemu_kernel_fd_get_kind(stonemu_kernel_core *, int32_t fd);
int32_t stonemu_kernel_fd_get_flags(stonemu_kernel_core *, int32_t fd);

uint64_t stonemu_kernel_page_alloc(stonemu_kernel_core *, size_t size);
int32_t stonemu_kernel_page_retain(stonemu_kernel_core *, uint64_t page);
int32_t stonemu_kernel_page_release(stonemu_kernel_core *, uint64_t page);
int32_t stonemu_kernel_page_refs(stonemu_kernel_core *, uint64_t page);
int32_t stonemu_kernel_page_len(stonemu_kernel_core *, uint64_t page);
int32_t stonemu_kernel_page_write(stonemu_kernel_core *, uint64_t page, size_t offset,
                                  const uint8_t *data, size_t len);
int32_t stonemu_kernel_page_read(stonemu_kernel_core *, uint64_t page, size_t offset,
                                 uint8_t *data, size_t len);

int32_t stonemu_kernel_futex_store(stonemu_kernel_core *, uint64_t key, uint32_t value);
int32_t stonemu_kernel_futex_wait(stonemu_kernel_core *, uint64_t key, uint32_t expected,
                                  uint64_t timeout_ms);
uint32_t stonemu_kernel_futex_wake(stonemu_kernel_core *, uint64_t key, uint32_t count);

int32_t stonemu_kernel_epoll_ctl(stonemu_kernel_core *, uint32_t operation, int32_t fd,
                                 uint32_t events, uint64_t data);
int32_t stonemu_kernel_epoll_ready(stonemu_kernel_core *, int32_t fd, uint32_t events);
int32_t stonemu_kernel_epoll_wait(stonemu_kernel_core *, stonemu_kernel_event *events,
                                  size_t max_events, uint64_t timeout_ms);
int32_t stonemu_kernel_epoll_pending(stonemu_kernel_core *);

#ifdef __cplusplus
}
#endif

#endif
