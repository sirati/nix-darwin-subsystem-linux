#ifndef HL_FORK_COPY_H
#define HL_FORK_COPY_H
#include <stddef.h>
#include <stdint.h>
/* Copy into a new zero-filled mapping while all private-memory writers are
 * parked. fd names the source MAP_SHARED file, or -1 for anonymous memory.
 * Host pointers only: neither this helper nor a snapshot is admitted to HVF. */
int hl_fork_copy_range(void *dst, const void *src, int fd,
                       uint64_t offset, uint64_t size, uint64_t capacity);
int hl_fork_free_list_copy(uint64_t *dst, size_t dst_capacity,
                           const uint64_t *src, size_t src_capacity,
                           size_t count, uint64_t pool_base, uint64_t pool_next);
/* Consumes fd; returns a CLOEXEC fd >= 3, or -1 after closing it. */
int hl_fork_private_fd(int fd);
#endif
