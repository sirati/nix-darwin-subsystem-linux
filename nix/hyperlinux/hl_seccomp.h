#ifndef HL_SECCOMP_H
#define HL_SECCOMP_H
#include "hl_seccomp_bpf.h"
#include "guest.h"
#include <stdatomic.h>

/* uapi/linux/seccomp.h filter flags */
#define HL_SECCOMP_FILTER_FLAG_TSYNC        (1ULL << 0)
#define HL_SECCOMP_FILTER_FLAG_LOG          (1ULL << 1)
#define HL_SECCOMP_FILTER_FLAG_SPEC_ALLOW   (1ULL << 2)
#define HL_SECCOMP_FILTER_FLAG_NEW_LISTENER (1ULL << 3)
#define HL_SECCOMP_FILTER_FLAG_TSYNC_ESRCH  (1ULL << 4)

struct hl_seccomp_filter;
/* Monotonic fast-path flag: 0 while no thread in this process has installed
 * or inherited a seccomp filter, 1 once any filter exists. */
extern atomic_int hl_seccomp_any;
/* All chain references and per-thread security state use thread_get_lock().
 * No guest memory or blocking host I/O is accessed with that lock held. */
void hl_seccomp_retain(struct hl_seccomp_filter *p);
void hl_seccomp_release(struct hl_seccomp_filter *p);
int64_t hl_seccomp_prctl(guest_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t hl_seccomp_syscall(guest_t *, uint64_t, uint64_t, uint64_t);
uint32_t hl_seccomp_evaluate(const hl_seccomp_data *);
/* Snapshot the current thread group's leader for /proc/self/status. */
int hl_seccomp_status_lines(char *, size_t);
int hl_seccomp_fork_send(int fd);
int hl_seccomp_fork_receive(int fd);
#endif
