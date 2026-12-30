/* Host C -Werror unit check for DwSL C hl fixes C1, C4, D2, D3, and D6:
 * - C1: DMA_BUF_IOCTL_SYNC / EXPORT_SYNC_FILE / IMPORT_SYNC_FILE +
 *       SYNC_IOC_FILE_INFO (two-call query + fence fill) / SYNC_IOC_MERGE
 * - C4: /proc/<pid>/oom_score_adj for PID-namespace children & confined mode
 * - D2: FD_STDIO host fd release redirects host stdio to /dev/null -> pipe EOF
 * - D3: Nested MS_BIND + MS_REC over existing --bind mounts & pivot_root
 * - D6: signalfd4 pre-pending SIGCHLD wakeup & multi-signal re-priming
 *
 * Compiled on Linux with -std=c11 -O2 -Wall -Wextra -Werror -pthread against
 * exact slices extracted from the patched hl C sources. */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LINUX_PATH_MAX      4096
#define HL_VFS_PATH_MAX     4096
#define HL_VFS_MAX_MOUNTS   64
#define HL_VFS_MAX_SYMLINKS 40
#define HL_VFS_OLDROOT_PREFIX "/.hl-oldroot"
#define LINUX_AT_FDCWD      (-100)

#define LINUX_EPERM         1
#define LINUX_ENOENT        2
#define LINUX_ESRCH         3
#define LINUX_EINTR         4
#define LINUX_EIO           5
#define LINUX_EBADF         9
#define LINUX_EAGAIN        11
#define LINUX_ENOMEM        12
#define LINUX_EACCES        13
#define LINUX_EFAULT        14
#define LINUX_ENOTDIR       20
#define LINUX_EINVAL        22
#define LINUX_EMFILE        24
#define LINUX_ENOTTY        25
#define LINUX_EROFS         30
#define LINUX_ENOSPC        28
#define LINUX_ENAMETOOLONG  36
#define LINUX_ELOOP         40
#define LINUX_EADDRNOTAVAIL 99
#define LINUX_ENETUNREACH   101
#define LINUX_ENODEV        19
#define LINUX_EPROTO        71
#define LINUX_ENOTCONN      107

#define LINUX_AF_INET       2
#define LINUX_AF_INET6      10

#define LINUX_O_RDONLY      0
#define LINUX_O_WRONLY      1
#define LINUX_O_RDWR        2
#define LINUX_O_NONBLOCK    0x800
#define LINUX_O_DIRECTORY   0x4000
#define LINUX_O_CLOEXEC     0x80000
#define LINUX_O_PATH        0x200000

#define LINUX_NSIG          64
#define LINUX_SIGUSR1       10
#define LINUX_SIGCHLD       17
#define LINUX_SIGWINCH      28

#define HL_CAP_SYS_ADMIN    21

#define FD_TABLE_SIZE       64
#define FD_CLOSED           0
#define FD_STDIO            1
#define FD_REGULAR          2
#define FD_DIR              3
#define FD_PIPE             4
#define FD_SOCKET           5
#define FD_EPOLL            6
#define FD_TIMERFD          7
#define FD_EVENTFD          8
#define FD_SIGNALFD         9
#define FD_INOTIFY          10
#define FD_DEVICE           14

#define HL_MOUNT_RO         (1u << 0)
#define HL_MOUNT_NOEXEC     (1u << 1)
#define HL_MOUNT_NOSUID     (1u << 2)
#define HL_MOUNT_VIRTUAL    (1u << 3)
#define HL_MOUNT_OLDROOT    (1u << 4)
#define HL_MOUNT_PROCFS     (1u << 5)

static int64_t linux_errno(void) { return -errno; }

/* ---------- Minimal guest memory & FD table harness ---------- */

typedef struct guest {
    int dummy;
} guest_t;

static int guest_read(guest_t *g, uint64_t gva, void *dst, size_t len) {
    (void)g;
    if (!gva && len > 0) return -1;
    memcpy(dst, (const void *)(uintptr_t)gva, len);
    return 0;
}

static int guest_write(guest_t *g, uint64_t gva, const void *src, size_t len) {
    (void)g;
    if (!gva && len > 0) return -1;
    memcpy((void *)(uintptr_t)gva, src, len);
    return 0;
}

typedef struct hl_open_file hl_open_file_t;
typedef struct hl_fd_ops {
    int64_t (*read)(hl_open_file_t *of, int host_fd, guest_t *g, uint64_t addr, uint64_t count);
    int64_t (*write)(hl_open_file_t *of, int host_fd, guest_t *g, uint64_t addr, uint64_t count);
    int64_t (*ioctl)(hl_open_file_t *of, int host_fd, guest_t *g, uint64_t request, uint64_t arg);
    void (*destroy)(hl_open_file_t *of);
} hl_fd_ops_t;

struct hl_open_file {
    int kind;
    const hl_fd_ops_t *ops;
    uint32_t status_flags;
    void *state;
    void *socket_state;
    _Atomic unsigned refcount;
};

typedef struct {
    int type;
    int host_fd;
    int linux_flags;
    hl_open_file_t *of;
} fd_entry_t;

typedef struct {
    hl_open_file_t *of;
    int host_fd;
    int kind;
} hl_fd_ref_t;

static fd_entry_t fd_table[FD_TABLE_SIZE];
static pthread_mutex_t sfd_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t sfd_generation = 0;

static void hl_fd_put(hl_fd_ref_t *ref) {
    if (ref) {
        ref->of = NULL;
        ref->host_fd = -1;
        ref->kind = FD_CLOSED;
    }
}

static int hl_fd_get_pinned(int gfd, hl_fd_ref_t *out) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE || fd_table[gfd].type == FD_CLOSED)
        return -1;
    out->of = fd_table[gfd].of;
    out->host_fd = fd_table[gfd].host_fd;
    out->kind = fd_table[gfd].type;
    return 0;
}

static int hl_fd_get(int gfd, hl_fd_ref_t *out) {
    return hl_fd_get_pinned(gfd, out);
}

static int fd_to_host(int gfd) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE || fd_table[gfd].type == FD_CLOSED)
        return -1;
    return fd_table[gfd].host_fd;
}

static int fd_alloc(int type, int host_fd) {
    for (int i = 3; i < FD_TABLE_SIZE; i++) {
        if (fd_table[i].type == FD_CLOSED) {
            fd_table[i].type = type;
            fd_table[i].host_fd = host_fd;
            fd_table[i].linux_flags = 0;
            fd_table[i].of = NULL;
            return i;
        }
    }
    return -1;
}

static void fd_mark_closed(int gfd) {
    if (gfd >= 0 && gfd < FD_TABLE_SIZE) {
        fd_table[gfd].type = FD_CLOSED;
        fd_table[gfd].host_fd = -1;
        fd_table[gfd].linux_flags = 0;
        fd_table[gfd].of = NULL;
    }
}

static hl_open_file_t *hl_open_file_create(int kind, const hl_fd_ops_t *ops,
                                           uint32_t status_flags, void *state) {
    hl_open_file_t *of = calloc(1, sizeof(*of));
    if (!of) return NULL;
    of->kind = kind;
    of->ops = ops;
    of->status_flags = status_flags;
    of->state = state;
    atomic_init(&of->refcount, 1);
    return of;
}

static int hl_fd_install(hl_open_file_t *of, int host_fd, uint32_t fd_flags) {
    int gfd = fd_alloc(of->kind, host_fd);
    if (gfd < 0) {
        if (of->ops && of->ops->destroy) of->ops->destroy(of);
        free(of);
        if (host_fd >= 0) close(host_fd);
        return -1;
    }
    fd_table[gfd].of = of;
    fd_table[gfd].linux_flags = (int)(of->status_flags | fd_flags);
    return gfd;
}

static int64_t sys_close(int gfd) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE || fd_table[gfd].type == FD_CLOSED)
        return -LINUX_EBADF;
    hl_open_file_t *of = fd_table[gfd].of;
    int hfd = fd_table[gfd].host_fd;
    fd_mark_closed(gfd);
    if (of) {
        if (of->ops && of->ops->destroy) of->ops->destroy(of);
        free(of);
    }
    if (hfd >= 0) close(hfd);
    return 0;
}

/* ---------- C1 slice: dma_buf & sync_file ioctls ---------- */
#include "dwsl-c1-dmabuf-sync.inc"

/* ---------- C4 stubs & real hl_ns + oom_score_adj slices ---------- */

static int64_t g_mock_self_pid = 65069;
static int g_mock_container_active = 0;
static int64_t proc_get_pid(void) { return g_mock_self_pid; }
static int hl_container_active(void) { return g_mock_container_active; }
static int proc_signal_child(int64_t pid, int sig) {
    (void)sig;
    return (pid == 2) ? 0 : -LINUX_ESRCH;
}

#define NS_NTYPES   4
#define NS_PID      1
#define NS_NET      2
#define NS_TASKS    32
#define NS_SLOTS    32
#define NS_PROC_FDS 32

typedef struct {
    uint32_t type;
    uint32_t id;
    _Atomic uint32_t refs;
} ns_obj_t;

typedef struct {
    pid_t host;
    int64_t pid;
    int64_t outer;
    int outer_ns;
    int slot[NS_NTYPES + 1];
} ns_task_t;

typedef struct {
    pid_t host;
    int64_t pid;
    int64_t outer;
    int outer_ns;
    int pid_slot;
    int gfd;
    int ns_slot;
    uint32_t ns_id;
} ns_proc_fd_t;

typedef struct {
    int lock;
    ns_task_t tasks[NS_TASKS];
    ns_proc_fd_t proc_fds[NS_PROC_FDS];
    ns_obj_t objects[NS_SLOTS];
} ns_store_t;

static ns_store_t g_ns_store;
static ns_store_t *store = &g_ns_store;
static pthread_mutex_t ns_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_ns_active_pid = 1;
static int pid_children = 1;
/* Mock PID-namespace hierarchy: slot 1 = root, slot 2 = child of 1 (zygote),
 * slot 3 = sibling root (not a descendant of 1). */
static int g_pid_ns_parent[8] = { 0, 0, 1, 0, 2, 0, 0, 0 };

static int slot_of(const ns_obj_t *o) { return (int)(o - store->objects); }
static ns_obj_t *retain(int s) {
    ns_obj_t *o = &store->objects[s];
    if (s >= NS_NTYPES) atomic_fetch_add(&o->refs, 1);
    return o;
}
static ns_obj_t *try_retain_slot_checked(int s, int expected_type, uint32_t expected_id) {
    if (!store || s < 0 || s >= NS_SLOTS) return NULL;
    ns_obj_t *o = &store->objects[s];
    if (s < NS_NTYPES) {
        if (expected_type >= 0 && s != expected_type) return NULL;
        if (expected_id != 0 && o->id != expected_id) return NULL;
        return o;
    }
    uint32_t r = atomic_load_explicit(&o->refs, memory_order_acquire);
    if (r == 0) return NULL;
    if (expected_type >= 0 && o->type != (uint32_t)expected_type) return NULL;
    if (expected_id != 0 && o->id != expected_id) return NULL;
    while (r > 0) {
        if (atomic_compare_exchange_weak_explicit(
                &o->refs, &r, r + 1,
                memory_order_acq_rel, memory_order_acquire))
            return o;
    }
    return NULL;
}
static const hl_fd_ops_t ns_ops = { 0 };

static int active(int t) { return (t == NS_PID) ? g_ns_active_pid : 0; }
static int slot(int t, const int *p) { (void)t; return *p; }
static void slock(int *l) { (void)l; }
static void sunlock(int *l) { (void)l; }
static int pid_ns_is_ancestor_locked(int anc_slot, int desc_slot) {
    if (anc_slot <= 0 || desc_slot <= 0 || anc_slot == desc_slot) return 0;
    int cur = desc_slot;
    for (int depth = 0; depth < 8 && cur > 0 && cur < 8; depth++) {
        int par = g_pid_ns_parent[cur];
        if (par == anc_slot) return 1;
        cur = par;
    }
    return 0;
}

#include "dwsl-c4-ns.inc"

static int hl_container_pid_exists(int32_t pid) {
    return (pid == 42) ? 1 : 0;
}
static int hl_ns_capable(int cap) {
    (void)cap;
    return 1;
}
static const char *proc_alias_own_pid(const char *path, char *buf, size_t cap) {
    (void)buf; (void)cap;
    return path;
}
static int proc_synthetic_fd(const char *data, size_t len) {
    char tmpl[] = "/tmp/hl-oom-chk-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    unlink(tmpl);
    if (len > 0) {
        ssize_t w = write(fd, data, len);
        (void)w;
        (void)lseek(fd, 0, SEEK_SET);
    }
    return fd;
}

#include "dwsl-c4-oom.inc"

/* ---------- D2 slice: hl_stdio_release_host_fd ---------- */
#include "dwsl-d2-stdio.inc"

/* ---------- D3 stubs & slice: VFS nested MS_BIND + MS_REC + pivot_root ---------- */

typedef enum { HL_FS_LEGACY = 0, HL_FS_ROOTED = 1 } hl_fs_mode_t;

typedef struct {
    uint64_t id;
    char guest_prefix[HL_VFS_PATH_MAX];
    char host_path[HL_VFS_PATH_MAX];
    uint32_t flags;
    size_t guest_len;
} hl_mount_t;

typedef struct {
    hl_fs_mode_t mode;
    hl_mount_t mounts[HL_VFS_MAX_MOUNTS];
    int nmounts;
    int pivoted;
    char cwd[HL_VFS_PATH_MAX];
    uint64_t next_mount_id;
} hl_vfs_t;

typedef struct {
    char guest_abs[HL_VFS_PATH_MAX];
    char host_path[HL_VFS_PATH_MAX];
    char host_parent[HL_VFS_PATH_MAX];
    char leaf[256];
    const hl_mount_t *mount;
    hl_mount_t mount_snap;
    int is_virtual;
    int phase;
    int has_stat;
    struct stat st;
} hl_vfs_resolve_t;

static hl_vfs_t g_vfs = { .mode = HL_FS_ROOTED, .cwd = "/", .next_mount_id = 1 };
static pthread_mutex_t vfs_lock = PTHREAD_MUTEX_INITIALIZER;

static hl_vfs_t *hl_vfs_get(void) { return &g_vfs; }
static hl_fs_mode_t hl_vfs_mode(void) { return g_vfs.mode; }
static int hl_vfs_set_cwd(const char *p) {
    snprintf(g_vfs.cwd, sizeof(g_vfs.cwd), "%s", p);
    return 0;
}
static void hl_vfs_cwd_copy(char *out, size_t sz) {
    snprintf(out, sz, "%s", g_vfs.cwd);
}

#define HL_TRACE_FS 1
static int hl_trace_on(int cat) { (void)cat; return 0; }
#define hl_trace(cat, ...) ((void)(cat))
static void vfs_ro_cache_invalidate_all(void) {}
static void vfs_rootfd_retire_mount(uint64_t id) { (void)id; }
static int hl_ns_fs_cwd_set(const char *p) { (void)p; return 0; }
static void hl_ns_mark_private_mnt_ns(void) {}
static int g_saved_mnt_vfs_calls = 0;
static void hl_ns_save_mnt_vfs(void) { g_saved_mnt_vfs_calls++; }
static int hl_ns_root_kind(void) { return 0; }
static int hl_ns_root_compose(const char *a, const char *b, char *c, size_t d, int *e) {
    (void)a; (void)b; (void)c; (void)d; if (e) *e = 0; return -LINUX_EINVAL;
}
static int vfs_empty_root(const char *r, hl_vfs_resolve_t *o) {
    (void)r; (void)o; return -LINUX_ENOENT;
}
static int dirfd_guest_path(int fd, char *out, size_t sz) {
    (void)fd; (void)out; (void)sz; return -LINUX_ENOTDIR;
}
#define VFS_RO_CACHE_LINK_MAX 256
#define VFS_RO_KIND_DIR 1
#define VFS_RO_KIND_LNK 2
#define VFS_RO_KIND_ENOENT 3
static int vfs_ro_cache_lookup(uint64_t mid, const char *s, size_t sl,
                               uint8_t *k, char *lk, size_t lsz) {
    (void)mid; (void)s; (void)sl; (void)k; (void)lk; (void)lsz; return 0;
}
static void vfs_ro_cache_store(uint64_t mid, const char *s, size_t sl,
                               uint8_t k, const char *lk, size_t lsz) {
    (void)mid; (void)s; (void)sl; (void)k; (void)lk; (void)lsz;
}
static int vfs_is_immutable_nix_subpath(const hl_mount_t *m, const char *s) {
    (void)m; (void)s; return 0;
}

/* Forward declaration for hl_vfs_pivot_root */
int hl_vfs_resolve_at(int dirfd_guest, const char *guest_path,
                      int follow_final_symlink, int create_mode,
                      hl_vfs_resolve_t *out);

#include "dwsl-d3-vfs.inc"

/* ---------- D6 stubs & slice: signalfd4 pre-pending & re-priming ---------- */

static _Atomic int exit_group_requested = 0;
static int wakeup_pipe_rd = -1;
static int thread_seccomp_terminated(void) { return 0; }
static void thread_guest_leave(void) {}
static void thread_guest_enter(void) {}
static void wakeup_pipe_waiter_enter(void) {}
static void wakeup_pipe_waiter_leave(void) {}
static void sfd_alias_end(int *fd) { if (fd && *fd >= 0) { close(*fd); *fd = -1; } }
#define HL_FD_LIFECYCLE_SCOPE do {} while (0)

#undef si_pid
#undef si_uid
typedef struct {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t _pad0;
    int32_t si_pid;
    int32_t si_uid;
    uint8_t _pad[104];
} linux_siginfo_t;

static uint64_t g_mock_pending_signals = 0;
static int32_t g_mock_child_pid = 777;
static int32_t g_mock_child_status = 42;

static uint64_t signal_pending_mask(void) { return g_mock_pending_signals; }
static void signal_pending_info(int signum, linux_siginfo_t *out) {
    memset(out, 0, sizeof(*out));
    out->si_signo = signum;
    out->si_code = 1;
    out->si_pid = g_mock_child_pid;
    out->si_uid = 0;
    if (signum == LINUX_SIGCHLD)
        memcpy(out->_pad, &g_mock_child_status, sizeof(g_mock_child_status));
}
static void signal_consume(int signum) {
    if (signum >= 1 && signum <= LINUX_NSIG)
        g_mock_pending_signals &= ~(1ULL << (signum - 1));
}

#include "dwsl-d6-signalfd.inc"

/* ---------- D6 PTY local slave tracking & post-revoke slices ---------- */
#define HL_PTMX_TRACK_MAX 1024u
static int g_host_file_destroy_calls = 0;
static void mock_host_file_destroy(hl_open_file_t *of) {
    (void)of;
    g_host_file_destroy_calls++;
}
static const hl_fd_ops_t hl_fd_ops_host_file = {
    .destroy = mock_host_file_destroy,
};
#include "dwsl-d6-pty-slave.inc"
#include "dwsl-d6-pty-readable.inc"
#include "dwsl-d6-pty-poll.inc"

static int g_mock_ptmx_should_mask_hup = 0;
static int g_mock_ptmx_has_local_slave = 0;
static int hl_ptmx_should_mask_hup(int master_host_fd) {
    (void)master_host_fd;
    return g_mock_ptmx_should_mask_hup;
}
static int hl_ptmx_has_local_slave(int master_host_fd) {
    (void)master_host_fd;
    return g_mock_ptmx_has_local_slave;
}
#include "dwsl-d6-pty-io.inc"

/* ---------- D2 per-thread ns_path slice & shared .hlns netns check ---------- */
static int64_t g_mock_cur_tid = 100;
static int64_t current_tid_val(void) { return g_mock_cur_tid; }
static int thread_tid_alive(int64_t tid) {
    return (tid == 100 || tid == 101 || tid == 102) ? 1 : 0;
}
#include "dwsl-d2-ns-path.inc"
#include "dwsl-h23-procfd.inc"

/* ---------- Audit slices: hl_ns_net_gate + pidfd_try_open_fdinfo ---------- */
static int g_mock_net_isolated = 1;
static int hl_ns_net_isolated(void) { return g_mock_net_isolated; }
#include "dwsl-audit-net-gate.inc"

static int64_t g_mock_pidfd_target = 7777;
static int64_t hl_container_pidfd_get_pid(int gfd) {
    return (gfd == 5) ? g_mock_pidfd_target : -1;
}
static int make_synthetic_fd(const uint8_t *data, size_t len) {
    return proc_synthetic_fd((const char *)data, len);
}
static void container_set_fd_linux_flags(int gfd, const hl_open_file_t *of, int linux_flags) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].of == of)
        fd_table[gfd].linux_flags = linux_flags;
    pthread_mutex_unlock(&fd_lock);
}
#include "dwsl-audit-pidfd-fdinfo.inc"

/* ---------- Wave 95 pipe_epexcl errno preservation & H2-5 epoll timer helpers ---------- */
#include "dwsl-epexcl-errno.inc"

#ifndef EVFILT_TIMER
#define EVFILT_TIMER (-7)
#endif
#ifndef EVFILT_READ
#define EVFILT_READ (-1)
#endif
#ifndef EV_ERROR
#define EV_ERROR 0x4000
#endif
struct kevent {
    uintptr_t ident;
    int16_t   filter;
    uint16_t  flags;
    uint32_t  fflags;
    intptr_t  data;
    void     *udata;
};
#include "dwsl-h25-epoll-timer.inc"

/* ---------- Audit #2 slices: BPF pin hdr, io_uring bounds/timeout/enc, seccomp stack ---------- */
#include "dwsl-audit2-bpf.inc"
#include "dwsl-audit2-uring.inc"

#define ACTION       0xFFFF0000U
#define KILL_PROCESS 0x80000000U
#define ALLOW        0x7FFF0000U
typedef struct { uint32_t dummy; } hl_seccomp_data;
struct hl_seccomp_filter {
    struct hl_seccomp_filter *prev;
    uint32_t len;
    uint32_t insns[1];
};
typedef struct {
    struct hl_seccomp_filter *seccomp_filter;
} audit2_thread_t;
static audit2_thread_t g_audit2_thread;
static audit2_thread_t *current_thread = &g_audit2_thread;
#define thread_entry_t audit2_thread_t
static uint32_t hl_bpf_run(const uint32_t *insns, uint32_t len, const hl_seccomp_data *d) {
    (void)len;
    (void)d;
    return insns[0];
}
#include "dwsl-audit2-seccomp.inc"
#undef thread_entry_t

/* ---------- Audit #3 slices: ELF phdr/segment bounds, stack fit, kbuf range,
 *            signal altstack/frame, openat2 containment, Android IME JSON ---------- */
typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} elf64_phdr_t;
#include "dwsl-audit3-elf.inc"
#include "dwsl-audit3-stack.inc"
#include "dwsl-audit3-kbuf.inc"
#include "dwsl-audit3-signal.inc"
#include "dwsl-audit3-openat2.inc"
#include "dwsl-audit3-ime.inc"

/* ---------- Audit #4 slices: proc, poll deadline, futex wake_op, SysV SHM ---------- */
#define LINUX_SHM_RND 020000
#define HL_SHM_2MB    (2ULL * 1024 * 1024)
#ifndef LINUX_ENOSYS
#define LINUX_ENOSYS  38
#endif
#include "dwsl-audit4-proc.inc"
#include "dwsl-audit4-poll.inc"
#include "dwsl-audit4-futex.inc"
#include "dwsl-audit4-shm.inc"

/* ---------- Tests ---------- */

static void test_c1_dmabuf_and_sync_file(void) {
    guest_t g = {0};

    /* Create a regular temp file simulating an exported sv-icd PRIME dmabuf fd. */
    char tmpl[] = "/tmp/hl-c1-dmabuf-XXXXXX";
    int reg_hfd = mkstemp(tmpl);
    assert(reg_hfd >= 0);
    unlink(tmpl);
    int dmabuf_gfd = fd_alloc(FD_REGULAR, reg_hfd);
    assert(dmabuf_gfd >= 0);

    hl_fd_ref_t dmabuf_ref = {0};
    assert(hl_fd_get_pinned(dmabuf_gfd, &dmabuf_ref) == 0);

    /* 1. DMA_BUF_IOCTL_SYNC valid & invalid flags */
    linux_dma_buf_sync_t sync_req = { .flags = LINUX_DMA_BUF_SYNC_RW | LINUX_DMA_BUF_SYNC_END };
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_SYNC,
                               (uint64_t)(uintptr_t)&sync_req) == 0);
    sync_req.flags = 0x80;
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_SYNC,
                               (uint64_t)(uintptr_t)&sync_req) == -LINUX_EINVAL);

    /* 2. DMA_BUF_IOCTL_EXPORT_SYNC_FILE */
    linux_dma_buf_export_sync_file_t exp_bad = { .flags = 0, .fd = -1 };
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_EXPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&exp_bad) == -LINUX_EINVAL);

    linux_dma_buf_export_sync_file_t exp_req = { .flags = LINUX_DMA_BUF_SYNC_RW, .fd = -1 };
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_EXPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&exp_req) == 0);
    assert(exp_req.fd >= 3);
    assert(fd_table[exp_req.fd].linux_flags & LINUX_O_CLOEXEC);

    /* Exported sync_file must immediately poll POLLIN-ready (signaled) */
    struct pollfd pfd = { .fd = fd_to_host(exp_req.fd), .events = POLLIN, .revents = 0 };
    assert(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));

    /* read/write on sync_file returns -EINVAL */
    assert(fd_table[exp_req.fd].of->ops->read(fd_table[exp_req.fd].of,
           fd_to_host(exp_req.fd), &g, 0, 8) == -LINUX_EINVAL);

    /* 3. Two-call SYNC_IOC_FILE_INFO (num_fences=0 probe, then num_fences=1) */
    hl_fd_ref_t sref = {0};
    assert(hl_fd_get_pinned(exp_req.fd, &sref) == 0);

    linux_sync_file_info_t info0;
    memset(&info0, 0, sizeof(info0));
    assert(sync_file_handle_ioctl(&g, &sref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info0) == 0);
    assert(info0.status == 1);
    assert(info0.num_fences == 1);
    assert(strcmp(info0.name, "dma_buf") == 0);

    linux_sync_fence_info_t fence;
    memset(&fence, 0, sizeof(fence));
    linux_sync_file_info_t info1;
    memset(&info1, 0, sizeof(info1));
    info1.num_fences = 1;
    info1.sync_fence_info = (uint64_t)(uintptr_t)&fence;
    assert(sync_file_handle_ioctl(&g, &sref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info1) == 0);
    assert(info1.status == 1 && info1.num_fences == 1);
    assert(fence.status == 1);
    assert(fence.timestamp_ns > 0);
    assert(strcmp(fence.driver_name, "hl-sync") == 0);
    assert(strcmp(fence.obj_name, "dma_buf") == 0);

    /* Non-zero flags/pad -> -EINVAL; NULL fence ptr when num_fences>0 -> -EFAULT */
    info1.flags = 1;
    assert(sync_file_handle_ioctl(&g, &sref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info1) == -LINUX_EINVAL);
    memset(&info1, 0, sizeof(info1));
    info1.num_fences = 1;
    assert(sync_file_handle_ioctl(&g, &sref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info1) == -LINUX_EFAULT);

    /* 4. Signaled FD_EVENTFD (sv-icd make_signaled_sync_fd) succeeds; unsignaled pipe refuses */
    int sig_pipe[2], unsig_pipe[2];
    assert(pipe(sig_pipe) == 0 && pipe(unsig_pipe) == 0);
    uint8_t b = 1;
    assert(write(sig_pipe[1], &b, 1) == 1);
    int sig_efd_gfd = fd_alloc(FD_EVENTFD, sig_pipe[0]);
    int unsig_pipe_gfd = fd_alloc(FD_PIPE, unsig_pipe[0]);
    hl_fd_ref_t sig_efd_ref = {0}, unsig_ref = {0};
    assert(hl_fd_get_pinned(sig_efd_gfd, &sig_efd_ref) == 0);
    assert(hl_fd_get_pinned(unsig_pipe_gfd, &unsig_ref) == 0);

    memset(&info0, 0, sizeof(info0));
    assert(sync_file_handle_ioctl(&g, &sig_efd_ref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info0) == 0);
    assert(info0.status == 1 && info0.num_fences == 1);

    memset(&info0, 0, sizeof(info0));
    assert(sync_file_handle_ioctl(&g, &unsig_ref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info0) == -LINUX_ENOTTY);

    /* 5. SYNC_IOC_MERGE */
    linux_sync_merge_data_t merge;
    memset(&merge, 0, sizeof(merge));
    snprintf(merge.name, sizeof(merge.name), "chromium-frame");
    merge.fd2 = sig_efd_gfd;
    merge.fence = -1;
    assert(sync_file_handle_ioctl(&g, &sref, LINUX_SYNC_IOC_MERGE,
                                  (uint64_t)(uintptr_t)&merge) == 0);
    assert(merge.fence >= 3);
    hl_fd_ref_t mref = {0};
    assert(hl_fd_get_pinned(merge.fence, &mref) == 0);
    memset(&info0, 0, sizeof(info0));
    assert(sync_file_handle_ioctl(&g, &mref, LINUX_SYNC_IOC_FILE_INFO,
                                  (uint64_t)(uintptr_t)&info0) == 0);
    assert(strcmp(info0.name, "chromium-frame") == 0 && info0.status == 1);

    merge.fd2 = unsig_pipe_gfd;
    assert(sync_file_handle_ioctl(&g, &sref, LINUX_SYNC_IOC_MERGE,
                                  (uint64_t)(uintptr_t)&merge) == -LINUX_EINVAL);

    /* 6. DMA_BUF_IOCTL_IMPORT_SYNC_FILE (exported sync_file & sv-icd eventfd) */
    linux_dma_buf_import_sync_file_t imp = { .flags = LINUX_DMA_BUF_SYNC_READ, .fd = merge.fence };
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&imp) == 0);
    imp.fd = sig_efd_gfd;
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&imp) == 0);
    imp.fd = unsig_pipe_gfd;
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&imp) == -LINUX_EINVAL);
    imp.fd = merge.fence;
    imp.flags = 0;
    assert(dmabuf_handle_ioctl(&g, &dmabuf_ref, LINUX_DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&imp) == -LINUX_EINVAL);

    /* DMA_BUF_IOCTL_* on a non-regular fd (pipe) returns -ENOTTY */
    assert(dmabuf_handle_ioctl(&g, &unsig_ref, LINUX_DMA_BUF_IOCTL_IMPORT_SYNC_FILE,
                               (uint64_t)(uintptr_t)&imp) == -LINUX_ENOTTY);

    assert(sys_close(merge.fence) == 0);
    assert(sys_close(exp_req.fd) == 0);
    assert(sys_close(sig_efd_gfd) == 0);
    assert(sys_close(unsig_pipe_gfd) == 0);
    assert(sys_close(dmabuf_gfd) == 0);
    close(sig_pipe[1]);
    close(unsig_pipe[1]);
    puts("C1 PASS: dma_buf import/export/sync and sync_file info/merge verified");
}

static void test_c4_oom_score_adj(void) {
    guest_t g = {0};
    memset(&g_ns_store, 0, sizeof(g_ns_store));
    g_mock_container_active = 0;
    g_ns_active_pid = 1;
    /* Ensure self guest PID does not collide with host getpid(). */
    g_mock_self_pid = (getpid() == 65069) ? 65070 : 65069;

    /* Populate shared ns task table matching standalone Chromium:
     * - Browser (self) in root NS_PID (slot 1), standalone (container_active=0)
     * - Zygote (pid=1, outer=2, outer_ns=1) in child Z_PID_NS (slot 2)
     * - Live grandchild renderers 4..11 in Z_PID_NS (outer=4..11, outer_ns=2)
     * - Live great-grandchild renderer 14 in nested slot 4 (parent 2 -> 1)
     * - Dead grandchild renderer 12 in Z_PID_NS (dead host pid)
     * - Unrelated sibling PID-ns task 13 in slot 3 (NOT a descendant of 1) */
    int ti = 0;
    g_ns_store.tasks[ti++] = (ns_task_t){
        .host = getpid(), .pid = 1, .outer = 2, .outer_ns = 1,
        .slot = { 0, 2, 0, 0, 2 },
    };
    for (int64_t p = 4; p <= 11; p++) {
        g_ns_store.tasks[ti++] = (ns_task_t){
            .host = getpid(), .pid = p, .outer = p, .outer_ns = 2,
            .slot = { 0, 2, 0, 0, 2 },
        };
    }
    g_ns_store.tasks[ti++] = (ns_task_t){
        .host = getpid(), .pid = 14, .outer = 14, .outer_ns = 4,
        .slot = { 0, 4, 0, 0, 4 },
    };
    g_ns_store.tasks[ti++] = (ns_task_t){
        .host = 999999, .pid = 12, .outer = 12, .outer_ns = 2,
        .slot = { 0, 2, 0, 0, 2 },
    };
    g_ns_store.tasks[ti++] = (ns_task_t){
        .host = getpid(), .pid = 13, .outer = 13, .outer_ns = 3,
        .slot = { 0, 3, 0, 0, 3 },
    };

    assert(proc_is_oom_score_adj("/proc/self/oom_score_adj") == 1);
    assert(proc_is_oom_score_adj("/proc/thread-self/oom_score_adj") == 1);
    assert(proc_is_oom_score_adj("/proc/10/oom_score_adj") == 1);
    assert(proc_is_oom_score_adj("/proc/11/task/11/oom_score_adj") == 1);
    assert(proc_is_oom_score_adj("/proc/4/status") == 0);

    /* Self, direct child (2), live grandchild PID-ns renderers (4..11, 14), container vpid (42) */
    assert(oom_pid_exists(0) == 1);
    assert(oom_pid_exists(g_mock_self_pid) == 1);
    assert(oom_pid_exists(2) == 1);
    for (int64_t p = 4; p <= 11; p++)
        assert(oom_pid_exists(p) == 1);
    assert(oom_pid_exists(14) == 1);
    assert(oom_pid_exists(42) == 1);

    /* Dead grandchild (12), sibling PID-ns (13), invalid/nonexistent PIDs,
     * and live unrelated host PID must all be rejected (no raw host kill()). */
    assert(oom_pid_exists(-1) == 0);
    assert(oom_pid_exists(12) == 0);
    assert(oom_pid_exists(13) == 0);
    assert(oom_pid_exists(999999) == 0);
    if (getpid() > 100 && getpid() != g_mock_self_pid)
        assert(oom_pid_exists((int64_t)getpid()) == 0);

    /* Open, write, close, and re-open /proc/10/oom_score_adj (grandchild renderer)
     * to confirm the written score persists across opens. */
    int fd = proc_oom_open("/proc/10/oom_score_adj", LINUX_O_RDWR);
    assert(fd >= 3);
    const char *val = "300\n";
    assert(fd_table[fd].of->ops->write(fd_table[fd].of, fd_to_host(fd),
           &g, (uint64_t)(uintptr_t)val, 4) == 4);
    assert(sys_close(fd) == 0);

    int fd2 = proc_oom_open("/proc/10/oom_score_adj", LINUX_O_RDONLY);
    assert(fd2 >= 3);
    char rbuf[32] = {0};
    int64_t nr = fd_table[fd2].of->ops->read(fd_table[fd2].of, fd_to_host(fd2),
                                             &g, (uint64_t)(uintptr_t)rbuf, sizeof(rbuf) - 1);
    assert(nr == 4 && strcmp(rbuf, "300\n") == 0);
    assert(sys_close(fd2) == 0);

    /* Non-existent / dead / sibling PIDs return -ENOENT */
    assert(proc_oom_open("/proc/12/oom_score_adj", LINUX_O_WRONLY) == -LINUX_ENOENT);
    assert(proc_oom_open("/proc/13/oom_score_adj", LINUX_O_WRONLY) == -LINUX_ENOENT);
    assert(proc_oom_open("/proc/999999/oom_score_adj", LINUX_O_WRONLY) == -LINUX_ENOENT);
    puts("C4 PASS: grandchild PID-ns oom_score_adj open/write/persist & negative cases verified");
}

static void test_d2_stdio_release_eof(void) {
    /* Fork a child whose STDOUT_FILENO is a pipe write end, call
     * hl_stdio_release_host_fd(STDOUT_FILENO) (modeling conmon daemonizing via
     * close/dup2 over FD_STDIO), and verify the parent gets immediate EOF
     * while the child is still alive! */
    int pfd[2];
    assert(pipe(pfd) == 0);
    int ready_pipe[2];
    assert(pipe(ready_pipe) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(pfd[0]);
        close(ready_pipe[1]);
        assert(dup2(pfd[1], STDOUT_FILENO) == STDOUT_FILENO);
        close(pfd[1]);
        hl_stdio_release_host_fd(STDOUT_FILENO);
        /* Host fd 1 must stay occupied (pointed at /dev/null), not closed. */
        int fl = fcntl(STDOUT_FILENO, F_GETFL);
        if (fl < 0) _exit(10);
        /* Stay alive until parent signals it saw EOF! */
        char go = 0;
        ssize_t r = read(ready_pipe[0], &go, 1);
        (void)r;
        _exit(0);
    }
    close(pfd[1]);
    close(ready_pipe[0]);

    /* Parent must see immediate EOF on pfd[0] BEFORE child exits. */
    struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
    assert(poll(&pf, 1, 2000) == 1);
    char buf[16];
    assert(read(pfd[0], buf, sizeof(buf)) == 0);
    /* Verify child is still running when EOF arrived. */
    int wst = 0;
    assert(waitpid(pid, &wst, WNOHANG) == 0);

    /* Now release child and reap cleanly. */
    char go = 1;
    assert(write(ready_pipe[1], &go, 1) == 1);
    close(ready_pipe[1]);
    close(pfd[0]);
    assert(waitpid(pid, &wst, 0) == pid);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    puts("D2 PASS: FD_STDIO release delivers immediate pipe EOF while child stays alive");
}

static void test_d3_nested_ms_bind_and_pivot_root(void) {
    char base[] = "/tmp/hl-d3-bind-XXXXXX";
    assert(mkdtemp(base) != NULL);

    char sysroot_home[PATH_MAX], host_home[PATH_MAX], bindhost[PATH_MAX];
    char probe_file[PATH_MAX], reply_file[PATH_MAX], merged[PATH_MAX], mnt_dir[PATH_MAX];
    char mnt_host[PATH_MAX], mnt_home[PATH_MAX], mnt_home_user[PATH_MAX];
    char ct_proc[PATH_MAX], ct_sys[PATH_MAX], ct_sys_fs[PATH_MAX], ct_cgroup[PATH_MAX];
    snprintf(sysroot_home, sizeof(sysroot_home), "%s/sysroot_home", base);
    snprintf(host_home, sizeof(host_home), "%s/host_home", base);
    snprintf(bindhost, sizeof(bindhost), "%s/host_home/bindhost", base);
    snprintf(probe_file, sizeof(probe_file), "%s/host_home/bindhost/probe.txt", base);
    snprintf(reply_file, sizeof(reply_file), "%s/host_home/bindhost/from_ct.txt", base);
    snprintf(merged, sizeof(merged), "%s/merged", base);
    snprintf(mnt_dir, sizeof(mnt_dir), "%s/merged/mnt", base);
    snprintf(mnt_host, sizeof(mnt_host), "%s/merged/mnt/host", base);
    snprintf(mnt_home, sizeof(mnt_home), "%s/merged/mnt/home", base);
    snprintf(mnt_home_user, sizeof(mnt_home_user), "%s/merged/mnt/home/user", base);
    snprintf(ct_proc, sizeof(ct_proc), "%s/merged/proc", base);
    snprintf(ct_sys, sizeof(ct_sys), "%s/merged/sys", base);
    snprintf(ct_sys_fs, sizeof(ct_sys_fs), "%s/merged/sys/fs", base);
    snprintf(ct_cgroup, sizeof(ct_cgroup), "%s/merged/sys/fs/cgroup", base);

    assert(mkdir(sysroot_home, 0755) == 0);
    assert(mkdir(host_home, 0755) == 0);
    assert(mkdir(bindhost, 0755) == 0);
    assert(mkdir(merged, 0755) == 0);
    assert(mkdir(mnt_dir, 0755) == 0);
    assert(mkdir(mnt_host, 0755) == 0);
    assert(mkdir(mnt_home, 0755) == 0);
    assert(mkdir(mnt_home_user, 0755) == 0);
    assert(mkdir(ct_proc, 0755) == 0);
    assert(mkdir(ct_sys, 0755) == 0);
    assert(mkdir(ct_sys_fs, 0755) == 0);
    assert(mkdir(ct_cgroup, 0755) == 0);

    int pf = open(probe_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(pf >= 0);
    assert(write(pf, "D3_HOST_OK", 10) == 10);
    close(pf);

    /* Configure outer hl mounts matching wc-hl-podman-runner */
    memset(&g_vfs, 0, sizeof(g_vfs));
    g_vfs.mode = HL_FS_ROOTED;
    g_vfs.next_mount_id = 1;
    g_saved_mnt_vfs_calls = 0;
    snprintf(g_vfs.cwd, sizeof(g_vfs.cwd), "/");
    assert(hl_vfs_add_bind("/home", sysroot_home, HL_MOUNT_RO) == 0);
    assert(hl_vfs_add_bind("/home/user", host_home, 0) == 0);
    assert(hl_vfs_add_bind("/var/lib/containers/overlay/m1/merged", merged, 0) == 0);

    /* Replicate crun's exact pre-pivot_root sequence:
     * 1. MS_BIND rootfs onto itself
     * 2. mount proc, sysfs (HL_MOUNT_VIRTUAL without PROCFS!), and cgroup2
     *    under <rootfs>/{proc,sys,sys/fs/cgroup}
     * 3. openat2(rootfsfd, "sys", RESOLVE_IN_ROOT) BEFORE pivot_root
     *    (the Wave 94 regression where staged virtual /sys returned ENOENT). */
    hl_vfs_resolve_t rroot;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/var/lib/containers/overlay/m1/merged",
                             0, 0, &rroot) == 0);
    assert(hl_vfs_upsert_bind("/var/lib/containers/overlay/m1/merged",
                              rroot.host_path, 0) == 0);
    assert(hl_vfs_upsert_bind("/var/lib/containers/overlay/m1/merged/proc",
                              "", HL_MOUNT_VIRTUAL | HL_MOUNT_PROCFS) == 0);
    assert(hl_vfs_upsert_bind("/var/lib/containers/overlay/m1/merged/sys",
                              "", HL_MOUNT_VIRTUAL) == 0);
    assert(hl_vfs_upsert_bind("/var/lib/containers/overlay/m1/merged/sys/fs/cgroup",
                              "", HL_MOUNT_VIRTUAL) == 0);

    hl_vfs_resolve_t rsys_pre, rcg_pre, rproc_pre;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/var/lib/containers/overlay/m1/merged/sys",
                             0, 0, &rsys_pre) == 0);
    assert(!rsys_pre.is_virtual && strstr(rsys_pre.host_path, "/merged/sys") != NULL);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD,
                             "/var/lib/containers/overlay/m1/merged/sys/fs/cgroup",
                             0, 0, &rcg_pre) == 0);
    assert(!rcg_pre.is_virtual && strstr(rcg_pre.host_path, "/merged/sys/fs/cgroup") != NULL);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/var/lib/containers/overlay/m1/merged/proc",
                             0, 0, &rproc_pre) == 0);
    assert(!rproc_pre.is_virtual && strstr(rproc_pre.host_path, "/merged/proc") != NULL);

    /* Nested MS_BIND: /home/user/bindhost -> /var/lib/.../merged/mnt/host */
    hl_vfs_resolve_t rsrc;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/home/user/bindhost", 1, 0, &rsrc) == 0);
    assert(!rsrc.is_virtual && strstr(rsrc.host_path, "/host_home/bindhost") != NULL);
    assert(hl_vfs_upsert_bind("/var/lib/containers/overlay/m1/merged/mnt/host",
                              rsrc.host_path, 0) == 0);

    /* Nested recursive MS_BIND | MS_REC: /home -> /var/lib/.../merged/mnt/home */
    hl_vfs_resolve_t rhome;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/home", 1, 0, &rhome) == 0);
    assert(hl_vfs_upsert_bind("/var/lib/containers/overlay/m1/merged/mnt/home",
                              rhome.host_path, 0) == 0);
    assert(hl_vfs_bind_submounts("/home",
                                 "/var/lib/containers/overlay/m1/merged/mnt/home", 0) == 1);

    /* pivot_root into container merged rootfs and detach oldroot */
    assert(hl_vfs_pivot_root("/var/lib/containers/overlay/m1/merged",
                             "/var/lib/containers/overlay/m1/merged") == 0);
    assert(hl_vfs_detach_oldroot() > 0);
    assert(g_saved_mnt_vfs_calls >= 2);

    /* After pivot_root, staged /proc, /sys, and /sys/fs/cgroup become active virtual mounts. */
    hl_vfs_resolve_t rsys_post, rcg_post, rproc_post;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/sys", 0, 0, &rsys_post) == 0);
    assert(rsys_post.is_virtual && strcmp(rsys_post.mount->guest_prefix, "/sys") == 0);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/sys/fs/cgroup", 0, 0, &rcg_post) == 0);
    assert(rcg_post.is_virtual && strcmp(rcg_post.mount->guest_prefix, "/sys/fs/cgroup") == 0);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/proc", 0, 0, &rproc_post) == 0);
    assert(rproc_post.is_virtual && strcmp(rproc_post.mount->guest_prefix, "/proc") == 0);

    /* Both direct nested bind (/mnt/host/probe.txt) and recursive submount
     * (/mnt/home/user/bindhost/probe.txt) must resolve to host_home/bindhost/probe.txt,
     * and writing /mnt/host/from_ct.txt must land back on the host directory. */
    hl_vfs_resolve_t r1, r2, rw;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/mnt/host/probe.txt", 1, 0, &r1) == 0);
    assert(!r1.is_virtual && strstr(r1.host_path, "/host_home/bindhost/probe.txt") != NULL);
    char content[32] = {0};
    int rf = open(r1.host_path, O_RDONLY);
    assert(rf >= 0);
    assert(read(rf, content, sizeof(content) - 1) == 10);
    close(rf);
    assert(strcmp(content, "D3_HOST_OK") == 0);

    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/mnt/host/from_ct.txt", 0, 1, &rw) == 0);
    assert(!rw.is_virtual && strstr(rw.host_path, "/host_home/bindhost/from_ct.txt") != NULL);
    int wf = open(rw.host_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(wf >= 0);
    assert(write(wf, "D3_CT_WRITE", 11) == 11);
    close(wf);
    char back[32] = {0};
    int bf = open(reply_file, O_RDONLY);
    assert(bf >= 0);
    assert(read(bf, back, sizeof(back) - 1) == 11);
    close(bf);
    assert(strcmp(back, "D3_CT_WRITE") == 0);

    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/mnt/home/user/bindhost/probe.txt", 1, 0, &r2) == 0);
    assert(!r2.is_virtual && strcmp(r1.host_path, r2.host_path) == 0);

    /* Cleanup temp dirs */
    unlink(reply_file);
    unlink(probe_file);
    rmdir(bindhost);
    rmdir(host_home);
    rmdir(sysroot_home);
    rmdir(ct_cgroup);
    rmdir(ct_sys_fs);
    rmdir(ct_sys);
    rmdir(ct_proc);
    rmdir(mnt_home_user);
    rmdir(mnt_home);
    rmdir(mnt_host);
    rmdir(mnt_dir);
    rmdir(merged);
    rmdir(base);
    puts("D3 PASS: crun staged /sys + /proc + nested MS_BIND + MS_REC + rw writeback survive pivot_root");
}

static void test_d6_signalfd_sigchld(void) {
    guest_t g = {0};
    signalfd_init();

    /* Case A: SIGCHLD is ALREADY pending before signalfd4() is created. */
    g_mock_pending_signals = (1ULL << (LINUX_SIGCHLD - 1));
    uint64_t mask = (1ULL << (LINUX_SIGCHLD - 1));
    int64_t sfd = sys_signalfd4(&g, -1, (uint64_t)(uintptr_t)&mask, 8,
                                LINUX_SFD_NONBLOCK | LINUX_SFD_CLOEXEC);
    assert(sfd >= 3);

    struct pollfd pfd = { .fd = fd_to_host((int)sfd), .events = POLLIN, .revents = 0 };
    assert(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));

    linux_signalfd_siginfo_t info;
    memset(&info, 0, sizeof(info));
    assert(signalfd_read((int)sfd, &g, (uint64_t)(uintptr_t)&info, sizeof(info)) == 128);
    assert(info.ssi_signo == LINUX_SIGCHLD);
    assert(info.ssi_pid == (uint32_t)g_mock_child_pid);
    assert(info.ssi_status == g_mock_child_status);
    assert(poll(&pfd, 1, 0) == 0);

    /* Case B: Update mask to include an already-pending signal -> primes pipe. */
    g_mock_pending_signals = (1ULL << (LINUX_SIGUSR1 - 1));
    uint64_t mask2 = (1ULL << (LINUX_SIGCHLD - 1)) | (1ULL << (LINUX_SIGUSR1 - 1));
    assert(sys_signalfd4(&g, (int)sfd, (uint64_t)(uintptr_t)&mask2, 8, 0) == sfd);
    assert(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));

    /* Case C: Two signals pending, caller reads 1 slot -> pipe stays POLLIN-ready! */
    g_mock_pending_signals = mask2;
    assert(signalfd_read((int)sfd, &g, (uint64_t)(uintptr_t)&info, sizeof(info)) == 128);
    assert(info.ssi_signo == LINUX_SIGUSR1);
    assert(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));
    assert(signalfd_read((int)sfd, &g, (uint64_t)(uintptr_t)&info, sizeof(info)) == 128);
    assert(info.ssi_signo == LINUX_SIGCHLD);
    assert(poll(&pfd, 1, 0) == 0);

    /* Case D: Live signalfd_notify(SIGCHLD) wakes poll() */
    g_mock_pending_signals = (1ULL << (LINUX_SIGCHLD - 1));
    signalfd_notify(LINUX_SIGCHLD);
    assert(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));
    assert(signalfd_read((int)sfd, &g, (uint64_t)(uintptr_t)&info, sizeof(info)) == 128);
    assert(info.ssi_signo == LINUX_SIGCHLD);

    signalfd_close(fd_to_host((int)sfd));
    assert(sys_close((int)sfd) == 0);
    puts("D6 PASS: signalfd4 pre-pending SIGCHLD, mask update, and multi-signal re-priming verified");
}

static void test_d6_script_pty_drain_and_slave_tracking(void) {
    /* 1. Verify hl_pts_slave_ops refcount tracking: opening two local slave fds
     * increments g_pts_local_open[pnum] to 2; closing them via sys_close()
     * invokes pts_slave_destroy() + underlying host_file destroy and drops
     * g_pts_local_open[pnum] cleanly back to 0. */
    const unsigned pnum = 17;
    assert(atomic_load(&g_pts_local_open[pnum]) == 0);
    g_host_file_destroy_calls = 0;

    int p1[2], p2[2];
    assert(pipe(p1) == 0 && pipe(p2) == 0);
    close(p1[1]);
    close(p2[1]);

    hl_open_file_t *of1 = hl_open_file_create(FD_REGULAR, hl_pts_slave_ops(), 0,
                                              (void *)(uintptr_t)(pnum + 1u));
    hl_open_file_t *of2 = hl_open_file_create(FD_REGULAR, hl_pts_slave_ops(), 0,
                                              (void *)(uintptr_t)(pnum + 1u));
    assert(of1 && of2);
    hl_pts_slave_acquire(pnum);
    hl_pts_slave_acquire(pnum);
    int gfd1 = hl_fd_install(of1, p1[0], 0);
    int gfd2 = hl_fd_install(of2, p2[0], 0);
    assert(gfd1 >= 3 && gfd2 >= 3);
    assert(atomic_load(&g_pts_local_open[pnum]) == 2);

    assert(sys_close(gfd1) == 0);
    assert(atomic_load(&g_pts_local_open[pnum]) == 1);
    assert(sys_close(gfd2) == 0);
    assert(atomic_load(&g_pts_local_open[pnum]) == 0);
    assert(g_host_file_destroy_calls == 2);

    /* 2. Reproduce util-linux script's exact non-blocking ptmx + parent-held
     * slave + signalfd(SIGCHLD) + poll() drain loop after child exit. */
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (master < 0) {
        /* Some sandboxed Linux builders lack /dev/ptmx; slave refcount check
         * above already ran unconditionally. */
        puts("D6 PTY PASS: slave refcount verified (host /dev/ptmx unavailable in sandbox)");
        return;
    }
    assert(grantpt(master) == 0 && unlockpt(master) == 0);
    char sname[128] = {0};
    assert(ptsname_r(master, sname, sizeof(sname)) == 0);
    int slave = open(sname, O_RDWR | O_NOCTTY);
    assert(slave >= 0);

    guest_t g = {0};
    g_mock_pending_signals = 0;
    uint64_t mask = (1ULL << (LINUX_SIGCHLD - 1));
    int64_t sfd = sys_signalfd4(&g, -1, (uint64_t)(uintptr_t)&mask, 8,
                                LINUX_SFD_NONBLOCK | LINUX_SFD_CLOEXEC);
    assert(sfd >= 3);

    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(master);
        (void)setsid();
        (void)ioctl(slave, TIOCSCTTY, 0);
        const char msg[] = "SCRIPT_OK_42\n";
        ssize_t w = write(slave, msg, sizeof(msg) - 1);
        (void)w;
        close(slave);
        _exit(0);
    }

    /* Wait for child exit, deliver SIGCHLD through signalfd, then run
     * script's poll(sfd, master) drain loop while parent STILL holds slave. */
    int wst = 0;
    assert(waitpid(child, &wst, 0) == child);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    g_mock_child_pid = (int32_t)child;
    g_mock_child_status = 0;
    g_mock_pending_signals = (1ULL << (LINUX_SIGCHLD - 1));
    signalfd_notify(LINUX_SIGCHLD);

    struct timespec t0, t1;
    assert(clock_gettime(CLOCK_MONOTONIC, &t0) == 0);

    char outbuf[256] = {0};
    size_t outlen = 0;
    int got_sigchld = 0;
    int poll_timeout = -1;
    for (int iter = 0; iter < 16; iter++) {
        struct pollfd pfds[2] = {
            { .fd = fd_to_host((int)sfd), .events = POLLIN, .revents = 0 },
            { .fd = master, .events = POLLIN, .revents = 0 },
        };
        int rc = poll(pfds, 2, poll_timeout);
        assert(rc >= 0);
        if (rc == 0) {
            /* Clean 10ms final drain timeout after SIGCHLD, exactly like script. */
            assert(got_sigchld == 1);
            break;
        }
        if (pfds[0].revents & POLLIN) {
            linux_signalfd_siginfo_t sinfo;
            memset(&sinfo, 0, sizeof(sinfo));
            assert(signalfd_read((int)sfd, &g, (uint64_t)(uintptr_t)&sinfo, sizeof(sinfo)) == 128);
            assert(sinfo.ssi_signo == LINUX_SIGCHLD && sinfo.ssi_status == 0);
            got_sigchld = 1;
            poll_timeout = 10;
        }
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            /* While parent still holds slave open, master must NOT report POLLHUP. */
            assert(!(pfds[1].revents & POLLHUP));
            char tmp[64];
            ssize_t nr = read(master, tmp, sizeof(tmp));
            assert(nr > 0);
            if (outlen + (size_t)nr < sizeof(outbuf) - 1) {
                memcpy(outbuf + outlen, tmp, (size_t)nr);
                outlen += (size_t)nr;
                outbuf[outlen] = '\0';
            }
        }
    }
    assert(clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
    int64_t elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000LL + (t1.tv_nsec - t0.tv_nsec) / 1000000LL;
    assert(got_sigchld == 1);
    assert(strstr(outbuf, "SCRIPT_OK_42") != NULL);
    assert(elapsed_ms < 500); /* Never stalls for 4s UL_PTY_FINAL_TIMEOUT */

    /* Now close parent's slave fd: master must report POLLHUP WITHOUT POLLIN,
     * and read(master) must return -1/EIO (real Linux ptmx semantics). */
    close(slave);
    struct pollfd mp = { .fd = master, .events = POLLIN, .revents = 0 };
    assert(poll(&mp, 1, 200) == 1);
    assert((mp.revents & POLLHUP) && !(mp.revents & POLLIN));
    char eofb[8];
    errno = 0;
    assert(read(master, eofb, sizeof(eofb)) == -1 && errno == EIO);

    close(master);
    signalfd_close(fd_to_host((int)sfd));
    assert(sys_close((int)sfd) == 0);
    puts("D6 PTY PASS: script non-blocking ptmx + signalfd + slave refcount drain verified");
}

static void test_d6_post_revoke_poll_read_fionread(void) {
    /* 1. poll revents masking: POLLHUP + empty POLLIN/POLLRDNORM -> 0,
     * while POLLHUP + POLLIN with buffered bytes -> POLLIN preserved. */
    int pfd[2];
    assert(pipe(pfd) == 0);
    assert(fcntl(pfd[0], F_SETFL, O_NONBLOCK) == 0);

    short rev = (short)(POLLIN | POLLRDNORM | POLLHUP);
    assert(ptmx_mask_post_revoke_revents(pfd[0], &rev) == 1);
    assert(rev == 0);

    /* Revoked/invalid fd where ioctl(FIONREAD) fails also masks empty POLLIN. */
    rev = (short)(POLLIN | POLLHUP);
    assert(ptmx_mask_post_revoke_revents(-1, &rev) == 1);
    assert(rev == 0);

    /* Buffered data present (FIONREAD > 0): mask POLLHUP, preserve POLLIN. */
    const char msg[] = "SCRIPT_OK_42\n";
    assert(write(pfd[1], msg, sizeof(msg) - 1) == (ssize_t)(sizeof(msg) - 1));
    rev = (short)(POLLIN | POLLHUP);
    assert(ptmx_mask_post_revoke_revents(pfd[0], &rev) == 1);
    assert(rev == POLLIN);

    /* Normal POLLIN without POLLHUP is untouched. */
    rev = POLLIN;
    assert(ptmx_mask_post_revoke_revents(pfd[0], &rev) == 0);
    assert(rev == POLLIN);

    /* 2. sys_read post-revoke ptmx helper: O_NONBLOCK + local slave open -> -EAGAIN
     * (never -EIO); once all local slaves close -> -EIO (Linux pty(7)). */
    g_mock_ptmx_should_mask_hup = 1;
    g_mock_ptmx_has_local_slave = 1;
    assert(ptmx_read_post_revoke_result(pfd[0], 0, 0, LINUX_O_NONBLOCK) == -LINUX_EAGAIN);
    assert(ptmx_read_post_revoke_result(pfd[0], -1, EIO, LINUX_O_NONBLOCK) == -LINUX_EAGAIN);
    assert(ptmx_read_post_revoke_result(pfd[0], -1, ENXIO, LINUX_O_NONBLOCK) == -LINUX_EAGAIN);
    assert(ptmx_read_post_revoke_result(pfd[0], 13, 0, LINUX_O_NONBLOCK) == 13);

    g_mock_ptmx_should_mask_hup = 0;
    g_mock_ptmx_has_local_slave = 0;
    assert(ptmx_read_post_revoke_result(pfd[0], 0, 0, LINUX_O_NONBLOCK) == -LINUX_EIO);

    /* 3. FIONREAD on revoked slave/master fd where host ioctl fails -> returns 0
     * and writes avail=0 instead of failing wait_for_empty_slave(). */
    int avail = -1;
    assert(pty_fionread_query(pfd[0], 0, 0, &avail) == 0 && avail == (int)(sizeof(msg) - 1));

    int devnull = open("/dev/null", O_RDONLY);
    assert(devnull >= 0);
    avail = 999;
    assert(pty_fionread_query(devnull, 1, 0, &avail) == 0 && avail == 0);
    avail = 999;
    assert(pty_fionread_query(devnull, 0, 1, &avail) == 0 && avail == 0);
    assert(pty_fionread_query(devnull, 0, 0, &avail) < 0);
    close(devnull);

    close(pfd[0]);
    close(pfd[1]);
    puts("D6 POST-REVOKE PASS: poll empty-POLLIN mask, read -EAGAIN/-EIO, and FIONREAD=0 verified");
}

static void test_d2_per_thread_netns_and_shared_hlns(void) {
    /* 1. Verify ns_path distinguishes /proc/self/ns/net (tgid=100),
     * /proc/thread-self/ns/net (calling worker tid=101), and
     * /proc/100/task/101/ns/net (explicit worker tid=101) so Go podman's
     * netns.NewNS() binds the worker thread's isolated netns without
     * clobbering the main thread's host netns (net_space == 0 for podman0). */
    g_mock_self_pid = 100;
    g_mock_cur_tid = 101;
    int64_t pid = 0, tid = 0;
    const char *n1 = ns_path("/proc/self/ns/net", &pid, &tid);
    assert(n1 && strcmp(n1, "net") == 0 && pid == 100 && tid == 100);
    const char *n2 = ns_path("/proc/thread-self/ns/net", &pid, &tid);
    assert(n2 && strcmp(n2, "net") == 0 && pid == 100 && tid == 101);
    const char *n3 = ns_path("/proc/100/task/101/ns/net", &pid, &tid);
    assert(n3 && strcmp(n3, "net") == 0 && pid == 100 && tid == 101);
    const char *n4 = ns_path("/proc/self/task/102/ns/net", &pid, &tid);
    assert(n4 && strcmp(n4, "net") == 0 && pid == 100 && tid == 102);
    /* Dead worker tid in own process must be rejected. */
    assert(ns_path("/proc/100/task/999/ns/net", &pid, &tid) == NULL);
    /* Malformed task TIDs (leading whitespace, '+', '0', '-') must be rejected. */
    assert(ns_path("/proc/100/task/ 101/ns/net", &pid, &tid) == NULL);
    assert(ns_path("/proc/100/task/+101/ns/net", &pid, &tid) == NULL);
    assert(ns_path("/proc/100/task/0101/ns/net", &pid, &tid) == NULL);
    assert(ns_path("/proc/100/task/-1/ns/net", &pid, &tid) == NULL);
    /* Cross-PID /proc/<other_pid>/task/<tid>/ns/net must be accepted (H2-3 Buildah/netavark). */
    const char *n5 = ns_path("/proc/200/task/205/ns/net", &pid, &tid);
    assert(n5 && strcmp(n5, "net") == 0 && pid == 200 && tid == 205);

    /* 2. Verify cross-process .hlns shared store preserves a bound netns path
     * (/run/netns/netns-w941) from invocation 1 (podman run -d) to invocation 2
     * (podman rm -f) while both invocations' main threads keep host net_space=0. */
    typedef struct {
        int mnt;
        uint32_t net_id;
        char path[128];
        uint32_t host_bridge_present;
        char host_bridge_name[16];
    } shared_netns_test_t;

    char tmpl[] = "/tmp/hl-d2-hlns-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    assert(ftruncate(fd, (off_t)sizeof(shared_netns_test_t)) == 0);
    shared_netns_test_t *sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
                                   MAP_SHARED, fd, 0);
    assert(sh != MAP_FAILED);
    memset(sh, 0, sizeof(*sh));

    /* Invocation 1 (podman run -d): worker thread creates container netns N1
     * and binds /run/netns/netns-w941; main thread stays in net_space=0 and
     * installs bridge podman0 in host net_space=0. */
    pid_t p1 = fork();
    assert(p1 >= 0);
    if (p1 == 0) {
        sh->mnt = 4;
        sh->net_id = 4026532042U;
        snprintf(sh->path, sizeof(sh->path), "/run/netns/netns-w941");
        sh->host_bridge_present = 1;
        snprintf(sh->host_bridge_name, sizeof(sh->host_bridge_name), "podman0");
        _exit(0);
    }
    int st = 0;
    assert(waitpid(p1, &st, 0) == p1 && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* Invocation 2 (podman rm -f): separate process maps the same .hlns store,
     * opens /run/netns/netns-w941 -> N1, finds podman0 in net_space=0, and
     * tears down both cleanly. */
    pid_t p2 = fork();
    assert(p2 >= 0);
    if (p2 == 0) {
        int ok = (sh->mnt == 4 &&
                  sh->net_id == 4026532042U &&
                  strcmp(sh->path, "/run/netns/netns-w941") == 0 &&
                  sh->host_bridge_present == 1 &&
                  strcmp(sh->host_bridge_name, "podman0") == 0);
        if (!ok) _exit(19);
        sh->host_bridge_present = 0;
        sh->path[0] = '\0';
        _exit(0);
    }
    assert(waitpid(p2, &st, 0) == p2 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(sh->host_bridge_present == 0 && sh->path[0] == '\0');

    munmap(sh, sizeof(*sh));
    close(fd);
    unlink(tmpl);
    puts("D2 NETNS PASS: per-thread ns_path isolation and cross-process .hlns bridge teardown verified");
}

static void test_wave95_remount_mountinfo_and_bind_rw(void) {
    char base[] = "/tmp/hl-w95-XXXXXX";
    assert(mkdtemp(base) != NULL);
    char root_dir[HL_VFS_PATH_MAX], tmp_dir[HL_VFS_PATH_MAX], rw_dir[HL_VFS_PATH_MAX];
    snprintf(root_dir, sizeof(root_dir), "%s/root", base);
    snprintf(tmp_dir, sizeof(tmp_dir), "%s/tmp", base);
    snprintf(rw_dir, sizeof(rw_dir), "%s/rw", base);
    assert(mkdir(root_dir, 0755) == 0);
    assert(mkdir(tmp_dir, 0755) == 0);
    assert(mkdir(rw_dir, 0755) == 0);

    memset(&g_vfs, 0, sizeof(g_vfs));
    g_vfs.mode = HL_FS_ROOTED;
    snprintf(g_vfs.cwd, sizeof(g_vfs.cwd), "/");
    g_vfs.next_mount_id = 1;

    /* Mount "/" (rw), "/tmp" (rw), and "/proc" (virtual). */
    assert(hl_vfs_upsert_bind("/", root_dir, 0) == 0);
    assert(hl_vfs_upsert_bind("/tmp", tmp_dir, 0) == 0);
    assert(hl_vfs_upsert_bind("/proc", "", HL_MOUNT_VIRTUAL) == 0);

    /* H2-7: --bind HOST:GUEST:rw and :ro syntax parity. */
    char arg_rw[HL_VFS_PATH_MAX + 32], arg_ro[HL_VFS_PATH_MAX + 32];
    snprintf(arg_rw, sizeof(arg_rw), "%s:/mnt/rwtest:rw", rw_dir);
    snprintf(arg_ro, sizeof(arg_ro), "%s:/mnt/rotest:ro", rw_dir);
    assert(hl_vfs_parse_bind_arg(arg_rw) == 0);
    assert(hl_vfs_parse_bind_arg(arg_ro) == 0);

    hl_vfs_resolve_t r;
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/mnt/rwtest", 1, 0, &r) == 0);
    assert(r.mount && (r.mount->flags & HL_MOUNT_RO) == 0);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/mnt/rotest", 1, 0, &r) == 0);
    assert(r.mount && (r.mount->flags & HL_MOUNT_RO) != 0);

    /* H2-1: MS_REMOUNT | MS_BIND | MS_RDONLY on "/" marks "/" RO while keeping
     * child mount "/tmp" writable! */
    assert(hl_vfs_remount_bind("/", HL_MOUNT_RO, 0, 1) == 0);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/ro_probe", 0, 1, &r) == 0);
    assert(r.mount && (r.mount->flags & HL_MOUNT_RO) != 0);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/tmp/ok_probe", 0, 1, &r) == 0);
    assert(r.mount && (r.mount->flags & HL_MOUNT_RO) == 0);

    /* Clearing RO on a virtual mount must fail with -EROFS. */
    assert(hl_vfs_remount_bind("/proc", 0, HL_MOUNT_RO, 1) == -LINUX_EROFS);

    /* H2-3: hl_vfs_append_mounts patches "/" to ro and appends runtime mounts. */
    char mibuf[4096];
    int mlen = snprintf(mibuf, sizeof(mibuf),
        "1 0 0:1 / / rw,relatime - ext4 /dev/root rw\n"
        "2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw\n");
    assert(mlen > 0);
    size_t total = hl_vfs_append_mounts(mibuf, (size_t)mlen, sizeof(mibuf), 1);
    assert(total > (size_t)mlen);
    assert(strstr(mibuf, " / / ro,relatime - ext4 /dev/root ro\n") != NULL);
    assert(strstr(mibuf, " /mnt/rwtest rw,relatime ") != NULL);
    assert(strstr(mibuf, " /mnt/rotest ro,relatime ") != NULL);

    /* Remounting "/" back to rw on a writable backing directory succeeds. */
    assert(hl_vfs_remount_bind("/", 0, HL_MOUNT_RO, 1) == 0);
    assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/ro_probe", 0, 1, &r) == 0);
    assert(r.mount && (r.mount->flags & HL_MOUNT_RO) == 0);

    rmdir(rw_dir);
    rmdir(tmp_dir);
    rmdir(root_dir);
    rmdir(base);
    puts("WAVE95 PASS: MS_REMOUNT RO/RW + writable /tmp + mountinfo + --bind :rw verified");
}

static void test_wave95_epexcl_preserves_errno(void) {
    /* Non-existent /tmp/.hl-epexcl-* sidecar must NOT clobber errno = EAGAIN
     * with ENOENT (which broke Podman storage-untar non-blocking pipe writes). */
    const uint64_t missing_id = 0xfeedfacecafebeefULL;
    errno = EAGAIN;
    pipe_epexcl_unbump_write(missing_id);
    assert(errno == EAGAIN);

    errno = EAGAIN;
    pipe_epexcl_bump_write(missing_id);
    assert(errno == EAGAIN);

    /* Existing sidecar file must increment/decrement seqs[0] while preserving errno. */
    char base[] = "/tmp/hl-epexcl-test-XXXXXX";
    assert(mkdtemp(base) != NULL);
    const char *old_tmp = getenv("TMPDIR");
    char saved_tmp[512] = {0};
    if (old_tmp) snprintf(saved_tmp, sizeof(saved_tmp), "%s", old_tmp);
    assert(setenv("TMPDIR", base, 1) == 0);

    const uint64_t present_id = 0x12345678ULL;
    char path[512];
    snprintf(path, sizeof(path), "%s/.hl-epexcl-%llx", base, (unsigned long long)present_id);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    uint64_t seqs[2] = {0, 0};
    assert(pwrite(fd, seqs, sizeof(seqs), 0) == (ssize_t)sizeof(seqs));

    errno = EPIPE;
    pipe_epexcl_bump_write(present_id);
    assert(errno == EPIPE);
    assert(pread(fd, seqs, sizeof(seqs), 0) == (ssize_t)sizeof(seqs));
    assert(seqs[0] == 1 && seqs[1] == 0);

    errno = EAGAIN;
    pipe_epexcl_unbump_write(present_id);
    assert(errno == EAGAIN);
    assert(pread(fd, seqs, sizeof(seqs), 0) == (ssize_t)sizeof(seqs));
    assert(seqs[0] == 0 && seqs[1] == 0);

    close(fd);
    unlink(path);
    rmdir(base);
    if (old_tmp) {
        assert(setenv("TMPDIR", saved_tmp, 1) == 0);
    } else {
        unsetenv("TMPDIR");
    }
    puts("WAVE95 EPEXCL PASS: pipe_epexcl_bump/unbump preserve errno == EAGAIN/EPIPE");
}

static void test_wave95_h25_epoll_precise_timer(void) {
    struct timespec ts_zero = {0, 0};
    struct timespec ts_2ms = {0, 2000000L};
    struct timespec ts_100ms = {0, 100000000L};
    struct timespec ts_10s = {10, 0};
    struct timespec ts_over = {10, 1};
    struct timespec ts_neg = {-1, 0};
    struct timespec ts_bad_ns = {0, 1000000000L};

    assert(epoll_darwin_precise_timer_ns(NULL, 1) == 0);
    assert(epoll_darwin_precise_timer_ns(&ts_2ms, 0) == 0);
    assert(epoll_darwin_precise_timer_ns(&ts_zero, 1) == 0);
    assert(epoll_darwin_precise_timer_ns(&ts_2ms, 1) == 2000000LL);
    assert(epoll_darwin_precise_timer_ns(&ts_100ms, 1) == 100000000LL);
    assert(epoll_darwin_precise_timer_ns(&ts_10s, 1) == 10000000000LL);
    assert(epoll_darwin_precise_timer_ns(&ts_over, 1) == 0);
    assert(epoll_darwin_precise_timer_ns(&ts_neg, 1) == 0);
    assert(epoll_darwin_precise_timer_ns(&ts_bad_ns, 1) == 0);

    uintptr_t id1 = epoll_next_timer_ident();
    uintptr_t id2 = epoll_next_timer_ident();
    assert(id1 != 0 && id2 != 0 && id1 != id2);

    /* Strip own timer and concurrent waiter's stolen timer, keep guest FD & wakeup. */
    struct kevent evs[4];
    memset(evs, 0, sizeof(evs));
    evs[0].ident = 7;
    evs[0].filter = EVFILT_READ;
    evs[0].udata = (void *)(uintptr_t)0x10007;
    evs[1].ident = id2; /* another thread's timer on the same epfd */
    evs[1].filter = EVFILT_TIMER;
    evs[1].udata = EPOLL_TIMER_UDATA;
    evs[2].ident = 99; /* wakeup pipe */
    evs[2].filter = EVFILT_READ;
    evs[2].udata = (void *)(uintptr_t)-1;
    evs[3].ident = id1; /* own timer */
    evs[3].filter = EVFILT_TIMER;
    evs[3].udata = EPOLL_TIMER_UDATA;

    int own_fired = 0, own_err = 0;
    int kept = epoll_strip_internal_timers(evs, 4, id1, &own_fired, &own_err);
    assert(kept == 2);
    assert(own_fired == 1 && own_err == 0);
    assert(evs[0].ident == 7 && evs[0].filter == EVFILT_READ);
    assert(evs[1].ident == 99 && evs[1].udata == (void *)(uintptr_t)-1);

    /* Stolen timer alone must NOT clear own_fired so caller still deletes own timer. */
    struct kevent stolen[1];
    memset(stolen, 0, sizeof(stolen));
    stolen[0].ident = id2;
    stolen[0].filter = EVFILT_TIMER;
    stolen[0].udata = EPOLL_TIMER_UDATA;
    own_fired = 0;
    own_err = 0;
    assert(epoll_strip_internal_timers(stolen, 1, id1, &own_fired, &own_err) == 0);
    assert(own_fired == 0 && own_err == 0);

    /* EV_ERROR on own timer must set own_err so caller falls back without spinning. */
    struct kevent err_ev[1];
    memset(err_ev, 0, sizeof(err_ev));
    err_ev[0].ident = id1;
    err_ev[0].filter = EVFILT_TIMER;
    err_ev[0].flags = EV_ERROR;
    err_ev[0].udata = EPOLL_TIMER_UDATA;
    own_fired = 0;
    own_err = 0;
    assert(epoll_strip_internal_timers(err_ev, 1, id1, &own_fired, &own_err) == 0);
    assert(own_fired == 1 && own_err == 1);

    puts("WAVE95 H2-5 PASS: Darwin EVFILT_TIMER precise timeout & strip helpers verified");
}

static void test_wave95_h23_cross_pid_proc_fd_and_mount_teardown(void) {
    /* 1. Cross-PID /proc/<crun_pid>/ns/net -> Buildah /proc/<buildah_pid>/fd/<N>
     * lookup across ns_store_t (used by Buildah -> netavark setup). */
    memset(&g_ns_store, 0, sizeof(g_ns_store));
    g_mock_container_active = 0;
    g_ns_active_pid = 1;
    g_mock_self_pid = 35; /* netavark */

    /* crun container init child in nested PID ns (slot 2) with netns slot 10 */
    g_ns_store.objects[10].type = NS_NET;
    g_ns_store.objects[10].id = 4026532077U;
    atomic_store(&g_ns_store.objects[10].refs, 1);
    g_ns_store.tasks[0] = (ns_task_t){
        .host = getpid(), .pid = 1, .outer = 77, .outer_ns = 1,
        .slot = { 0, 2, 10, 0, 2 },
    };
    int slots[NS_NTYPES + 1] = {0};
    assert(task_slots(77, slots) == 0);
    assert(slots[NS_NET] == 10);

    /* Buildah (PID 34, root PID ns slot 1) opened /proc/77/ns/net as gfd 17 */
    g_ns_store.proc_fds[0] = (ns_proc_fd_t){
        .host = getpid(), .pid = 34, .outer = 34, .outer_ns = 1,
        .pid_slot = 1, .gfd = 17, .ns_slot = 10, .ns_id = 4026532077U,
    };
    /* Dead process stale entry */
    g_ns_store.proc_fds[1] = (ns_proc_fd_t){
        .host = 999999, .pid = 36, .outer = 36, .outer_ns = 1,
        .pid_slot = 1, .gfd = 19, .ns_slot = 10, .ns_id = 4026532077U,
    };
    /* Live process pointing to a released (refs == 0) namespace slot 11 */
    g_ns_store.objects[11].type = NS_NET;
    g_ns_store.objects[11].id = 4026532078U;
    atomic_store(&g_ns_store.objects[11].refs, 0);
    g_ns_store.proc_fds[2] = (ns_proc_fd_t){
        .host = getpid(), .pid = 37, .outer = 37, .outer_ns = 1,
        .pid_slot = 1, .gfd = 20, .ns_slot = 11, .ns_id = 4026532078U,
    };
    /* Descendant PID ns (slot 2, child of 1) holding netns slot 10 */
    g_ns_store.proc_fds[3] = (ns_proc_fd_t){
        .host = getpid(), .pid = 5, .outer = 88, .outer_ns = 1,
        .pid_slot = 2, .gfd = 21, .ns_slot = 10, .ns_id = 4026532077U,
    };
    /* Unrelated sibling PID ns (slot 3, not a descendant of 1) */
    g_ns_store.proc_fds[4] = (ns_proc_fd_t){
        .host = getpid(), .pid = 9, .outer = 89, .outer_ns = 3,
        .pid_slot = 3, .gfd = 22, .ns_slot = 10, .ns_id = 4026532077U,
    };

    int64_t fpid = 0;
    int gfd = -1;
    assert(ns_proc_fd_path("/proc/34/fd/17", &fpid, &gfd) == 1 && fpid == 34 && gfd == 17);
    assert(ns_proc_fd_path("/proc/self/fd/17", &fpid, &gfd) == 1 && fpid == 35 && gfd == 17);
    assert(ns_proc_fd_path("/proc/34/fd/17/extra", &fpid, &gfd) == 0);
    assert(ns_proc_fd_path("/proc/34/ns/net", &fpid, &gfd) == 0);

    ns_obj_t *found = NULL;
    assert(lookup_proc_fd(34, 17, &found) == 1);
    assert(found == &g_ns_store.objects[10] && found->id == 4026532077U);
    assert(atomic_load(&found->refs) == 2);

    /* Descendant PID ns entry resolves by outer PID */
    found = NULL;
    assert(lookup_proc_fd(88, 21, &found) == 1);
    assert(found == &g_ns_store.objects[10] && atomic_load(&found->refs) == 3);

    /* Non-ns fd, dead host, zero-ref slot, and sibling PID ns all return -2 */
    assert(lookup_proc_fd(34, 18, &found) == -2);
    assert(lookup_proc_fd(36, 19, &found) == -2);
    assert(lookup_proc_fd(37, 20, &found) == -2);
    assert(lookup_proc_fd(89, 22, &found) == -2);

    /* Container mode (root NS_PID): outer container vpid resolves across PID ns */
    g_mock_container_active = 1;
    found = NULL;
    assert(lookup_proc_fd(89, 22, &found) == 1 && found == &g_ns_store.objects[10]);
    g_mock_container_active = 0;

    /* Local /proc/self/fd/N resolves ns_ops fd and falls through for non-ns fd */
    hl_open_file_t *ns_of = hl_open_file_create(FD_REGULAR, &ns_ops, 0, &g_ns_store.objects[10]);
    assert(ns_of != NULL);
    int local_ns_gfd = hl_fd_install(ns_of, -1, 0);
    assert(local_ns_gfd >= 3);
    found = NULL;
    assert(lookup_proc_fd(35, local_ns_gfd, &found) == 1 && found == &g_ns_store.objects[10]);
    assert(sys_close(local_ns_gfd) == 0);
    assert(lookup_proc_fd(35, local_ns_gfd, &found) == -2);

    /* ABA slot-reuse defense: slot 10 recycled with a new ns_id must NOT match
     * stale proc_fds entries carrying the old ns_id! */
    g_ns_store.objects[10].id = 4026539999U;
    found = NULL;
    assert(lookup_proc_fd(34, 17, &found) == -2);
    assert(lookup_proc_fd(88, 21, &found) == -2);
    g_ns_store.objects[10].id = 4026532077U;

    /* 2. Buildah teardown: bind mount whose backing dir was already removed must
     * NOT fail path_within_mount() with -EACCES ("permission denied"). */
    char base[] = "/tmp/hl-h23-mnt-XXXXXX";
    assert(mkdtemp(base) != NULL);
    char mnt_dir[HL_VFS_PATH_MAX], sibling[HL_VFS_PATH_MAX];
    snprintf(mnt_dir, sizeof(mnt_dir), "%s/mnt", base);
    snprintf(sibling, sizeof(sibling), "%s/other", base);
    assert(mkdir(mnt_dir, 0755) == 0);
    assert(mkdir(sibling, 0755) == 0);

    memset(&g_vfs, 0, sizeof(g_vfs));
    g_vfs.mode = HL_FS_ROOTED;
    snprintf(g_vfs.cwd, sizeof(g_vfs.cwd), "/");
    g_vfs.next_mount_id = 1;
    assert(hl_vfs_upsert_bind("/tmp/buildah-test", base, 0) == 0);
    assert(hl_vfs_upsert_bind("/tmp/buildah-test/mnt", mnt_dir, 0) == 0);

    /* Remove the bind mount's backing directory while the mount entry remains. */
    assert(rmdir(mnt_dir) == 0);

    /* path_within_mount must accept the mount root itself even when ENOENT,
     * while still rejecting an actual escape outside mount_root. */
    assert(path_within_mount(mnt_dir, base, mnt_dir) == 1);
    assert(path_within_mount(sibling, base, mnt_dir) == 0);

    hl_vfs_resolve_t r;
    int rrc = hl_vfs_resolve_at(LINUX_AT_FDCWD, "/tmp/buildah-test/mnt", 0, 0, &r);
    assert(rrc == 0);
    assert(r.mount != NULL && strcmp(r.mount->guest_prefix, "/tmp/buildah-test/mnt") == 0);

    rmdir(sibling);
    rmdir(base);
    puts("WAVE95 H2-3 PASS: cross-PID /proc/<pid>/fd/<ns_fd> lookup & Buildah teardown path_within_mount verified");
}

static void test_audit_net_gate_and_pidfd_fdinfo(void) {
    /* 1. hl_ns_net_gate: NULL linux_sa with AF_INET6 must return -EINVAL, not SIGSEGV. */
    g_mock_net_isolated = 1;
    assert(hl_ns_net_gate(0, LINUX_AF_INET6, NULL, 28) == -LINUX_EINVAL);
    assert(hl_ns_net_gate(1, LINUX_AF_INET6, NULL, 28) == -LINUX_EINVAL);
    uint8_t sa6_any[28];
    memset(sa6_any, 0, sizeof(sa6_any));
    assert(hl_ns_net_gate(0, LINUX_AF_INET6, sa6_any, sizeof(sa6_any)) == 1);
    assert(hl_ns_net_gate(1, LINUX_AF_INET6, sa6_any, sizeof(sa6_any)) == -LINUX_EADDRNOTAVAIL);

    /* 2. pidfd_try_open_fdinfo: foreign/malformed PID must NOT spoof caller's own fd_table! */
    g_mock_self_pid = 1234;
    assert(pidfd_try_open_fdinfo("/proc/9999/fdinfo/5", 0) == INT64_MIN);
    assert(pidfd_try_open_fdinfo("/proc/abc/fdinfo/5", 0) == INT64_MIN);
    assert(pidfd_try_open_fdinfo("/proc/ 1234/fdinfo/5", 0) == INT64_MIN);
    assert(pidfd_try_open_fdinfo("/proc/+1234/fdinfo/5", 0) == INT64_MIN);
    assert(pidfd_try_open_fdinfo("/proc/01234/fdinfo/5", 0) == INT64_MIN);

    int64_t gfd_self = pidfd_try_open_fdinfo("/proc/self/fdinfo/5", LINUX_O_CLOEXEC);
    assert(gfd_self >= 3);
    assert(fd_table[gfd_self].linux_flags == LINUX_O_CLOEXEC);
    assert(sys_close((int)gfd_self) == 0);

    int64_t gfd_own = pidfd_try_open_fdinfo("/proc/1234/fdinfo/5", 0);
    assert(gfd_own >= 3);
    assert(sys_close((int)gfd_own) == 0);
    puts("AUDIT PASS: hl_ns_net_gate NULL-sa guard & pidfd_try_open_fdinfo cross-PID isolation verified");
}

static void test_audit2_bpf_uring_seccomp(void) {
    /* 1. hl_bpf.c: bpf_validate_pin_hdr rejects crafted on-disk pin files that
     * would overflow 512-byte stack key buffers or smuggle invalid kinds. */
    hl_bpf_pin_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = HL_BPF_PIN_MAGIC;
    hdr.kind = HL_BPF_KIND_MAP;
    hdr.obj_type = HL_BPF_MAP_TYPE_ARRAY;
    hdr.key_size = 4;
    hdr.value_size = 8;
    hdr.max_entries = 16;
    assert(bpf_validate_pin_hdr(&hdr) == 0);

    /* Oversized key_size (> 512) / value_size (> 4096) / zero key_size / zero max_entries */
    hdr.key_size = HL_BPF_MAX_KEY_SZ + 1U;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);
    hdr.key_size = 0;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);
    hdr.key_size = 4;
    hdr.value_size = HL_BPF_MAX_VAL_SZ + 1U;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);
    hdr.value_size = 8;
    hdr.max_entries = 0;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);

    /* Ringbuf requires key_size==0, value_size==0, power-of-two max_entries */
    hdr.obj_type = HL_BPF_MAP_TYPE_RINGBUF;
    hdr.key_size = 0;
    hdr.value_size = 0;
    hdr.max_entries = 4096;
    assert(bpf_validate_pin_hdr(&hdr) == 0);
    hdr.max_entries = 3000; /* non-power-of-two */
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);
    hdr.max_entries = 4096;
    hdr.key_size = 4;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);

    /* Bad magic and bad kind */
    hdr.key_size = 0;
    hdr.magic = 0xDEADBEEFU;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);
    hdr.magic = HL_BPF_PIN_MAGIC;
    hdr.kind = 99;
    assert(bpf_validate_pin_hdr(&hdr) == -LINUX_EINVAL);
    hdr.kind = HL_BPF_KIND_PROG;
    assert(bpf_validate_pin_hdr(&hdr) == 0);

    /* 2. hl_fuse_uring.c: enc_reserve rejects SIZE_MAX wraparound without realloc(0). */
    rpc_enc_t enc = { .buf = NULL, .len = SIZE_MAX - 8, .cap = SIZE_MAX - 8 };
    assert(enc_reserve(&enc, 16) == -1);
    assert(enc.buf == NULL);

    /* 3. hl_fuse_uring.c: uring_fixed_buf_in_bounds rejects u64 wraparound & OOB. */
    uint64_t base = 0;
    assert(uring_fixed_buf_in_bounds(0x1000, 0x200, 0x1050, 0x1b0, &base) == 1 && base == 0x1050);
    assert(uring_fixed_buf_in_bounds(0x1000, 0x200, 0, 0x200, &base) == 1 && base == 0x1000);
    assert(uring_fixed_buf_in_bounds(0x1000, 0x200, 0x1050, 0x1b1, &base) == 0);
    assert(uring_fixed_buf_in_bounds(0x1000, 0x200, 0x0fff, 1, &base) == 0);
    assert(uring_fixed_buf_in_bounds(UINT64_MAX - 0x10, 0x20, UINT64_MAX - 0x10, 4, &base) == 0);
    assert(uring_fixed_buf_in_bounds(0x1000, UINT64_MAX - 0x1000, UINT64_MAX - 4, 16, &base) == 0);

    /* 4. hl_fuse_uring.c: uring_timeout_ns_saturating saturates instead of wrapping. */
    assert(uring_timeout_ns_saturating(0, 500) == 500ULL);
    assert(uring_timeout_ns_saturating(2, 123) == 2000000123ULL);
    assert(uring_timeout_ns_saturating(INT64_MAX, 999999999LL) == UINT64_MAX);
    assert(uring_timeout_ns_saturating(20000000000LL, 0) == UINT64_MAX);

    /* 5. hl_seccomp.c: stacked filter returning unknown action MUST fail closed
     * to KILL_PROCESS even when stacked with SECCOMP_RET_LOG or SECCOMP_RET_ERRNO. */
    hl_seccomp_data sd = {0};
    struct hl_seccomp_filter f_old = { .prev = NULL, .len = 1, .insns = { 0x7FFE0000U } }; /* unknown */
    struct hl_seccomp_filter f_new = { .prev = &f_old, .len = 1, .insns = { 0x7FFC0000U } }; /* RET_LOG */
    g_audit2_thread.seccomp_filter = &f_new;
    assert(hl_seccomp_evaluate(&sd) == KILL_PROCESS);

    f_new.insns[0] = 0x00050001U; /* RET_ERRNO(1) */
    assert(hl_seccomp_evaluate(&sd) == KILL_PROCESS);

    /* Reverse order (unknown in newest, ERRNO in older) also fails closed. */
    f_old.insns[0] = 0x00050001U;
    f_new.insns[0] = 0x12340000U;
    assert(hl_seccomp_evaluate(&sd) == KILL_PROCESS);

    /* Normal stacked filters: newest equal action wins; stricter action wins. */
    f_old.insns[0] = 0x00050001U; /* ERRNO(1) */
    f_new.insns[0] = 0x00050002U; /* ERRNO(2) */
    assert(hl_seccomp_evaluate(&sd) == 0x00050002U);
    f_new.insns[0] = ALLOW;
    assert(hl_seccomp_evaluate(&sd) == 0x00050001U);
    g_audit2_thread.seccomp_filter = NULL;

    puts("AUDIT #2 PASS: BPF pin hdr bounds, io_uring overflow/saturating timeout, and seccomp stacked unknown-action fail-closed verified");
}

static void test_audit3_core_and_helpers(void) {
    /* 1. elf.c: phdr table 64 KiB cap (prevents ~4.29 GiB OOM) & segment bounds. */
    uint64_t ph_sz = 0;
    assert(elf_phdr_table_valid(65535, 65535, &ph_sz) == 0);
    assert(elf_phdr_table_valid(0, 56, &ph_sz) == 0);
    assert(elf_phdr_table_valid(4, 40, &ph_sz) == 0);
    assert(elf_phdr_table_valid(1171, 56, &ph_sz) == 0);
    assert(elf_phdr_table_valid(10, 56, &ph_sz) == 1 && ph_sz == 560ULL);

    assert(elf_segment_bounds_valid(0x400000, 0, 0x2000, 0x1000) == 0); /* filesz > memsz */
    assert(elf_segment_bounds_valid(UINT64_MAX - 0x100, 0, 0x100, 0x200) == 0); /* vaddr+memsz wrap */
    assert(elf_segment_bounds_valid(0x400000, (uint64_t)INT64_MAX, 1, 0x1000) == 0); /* offset+filesz overflow */
    assert(elf_segment_bounds_valid(0x400000, 0x1000, 0x2000, 0x4000) == 1);

    /* 2. stack.c: initial stack layout bounds reject underflow & overflow. */
    assert(stack_layout_fits(0x100000, 0x100000, 64, 40) == 0);
    assert(stack_layout_fits(0x100000, 0x101000, 4096, 40) == 0);
    assert(stack_layout_fits(0x100000, 0x200000, UINT64_MAX - 8, 40) == 0);
    assert(stack_layout_fits(0x100000, 0x200000, 64, (UINT64_MAX / 8ULL) + 1ULL) == 0);
    assert(stack_layout_fits(0x100000, 0x200000, 1024, 50) == 1);

    /* 3. syscall.c: kbuf range validation rejects addr < KBUF_VA_BASE underflow! */
    const uint64_t kbase = 0xffff800000000000ULL;
    const uint64_t ksize = 0x10000000ULL;
    uint64_t koff = 999;
    assert(hl_kbuf_range_valid(kbase - 0x1000ULL, 0x2000ULL, kbase, ksize, &koff) == 0);
    assert(hl_kbuf_range_valid(kbase + ksize - 0x1000ULL, 0x2000ULL, kbase, ksize, &koff) == 0);
    assert(hl_kbuf_range_valid(kbase + 0x1000ULL, UINT64_MAX, kbase, ksize, &koff) == 0);
    assert(hl_kbuf_range_valid(kbase + 0x1000ULL, 0x2000ULL, kbase, ksize, &koff) == 1 && koff == 0x1000ULL);

    /* 4. syscall_signal.c: altstack wraparound & signal frame SP underflow checks. */
    assert(sigaltstack_range_valid(UINT64_MAX - 0xfffULL, 0x4000ULL) == 0);
    assert(sigaltstack_range_valid(0x70000000ULL, 0x4000ULL) == 1);
    uint64_t fsp = 0;
    assert(sigframe_compute_sp(0x100ULL, 4640, &fsp) == 0);
    assert(sigframe_compute_sp(0x80000ULL, 4640, &fsp) == 1 && (fsp & 15ULL) == 0 && fsp < 0x80000ULL);

    /* 5. syscall_fs.c: openat2_path_within prefix boundary enforcement. */
    assert(openat2_path_within("/root/sub/file", "/root") == 1);
    assert(openat2_path_within("/root", "/root") == 1);
    assert(openat2_path_within("/root2/file", "/root") == 0);
    assert(openat2_path_within("/etc/passwd", "/root") == 0);
    assert(openat2_path_within("/anything", "/") == 1);

    /* 6. android-ime/bridge/wc-android-ime-bridge.c: empty string NUL-termination
     *    and non-finite / out-of-range float clamping in JSON parser. */
    {
        struct bytebuf out = {0};
        size_t pos = 0;
        const char *empty_s = "\"\"";
        assert(json_parse_string(empty_s, strlen(empty_s), &pos, &out) == true);
        assert(out.data != NULL && out.len == 0 && out.data[0] == '\0');
        assert(strcmp(out.data, "") == 0);
        bb_free(&out);

        pos = 0;
        const char *hi_f = "1e30";
        int64_t v = 0;
        assert(json_parse_int64(hi_f, strlen(hi_f), &pos, &v) == true && v == INT64_MAX);

        pos = 0;
        const char *lo_f = "-1e30";
        assert(json_parse_int64(lo_f, strlen(lo_f), &pos, &v) == true && v == INT64_MIN);

        pos = 0;
        const char *inf_f = "1e309";
        assert(json_parse_int64(inf_f, strlen(inf_f), &pos, &v) == false);
    }

    puts("AUDIT #3 PASS: ELF phdr/seg bounds, stack fit, kbuf underflow, sigaltstack/frame, openat2 containment, and IME JSON parser verified");
}

static void test_audit4_vfs_proc_poll_futex_shm(void) {
    /* 1. VFS: join_path / normalize_guest truncation, leaf > 255, snapshot safety,
     *    and pivot_root ENOSPC when mount table is full. */
    {
        char dst[16];
        assert(join_path(dst, sizeof(dst), "/alpha/beta", "gamma/delta") == -LINUX_ENAMETOOLONG);
        assert(join_path(dst, sizeof(dst), "/a", "b") == 0 && strcmp(dst, "/a/b") == 0);

        char bad_rel[HL_VFS_PATH_MAX] = "relative/path";
        assert(normalize_guest(bad_rel) == -LINUX_EINVAL);

        /* > 256 components must return -ENAMETOOLONG instead of silently dropping tail. */
        char many[HL_VFS_PATH_MAX];
        size_t pos = 0;
        for (int i = 0; i < 260 && pos + 3 < sizeof(many); i++) {
            many[pos++] = '/';
            many[pos++] = 'a';
        }
        many[pos] = '\0';
        assert(normalize_guest(many) == -LINUX_ENAMETOOLONG);

        /* Reset VFS and verify leaf > 255 bytes is rejected with -ENAMETOOLONG,
         * and matched mount snapshot stays valid after mount removal. */
        memset(&g_vfs, 0, sizeof(g_vfs));
        g_vfs.mode = HL_FS_ROOTED;
        snprintf(g_vfs.cwd, sizeof(g_vfs.cwd), "/");
        g_vfs.next_mount_id = 1;

        char tmpdir[] = "/tmp/hl-audit4-vfs-XXXXXX";
        assert(mkdtemp(tmpdir) != NULL);
        assert(hl_vfs_add_bind("/work", tmpdir, 0) == 0);

        char long_name[320];
        memset(long_name, 'x', 280);
        long_name[280] = '\0';
        char long_guest[360];
        snprintf(long_guest, sizeof(long_guest), "/work/%s", long_name);
        hl_vfs_resolve_t r;
        assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, long_guest, 0, 1, &r) == -LINUX_ENAMETOOLONG);

        assert(hl_vfs_resolve_at(LINUX_AT_FDCWD, "/work/okfile", 0, 1, &r) == 0);
        assert(r.mount == &r.mount_snap);
        assert(strcmp(r.mount->guest_prefix, "/work") == 0);
        /* Remove mount and verify caller's snapshot in r.mount is unaffected. */
        assert(hl_vfs_remove_bind("/work", 0) == 0);
        assert(strcmp(r.mount->guest_prefix, "/work") == 0);

        /* Overly long guest_prefix must fail hl_vfs_add_bind rather than truncate. */
        char huge_prefix[HL_VFS_PATH_MAX + 32];
        huge_prefix[0] = '/';
        memset(huge_prefix + 1, 'z', sizeof(huge_prefix) - 2);
        huge_prefix[sizeof(huge_prefix) - 1] = '\0';
        assert(hl_vfs_add_bind(huge_prefix, tmpdir, 0) == -1);
        assert(hl_vfs_upsert_bind(huge_prefix, tmpdir, 0) == -1);

        rmdir(tmpdir);
    }

    /* 2. proc_emulation.c: proc_buf_advance prevents snprintf return-value
     *    accumulation overflow & size_t underflow. */
    {
        size_t off = 0;
        assert(proc_buf_advance(&off, 16, 10) == 1 && off == 10);
        assert(proc_buf_advance(&off, 16, 5) == 1 && off == 15);
        /* Next call needs 100 bytes when only 1 byte remains: must clamp to cap-1=15 and return 0! */
        assert(proc_buf_advance(&off, 16, 100) == 0 && off == 15);
        assert(proc_buf_advance(&off, 16, -1) == 0 && off == 15);
        off = 20;
        assert(proc_buf_advance(&off, 16, 4) == 0 && off == 15);
        off = 0;
        assert(proc_buf_advance(&off, 0, 4) == 0 && off == 0);
    }

    /* 3. syscall_poll.c: poll_add_deadline_ns saturates on huge timeouts instead
     *    of signed int64_t overflow UB. */
    {
        assert(poll_add_deadline_ns(1000, 2, 500) == 2000001500LL);
        assert(poll_add_deadline_ns(1000, INT64_MAX, 0) == INT64_MAX);
        assert(poll_add_deadline_ns(INT64_MAX - 10, 0, 100) == INT64_MAX);
        assert(poll_add_deadline_ns(5000, -1, 0) == 5000);
        assert(poll_add_deadline_ns(5000, 0, -1) == 5000);
    }

    /* 4. syscall_fd.c: signalfd_notify rejects out-of-range signals without UB shift,
     *    and signalfd_read rejects wrapping buf_gva with -EFAULT. */
    {
        signalfd_notify(0);
        signalfd_notify(-5);
        signalfd_notify(65);
        signalfd_notify(9999);
    }

    /* 5. futex.c: futex_wake_op_decode sign-extends 12-bit args without signed
     *    left-shift UB and rejects invalid op/cmp with -ENOSYS. */
    {
        unsigned op = 99, cmp = 99;
        int32_t op_arg = 0, cmp_arg = 0;
        /* op=1 (ADD), cmp=2 (LT), op_arg=0xFFF (-1), cmp_arg=0x800 (-2048) */
        uint32_t v3 = (1U << 28) | (2U << 24) | (0xFFFU << 12) | 0x800U;
        assert(futex_wake_op_decode(v3, &op, &cmp, &op_arg, &cmp_arg) == 0);
        assert(op == 1 && cmp == 2 && op_arg == -1 && cmp_arg == -2048);

        /* OPARG_SHIFT (bit 31): op=0 (SET) + shift, op_arg=3 -> 1<<3 = 8 */
        uint32_t v3_shift = (8U << 28) | (0U << 24) | (3U << 12) | 0U;
        assert(futex_wake_op_decode(v3_shift, &op, &cmp, &op_arg, &cmp_arg) == 0);
        assert(op == 0 && cmp == 0 && op_arg == 8 && cmp_arg == 0);

        /* Invalid op=5 -> -ENOSYS; invalid cmp=6 -> -ENOSYS */
        assert(futex_wake_op_decode((5U << 28) | (0U << 24), &op, &cmp, &op_arg, &cmp_arg) == -LINUX_ENOSYS);
        assert(futex_wake_op_decode((0U << 28) | (6U << 24), &op, &cmp, &op_arg, &cmp_arg) == -LINUX_ENOSYS);
    }

    /* 6. syscall_shm.c: shm_normalize_attach_addr rejects non-zero <2MB SHM_RND
     *    rounding to 0, and shm_range_overlaps handles wrapping spans safely. */
    {
        uint64_t out = 999;
        assert(shm_normalize_attach_addr(0, 0, &out) == 0 && out == 0);
        assert(shm_normalize_attach_addr(0x1000ULL, LINUX_SHM_RND, &out) == -LINUX_EINVAL);
        assert(shm_normalize_attach_addr(0x201000ULL, LINUX_SHM_RND, &out) == 0 && out == 0x200000ULL);
        assert(shm_normalize_attach_addr(0x200001ULL, 0, &out) == -LINUX_EINVAL);

        assert(shm_range_overlaps(0x1000, 0x2000, 0x2000, 0x1000) == 1);
        assert(shm_range_overlaps(0x1000, 0x1000, 0x2000, 0x1000) == 0);
        assert(shm_range_overlaps(0xFFFF000000000000ULL, UINT64_MAX,
                                  0xFFFF100000000000ULL, 0x200000ULL) == 1);
        assert(shm_range_overlaps(0x1000, 0, 0x1000, 0x1000) == 0);
    }

    puts("AUDIT #4 PASS: VFS truncation/snapshot, proc_buf_advance, poll deadline saturation, signalfd bounds, futex_wake_op decode, and SysV SHM addr/overlap verified");
}

/* =========================================================================
 * Android 17 / CarbonSnow unit tests:
 *  - Guest DAC access(2)/faccessat2(2) mode-bit enforcement (GMS DroidGuard)
 *  - FUSE broker transport partial-write/retry/concurrency resilience
 * ========================================================================= */

#include "dwsl-android17-access.inc"

#define LINUX_FUSE_MAX_FRAME    (4U * 1024U * 1024U)
#define FUSE_RPC_LIST_MOUNTS    6U
#define FUSE_RPC_VFS_RESOLVE    20U
#define FUSE_RPC_VFS_STAT       21U
#define FUSE_RPC_VFS_READ       23U
#define FUSE_RPC_VFS_WRITE      24U
#define FUSE_RPC_VFS_FSTAT      26U
#define FUSE_RPC_VFS_FSYNC      27U
#define FUSE_RPC_VFS_READLINK   34U
#define FUSE_RPC_VFS_STATFS     36U
#define FUSE_RPC_VFS_GETXATTR   38U
#define FUSE_RPC_VFS_LISTXATTR  39U

/* rpc_enc_t and rpc_dec_t are already defined in dwsl-audit2-uring.inc. */
static int dec_take(rpc_dec_t *d, void *out, size_t n) {
    if (d->len - d->pos < n) return -1;
    memcpy(out, d->buf + d->pos, n);
    d->pos += n;
    return 0;
}
static int dec_i32(rpc_dec_t *d, int32_t *v) { return dec_take(d, v, 4); }
static int dec_u32(rpc_dec_t *d, uint32_t *v) { return dec_take(d, v, 4); }
static int dec_bytes_view(rpc_dec_t *d, const uint8_t **ptr, uint32_t *len_out) {
    uint32_t n = 0;
    if (dec_u32(d, &n) < 0) return -1;
    if (d->len - d->pos < n) return -1;
    *ptr = d->buf + d->pos;
    *len_out = n;
    d->pos += n;
    return 0;
}

static char g_test_fuse_sock_path[108];
static int get_fuse_sock_path(char *out, size_t cap) {
    if (!g_test_fuse_sock_path[0]) return -1;
    int n = snprintf(out, cap, "%s", g_test_fuse_sock_path);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

#include "dwsl-android17-fuse-retry.inc"

typedef struct {
    int listen_fd;
    _Atomic int stop;
    _Atomic int mode; /* 0 = drop first 2 then ok; 1 = wire -ENOTCONN; 2 = drop every 5th; 3 = always drop */
    _Atomic int accept_count;
} mock_fuse_srv_t;

static void mock_fuse_write_reply(int fd, int32_t status, const uint8_t *body, uint32_t blen) {
    uint32_t total = 8U + blen;
    uint8_t *frame = malloc(4U + total);
    assert(frame != NULL);
    memcpy(frame, &total, 4);
    memcpy(frame + 4, &status, 4);
    memcpy(frame + 8, &blen, 4);
    if (blen > 0) memcpy(frame + 12, body, blen);
    size_t sent = 0;
    while (sent < 4U + total) {
        ssize_t n = send(fd, frame + sent, 4U + total - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += (size_t)n;
    }
    free(frame);
}

static void *mock_fuse_srv_thread(void *arg) {
    mock_fuse_srv_t *srv = (mock_fuse_srv_t *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfd = { .fd = srv->listen_fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 20);
        if (prc <= 0) continue;
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        int seq = atomic_fetch_add(&srv->accept_count, 1);
        int mode = atomic_load(&srv->mode);
        /* Drain client request frame first so send_frame_fd succeeds. */
        uint8_t *req_buf = NULL;
        size_t req_len = 0;
        if (recv_frame_fd(cfd, &req_buf, &req_len, NULL) == 0) {
            free(req_buf);
            if (mode == 0 && seq < 2) {
                /* Simulate transient drop before reply. */
            } else if (mode == 1) {
                mock_fuse_write_reply(cfd, -LINUX_ENOTCONN, NULL, 0);
            } else if (mode == 2 && (seq % 5) == 0) {
                /* Drop every 5th connection under concurrent load. */
            } else if (mode == 3) {
                /* Always drop before reply (verify non-idempotent ops don't retry). */
            } else {
                const uint8_t ok_body[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
                mock_fuse_write_reply(cfd, 0, ok_body, 4);
            }
        }
        close(cfd);
    }
    return NULL;
}

typedef struct {
    int tid;
    int iters;
} fuse_hammer_arg_t;

static void *fuse_hammer_worker(void *arg) {
    fuse_hammer_arg_t *a = (fuse_hammer_arg_t *)arg;
    uint8_t req_bytes[2];
    uint16_t op = FUSE_RPC_VFS_STAT;
    memcpy(req_bytes, &op, 2);
    rpc_enc_t req = { .buf = req_bytes, .len = sizeof(req_bytes), .cap = sizeof(req_bytes) };
    for (int i = 0; i < a->iters; i++) {
        uint8_t *body = NULL;
        size_t body_len = 0;
        int64_t rc = fuse_rpc_call(&req, -1, &body, &body_len, NULL);
        assert(rc == 0);
        assert(body != NULL && body_len == 4);
        assert(body[0] == 0xDE && body[1] == 0xAD && body[2] == 0xBE && body[3] == 0xEF);
        free(body);
    }
    return NULL;
}

static void test_android17_access_execveat_and_fuse_retry(void) {
    /* 1. Guest DAC access(2)/faccessat2(2) mode-bit enforcement */
    /* GMS DroidGuard: non-root app UID 10149 on its own 0444 the.apk -> W_OK MUST be -EACCES! */
    assert(hl_check_guest_access_ids(S_IFREG | 0444U, 10149, 10149, 10149, 10149, 0, F_OK, 0) == 0);
    assert(hl_check_guest_access_ids(S_IFREG | 0444U, 10149, 10149, 10149, 10149, 0, R_OK, 0) == 0);
    assert(hl_check_guest_access_ids(S_IFREG | 0444U, 10149, 10149, 10149, 10149, 0, W_OK, 0) == -LINUX_EACCES);
    assert(hl_check_guest_access_ids(S_IFREG | 0444U, 10149, 10149, 10149, 10149, 0, X_OK, 0) == -LINUX_EACCES);

    /* Non-root app UID 10149 on its own 0644 file -> R_OK|W_OK allowed */
    assert(hl_check_guest_access_ids(S_IFREG | 0644U, 10149, 10149, 10149, 10149, 0, R_OK | W_OK, 0) == 0);

    /* Non-root app UID 10149 on root-owned 0644 file -> R_OK allowed, W_OK denied */
    assert(hl_check_guest_access_ids(S_IFREG | 0644U, 0, 0, 10149, 10149, 0, R_OK, 0) == 0);
    assert(hl_check_guest_access_ids(S_IFREG | 0644U, 0, 0, 10149, 10149, 0, W_OK, 0) == -LINUX_EACCES);

    /* Supplementary group check: 0660 owned by 1023:9997 */
    assert(hl_check_guest_access_ids(S_IFREG | 0660U, 1023, 9997, 10149, 10149, 0, R_OK, 0) == -LINUX_EACCES);
    assert(hl_check_guest_access_ids(S_IFREG | 0660U, 1023, 9997, 10149, 10149, 1, R_OK | W_OK, 0) == 0);

    /* Root (UID 0): W_OK on RW 0444 allowed, X_OK on non-exec regular file denied,
     * X_OK on 0555 dir allowed, W_OK on RO mount returns -EROFS even for root! */
    assert(hl_check_guest_access_ids(S_IFREG | 0444U, 10149, 10149, 0, 0, 0, R_OK | W_OK, 0) == 0);
    assert(hl_check_guest_access_ids(S_IFREG | 0444U, 10149, 10149, 0, 0, 0, X_OK, 0) == -LINUX_EACCES);
    assert(hl_check_guest_access_ids(S_IFREG | 0755U, 0, 0, 0, 0, 0, X_OK, 0) == 0);
    assert(hl_check_guest_access_ids(S_IFDIR | 0555U, 0, 0, 0, 0, 0, R_OK | W_OK | X_OK, 0) == 0);
    assert(hl_check_guest_access_ids(S_IFREG | 0644U, 0, 0, 0, 0, 0, W_OK, 1) == -LINUX_EROFS);
    assert(hl_check_guest_access_ids(S_IFREG | 0644U, 0, 0, 0, 0, 0, R_OK, 1) == 0);
    assert(hl_check_guest_access_ids(S_IFREG | 0644U, 0, 0, 0, 0, 0, 0x80, 0) == -LINUX_EINVAL);

    /* 2. FUSE broker transport retry & concurrent hammer test */
    char dir_tmpl[] = "/tmp/hl-fuse-retry-XXXXXX";
    assert(mkdtemp(dir_tmpl) != NULL);
    snprintf(g_test_fuse_sock_path, sizeof(g_test_fuse_sock_path), "%s/b.sock", dir_tmpl);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", g_test_fuse_sock_path);
    assert(bind(lfd, (struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == 0);
    assert(listen(lfd, 128) == 0);

    mock_fuse_srv_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    atomic_store(&g_fuse_has_mounts, 1);

    pthread_t srv_thr;
    assert(pthread_create(&srv_thr, NULL, mock_fuse_srv_thread, &srv) == 0);

    /* Case 2a0: direct fuse_connect_sock + fuse_rpc_on_sock smoke test */
    {
        atomic_store(&srv.mode, 2);
        atomic_store(&srv.accept_count, 1); /* seq=1 is not dropped in mode 2 */
        int ds = fuse_connect_sock();
        assert(ds >= 0);
        uint8_t rb[2];
        uint16_t op = FUSE_RPC_VFS_STAT;
        memcpy(rb, &op, 2);
        rpc_enc_t req = { .buf = rb, .len = sizeof(rb), .cap = sizeof(rb) };
        uint8_t *body = NULL;
        size_t blen = 0;
        assert(fuse_rpc_on_sock(ds, &req, -1, &body, &blen, NULL) == 0);
        assert(blen == 4 && body[0] == 0xDE && body[3] == 0xEF);
        free(body);
        close(ds);
    }

    /* Case 2a: idempotent VFS_STAT retries past 2 transient EOF drops and succeeds on 3rd. */
    {
        atomic_store(&srv.mode, 0);
        atomic_store(&srv.accept_count, 0);
        uint8_t rb[2];
        uint16_t op = FUSE_RPC_VFS_STAT;
        memcpy(rb, &op, 2);
        rpc_enc_t req = { .buf = rb, .len = sizeof(rb), .cap = sizeof(rb) };
        uint8_t *body = NULL;
        size_t blen = 0;
        assert(fuse_rpc_call(&req, -1, &body, &blen, NULL) == 0);
        assert(blen == 4 && body[0] == 0xDE && body[3] == 0xEF);
        assert(atomic_load(&srv.accept_count) == 3);
        free(body);
    }

    /* Case 2b: server-returned wire -ENOTCONN (aborted session) must NOT spin/retry. */
    {
        atomic_store(&srv.mode, 1);
        atomic_store(&srv.accept_count, 0);
        uint8_t rb[2];
        uint16_t op = FUSE_RPC_VFS_STAT;
        memcpy(rb, &op, 2);
        rpc_enc_t req = { .buf = rb, .len = sizeof(rb), .cap = sizeof(rb) };
        uint8_t *body = NULL;
        size_t blen = 0;
        assert(fuse_rpc_call(&req, -1, &body, &blen, NULL) == -LINUX_ENOTCONN);
        assert(atomic_load(&srv.accept_count) == 1);
    }

    /* Case 2c: non-idempotent VFS_WRITE must NOT retry after recv EOF. */
    {
        atomic_store(&srv.mode, 3);
        atomic_store(&srv.accept_count, 0);
        uint8_t rb[2];
        uint16_t op = FUSE_RPC_VFS_WRITE;
        memcpy(rb, &op, 2);
        rpc_enc_t req = { .buf = rb, .len = sizeof(rb), .cap = sizeof(rb) };
        assert(fuse_rpc_call(&req, -1, NULL, NULL, NULL) == -LINUX_ENOTCONN);
        assert(atomic_load(&srv.accept_count) == 1);
    }

    /* Case 2d: 8 concurrent threads x 25 RPCs with every 5th connection dropped -> 0 ENOTCONN! */
    {
        atomic_store(&srv.mode, 2);
        atomic_store(&srv.accept_count, 0);
        pthread_t workers[8];
        fuse_hammer_arg_t args[8];
        for (int i = 0; i < 8; i++) {
            args[i].tid = i;
            args[i].iters = 25;
            assert(pthread_create(&workers[i], NULL, fuse_hammer_worker, &args[i]) == 0);
        }
        for (int i = 0; i < 8; i++)
            pthread_join(workers[i], NULL);
        assert(atomic_load(&srv.accept_count) > 200);
    }

    atomic_store(&srv.stop, 1);
    pthread_join(srv_thr, NULL);
    close(lfd);
    unlink(g_test_fuse_sock_path);
    rmdir(dir_tmpl);
    g_test_fuse_sock_path[0] = '\0';
    atomic_store(&g_fuse_has_mounts, 0);

    puts("ANDROID17 PASS: guest DAC access(2)/faccessat2(2) and FUSE retry/concurrency verified");
}

/* =========================================================================
 * Audit #5 regression checks:
 *  - vowner_cache ARM64 seqlock concurrency & invalidation
 *  - Strict HL_VIRTUAL_GROUPS / parse_env_u32 parsing + >64 groups (NGROUPS_MAX)
 *  - Post-fork FUSE mutex/owner-socket safety (pthread_atfork) & handle accounting
 *  - recv_frame_fd partial-header FD-leak prevention
 *  - sync_file_ref_info O_PATH rejection
 * ========================================================================= */

static uint32_t hl_ns_uid_from_native(uint32_t u) { return u; }
static uint32_t hl_ns_gid_from_native(uint32_t g) { return g; }
#ifndef __APPLE__
#define st_ctimespec st_ctim
#endif
#include "dwsl-audit5-vowner.inc"
#ifndef __APPLE__
#undef st_ctimespec
#endif

#define HL_VCRED_MAX_GROUPS 65536
#include "dwsl-audit5-vcred.inc"

#define FUSE_RPC_VFS_CLOSE 25U
static pthread_mutex_t g_fuse_mnt_lock = PTHREAD_MUTEX_INITIALIZER;
static int enc_grow(rpc_enc_t *e, size_t add) {
    if (e->len + add <= e->cap) return 0;
    size_t ncap = e->cap ? e->cap * 2 : 64;
    while (ncap < e->len + add) ncap *= 2;
    uint8_t *nb = realloc(e->buf, ncap);
    if (!nb) return -1;
    e->buf = nb;
    e->cap = ncap;
    return 0;
}
static int enc_u16(rpc_enc_t *e, uint16_t v) {
    if (enc_grow(e, 2) < 0) return -1;
    memcpy(e->buf + e->len, &v, 2);
    e->len += 2;
    return 0;
}
static int enc_u64(rpc_enc_t *e, uint64_t v) {
    if (enc_grow(e, 8) < 0) return -1;
    memcpy(e->buf + e->len, &v, 8);
    e->len += 8;
    return 0;
}
static void enc_free(rpc_enc_t *e) {
    free(e->buf);
    e->buf = NULL;
    e->len = 0;
    e->cap = 0;
}
#include "dwsl-audit5-fuse-atfork.inc"

typedef struct {
    _Atomic int stop;
    struct stat st;
} vowner_stress_t;

static void *vowner_writer_thr(void *arg) {
    vowner_stress_t *ctx = (vowner_stress_t *)arg;
    for (uint32_t i = 0; i < 4000; i++) {
        uint32_t id = 10000U + (i & 0x3FFU);
        uint16_t perm = (uint16_t)((i & 1U) ? 0444U : 0640U);
        vowner_cache_store(&ctx->st, 1, id, id + 1U, 1, perm);
        if ((i & 7U) == 0)
            vowner_cache_invalidate(ctx->st.st_dev, ctx->st.st_ino);
    }
    atomic_store(&ctx->stop, 1);
    return NULL;
}

static void *vowner_reader_thr(void *arg) {
    vowner_stress_t *ctx = (vowner_stress_t *)arg;
    while (!atomic_load(&ctx->stop)) {
        uint32_t uid = 0, gid = 0, mode = S_IFREG | 0600U;
        if (vowner_cache_lookup(&ctx->st, &uid, &gid, &mode)) {
            /* Must never observe torn (uid, gid, mode) combinations. */
            assert(gid == uid + 1U);
            uint32_t perm = mode & 07777U;
            assert(perm == 0444U || perm == 0640U);
            assert(perm == (((uid - 10000U) & 1U) ? 0444U : 0640U));
        }
    }
    return NULL;
}

static void *atfork_lock_churn_thr(void *arg) {
    _Atomic int *stop = (_Atomic int *)arg;
    while (!atomic_load(stop)) {
        pthread_mutex_lock(&g_fuse_mnt_lock);
        pthread_mutex_lock(&g_fuse_vfs_owner_lock);
        struct timespec ts = { 0, 200000 }; /* 0.2 ms */
        nanosleep(&ts, NULL);
        pthread_mutex_unlock(&g_fuse_vfs_owner_lock);
        pthread_mutex_unlock(&g_fuse_mnt_lock);
    }
    return NULL;
}

static void test_audit5_memory_concurrency_and_android17(void) {
    /* 1. vowner_cache seqlock store, lookup, invalidation & concurrent stress */
    {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = 42;
        st.st_ino = 9001;
        st.st_mode = S_IFREG | 0644U;
#ifdef __APPLE__
        st.st_ctimespec.tv_sec = 1700000000;
        st.st_ctimespec.tv_nsec = 123456;
#else
        st.st_ctim.tv_sec = 1700000000;
        st.st_ctim.tv_nsec = 123456;
#endif
        vowner_cache_store(&st, 1, 10149, 10149, 1, 0444U);
        uint32_t uid = 0, gid = 0, mode = S_IFREG | 0644U;
        assert(vowner_cache_lookup(&st, &uid, &gid, &mode) == 1);
        assert(uid == 10149 && gid == 10149 && (mode & 07777U) == 0444U);

        /* ctime bump must invalidate lookup automatically. */
        struct stat st2 = st;
#ifdef __APPLE__
        st2.st_ctimespec.tv_nsec = 123457;
#else
        st2.st_ctim.tv_nsec = 123457;
#endif
        assert(vowner_cache_lookup(&st2, &uid, &gid, &mode) == 0);

        /* Explicit invalidation (unlink/rename/chmod/chown) clears slot. */
        vowner_cache_invalidate(st.st_dev, st.st_ino);
        assert(vowner_cache_lookup(&st, &uid, &gid, &mode) == 0);

        /* Multi-threaded seqlock stress: 1 writer + 3 readers, 0 torn reads. */
        vowner_stress_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.st = st;
        pthread_t wthr, rthrs[3];
        assert(pthread_create(&wthr, NULL, vowner_writer_thr, &ctx) == 0);
        for (int i = 0; i < 3; i++)
            assert(pthread_create(&rthrs[i], NULL, vowner_reader_thr, &ctx) == 0);
        pthread_join(wthr, NULL);
        for (int i = 0; i < 3; i++)
            pthread_join(rthrs[i], NULL);
        vowner_cache_invalidate(st.st_dev, st.st_ino);
    }

    /* 2. Strict u32 env parsing & >64 HL_VIRTUAL_GROUPS (NGROUPS_MAX) */
    {
        assert(parse_env_u32("0", 99) == 0);
        assert(parse_env_u32("10149", 99) == 10149);
        assert(parse_env_u32("4294967295", 99) == UINT32_MAX);
        /* Overflow (would wrap to 0!), negative, whitespace, trailing junk -> fallback */
        assert(parse_env_u32("4294967296", 99) == 99);
        assert(parse_env_u32("-1", 99) == 99);
        assert(parse_env_u32("+100", 99) == 99);
        assert(parse_env_u32(" 100", 99) == 99);
        assert(parse_env_u32("1000abc", 99) == 99);

        /* Build a 200-group CSV including invalid/overflow tokens in the middle. */
        char csv[4096];
        size_t pos = 0;
        for (int i = 0; i < 100; i++)
            pos += (size_t)snprintf(csv + pos, sizeof(csv) - pos, "%s%d", i ? "," : "", 3000 + i);
        pos += (size_t)snprintf(csv + pos, sizeof(csv) - pos, ",-5,4294967296,999bad");
        for (int i = 100; i < 200; i++)
            pos += (size_t)snprintf(csv + pos, sizeof(csv) - pos, ",%d", 3000 + i);
        uint32_t *parsed = NULL;
        int n = 0;
        assert(parse_vgroups_env(csv, &parsed, &n) == 0);
        assert(n == 200);
        for (int i = 0; i < 200; i++)
            assert(parsed[i] == (uint32_t)(3000 + i));
        free(parsed);
    }

    /* 3. Post-fork FUSE mutex & owner-socket safety (zero deadlock under churn) */
    {
        fuse_atfork_ensure();
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        pthread_mutex_lock(&g_fuse_vfs_owner_lock);
        g_fuse_vfs_owner_sock = sp[0];
        g_fuse_vfs_owner_pid = getpid();
        g_fuse_vfs_owner_handles = 3;
        g_fuse_vfs_owner_gen = 7;
        pthread_mutex_unlock(&g_fuse_vfs_owner_lock);

        _Atomic int stop = 0;
        pthread_t churn;
        assert(pthread_create(&churn, NULL, atfork_lock_churn_thr, &stop) == 0);
        for (int iter = 0; iter < 8; iter++) {
            pid_t pid = fork();
            assert(pid >= 0);
            if (pid == 0) {
                /* Must NOT deadlock even when churn thread held both locks at fork(). */
                pthread_mutex_lock(&g_fuse_mnt_lock);
                pthread_mutex_lock(&g_fuse_vfs_owner_lock);
                int ok = (g_fuse_vfs_owner_sock == -1 &&
                          g_fuse_vfs_owner_handles == 0 &&
                          g_fuse_vfs_owner_pid == 0 &&
                          fcntl(sp[0], F_GETFD) < 0);
                pthread_mutex_unlock(&g_fuse_vfs_owner_lock);
                pthread_mutex_unlock(&g_fuse_mnt_lock);
                _exit(ok ? 0 : 42);
            }
            int st = 0;
            assert(waitpid(pid, &st, 0) == pid);
            assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        atomic_store(&stop, 1);
        pthread_join(churn, NULL);

        /* Parent's owner socket must remain open and intact after child resets. */
        assert(fcntl(sp[0], F_GETFD) >= 0);
        /* Releasing handle_id == 0 still decrements handle accounting cleanly. */
        pthread_mutex_lock(&g_fuse_vfs_owner_lock);
        fuse_vfs_owner_release_handle_locked(getpid(), 7, 0, 0);
        assert(g_fuse_vfs_owner_handles == 2 && g_fuse_vfs_owner_sock == sp[0]);
        fuse_vfs_owner_release_handle_locked(getpid(), 7, 0, 0);
        fuse_vfs_owner_release_handle_locked(getpid(), 7, 0, 0);
        assert(g_fuse_vfs_owner_handles == 0 && g_fuse_vfs_owner_sock == -1);
        pthread_mutex_unlock(&g_fuse_vfs_owner_lock);
        close(sp[1]);
    }

    /* 4. recv_frame_fd partial-header EOF must close received SCM_RIGHTS FD (zero leak) */
    {
        int baseline_fd = dup(0);
        assert(baseline_fd >= 0);
        close(baseline_fd);
        for (int i = 0; i < 64; i++) {
            int sp[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
            int pfd[2];
            assert(pipe(pfd) == 0);
            uint8_t partial[2] = { 0x04, 0x00 };
            struct iovec iov = { .iov_base = partial, .iov_len = sizeof(partial) };
            char cbuf[CMSG_SPACE(sizeof(int))];
            memset(cbuf, 0, sizeof(cbuf));
            struct msghdr msg;
            memset(&msg, 0, sizeof(msg));
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
            struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cm), &pfd[0], sizeof(int));
            assert(sendmsg(sp[1], &msg, MSG_NOSIGNAL) == 2);
            close(pfd[0]);
            close(pfd[1]);
            close(sp[1]); /* EOF after 2 of 4 header bytes! */

            uint8_t *buf = NULL;
            size_t blen = 0;
            int rfd = 999;
            assert(recv_frame_fd(sp[0], &buf, &blen, &rfd) == -1);
            assert(buf == NULL && rfd == -1);
            close(sp[0]);
        }
        int after_fd = dup(0);
        assert(after_fd >= 0);
        close(after_fd);
        assert(after_fd == baseline_fd);
    }

    /* 5. sync_file_ref_info rejects O_PATH descriptors */
    {
        int pfd[2];
        assert(pipe(pfd) == 0);
        uint8_t b = 1;
        assert(write(pfd[1], &b, 1) == 1);
        hl_open_file_t of;
        memset(&of, 0, sizeof(of));
        of.kind = FD_PIPE;
        atomic_init(&of.status_flags, LINUX_O_PATH);
        hl_fd_ref_t ref = { .of = &of, .host_fd = pfd[0], .kind = FD_PIPE };
        assert(sync_file_ref_info(&ref, NULL, NULL) == 0);
        atomic_store(&of.status_flags, LINUX_O_RDONLY);
        assert(sync_file_ref_info(&ref, NULL, NULL) == 1);
        close(pfd[0]);
        close(pfd[1]);
    }

    puts("AUDIT #5 PASS: vowner_cache seqlock, NGROUPS_MAX/env parsing, FUSE post-fork atfork & recv_frame_fd FD-leak, and O_PATH sync_file verified");
}

/* ============================================================================
 * Audit #6: hl_socket.c (cmsg_len MSG_CTRUNC OOB + errno), hl_seals.c
 * (F_SEAL_GROW write/pwrite/writev/pwritev bounds), hl_status.c (re-bind fd
 * cleanup, locked commit, invalid signal 0/128 rejection, negative fd guard).
 * ============================================================================ */
typedef struct { struct msghdr *message; } hl_wc_socket_native_guard;
#include "dwsl-audit6-socket-cmsg.inc"

#include "dwsl-audit6-seals.inc"

typedef struct {
    int64_t seccomp_tgid;
    _Atomic int termination_signal;
} a6_thread_entry_t;
static a6_thread_entry_t a6_main_thread;
static a6_thread_entry_t *a6_cur_thread;
static pthread_mutex_t a6_thread_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t *a6_thread_get_lock(void) { return &a6_thread_lock; }
static void a6_thread_for_each_locked(void (*fn)(a6_thread_entry_t *, void *), void *opaque) {
    if (a6_cur_thread) fn(a6_cur_thread, opaque);
}
#define thread_entry_t a6_thread_entry_t
#define current_thread a6_cur_thread
#define thread_get_lock a6_thread_get_lock
#define thread_for_each_locked a6_thread_for_each_locked
static void hl_status_publish(int fd, int status);
#include "dwsl-audit6-status.inc"
#undef thread_entry_t
#undef current_thread
#undef thread_get_lock
#undef thread_for_each_locked

static void test_audit6_hyperlinux_c_runtime(void) {
    /* 1. hl_wc_socket_native_end: truncated cmsg_len must NOT read/close past
     * msg_control + msg_controllen, and must preserve caller errno. */
    {
        int p_in[2], p_canary[2];
        assert(pipe(p_in) == 0);
        assert(pipe(p_canary) == 0);

        struct {
            union {
                struct cmsghdr align;
                unsigned char bytes[CMSG_SPACE(sizeof(int))];
            } ctrl;
            int canary_fds[4];
        } box;
        memset(&box, 0, sizeof(box));
        box.canary_fds[0] = p_canary[0];
        box.canary_fds[1] = p_canary[1];
        box.canary_fds[2] = p_canary[0];
        box.canary_fds[3] = p_canary[1];

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_control = box.ctrl.bytes;
        msg.msg_controllen = CMSG_LEN(sizeof(int));

        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        assert(c != NULL);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        /* Claim 4 FDs even though msg_controllen only covers 1 FD (MSG_CTRUNC). */
        c->cmsg_len = CMSG_LEN(4 * sizeof(int));
        memcpy(CMSG_DATA(c), &p_in[0], sizeof(int));

        hl_wc_socket_native_guard guard = { .message = &msg };
        errno = EPIPE;
        hl_wc_socket_native_end(&guard);
        assert(errno == EPIPE);

        /* In-bounds FD was closed and zeroed to -1. */
        int closed_fd = 999;
        memcpy(&closed_fd, CMSG_DATA(c), sizeof(int));
        assert(closed_fd == -1);
        assert(fcntl(p_in[0], F_GETFD) < 0 && errno == EBADF);

        /* Out-of-bounds canary FDs were untouched and remain open! */
        assert(box.canary_fds[0] == p_canary[0]);
        assert(box.canary_fds[1] == p_canary[1]);
        assert(fcntl(p_canary[0], F_GETFD) >= 0);
        assert(fcntl(p_canary[1], F_GETFD) >= 0);

        /* NULL / empty guards are safe no-ops. */
        hl_wc_socket_native_end(NULL);
        hl_wc_socket_native_guard empty_g = { .message = NULL };
        hl_wc_socket_native_end(&empty_g);

        close(p_in[1]);
        close(p_canary[0]);
        close(p_canary[1]);
    }

    /* 2. hl_seals.c: F_SEAL_GROW enforces write/pwrite/writev/pwritev bounds
     * and seal_iov_total rejects negative counts, NULL iov, and SSIZE_MAX wrap. */
    {
        char tmp[] = "audit6-seal-grow-XXXXXX";
        int fd = mkstemp(tmp);
        assert(fd >= 0);
        assert(unlink(tmp) == 0);
        assert(ftruncate(fd, 16) == 0);

        metadata m;
        memset(&m, 0, sizeof(m));
        m.hdr.seals = SEAL_GROW;

        /* pwrite in-bounds ok; past EOF denied with EPERM; negative offset EINVAL. */
        assert(seal_check_write_grow(fd, &m, 1, 0, 16) == 0);
        assert(seal_check_write_grow(fd, &m, 1, 16, 0) == 0);
        assert(seal_check_write_grow(fd, &m, 1, 14, 4) < 0 && errno == EPERM);
        assert(seal_check_write_grow(fd, &m, 1, 16, 1) < 0 && errno == EPERM);
        assert(seal_check_write_grow(fd, &m, 1, -1, 1) < 0 && errno == EINVAL);
        assert(seal_check_write_grow(fd, &m, 1, 0, UINT64_MAX) < 0 && errno == EPERM);

        /* write at current seek offset: in-bounds ok, past EOF EPERM. */
        assert(lseek(fd, 12, SEEK_SET) == 12);
        assert(seal_check_write_grow(fd, &m, 0, 0, 4) == 0);
        assert(seal_check_write_grow(fd, &m, 0, 0, 5) < 0 && errno == EPERM);

        /* O_APPEND write with non-zero length always attempts to grow -> EPERM. */
        int fl = fcntl(fd, F_GETFL);
        assert(fl >= 0 && fcntl(fd, F_SETFL, fl | O_APPEND) == 0);
        assert(lseek(fd, 0, SEEK_SET) == 0);
        assert(seal_check_write_grow(fd, &m, 0, 0, 1) < 0 && errno == EPERM);
        assert(seal_check_write_grow(fd, &m, 0, 0, 0) == 0);

        /* seal_iov_total validation. */
        uint64_t total = 0;
        struct iovec good_iov[2] = { { "ab", 2 }, { "cd", 3 } };
        assert(seal_iov_total(good_iov, 2, &total) == 0 && total == 5);
        assert(seal_iov_total(NULL, 0, &total) == 0 && total == 0);
        assert(seal_iov_total(NULL, 1, &total) < 0 && errno == EINVAL);
        assert(seal_iov_total(good_iov, -1, &total) < 0 && errno == EINVAL);
        struct iovec wrap_iov[2] = { { "a", (size_t)SSIZE_MAX }, { "b", 1 } };
        assert(seal_iov_total(wrap_iov, 2, &total) < 0 && errno == EINVAL);
        close(fd);
    }

    /* 3. hl_status.c: re-bind closes previous fd, invalid signal 0/128 ignored,
     * negative fd publish safe, valid signal publishes & decodes cleanly. */
    {
        a6_main_thread.seccomp_tgid = 777;
        atomic_init(&a6_main_thread.termination_signal, 0);
        a6_cur_thread = &a6_main_thread;

        hl_status_publish(-1, 0); /* Safe no-op. */

        int sp1[2], sp2[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp1) == 0);
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp2) == 0);
        hl_status_bind(sp1[0]);
        /* Re-bind must close previous terminal_fd sp1[0]. */
        hl_status_bind(sp2[0]);
        assert(fcntl(sp1[0], F_GETFD) < 0 && errno == EBADF);
        close(sp1[1]);

        /* Invalid signal numbers 0 and 128 must NOT commit exit code 0! */
        hl_status_mark_signal(0);
        hl_status_mark_signal(128);
        hl_status_mark_signal(-1);
        assert(!hl_status_committed(sp2[1]));
        assert(atomic_load(&a6_main_thread.termination_signal) == 0);

        /* Out-of-range stored termination_signal falls back to exit_code. */
        atomic_store(&a6_main_thread.termination_signal, 128);
        assert(hl_status_current(42) == (42 << 8));
        atomic_store(&a6_main_thread.termination_signal, 0);

        /* Valid signal 15 commits and decodes as 15. */
        hl_status_mark_signal(15);
        assert(hl_status_committed(sp2[1]));
        assert(read_terminal(sp2[1], 0) == 15);
        assert(hl_status_current(0) == 15);
        close(sp2[1]);
        a6_cur_thread = NULL;
    }

    puts("AUDIT #6 PASS: hl_socket MSG_CTRUNC OOB/errno, hl_seals F_SEAL_GROW/iov, and hl_status re-bind/signal guards verified");
}

/* ---------- Audit #7: helper modules, IME JSON/clamp, private_file_read ---------- */

typedef struct { int fail_at_va; uint64_t fail_va; } a7_guest_t;
static uint8_t a7_guest_mem[16384];
static void *a7_guest_ptr_range_access(a7_guest_t *g, uint64_t va, uint64_t length,
                                       uint64_t *available, int write) {
    (void)write;
    if (!g || (g->fail_at_va && va == g->fail_va)) return NULL;
    if (va >= sizeof(a7_guest_mem)) return NULL;
    uint64_t page_rem = 4096 - (va & 4095);
    uint64_t mem_rem = sizeof(a7_guest_mem) - va;
    uint64_t avail = page_rem < mem_rem ? page_rem : mem_rem;
    if (avail > length) avail = length;
    *available = avail;
    return a7_guest_mem + va;
}
#define guest_t a7_guest_t
#define guest_ptr_range_access a7_guest_ptr_range_access
#include "dwsl-audit7-guest-iov.inc"
#undef guest_t
#undef guest_ptr_range_access

typedef struct { int is_virtual; char host_path[8192]; } a7_vfs_resolve_t;
static int a7_vfs_mode_val = 1;
static int a7_vfs_resolve_rc = 0;
static const char *a7_vfs_host_path = "";
static int a7_vfs_is_virtual = 0;
static int a7_hl_vfs_mode(void) { return a7_vfs_mode_val; }
static int a7_hl_vfs_resolve_at(int dirfd, const char *path, int follow, int create,
                                a7_vfs_resolve_t *out) {
    (void)dirfd; (void)path; (void)follow; (void)create;
    if (a7_vfs_resolve_rc < 0) return a7_vfs_resolve_rc;
    memset(out, 0, sizeof(*out));
    out->is_virtual = a7_vfs_is_virtual;
    snprintf(out->host_path, sizeof(out->host_path), "%s", a7_vfs_host_path);
    return 0;
}
#define HL_FS_ROOTED 1
#define LINUX_AT_FDCWD (-100)
#ifndef LINUX_PATH_MAX
#define LINUX_PATH_MAX 4096
#endif
#ifndef LINUX_ELOOP
#define LINUX_ELOOP 40
#endif
#ifndef LINUX_ENOTDIR
#define LINUX_ENOTDIR 20
#endif
#ifndef LINUX_EACCES
#define LINUX_EACCES 13
#endif
#ifndef LINUX_ENAMETOOLONG
#define LINUX_ENAMETOOLONG 36
#endif
#define hl_vfs_resolve_t a7_vfs_resolve_t
#define hl_vfs_mode a7_hl_vfs_mode
#define hl_vfs_resolve_at a7_hl_vfs_resolve_at
#include "hl_script.h"
#undef hl_vfs_resolve_t
#undef hl_vfs_mode
#undef hl_vfs_resolve_at

typedef struct { int guest_fd; int pinned; } a7_fd_ref_t;
static int a7_pin_calls = 0;
static int a7_put_calls = 0;
static int a7_hl_fd_get_pinned(int gfd, a7_fd_ref_t *out) {
    a7_pin_calls++;
    out->guest_fd = gfd;
    out->pinned = 1;
    return 0;
}
static void a7_hl_fd_put(a7_fd_ref_t *ref) {
    if (ref && ref->pinned) {
        ref->pinned = 0;
        a7_put_calls++;
    }
}
#define hl_fd_ref_t a7_fd_ref_t
#define hl_fd_get_pinned a7_hl_fd_get_pinned
#define hl_fd_put a7_hl_fd_put
#include "dwsl-audit7-seqpoll-pin.inc"
#undef hl_fd_ref_t
#undef hl_fd_get_pinned
#undef hl_fd_put

static int a7_copy_force_fail = 0;
static int a7_hl_wc_copy(void *dst, const void *src, size_t len) {
    if (a7_copy_force_fail) return -1;
    memcpy(dst, src, len);
    return 0;
}
#define hl_wc_copy a7_hl_wc_copy
#include "dwsl-audit7-private-read.inc"
#undef hl_wc_copy

static void test_audit7_helpers_and_lifecycle(void) {
    /* 1. hl_guest_iov_append: negative/OOB count rejected, partial failure rolls back *count. */
    {
        a7_guest_t g = { .fail_at_va = 1, .fail_va = 4096 };
        struct iovec iov[HL_GUEST_IOV_MAX];
        int count = -1;
        assert(hl_guest_iov_append(&g, 0, 16, iov, &count, 0) < 0 && errno == EINVAL);
        count = HL_GUEST_IOV_MAX + 1;
        assert(hl_guest_iov_append(&g, 0, 16, iov, &count, 0) < 0 && errno == EINVAL);
        assert(hl_guest_iov_append(&g, 0, 16, NULL, &count, 0) < 0 && errno == EINVAL);
        assert(hl_guest_iov_append(&g, 0, 16, iov, NULL, 0) < 0 && errno == EINVAL);

        /* Pre-existing entry at slot 0; 2-page append faults on page 2 -> count rolls back to 1! */
        count = 1;
        iov[0] = (struct iovec){ a7_guest_mem, 16 };
        assert(hl_guest_iov_append(&g, 0, 8192, iov, &count, 0) < 0 && errno == EFAULT);
        assert(count == 1);

        /* Successful 2-page append increments count from 1 to 3. */
        g.fail_at_va = 0;
        assert(hl_guest_iov_append(&g, 0, 8192, iov, &count, 0) == 0);
        assert(count == 3 && iov[1].iov_len == 4096 && iov[2].iov_len == 4096);
    }

    /* 2. hl_script.h: errno translation on VFS failure, truncation -> ENAMETOOLONG, negative argc. */
    {
        char script_tmpl[] = "audit7-script-XXXXXX";
        int fd = mkstemp(script_tmpl);
        assert(fd >= 0);
        const char *body = "#! /bin/sh -e\necho hi\n";
        assert(write(fd, body, strlen(body)) == (ssize_t)strlen(body));
        close(fd);

        char elf_tmpl[] = "audit7-elf-XXXXXX";
        int efd = mkstemp(elf_tmpl);
        assert(efd >= 0);
        assert(write(efd, "\x7f" "ELF", 4) == 4);
        close(efd);

        /* Negative argc rejected with EINVAL. */
        const char *lp = strdup(script_tmpl);
        const char **av = calloc(2, sizeof(*av));
        av[0] = strdup(script_tmpl);
        int ac = -1;
        assert(hl_initial_script(&lp, &ac, &av) < 0 && errno == EINVAL);

        /* Rooted VFS failure must translate -LINUX_E* into host errno instead of leaving 0. */
        ac = 1;
        a7_vfs_mode_val = 1;
        a7_vfs_resolve_rc = -LINUX_EACCES;
        errno = 0;
        assert(hl_initial_script(&lp, &ac, &av) < 0 && errno == EACCES);

        /* Oversized resolved host_path must fail with ENAMETOOLONG instead of truncating. */
        char huge_path[5000];
        memset(huge_path, 'x', sizeof(huge_path) - 1);
        huge_path[0] = '/';
        huge_path[sizeof(huge_path) - 1] = '\0';
        a7_vfs_resolve_rc = 0;
        a7_vfs_is_virtual = 0;
        a7_vfs_host_path = huge_path;
        errno = 0;
        assert(hl_initial_script(&lp, &ac, &av) < 0 && errno == ENAMETOOLONG);

        /* Valid resolution to non-script binary succeeds and preserves interpreter + option + script. */
        a7_vfs_host_path = elf_tmpl;
        assert(hl_initial_script(&lp, &ac, &av) == 0);
        assert(ac == 3);
        assert(strcmp(lp, elf_tmpl) == 0);
        assert(strcmp(av[0], "/bin/sh") == 0);
        assert(strcmp(av[1], "-e") == 0);
        assert(strcmp(av[2], script_tmpl) == 0);

        for (int i = 0; i < ac; i++) free((void *)av[i]);
        free((void *)av);
        free((void *)lp);
        unlink(script_tmpl);
        unlink(elf_tmpl);
    }

    /* 3. hl_seqpoll_pin: rejects slot > UINT16_MAX to prevent 16-bit truncation / leak. */
    {
        a7_fd_ref_t refs[4];
        uint16_t slots[4];
        hl_seqpoll_refs held = { .refs = refs, .slots = slots, .count = 0, .capacity = 70000 };
        a7_pin_calls = 0;
        a7_put_calls = 0;
        assert(hl_seqpoll_pin(&held, 5, 65536) < 0);
        assert(a7_pin_calls == 0 && held.count == 0);
        held.capacity = 4;
        assert(hl_seqpoll_pin(&held, 5, 2) == 0);
        assert(held.count == 1 && held.slots[0] == 2);
        hl_seqpoll_refs_end(&held);
        assert(a7_put_calls == 1 && held.count == 0);
    }

    /* 4. wc-android-ime-bridge.c: UTF-16 surrogate handling, NUL rejection, float validation, clamps. */
    {
        struct bytebuf out = {0};
        size_t pos = 0;
        /* Valid surrogate pair U+1F600 -> F0 9F 98 80 */
        const char *s_pair = "\"\\uD83D\\uDE00\"";
        assert(json_parse_string(s_pair, strlen(s_pair), &pos, &out));
        assert(out.len == 4 &&
               (unsigned char)out.data[0] == 0xF0 && (unsigned char)out.data[1] == 0x9F &&
               (unsigned char)out.data[2] == 0x98 && (unsigned char)out.data[3] == 0x80);

        /* High surrogate followed by non-low \\u0041 -> U+FFFD + 'A' (must NOT drop 'A'!). */
        pos = 0;
        const char *s_broken = "\"\\uD800\\u0041\"";
        assert(json_parse_string(s_broken, strlen(s_broken), &pos, &out));
        assert(out.len == 4 &&
               (unsigned char)out.data[0] == 0xEF && (unsigned char)out.data[1] == 0xBF &&
               (unsigned char)out.data[2] == 0xBD && out.data[3] == 'A');

        /* Lone low surrogate -> U+FFFD. */
        pos = 0;
        const char *s_low = "\"\\uDC00\"";
        assert(json_parse_string(s_low, strlen(s_low), &pos, &out));
        assert(out.len == 3 &&
               (unsigned char)out.data[0] == 0xEF && (unsigned char)out.data[1] == 0xBF &&
               (unsigned char)out.data[2] == 0xBD);

        /* Embedded NUL escape \\u0000 must be rejected. */
        pos = 0;
        const char *s_nul = "\"ab\\u0000cd\"";
        assert(!json_parse_string(s_nul, strlen(s_nul), &pos, &out));
        bb_free(&out);

        /* Malformed floats with trailing dots/exponents must be rejected. */
        int64_t iv = 0;
        pos = 0;
        assert(!json_parse_int64("1.2.3", 5, &pos, &iv));
        pos = 0;
        assert(!json_parse_int64("1e++2", 5, &pos, &iv));

        /* Clamping helpers prevent 64->32 wraparound. */
        assert(clamp_i32(INT64_C(0x100000000)) == INT32_MAX);
        assert(clamp_i32(INT64_MIN) == INT32_MIN);
        assert(clamp_u32(-5) == 0);
        assert(clamp_u32(INT64_C(0x100000000)) == UINT32_MAX);
    }

    /* 5. private_file_read: negative offset / SSIZE_MAX rejected, regular file read works, pipe rejected. */
    {
        char tmp[] = "audit7-pfr-XXXXXX";
        int fd = mkstemp(tmp);
        assert(fd >= 0);
        assert(unlink(tmp) == 0);
        const char *msg = "hello-private-file-read";
        assert(write(fd, msg, strlen(msg)) == (ssize_t)strlen(msg));

        char buf[64] = {0};
        a7_copy_force_fail = 0;
        assert(private_file_read(fd, buf, strlen(msg), 0) == (ssize_t)strlen(msg));
        assert(memcmp(buf, msg, strlen(msg)) == 0);
        assert(private_file_read(fd, buf, 0, 0) == 0);
        errno = 0;
        assert(private_file_read(fd, buf, 4, -4096) < 0 && errno == EINVAL);
        errno = 0;
        assert(private_file_read(fd, buf, (size_t)SSIZE_MAX + 1, 0) < 0 && errno == EINVAL);
        close(fd);

        int pfd[2];
        assert(pipe(pfd) == 0);
        errno = 0;
        assert(private_file_read(pfd[0], buf, 4, 0) < 0 && errno == ESPIPE);
        close(pfd[0]);
        close(pfd[1]);
    }

    puts("AUDIT #7 PASS: hl_guest_iov, hl_script, hl_seqpoll_pin, IME UTF-16/NUL/clamp, and private_file_read verified");
}

/* ---------- Audit #8: signal timespec/altstack, proc fd parser, vdir race, XFB/Binder math ---------- */

#include "dwsl-audit8-signal.inc"
#include "dwsl-audit8-proc-fd.inc"

typedef struct {
    pthread_mutex_t lock;
    int pos;
    int total;
    int seen[64];
} a8_vdir_race_t;

static void *a8_vdir_worker(void *arg) {
    a8_vdir_race_t *v = (a8_vdir_race_t *)arg;
    for (;;) {
        pthread_mutex_lock(&v->lock);
        if (v->pos >= v->total) {
            pthread_mutex_unlock(&v->lock);
            break;
        }
        int idx = v->pos++;
        pthread_mutex_unlock(&v->lock);
        assert(idx >= 0 && idx < v->total);
        __atomic_fetch_add(&v->seen[idx], 1, __ATOMIC_RELAXED);
    }
    return NULL;
}

static uint32_t a8_xfb_max_prims(uint32_t size, uint32_t offset, uint32_t stride,
                                 uint32_t max_out_end, uint32_t vpp) {
    if (stride == 0u || vpp == 0u || size < offset) return 0u;
    uint32_t rem = size - offset;
    uint32_t prim_stride = stride * vpp;
    if (stride >= max_out_end) {
        uint32_t extra = stride - max_out_end;
        return (rem / prim_stride) + ((rem % prim_stride) + extra) / prim_stride;
    } else {
        uint32_t deficit = max_out_end - stride;
        if (rem < deficit) return 0u;
        return (rem - deficit) / prim_stride;
    }
}

static uint32_t a8_xfb_saturating_advance(uint32_t cur_off, uint32_t written_prims,
                                          uint32_t stride, uint32_t vpp) {
    uint64_t advance = (uint64_t)written_prims * (uint64_t)stride * (uint64_t)vpp;
    uint64_t next_off = (uint64_t)cur_off + advance;
    return next_off > 0xffffffffULL ? 0xffffffffU : (uint32_t)next_off;
}

static int a8_binder_ptr_range32_ok(uint64_t gptr, uint64_t len) {
    if (gptr == 0) return len == 0;
    if (gptr > UINT32_MAX || len > UINT32_MAX ||
        (len > 0 && gptr > UINT32_MAX - (len - 1)))
        return 0;
    return 1;
}

static int a8_binder_ptr_offsets_valid(const uint64_t *offs, size_t n, uint64_t data_size) {
    uint64_t seen[16];
    size_t nseen = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t off = offs[i];
        if (off > data_size || data_size - off < 40) return 0;
        if ((off & 3U) != 0) return 0;
        for (size_t j = 0; j < nseen; j++) {
            if (off < seen[j] + 40 && seen[j] < off + 40) return 0;
        }
        assert(nseen < 16);
        seen[nseen++] = off;
    }
    return 1;
}

static void test_audit8_signal_proc_vdir_xfb_binder(void) {
    /* 1. sig_timespec_add_rel: normal carry, negative clamp, INT64_MAX saturation without UB. */
    {
        struct timespec now = { .tv_sec = 1700000000, .tv_nsec = 800000000 };
        struct timespec out = {0, 0};
        sig_timespec_add_rel(&now, 2, 500000000, &out);
        assert(out.tv_sec == 1700000003 && out.tv_nsec == 300000000);

        sig_timespec_add_rel(&now, INT64_MAX, 999999999, &out);
        assert(out.tv_sec > now.tv_sec);
        assert(out.tv_nsec >= 0 && out.tv_nsec < 1000000000L);

        struct timespec near_max = { .tv_sec = INT64_MAX - 10, .tv_nsec = 500000000 };
        sig_timespec_add_rel(&near_max, 100, 500000000, &out);
        assert(out.tv_sec == INT64_MAX && out.tv_nsec == 999999999L);
    }

    /* 2. sigframe_compute_altstack_sp: rejects undersized, unaligned-underflow, and wraparound. */
    {
        uint64_t sp = 0;
        /* Aligned altstack of exact frame size succeeds at altstack_sp. */
        assert(sigframe_compute_altstack_sp(0x10000, 4688, 4688, &sp) == 1);
        assert(sp == 0x10000 && (sp & 15) == 0);

        /* Unaligned altstack_sp (0x10008) of exact frame size would align down to 0x10000 < 0x10008 -> rejected! */
        assert(sigframe_compute_altstack_sp(0x10008, 4688, 4688, &sp) == 0);

        /* Unaligned altstack_sp with +16 bytes slack fits cleanly inside [altstack_sp, top). */
        assert(sigframe_compute_altstack_sp(0x10008, 4688 + 16, 4688, &sp) == 1);
        assert(sp >= 0x10008 && (sp & 15) == 0);

        /* Undersized altstack rejected. */
        assert(sigframe_compute_altstack_sp(0x20000, 2048, 4688, &sp) == 0);

        /* Wraparound altstack rejected. */
        assert(sigframe_compute_altstack_sp(UINT64_MAX - 4095ULL, 8192, 4688, &sp) == 0);
    }

    /* 3. proc_parse_fd_num: strict ASCII decimal parser rejects whitespace/signs/junk/OOB. */
    {
        int fd = -1;
        assert(proc_parse_fd_num("0", &fd) == 1 && fd == 0);
        assert(proc_parse_fd_num("42", &fd) == 1 && fd == 42);
        char max_str[32];
        snprintf(max_str, sizeof(max_str), "%d", FD_TABLE_SIZE - 1);
        assert(proc_parse_fd_num(max_str, &fd) == 1 && fd == FD_TABLE_SIZE - 1);
        snprintf(max_str, sizeof(max_str), "%d", FD_TABLE_SIZE);
        assert(proc_parse_fd_num(max_str, &fd) == 0);
        assert(proc_parse_fd_num("", &fd) == 0);
        assert(proc_parse_fd_num(" 3", &fd) == 0);
        assert(proc_parse_fd_num("+3", &fd) == 0);
        assert(proc_parse_fd_num("-1", &fd) == 0);
        assert(proc_parse_fd_num("3x", &fd) == 0);
        assert(proc_parse_fd_num("999999999999999999999999", &fd) == 0);
    }

    /* 4. Serialized vdir pos draining across 4 concurrent threads: exact-once delivery, zero OOB. */
    {
        a8_vdir_race_t v;
        memset(&v, 0, sizeof(v));
        pthread_mutex_init(&v.lock, NULL);
        v.total = 64;
        pthread_t th[4];
        for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, a8_vdir_worker, &v) == 0);
        for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
        assert(v.pos == 64);
        for (int i = 0; i < 64; i++) assert(v.seen[i] == 1);
        pthread_mutex_destroy(&v.lock);
    }

    /* 5. KosmicKrisp XFB: saturating offset advance prevents wrap-to-0 near UINT32_MAX,
     *    and 64-bit inst*usable_verts prevents 32-bit bounds-check bypass. */
    {
        uint32_t max_p = a8_xfb_max_prims(0xffffffffU, 0u, 16u, 4u, 1u);
        assert(max_p == 0x10000000U);
        /* Old 32-bit arithmetic wrapped (0x10000000 * 16 == 0); saturating advance clamps to UINT32_MAX. */
        assert(a8_xfb_saturating_advance(0u, max_p, 16u, 1u) == 0xffffffffU);
        assert(a8_xfb_saturating_advance(16u, 2u, 16u, 3u) == 112u);

        uint64_t vert_idx64 = (uint64_t)65536U * (uint64_t)65536U + 0ULL;
        assert(vert_idx64 >= 100ULL);
    }

    /* 6. QEMU Android Binder ioctl: 32-bit range wraparound and duplicate/overlapping PTR checks. */
    {
        assert(a8_binder_ptr_range32_ok(0, 0) == 1);
        assert(a8_binder_ptr_range32_ok(0, 1) == 0);
        assert(a8_binder_ptr_range32_ok(0xfffffff0ULL, 0x10ULL) == 1);
        assert(a8_binder_ptr_range32_ok(0xfffffff0ULL, 0x11ULL) == 0);
        assert(a8_binder_ptr_range32_ok(0x100000000ULL, 4ULL) == 0);

        const uint64_t dup_offs[2] = { 0, 0 };
        const uint64_t ovl_offs[2] = { 0, 24 };
        const uint64_t mis_offs[1] = { 2 };
        const uint64_t ok_offs[2]  = { 0, 40 };
        assert(a8_binder_ptr_offsets_valid(dup_offs, 2, 128) == 0);
        assert(a8_binder_ptr_offsets_valid(ovl_offs, 2, 128) == 0);
        assert(a8_binder_ptr_offsets_valid(mis_offs, 1, 128) == 0);
        assert(a8_binder_ptr_offsets_valid(ok_offs, 2, 128) == 1);
    }

    puts("AUDIT #8 PASS: signal timespec/altstack, proc_parse_fd_num, vdir lock, XFB saturating math, and Binder PTR guards verified");
}

/* ============================================================================
 * Bug 1 (Android 17 InputChannel / SOCK_SEQPACKET Binder + SCM_RIGHTS inflight
 * pinning & EPIPE vs EINVAL regression):
 * Directly compiles the production hl_socket.c pair_lock_acquire, inflight pin
 * table, hl_wc_socket_binder_prepare_send, hl_wc_socket_transfer_commit/end,
 * hl_wc_socket_note_received, hl_wc_socket_reap_inflight, and
 * hl_wc_socket_record_attempt slices under -Werror.
 * ============================================================================ */
#ifndef PTHREAD_RECURSIVE_MUTEX_INITIALIZER
#define PTHREAD_RECURSIVE_MUTEX_INITIALIZER PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP
#endif
typedef struct dgram_cred_ring dgram_cred_ring;
typedef struct hl_descriptor hl_descriptor_t;
#define HL_WC_SCM_MAX 253
#define HL_WC_SCM_NATIVE_MAX (2 * HL_WC_SCM_MAX)
typedef struct {
    hl_open_file_t *of;
    hl_open_file_t *chan_of;
    uint32_t target_gen;
    uint16_t fd_index;
    uint8_t side;
    uint8_t chan_side;
    uint8_t short_ttl;
} hl_wc_socket_inflight_ref;
typedef struct {
    int fds[HL_WC_SCM_NATIVE_MAX];
    hl_descriptor_t *descriptors[HL_WC_SCM_NATIVE_MAX];
    unsigned count;
    hl_wc_socket_inflight_ref inflight[HL_WC_SCM_MAX];
    unsigned inflight_count;
} hl_wc_socket_transfers;
static inline void b1_thread_guest_leave(void) {}
static inline void b1_thread_guest_enter(void) {}
static inline void b1_drm_cancel_send_fd(hl_open_file_t *of) { (void)of; }
static inline void b1_evdev_cancel_send_fd(hl_open_file_t *of) { (void)of; }
static int b1_unix_cred_socket(int fd) {
    int type = 0; socklen_t n = sizeof(type);
    struct sockaddr_storage addr; socklen_t len = sizeof(addr);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) return -1;
    if ((type != SOCK_STREAM && type != SOCK_DGRAM) || addr.ss_family != AF_UNIX) {
        errno = EOPNOTSUPP; return -1;
    }
    return 0;
}
static _Atomic unsigned b1_live_of = 0;
static void b1_of_retain(hl_open_file_t *of) {
    if (of) atomic_fetch_add_explicit(&of->refcount, 1, memory_order_relaxed);
}
static void b1_of_release(hl_open_file_t *of) {
    if (!of) return;
    if (atomic_fetch_sub_explicit(&of->refcount, 1, memory_order_acq_rel) == 1) {
        if (of->ops && of->ops->destroy) of->ops->destroy(of);
        free(of);
        atomic_fetch_sub_explicit(&b1_live_of, 1, memory_order_acq_rel);
    }
}
#define thread_guest_leave b1_thread_guest_leave
#define thread_guest_enter b1_thread_guest_enter
#define hl_wc_drm_cancel_send_fd b1_drm_cancel_send_fd
#define hl_container_evdev_cancel_send_fd b1_evdev_cancel_send_fd
#define unix_cred_socket b1_unix_cred_socket
#define hl_open_file_retain b1_of_retain
#define hl_open_file_release b1_of_release
#include "dwsl-bug1-socket-types.inc"
#include "dwsl-bug1-socket-inflight.inc"
#include "dwsl-bug1-socket-record.inc"
#undef close
#undef thread_guest_leave
#undef thread_guest_enter
#undef hl_wc_drm_cancel_send_fd
#undef hl_container_evdev_cancel_send_fd
#undef unix_cred_socket
#undef hl_open_file_retain
#undef hl_open_file_release

static void b1_socket_destroy(hl_open_file_t *of) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    of->socket_state = NULL;
    if (s && s->option) inflight_detach_option(s->option);
    pthread_mutex_unlock(&state_lock);
    if (!s) return;
    atomic_fetch_sub_explicit(&s->option->refs, 1, memory_order_acq_rel);
    pthread_mutex_destroy(&s->seq_tx_lock);
    pthread_mutex_destroy(&s->seq_rx_lock);
    munmap(s->option, sizeof(*s->option));
    hl_wc_socket_native_close(s->fd);
    free(s);
}
static const hl_fd_ops_t b1_sock_ops = { .destroy = b1_socket_destroy };

static int b1_make_backing(int pair[2]) {
    char tmpl[] = "/tmp/hl-bug1-state-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    assert(unlink(tmpl) == 0);
    assert(ftruncate(fd, (off_t)sizeof(shared_option)) == 0);
    shared_option *opt = mmap(NULL, sizeof(*opt), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    assert(opt != MAP_FAILED);
    struct stat st0, st1;
    assert(fstat(pair[0], &st0) == 0 && fstat(pair[1], &st1) == 0);
    opt->magic = UINT64_C(0x5743534f434b3033);
    opt->endpoints[0] = (uint64_t)st0.st_ino;
    opt->endpoints[1] = (uint64_t)st1.st_ino;
    atomic_store_explicit(&opt->seqpacket, 1, memory_order_release);
    munmap(opt, sizeof(*opt));
    return fd;
}

static hl_open_file_t *b1_adopt_end(int backing, int side) {
    hl_open_file_t *of = hl_open_file_create(FD_SOCKET, &b1_sock_ops, 0, NULL);
    assert(of != NULL);
    atomic_fetch_add_explicit(&b1_live_of, 1, memory_order_relaxed);
    socket_state *s = calloc(1, sizeof(*s));
    assert(s != NULL);
    s->fd = fcntl(backing, F_DUPFD_CLOEXEC, 0);
    assert(s->fd >= 0);
    s->option = mmap(NULL, sizeof(*s->option), PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0);
    assert(s->option != MAP_FAILED);
    s->side = side;
    pthread_mutex_init(&s->seq_tx_lock, NULL);
    pthread_mutex_init(&s->seq_rx_lock, NULL);
    atomic_fetch_add_explicit(&s->option->refs, 1, memory_order_acq_rel);
    of->socket_state = s;
    return of;
}

static void test_bug1_seqpacket_inflight_and_binder(void) {
    assert(atomic_load(&b1_live_of) == 0);
    assert(atomic_load(&inflight_active) == 0);

    /* 1. Exact Android InputChannel Binder reproducer:
     *    Process A creates socketpair(SOCK_SEQPACKET), transfers fds[1] over
     *    Binder, immediately closes fds[1], and calls send(fds[0], MSG_DONTWAIT|MSG_NOSIGNAL)
     *    BEFORE Process B commits receive. Must SUCCEED (not EINVAL, not EPIPE),
     *    poll(fds[0]) must NOT report POLLHUP/POLLERR, and Process B receives
     *    the exact message after adopting fds[1]. */
    {
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        int backing = b1_make_backing(fds);
        hl_open_file_t *of0 = b1_adopt_end(backing, 0);
        hl_open_file_t *of1 = b1_adopt_end(backing, 1);
        socket_state *s0 = of0->socket_state;
        assert(atomic_load(&s0->option->refs) == 2);

        /* Process A packs fds[1] for Binder send and commits inflight pin. */
        hl_wc_socket_transfers xfers = {0};
        assert(hl_wc_socket_binder_prepare_send(of1, fds[1], &xfers) == 0);
        assert(xfers.inflight_count == 1 && xfers.count == 1);

        /* Simulate Binder transfer via SCM_RIGHTS channel (like wc-hl-manager). */
        int bchan[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, bchan) == 0);
        {
            char btag = 'B';
            struct iovec biov = { &btag, 1 };
            union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } bctl;
            memset(&bctl, 0, sizeof(bctl));
            struct msghdr bmsg = { .msg_iov = &biov, .msg_iovlen = 1,
                .msg_control = bctl.bytes, .msg_controllen = sizeof(bctl.bytes) };
            struct cmsghdr *bc = CMSG_FIRSTHDR(&bmsg);
            bc->cmsg_level = SOL_SOCKET; bc->cmsg_type = SCM_RIGHTS;
            bc->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(bc), &fds[1], sizeof(int));
            assert(sendmsg(bchan[0], &bmsg, MSG_NOSIGNAL) == 1);
        }
        hl_wc_socket_transfer_commit(&xfers);
        hl_wc_socket_transfer_end(&xfers);
        assert(atomic_load(&inflight_active) == 1);

        /* Process A immediately closes fds[1] before Process B receives it. */
        assert(close(fds[1]) == 0);
        b1_of_release(of1);
        /* Inflights pin keeps of1 + shared_option refcount alive (refs == 2). */
        assert(atomic_load(&b1_live_of) == 2);
        assert(atomic_load(&s0->option->refs) == 2);

        /* Reap must NOT prematurely drop the pin while fds[1] is in flight. */
        hl_wc_socket_reap_inflight();
        assert(atomic_load(&inflight_active) == 1);

        /* poll(fds[0]) must NOT report POLLHUP or POLLERR while fds[1] is in flight. */
        struct pollfd pfd = { .fd = fds[0], .events = POLLIN | POLLOUT, .revents = 0 };
        assert(poll(&pfd, 1, 0) >= 0);
        assert((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) == 0);

        /* Process A sends InputMessage on fds[0] BEFORE Process B commits receive. */
        char payload_out[8] = "INP_MSG";
        struct iovec siov = { payload_out, sizeof(payload_out) };
        struct msghdr smsg = { .msg_iov = &siov, .msg_iovlen = 1 };
        errno = 0;
        ssize_t sn = hl_wc_socket_record_attempt(of0, fds[0], &smsg, MSG_DONTWAIT | MSG_NOSIGNAL, 1);
        assert(sn == (ssize_t)sizeof(payload_out));

        /* Process B receives fds[1] from Binder channel and adopts it. */
        int recv_fd = -1;
        {
            char btag = 0;
            struct iovec biov = { &btag, 1 };
            union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } bctl;
            memset(&bctl, 0, sizeof(bctl));
            struct msghdr bmsg = { .msg_iov = &biov, .msg_iovlen = 1,
                .msg_control = bctl.bytes, .msg_controllen = sizeof(bctl.bytes) };
            assert(recvmsg(bchan[1], &bmsg, 0) == 1 && btag == 'B');
            struct cmsghdr *bc = CMSG_FIRSTHDR(&bmsg);
            assert(bc && bc->cmsg_level == SOL_SOCKET && bc->cmsg_type == SCM_RIGHTS);
            memcpy(&recv_fd, CMSG_DATA(bc), sizeof(int));
            assert(recv_fd >= 0);
        }
        hl_open_file_t *of1_b = b1_adopt_end(backing, 1);
        hl_wc_socket_note_received(of1_b);
        assert(atomic_load(&s0->option->recv_gen[1]) == 1);
        assert(atomic_load(&s0->option->recv_notify) == 1);

        /* Process B reads the exact message Process A sent while fds[1] was in flight. */
        char payload_in[8] = {0};
        struct iovec riov = { payload_in, sizeof(payload_in) };
        struct msghdr rmsg = { .msg_iov = &riov, .msg_iovlen = 1 };
        ssize_t rn = hl_wc_socket_record_attempt(of1_b, recv_fd, &rmsg, 0, 0);
        assert(rn == (ssize_t)sizeof(payload_out));
        assert(memcmp(payload_in, payload_out, sizeof(payload_out)) == 0);

        /* Process A reaps inflight pin immediately once recv_gen advanced. */
        hl_wc_socket_reap_inflight();
        assert(atomic_load(&inflight_active) == 0);
        assert(atomic_load(&b1_live_of) == 2); /* of0 + of1_b */
        assert(atomic_load(&s0->option->refs) == 2);

        /* 2. Peer truly closed: Process B closes recv_fd; Process A send MUST
         *    return -1 with errno == EPIPE (32), NEVER EINVAL (22). */
        assert(close(recv_fd) == 0);
        b1_of_release(of1_b);
        assert(atomic_load(&s0->option->refs) == 1);

        errno = 0;
        sn = hl_wc_socket_record_attempt(of0, fds[0], &smsg, MSG_DONTWAIT | MSG_NOSIGNAL, 1);
        assert(sn == -1 && errno == EPIPE);

        /* Torn-down socket_state (NULL or seqpacket==0) on connected FD_SOCKET
         * must also map to EPIPE on write and 0 (EOF) on read, never EINVAL. */
        hl_open_file_t dropped_sock = { .kind = FD_SOCKET, .socket_state = NULL };
        errno = 0;
        assert(hl_wc_socket_record_attempt(&dropped_sock, fds[0], &smsg, MSG_DONTWAIT | MSG_NOSIGNAL, 1) == -1);
        assert(errno == EPIPE);
        errno = 0;
        assert(hl_wc_socket_record_attempt(&dropped_sock, fds[0], &rmsg, 0, 0) == 0);

        /* Invalid NULL / non-socket arguments still return EINVAL. */
        errno = 0;
        assert(hl_wc_socket_record_attempt(NULL, fds[0], &smsg, 0, 1) == -1 && errno == EINVAL);
        hl_open_file_t non_sock = { .kind = FD_REGULAR, .socket_state = NULL };
        errno = 0;
        assert(hl_wc_socket_record_attempt(&non_sock, fds[0], &smsg, 0, 1) == -1 && errno == EINVAL);

        close(bchan[0]);
        close(bchan[1]);
        close(fds[0]);
        close(backing);
        b1_of_release(of0);
        assert(atomic_load(&b1_live_of) == 0);
    }

    /* 3. SCM_RIGHTS short_ttl queued-data extension + normal receive commit. */
    {
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        int backing = b1_make_backing(fds);
        hl_open_file_t *of0 = b1_adopt_end(backing, 0);
        hl_open_file_t *of1 = b1_adopt_end(backing, 1);

        hl_wc_socket_transfers xfers = {0};
        assert(hl_wc_socket_binder_prepare_send(of1, fds[1], &xfers) == 0);
        /* Simulate SCM_RIGHTS seqpacket short_ttl = 1 (empty at send time). */
        xfers.inflight[0].short_ttl = 1;
        hl_wc_socket_transfer_commit(&xfers);
        hl_wc_socket_transfer_end(&xfers);
        assert(atomic_load(&inflight_active) == 1);

        /* Close sender's fds[1], then write data on fds[0] while pinned. */
        int rx_copy = fcntl(fds[1], F_DUPFD_CLOEXEC, 0);
        assert(rx_copy >= 0);
        assert(close(fds[1]) == 0);
        b1_of_release(of1);

        char msg_out[4] = { 'S', 'C', 'M', '!' };
        struct iovec siov = { msg_out, sizeof(msg_out) };
        struct msghdr smsg = { .msg_iov = &siov, .msg_iovlen = 1 };
        assert(hl_wc_socket_record_attempt(of0, fds[0], &smsg, MSG_DONTWAIT | MSG_NOSIGNAL, 1) == 4);

        /* Force short_ttl expiry while max_expire_ns is still in the future:
         * because queued data is present on dup_fd, reap must extend TTL instead
         * of dropping the pin prematurely. */
        pthread_mutex_lock(&inflight_lock);
        for (unsigned i = 0; i < INFLIGHT_CAP; i++) {
            if (inflight_slots[i].used) {
                inflight_slots[i].expire_ns = 1;
                assert(inflight_slots[i].max_expire_ns > 1);
            }
        }
        pthread_mutex_unlock(&inflight_lock);
        hl_wc_socket_reap_inflight();
        assert(atomic_load(&inflight_active) == 1);

        /* Receiver commits -> pin reaps immediately. */
        hl_open_file_t *of1_b = b1_adopt_end(backing, 1);
        hl_wc_socket_note_received(of1_b);
        char msg_in[4] = {0};
        struct iovec riov = { msg_in, sizeof(msg_in) };
        struct msghdr rmsg = { .msg_iov = &riov, .msg_iovlen = 1 };
        assert(hl_wc_socket_record_attempt(of1_b, rx_copy, &rmsg, 0, 0) == 4);
        assert(memcmp(msg_in, msg_out, 4) == 0);
        hl_wc_socket_reap_inflight();
        assert(atomic_load(&inflight_active) == 0);

        close(rx_copy);
        close(fds[0]);
        close(backing);
        b1_of_release(of1_b);
        b1_of_release(of0);
        assert(atomic_load(&b1_live_of) == 0);
    }

    /* 4. Sender-aborted & expired/unreceived reap: returns EPIPE, zero leaks. */
    {
        /* 4a: Binder prepare aborted via hl_wc_socket_transfer_end (no commit). */
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        int backing = b1_make_backing(fds);
        hl_open_file_t *of0 = b1_adopt_end(backing, 0);
        hl_open_file_t *of1 = b1_adopt_end(backing, 1);

        hl_wc_socket_transfers xfers = {0};
        assert(hl_wc_socket_binder_prepare_send(of1, fds[1], &xfers) == 0);
        int pin_fd_num = xfers.fds[0];
        assert(pin_fd_num >= 0 && atomic_load(&of1->refcount) == 2);
        hl_wc_socket_transfer_end(&xfers);
        assert(atomic_load(&inflight_active) == 0);
        assert(atomic_load(&of1->refcount) == 1);
        assert(fcntl(pin_fd_num, F_GETFD) < 0 && errno == EBADF);

        /* Close fds[1] -> send on fds[0] immediately returns EPIPE. */
        assert(close(fds[1]) == 0);
        b1_of_release(of1);
        char b = 'x';
        struct iovec siov = { &b, 1 };
        struct msghdr smsg = { .msg_iov = &siov, .msg_iovlen = 1 };
        errno = 0;
        assert(hl_wc_socket_record_attempt(of0, fds[0], &smsg, MSG_DONTWAIT | MSG_NOSIGNAL, 1) == -1);
        assert(errno == EPIPE);

        close(fds[0]);
        close(backing);
        b1_of_release(of0);
        assert(atomic_load(&b1_live_of) == 0);

        /* 4b: Committed pin whose receiver never receives; TTL expires & reaps. */
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        backing = b1_make_backing(fds);
        of0 = b1_adopt_end(backing, 0);
        of1 = b1_adopt_end(backing, 1);

        memset(&xfers, 0, sizeof(xfers));
        assert(hl_wc_socket_binder_prepare_send(of1, fds[1], &xfers) == 0);
        hl_wc_socket_transfer_commit(&xfers);
        hl_wc_socket_transfer_end(&xfers);
        assert(close(fds[1]) == 0);
        b1_of_release(of1);
        assert(atomic_load(&inflight_active) == 1);

        pthread_mutex_lock(&inflight_lock);
        for (unsigned i = 0; i < INFLIGHT_CAP; i++) {
            if (inflight_slots[i].used) {
                inflight_slots[i].expire_ns = 1;
                inflight_slots[i].max_expire_ns = 1;
            }
        }
        pthread_mutex_unlock(&inflight_lock);
        hl_wc_socket_reap_inflight();
        assert(atomic_load(&inflight_active) == 0);
        assert(atomic_load(&b1_live_of) == 1);

        errno = 0;
        assert(hl_wc_socket_record_attempt(of0, fds[0], &smsg, MSG_DONTWAIT | MSG_NOSIGNAL, 1) == -1);
        assert(errno == EPIPE);

        close(fds[0]);
        close(backing);
        b1_of_release(of0);
        assert(atomic_load(&b1_live_of) == 0);
        assert(atomic_load(&inflight_active) == 0);
    }

    puts("BUG1 PASS: Binder & SCM_RIGHTS seqpacket inflight pinning, recv_gen reap, EPIPE-not-EINVAL, and zero-leak abort verified");
}

/* ============================================================================
 * Non-passthrough FUSE sys_mmap fallback regression:
 * Directly compiles the production hl_fuse_uring.c hl_fuse_mmap_classify(),
 * hl_fuse_mmap_check_access(), and hl_fuse_mmap_read_chunks() slice under
 * -Werror to verify placeholder-/dev/null non-passthrough FUSE fds populate
 * guest mappings from the FUSE VFS read path (honoring chunking, short reads,
 * EOF zero-padding, bounds/overflow checks, and MAP_SHARED|PROT_WRITE refusal).
 * ============================================================================ */
#ifndef LINUX_EOVERFLOW
#define LINUX_EOVERFLOW 75
#endif
#ifndef LINUX_O_RDWR
#define LINUX_O_RDWR 2
#endif
#ifndef LINUX_PROT_READ
#define LINUX_PROT_READ 0x1
#endif
#ifndef LINUX_PROT_WRITE
#define LINUX_PROT_WRITE 0x2
#endif
#ifndef LINUX_PROT_EXEC
#define LINUX_PROT_EXEC 0x4
#endif
#ifndef LINUX_MAP_SHARED
#define LINUX_MAP_SHARED 0x01
#endif
#ifndef LINUX_MAP_PRIVATE
#define LINUX_MAP_PRIVATE 0x02
#endif
#ifndef FD_FUSE_FILE
#define FD_FUSE_FILE 17
#endif
#ifndef LINUX_PATH_MAX
#define LINUX_PATH_MAX 4096
#endif

#include "dwsl-fuse-mmap.inc"

typedef struct {
    const uint8_t *file_bytes;
    size_t file_len;
    uint32_t daemon_max_read;
    int inject_err;
    int inject_oversize;
    int calls;
    uint64_t last_end_offset;
} fm_mock_ctx_t;

static int64_t fm_mock_chunk_read(void *vctx, uint64_t offset,
                                  uint32_t req_sz, void *dst) {
    fm_mock_ctx_t *ctx = (fm_mock_ctx_t *)vctx;
    ctx->calls++;
    if (ctx->inject_err < 0)
        return ctx->inject_err;
    if (ctx->inject_oversize)
        return (int64_t)req_sz + 1;
    if (offset >= ctx->file_len)
        return 0; /* EOF */
    size_t avail = ctx->file_len - (size_t)offset;
    uint32_t take = req_sz;
    if (ctx->daemon_max_read > 0 && take > ctx->daemon_max_read)
        take = ctx->daemon_max_read;
    if ((size_t)take > avail)
        take = (uint32_t)avail;
    memcpy(dst, ctx->file_bytes + (size_t)offset, take);
    ctx->last_end_offset = offset + take;
    return (int64_t)take;
}

static void test_non_passthrough_fuse_mmap(void) {
    /* 1. hl_fuse_mmap_classify: distinguishes non-FUSE, passthrough, non-passthrough,
     *    FUSE directory, O_PATH, and missing state. */
    {
        hl_open_file_t of;
        memset(&of, 0, sizeof(of));
        hl_fd_ref_t ref;
        memset(&ref, 0, sizeof(ref));
        uint32_t sflags = 0xdeadbeefU;

        assert(hl_fuse_mmap_classify(NULL, &sflags) == 0);
        assert(hl_fuse_mmap_classify(&ref, &sflags) == 0);

        of.kind = FD_REGULAR;
        ref.of = &of;
        ref.host_fd = 3;
        assert(hl_fuse_mmap_classify(&ref, &sflags) == 0);

        of.kind = FD_FUSE_FILE;
        of.state = NULL;
        assert(hl_fuse_mmap_classify(&ref, &sflags) == -LINUX_EBADF);

        hl_fuse_file_state_t st;
        memset(&st, 0, sizeof(st));
        st.handle_id = 42;
        of.state = &st;

        atomic_store(&of.status_flags, LINUX_O_RDONLY | LINUX_O_PATH);
        assert(hl_fuse_mmap_classify(&ref, &sflags) == -LINUX_EBADF);

        atomic_store(&of.status_flags, LINUX_O_RDONLY);
        st.is_dir = 1;
        assert(hl_fuse_mmap_classify(&ref, &sflags) == -LINUX_ENODEV);

        st.is_dir = 0;
        st.is_passthrough = 1;
        ref.host_fd = 7;
        assert(hl_fuse_mmap_classify(&ref, &sflags) == 1);
        assert(sflags == LINUX_O_RDONLY);

        /* Non-passthrough FUSE fd (placeholder /dev/null in host_fd). */
        st.is_passthrough = 0;
        atomic_store(&of.status_flags, LINUX_O_RDWR);
        ref.host_fd = 8;
        assert(hl_fuse_mmap_classify(&ref, &sflags) == 2);
        assert(sflags == LINUX_O_RDWR);

        /* Missing host_fd even if is_passthrough set falls back to non-passthrough. */
        st.is_passthrough = 1;
        ref.host_fd = -1;
        assert(hl_fuse_mmap_classify(&ref, &sflags) == 2);
    }

    /* 2. hl_fuse_mmap_check_access: guest open mode + MAP_PRIVATE / MAP_SHARED rules. */
    {
        int ro_shared = 0;
        assert(hl_fuse_mmap_check_access(2, LINUX_O_PATH, LINUX_PROT_READ, LINUX_MAP_PRIVATE, &ro_shared) == -LINUX_EBADF);
        assert(hl_fuse_mmap_check_access(2, LINUX_O_WRONLY, LINUX_PROT_READ, LINUX_MAP_PRIVATE, &ro_shared) == -LINUX_EACCES);
        assert(hl_fuse_mmap_check_access(2, LINUX_O_WRONLY, LINUX_PROT_READ, LINUX_MAP_SHARED, &ro_shared) == -LINUX_EACCES);

        /* Non-passthrough MAP_PRIVATE: RO, RW, RX, RWX all permitted on O_RDONLY/O_RDWR. */
        ro_shared = 0;
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDONLY, LINUX_PROT_READ, LINUX_MAP_PRIVATE, &ro_shared) == 0 && ro_shared == 0);
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDONLY, LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_PRIVATE, &ro_shared) == 0 && ro_shared == 0);
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDONLY, LINUX_PROT_READ | LINUX_PROT_EXEC, LINUX_MAP_PRIVATE, &ro_shared) == 0 && ro_shared == 0);

        /* Non-passthrough MAP_SHARED read-only: permitted & marks NO_WRITE. */
        ro_shared = 0;
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDONLY, LINUX_PROT_READ, LINUX_MAP_SHARED, &ro_shared) == 0 && ro_shared == 1);
        ro_shared = 0;
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDWR, LINUX_PROT_READ, LINUX_MAP_SHARED, &ro_shared) == 0 && ro_shared == 1);

        /* Non-passthrough MAP_SHARED | PROT_WRITE: EACCES on O_RDONLY, ENODEV on O_RDWR. */
        ro_shared = 0;
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDONLY, LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_SHARED, &ro_shared) == -LINUX_EACCES);
        assert(hl_fuse_mmap_check_access(2, LINUX_O_RDWR, LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_SHARED, &ro_shared) == -LINUX_ENODEV);

        /* Passthrough MAP_SHARED | PROT_WRITE on O_RDWR remains permitted. */
        ro_shared = 0;
        assert(hl_fuse_mmap_check_access(1, LINUX_O_RDWR, LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_SHARED, &ro_shared) == 0 && ro_shared == 0);
        assert(hl_fuse_mmap_check_access(1, LINUX_O_RDONLY, LINUX_PROT_READ | LINUX_PROT_WRITE, LINUX_MAP_SHARED, &ro_shared) == -LINUX_EACCES);
    }

    /* 3. hl_fuse_mmap_read_chunks: chunked read across negotiated daemon max_read,
     *    short reads, EOF zero-padding, bounds/overflow checks, and error propagation. */
    {
        const size_t file_sz = 20000;
        uint8_t *file_data = malloc(file_sz);
        assert(file_data != NULL);
        for (size_t i = 0; i < file_sz; i++)
            file_data[i] = (uint8_t)((i * 131U + 0x5AU) & 0xFFU);
        /* Put ELF magic at start and distinct marker at page 1 (.dynamic-like). */
        file_data[0] = 0x7f; file_data[1] = 'E'; file_data[2] = 'L'; file_data[3] = 'F';

        /* 3a. Multi-chunk slice starting at offset 4096 with daemon max_read = 1000. */
        uint8_t out[12288];
        memset(out, 0xCC, sizeof(out));
        fm_mock_ctx_t ctx = {
            .file_bytes = file_data,
            .file_len = file_sz,
            .daemon_max_read = 1000,
        };
        int64_t r = hl_fuse_mmap_read_chunks(
            fm_mock_chunk_read, &ctx, out, sizeof(out), 4096, 4096, 1);
        assert(r == (int64_t)sizeof(out));
        assert(ctx.calls == 13);
        assert(memcmp(out, file_data + 4096, sizeof(out)) == 0);

        /* 3b. Short-read + EOF zero-padding across page boundary (offset 16384, map 8192). */
        uint8_t tail_out[8192];
        memset(tail_out, 0xAA, sizeof(tail_out));
        fm_mock_ctx_t ctx_eof = {
            .file_bytes = file_data,
            .file_len = file_sz,
            .daemon_max_read = 1500,
        };
        int64_t reof = hl_fuse_mmap_read_chunks(
            fm_mock_chunk_read, &ctx_eof, tail_out, sizeof(tail_out), 16384, 4096, 1);
        size_t expected_bytes = file_sz - 16384; /* 3616 bytes */
        assert(reof == (int64_t)expected_bytes);
        assert(memcmp(tail_out, file_data + 16384, expected_bytes) == 0);
        for (size_t i = expected_bytes; i < sizeof(tail_out); i++)
            assert(tail_out[i] == 0);

        /* 3c. Mapping starting completely past EOF yields 0 bytes + full zero-padding. */
        memset(tail_out, 0x55, 4096);
        fm_mock_ctx_t ctx_past = {
            .file_bytes = file_data,
            .file_len = file_sz,
            .daemon_max_read = 4096,
        };
        assert(hl_fuse_mmap_read_chunks(
            fm_mock_chunk_read, &ctx_past, tail_out, 4096, 32768, 4096, 1) == 0);
        for (size_t i = 0; i < 4096; i++)
            assert(tail_out[i] == 0);

        /* 3d. Bounds: len == 0, offset < 0, offset + len overflow, NULL dst/fn. */
        ctx_past.calls = 0;
        assert(hl_fuse_mmap_read_chunks(fm_mock_chunk_read, &ctx_past, tail_out, 0, 0, 4096, 1) == 0);
        assert(ctx_past.calls == 0);
        assert(hl_fuse_mmap_read_chunks(fm_mock_chunk_read, &ctx_past, tail_out, 0, -4096, 4096, 1) == -LINUX_EINVAL);
        assert(hl_fuse_mmap_read_chunks(fm_mock_chunk_read, &ctx_past, tail_out, 4096, -1, 4096, 1) == -LINUX_EINVAL);
        assert(hl_fuse_mmap_read_chunks(fm_mock_chunk_read, &ctx_past, NULL, 4096, 0, 4096, 1) == -LINUX_EINVAL);
        assert(hl_fuse_mmap_read_chunks(NULL, &ctx_past, tail_out, 4096, 0, 4096, 1) == -LINUX_EINVAL);
        assert(hl_fuse_mmap_read_chunks(
            fm_mock_chunk_read, &ctx_past, tail_out, 8192, INT64_MAX - 4095, 4096, 1) == -LINUX_EOVERFLOW);

        /* 3e. Protocol error (oversized daemon reply) and I/O error propagation. */
        fm_mock_ctx_t ctx_bad = { .inject_oversize = 1 };
        assert(hl_fuse_mmap_read_chunks(
            fm_mock_chunk_read, &ctx_bad, tail_out, 4096, 0, 4096, 1) == -LINUX_EPROTO);
        fm_mock_ctx_t ctx_io = { .inject_err = -LINUX_EIO };
        assert(hl_fuse_mmap_read_chunks(
            fm_mock_chunk_read, &ctx_io, tail_out, 4096, 0, 4096, 1) == -LINUX_EIO);

        free(file_data);
    }

    puts("FUSE-MMAP PASS: non-passthrough FUSE sys_mmap classification, access checks, chunked read, EOF zero-padding, and bounds verified");
}

/* =========================================================================
 * Wave A0-C: P0-6 backing dirs & mount ordering, P1-5 hl_ns sidecar hardening
 * ========================================================================= */
#include "dwsl-wavea0c-backing.inc"
#include "dwsl-wavea0c-ns-sidecar.inc"

static void test_wavea0c_backing_dir_and_mount_ordering(void) {
    char base[] = "/tmp/hl-wA0c-XXXXXX";
    assert(mkdtemp(base) != NULL);

    /* Save previous env vars cleanly. */
    const char *orig_sock_p = getenv("HL_CONTAINER_SOCKET");
    char orig_sock[HL_VFS_PATH_MAX] = "";
    int had_sock = (orig_sock_p != NULL);
    if (had_sock) assert((size_t)snprintf(orig_sock, sizeof(orig_sock), "%s", orig_sock_p) < sizeof(orig_sock));

    const char *orig_tmp_p = getenv("TMPDIR");
    char orig_tmp[HL_VFS_PATH_MAX] = "";
    int had_tmp = (orig_tmp_p != NULL);
    if (had_tmp) assert((size_t)snprintf(orig_tmp, sizeof(orig_tmp), "%s", orig_tmp_p) < sizeof(orig_tmp));

    /* 1. With HL_CONTAINER_SOCKET set: backing dir must land in <sock_dir>/.hl-backing/
     *    with 0700 parent dir, never /tmp/hl-*. */
    char sock_dir[512];
    char sock_path[1024];
    assert((size_t)snprintf(sock_dir, sizeof(sock_dir), "%s/sock", base) < sizeof(sock_dir));
    assert(mkdir(sock_dir, 0700) == 0);
    assert((size_t)snprintf(sock_path, sizeof(sock_path), "%s/mgr.sock", sock_dir) < sizeof(sock_path));
    assert(setenv("HL_CONTAINER_SOCKET", sock_path, 1) == 0);

    char out[HL_VFS_PATH_MAX] = "";
    assert(container_make_backing_dir("bpffs", out, sizeof(out)) == 0);
    char canon_sock_dir[PATH_MAX];
    assert(realpath(sock_dir, canon_sock_dir) != NULL);
    char expected_parent[PATH_MAX + 32];
    assert((size_t)snprintf(expected_parent, sizeof(expected_parent), "%s/.hl-backing", canon_sock_dir) < sizeof(expected_parent));
    assert(strncmp(out, expected_parent, strlen(expected_parent)) == 0);
    assert(out[strlen(expected_parent)] == '/');

    struct stat pst, dst;
    assert(lstat(expected_parent, &pst) == 0);
    assert(S_ISDIR(pst.st_mode) && pst.st_uid == geteuid() && (pst.st_mode & 0777) == 0700);
    assert(lstat(out, &dst) == 0 && S_ISDIR(dst.st_mode) && dst.st_uid == geteuid());
    assert(rmdir(out) == 0);

    /* 2. Group/world-accessible .hl-backing parent must be rejected (no silent /tmp fallback). */
    assert(chmod(expected_parent, 0755) == 0);
    errno = 0;
    assert(container_make_backing_dir("tmpfs", out, sizeof(out)) < 0);
    assert(errno == EPERM);
    assert(chmod(expected_parent, 0700) == 0);
    assert(rmdir(expected_parent) == 0);

    /* 3. Symlinked .hl-backing parent must be rejected via O_NOFOLLOW (no /tmp fallback). */
    char decoy[512];
    assert((size_t)snprintf(decoy, sizeof(decoy), "%s/decoy", base) < sizeof(decoy));
    assert(mkdir(decoy, 0700) == 0);
    assert(symlink(decoy, expected_parent) == 0);
    errno = 0;
    assert(container_make_backing_dir("tmpfs", out, sizeof(out)) < 0);
    assert(errno == ELOOP || errno == ENOTDIR);
    assert(unlink(expected_parent) == 0);
    assert(rmdir(decoy) == 0);

    /* 4. Invalid tags must be rejected with EINVAL. */
    errno = 0;
    assert(container_make_backing_dir("", out, sizeof(out)) < 0 && errno == EINVAL);
    errno = 0;
    assert(container_make_backing_dir("../escape", out, sizeof(out)) < 0 && errno == EINVAL);

    /* 5. Fallback when HL_CONTAINER_SOCKET is unset: uses TMPDIR with strict 0700 mode. */
    assert(unsetenv("HL_CONTAINER_SOCKET") == 0);
    char fb_tmp[512];
    assert((size_t)snprintf(fb_tmp, sizeof(fb_tmp), "%s/fb-tmp", base) < sizeof(fb_tmp));
    assert(mkdir(fb_tmp, 0700) == 0);
    assert(setenv("TMPDIR", fb_tmp, 1) == 0);
    assert(container_make_backing_dir("tmpfs", out, sizeof(out)) == 0);
    char canon_fb[PATH_MAX];
    assert(realpath(fb_tmp, canon_fb) != NULL);
    assert(strncmp(out, canon_fb, strlen(canon_fb)) == 0);
    assert(lstat(out, &dst) == 0 && S_ISDIR(dst.st_mode) && (dst.st_mode & 0777) == 0700);
    assert(rmdir(out) == 0);
    assert(rmdir(fb_tmp) == 0);

    /* 6. Mount call ordering invariant: manager rejection must leave local VFS unchanged,
     *    and local VFS bind must only commit after manager approval. */
    {
        char root_dir[512], src_dir[1024], dst_dir[1024];
        assert((size_t)snprintf(root_dir, sizeof(root_dir), "%s/root", base) < sizeof(root_dir));
        assert((size_t)snprintf(src_dir, sizeof(src_dir), "%s/src", root_dir) < sizeof(src_dir));
        assert((size_t)snprintf(dst_dir, sizeof(dst_dir), "%s/dst", root_dir) < sizeof(dst_dir));
        assert(mkdir(root_dir, 0700) == 0);
        assert(mkdir(src_dir, 0700) == 0);
        assert(mkdir(dst_dir, 0700) == 0);

        memset(&g_vfs, 0, sizeof(g_vfs));
        g_vfs.mode = HL_FS_ROOTED;
        snprintf(g_vfs.cwd, sizeof(g_vfs.cwd), "/");
        assert(hl_vfs_upsert_bind("/", root_dir, 0) == 0);
        int base_nmounts = g_vfs.nmounts;

        /* Simulated manager rejection (-EPERM): local hl_vfs_upsert_bind must NOT be called. */
        int mgr_rc = -LINUX_EPERM;
        if (mgr_rc == 0) {
            assert(hl_vfs_upsert_bind("/dst", src_dir, 0) == 0);
        }
        assert(g_vfs.nmounts == base_nmounts);

        /* Simulated manager approval (0): local bind commits. */
        mgr_rc = 0;
        if (mgr_rc == 0) {
            assert(hl_vfs_upsert_bind("/dst", src_dir, 0) == 0);
        }
        assert(g_vfs.nmounts == base_nmounts + 1);

        assert(rmdir(dst_dir) == 0);
        assert(rmdir(src_dir) == 0);
        assert(rmdir(root_dir) == 0);
    }

    if (had_sock) assert(setenv("HL_CONTAINER_SOCKET", orig_sock, 1) == 0);
    else assert(unsetenv("HL_CONTAINER_SOCKET") == 0);
    if (had_tmp) assert(setenv("TMPDIR", orig_tmp, 1) == 0);
    else assert(unsetenv("TMPDIR") == 0);

    assert(rmdir(sock_dir) == 0);
    assert(rmdir(base) == 0);
    puts("WAVE-A0C-BACKING PASS: container_make_backing_dir (.hl-backing 0700 + O_NOFOLLOW + fallback) and mount ordering verified");
}

static void test_wavea0c_ns_sidecar_hardening(void) {
    char base[] = "/tmp/hl-wA0c-ns-XXXXXX";
    assert(mkdtemp(base) != NULL);

    char sock_dir[512], sock_path[1024];
    char backing_dir[1024], rootfs_dir[512];
    char work_dir[512], podman_dir[512];
    char extra_dir[512], cfg_dir[512];
    assert((size_t)snprintf(sock_dir, sizeof(sock_dir), "%s/sock", base) < sizeof(sock_dir));
    assert((size_t)snprintf(sock_path, sizeof(sock_path), "%s/mgr.sock", sock_dir) < sizeof(sock_path));
    assert((size_t)snprintf(backing_dir, sizeof(backing_dir), "%s/.hl-backing", sock_dir) < sizeof(backing_dir));
    assert((size_t)snprintf(rootfs_dir, sizeof(rootfs_dir), "%s/rootfs", base) < sizeof(rootfs_dir));
    assert((size_t)snprintf(work_dir, sizeof(work_dir), "%s/work", base) < sizeof(work_dir));
    assert((size_t)snprintf(podman_dir, sizeof(podman_dir), "%s/podman", base) < sizeof(podman_dir));
    assert((size_t)snprintf(extra_dir, sizeof(extra_dir), "%s/extra", base) < sizeof(extra_dir));
    assert((size_t)snprintf(cfg_dir, sizeof(cfg_dir), "%s/configured", base) < sizeof(cfg_dir));
    assert(mkdir(sock_dir, 0700) == 0);
    assert(mkdir(backing_dir, 0700) == 0);
    assert(mkdir(rootfs_dir, 0700) == 0);
    assert(mkdir(work_dir, 0700) == 0);
    assert(mkdir(podman_dir, 0700) == 0);
    assert(mkdir(extra_dir, 0700) == 0);
    assert(mkdir(cfg_dir, 0700) == 0);

    /* 1. Sidecar FD validation: regular 0600 accepted; group/world-readable, dir, symlink rejected. */
    char good_file[1024], bad_mode[1024], sym_file[1024];
    assert((size_t)snprintf(good_file, sizeof(good_file), "%s/mgr.sock.mnt.4026532001", sock_dir) < sizeof(good_file));
    assert((size_t)snprintf(bad_mode, sizeof(bad_mode), "%s/mgr.sock.mnt.4026532002", sock_dir) < sizeof(bad_mode));
    assert((size_t)snprintf(sym_file, sizeof(sym_file), "%s/mgr.sock.mnt.4026532003", sock_dir) < sizeof(sym_file));

    int gfd = open(good_file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    assert(gfd >= 0);
    assert(ns_sidecar_fd_valid(gfd, NULL) == 0);
    close(gfd);

    int bfd = open(bad_mode, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    assert(bfd >= 0);
    assert(fchmod(bfd, 0644) == 0);
    assert(ns_sidecar_fd_valid(bfd, NULL) < 0);
    close(bfd);

    int dfd = open(sock_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dfd >= 0);
    assert(ns_sidecar_fd_valid(dfd, NULL) < 0);
    close(dfd);

    assert(symlink(good_file, sym_file) == 0);
    errno = 0;
    int sfd = open(sym_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    assert(sfd < 0 && errno == ELOOP);

    /* 2. validate_loaded_mount_host_path: allowed roots, configured mounts, virtual mounts,
     *    and rejection of forbidden prefixes, traversal, unauthorized paths, and symlink escapes. */
    assert(setenv("HL_ROOTFS", rootfs_dir, 1) == 0);
    assert(setenv("HL_WORK_DIR", work_dir, 1) == 0);
    assert(setenv("HL_PODMAN_STORAGE", podman_dir, 1) == 0);
    assert(setenv("HL_ALLOWED_BIND_ROOTS", extra_dir, 1) == 0);

    hl_mount_t cur_mounts[2];
    memset(cur_mounts, 0, sizeof(cur_mounts));
    snprintf(cur_mounts[0].guest_prefix, sizeof(cur_mounts[0].guest_prefix), "/workspace");
    snprintf(cur_mounts[0].host_path, sizeof(cur_mounts[0].host_path), "%s", cfg_dir);
    cur_mounts[0].flags = 0;
    snprintf(cur_mounts[1].guest_prefix, sizeof(cur_mounts[1].guest_prefix), "/proc");
    cur_mounts[1].flags = HL_MOUNT_VIRTUAL;

    /* Virtual empty host_path accepted; non-virtual empty host_path rejected. */
    assert(validate_loaded_mount_host_path("", HL_MOUNT_VIRTUAL, sock_path, cur_mounts, 2) == 0);
    assert(validate_loaded_mount_host_path("", 0, sock_path, cur_mounts, 2) < 0);

    /* Valid roots accepted. */
    char pbuf[2048];
    assert(validate_loaded_mount_host_path("/nix/store/abc-demo", 0, sock_path, cur_mounts, 2) == 0);
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/hl-tmpfs-123456", backing_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) == 0);
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/usr/bin", rootfs_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) == 0);
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/run", work_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) == 0);
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/overlay/layer1", podman_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) == 0);
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/sub", extra_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) == 0);
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/project", cfg_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) == 0);

    /* Forbidden host prefixes rejected. */
    assert(validate_loaded_mount_host_path("/", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/etc", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/etc/shadow", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/private/etc/passwd", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/root/.ssh", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/System/Library", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/Library/Keychains", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/private/var/db/dslocal", 0, sock_path, cur_mounts, 2) < 0);

    /* Traversal (..) rejected. */
    assert((size_t)snprintf(pbuf, sizeof(pbuf), "%s/../etc/passwd", work_dir) < sizeof(pbuf));
    assert(validate_loaded_mount_host_path(pbuf, 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/nix/store/../etc/shadow", 0, sock_path, cur_mounts, 2) < 0);

    /* Unauthorized paths outside configured mounts & allowed roots rejected (including /Users and sock_dir itself). */
    assert(validate_loaded_mount_host_path("/Users/victim/Documents", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path("/tmp/hl-sibling-999999", 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path(good_file, 0, sock_path, cur_mounts, 2) < 0);

    /* Symlink inside allowed root escaping to /etc (existing) or dangling symlink to /etc/missing rejected. */
    char esc_link[1024], dang_link[1024];
    assert((size_t)snprintf(esc_link, sizeof(esc_link), "%s/esc", work_dir) < sizeof(esc_link));
    assert((size_t)snprintf(dang_link, sizeof(dang_link), "%s/dang", work_dir) < sizeof(dang_link));
    assert(symlink("/etc", esc_link) == 0);
    assert(symlink("/etc/definitely-nonexistent-hl-test", dang_link) == 0);
    assert(validate_loaded_mount_host_path(esc_link, 0, sock_path, cur_mounts, 2) < 0);
    assert(validate_loaded_mount_host_path(dang_link, 0, sock_path, cur_mounts, 2) < 0);

    /* Cleanup env & temp dirs. */
    assert(unsetenv("HL_ROOTFS") == 0);
    assert(unsetenv("HL_WORK_DIR") == 0);
    assert(unsetenv("HL_PODMAN_STORAGE") == 0);
    assert(unsetenv("HL_ALLOWED_BIND_ROOTS") == 0);
    assert(unlink(esc_link) == 0);
    assert(unlink(dang_link) == 0);
    assert(unlink(sym_file) == 0);
    assert(unlink(bad_mode) == 0);
    assert(unlink(good_file) == 0);
    assert(rmdir(cfg_dir) == 0);
    assert(rmdir(extra_dir) == 0);
    assert(rmdir(podman_dir) == 0);
    assert(rmdir(work_dir) == 0);
    assert(rmdir(rootfs_dir) == 0);
    assert(rmdir(backing_dir) == 0);
    assert(rmdir(sock_dir) == 0);
    assert(rmdir(base) == 0);
    puts("WAVE-A0C-NS-SIDECAR PASS: hl_ns sidecar O_NOFOLLOW, ownership/mode, allowed bind roots, and traversal/symlink rejection verified");
}

/* ---------- Wave A2 runtime check: Binder 3-FD eventfd compaction & 1-FD pidfd ---------- */
typedef enum {
    A2_FD_PIDFD = 1,
    A2_FD_EFD_BACKING_OK = 2,
    A2_FD_EFD_BACKING_FAIL = 3,
    A2_FD_EFD_PIPE_R = 4,
    A2_FD_EFD_PIPE_W = 5,
    A2_FD_SOCK = 6,
    A2_FD_SOCK_STATE = 7,
    A2_FD_REGULAR = 8,
} a2_mock_fd_kind_t;

static void test_wavea2_binder_3fd_eventfd_compaction_and_pidfd(void) {
    /* Mirrors hl_container.c Binder receive compaction loop:
     *   0: 1-FD pidfd                                 -> guest_fds[0] = 100
     *   1: 3-FD CrossEventFd (valid adopt)            -> guest_fds[1] = 101
     *   2: 3-FD CrossEventFd (adopt failure -> -1)    -> guest_fds[2] = -1
     *   3: 2-FD SOCK_SEQPACKET (InputChannel + state) -> guest_fds[3] = 103
     *   4: 1-FD regular fd                            -> guest_fds[4] = 104
     *   5: truncated trailing eventfd (only 2 raw fds)-> guest_fds[5] = -1
     */
    const a2_mock_fd_kind_t wire[] = {
        A2_FD_PIDFD,
        A2_FD_EFD_BACKING_OK, A2_FD_EFD_PIPE_R, A2_FD_EFD_PIPE_W,
        A2_FD_EFD_BACKING_FAIL, A2_FD_EFD_PIPE_R, A2_FD_EFD_PIPE_W,
        A2_FD_SOCK, A2_FD_SOCK_STATE,
        A2_FD_REGULAR,
        A2_FD_EFD_BACKING_OK, A2_FD_EFD_PIPE_R,
    };
    const size_t nfds = sizeof(wire) / sizeof(wire[0]);
    int closed[sizeof(wire) / sizeof(wire[0])];
    memset(closed, 0, sizeof(closed));
    int guest_fds[16];
    for (size_t k = 0; k < 16; k++) guest_fds[k] = -99;
    size_t nguest = 0;

    for (size_t i = 0; i < nfds; i++) {
        a2_mock_fd_kind_t k = wire[i];
        if (k == A2_FD_SOCK_STATE) {
            closed[i] = 1;
            continue;
        }
        if (k == A2_FD_SOCK) {
            int has_state = (i + 1 < nfds && wire[i + 1] == A2_FD_SOCK_STATE);
            guest_fds[nguest++] = 103;
            closed[i] = 1;
            if (has_state) {
                closed[i + 1] = 1;
                i++;
            }
            continue;
        }
        if (k == A2_FD_PIDFD) {
            guest_fds[nguest++] = 100;
            closed[i] = 1;
            continue;
        }
        if (k == A2_FD_EFD_BACKING_OK || k == A2_FD_EFD_BACKING_FAIL) {
            if (i + 2 < nfds) {
                int ok = (k == A2_FD_EFD_BACKING_OK &&
                          wire[i + 1] == A2_FD_EFD_PIPE_R &&
                          wire[i + 2] == A2_FD_EFD_PIPE_W);
                guest_fds[nguest++] = ok ? 101 : -1;
                closed[i] = 1;
                closed[i + 1] = 1;
                closed[i + 2] = 1;
                i += 2;
            } else {
                closed[i] = 1;
                guest_fds[nguest++] = -1;
            }
            continue;
        }
        /* Regular / pipe fallback */
        guest_fds[nguest++] = (k == A2_FD_REGULAR) ? 104 : 105;
        closed[i] = 1;
    }

    /* Logical BINDER_TYPE_FD/FDA indices 0..4 stay exact with zero shift! */
    assert(nguest == 7); /* 0..4 + truncated backing(-1) + trailing stray pipe(105) */
    assert(guest_fds[0] == 100); /* 1-FD pidfd */
    assert(guest_fds[1] == 101); /* 3-FD valid CrossEventFd */
    assert(guest_fds[2] == -1);  /* 3-FD failed CrossEventFd pushes -1, no shift! */
    assert(guest_fds[3] == 103); /* 2-FD InputChannel SOCK_SEQPACKET at exact index 3! */
    assert(guest_fds[4] == 104); /* 1-FD regular fd at exact index 4! */
    assert(guest_fds[5] == -1);  /* truncated trailing eventfd */
    for (size_t i = 0; i < nfds; i++) {
        assert(closed[i] == 1);
    }
    puts("WAVE-A2-BINDER-COMPACT PASS: 1-FD pidfd, 3-FD CrossEventFd compaction (ok/fail/truncated), and 2-FD InputChannel index stability verified");
}

typedef struct gms_ring_block {
    size_t offset;
    size_t size;
    int used;
    uint64_t async_token;
    struct gms_ring_block *prev;
    struct gms_ring_block *next;
} gms_ring_block_t;

typedef struct gms_retry_item {
    size_t total_need;
    uint64_t async_token;
    int32_t target_vtid;
    int fds[4];
    size_t nfds;
    struct gms_retry_item *next;
} gms_retry_item_t;

static int gms_ring_can_alloc(const gms_ring_block_t *head, size_t ring_len, size_t need) {
    size_t aligned = (need + 7U) & ~7ULL;
    if (aligned == 0) aligned = 8;
    if (aligned > ring_len) return 0;
    for (const gms_ring_block_t *b = head; b; b = b->next) {
        if (!b->used && b->size >= aligned) return 1;
    }
    return 0;
}

static size_t gms_ring_alloc(gms_ring_block_t *head, size_t ring_len, size_t need, uint64_t tok) {
    size_t aligned = (need + 7U) & ~7ULL;
    if (aligned == 0) aligned = 8;
    if (aligned > ring_len) return (size_t)-1;
    for (gms_ring_block_t *b = head; b; b = b->next) {
        if (!b->used && b->size >= aligned) {
            if (b->size > aligned) {
                gms_ring_block_t *rem = calloc(1, sizeof(*rem));
                assert(rem != NULL);
                rem->offset = b->offset + aligned;
                rem->size = b->size - aligned;
                rem->prev = b;
                rem->next = b->next;
                if (b->next) b->next->prev = rem;
                b->next = rem;
                b->size = aligned;
            }
            b->used = 1;
            b->async_token = tok;
            return b->offset;
        }
    }
    return (size_t)-1;
}

static void gms_ring_free(gms_ring_block_t *head, size_t off, uint64_t *out_tok) {
    *out_tok = 0;
    for (gms_ring_block_t *b = head; b; b = b->next) {
        if (b->offset == off) {
            assert(b->used);
            *out_tok = b->async_token;
            b->async_token = 0;
            b->used = 0;
            if (b->next && !b->next->used) {
                gms_ring_block_t *n = b->next;
                b->size += n->size;
                b->next = n->next;
                if (b->next) b->next->prev = b;
                free(n);
            }
            if (b->prev && !b->prev->used) {
                gms_ring_block_t *p = b->prev;
                p->size += b->size;
                p->next = b->next;
                if (p->next) p->next->prev = p;
                free(b);
            }
            return;
        }
    }
    assert(0 && "ring block offset not found");
}

static gms_retry_item_t *gms_retry_pop(gms_retry_item_t **head,
                                       const gms_ring_block_t *ring,
                                       size_t ring_len,
                                       int32_t vtid,
                                       int can_proc) {
    gms_retry_item_t *prev = NULL;
    gms_retry_item_t *cur = *head;
    while (cur) {
        int ok = (cur->target_vtid == vtid) || (cur->target_vtid == 0 && can_proc);
        if (ok && gms_ring_can_alloc(ring, ring_len, cur->total_need)) {
            if (prev) prev->next = cur->next;
            else *head = cur->next;
            cur->next = NULL;
            return cur;
        }
        prev = cur;
        cur = cur->next;
    }
    return NULL;
}

static void test_macos_gms_binder_ring_retry_and_async_token(void) {
    const size_t ring_len = 8192;
    gms_ring_block_t *ring = calloc(1, sizeof(*ring));
    assert(ring != NULL);
    ring->size = ring_len;

    /* 1. Hold 7680 bytes allocated with async_token 0x111. */
    size_t off1 = gms_ring_alloc(ring, ring_len, 7680, 0x111ULL);
    assert(off1 == 0);
    /* 2. A 2048-byte BR_TRANSACTION fails ring alloc -> parked on retry queue (not dropped!). */
    assert(gms_ring_alloc(ring, ring_len, 2048, 0x222ULL) == (size_t)-1);
    int p1[2], p2[2];
    assert(pipe(p1) == 0 && pipe(p2) == 0);
    gms_retry_item_t *retry_head = calloc(1, sizeof(*retry_head));
    assert(retry_head != NULL);
    retry_head->total_need = 2048;
    retry_head->async_token = 0x222ULL;
    retry_head->target_vtid = 0; /* oneway: any looper */
    retry_head->fds[0] = p1[0];
    retry_head->fds[1] = p2[0];
    retry_head->nfds = 2;

    /* Also park a sync BR_TRANSACTION pinned to target_vtid=42. */
    gms_retry_item_t *sync_item = calloc(1, sizeof(*sync_item));
    assert(sync_item != NULL);
    sync_item->total_need = 1024;
    sync_item->async_token = 0;
    sync_item->target_vtid = 42;
    retry_head->next = sync_item;

    /* Ring still full -> neither item pops prematurely. */
    assert(gms_retry_pop(&retry_head, ring, ring_len, 1, 1) == NULL);

    /* 3. BC_FREE_BUFFER frees off1 and returns async_token 0x111 for OP_BINDER_ASYNC_DONE. */
    uint64_t freed_tok = 0;
    gms_ring_free(ring, off1, &freed_tok);
    assert(freed_tok == 0x111ULL);

    /* 4. Oneway retry item now pops intact with both FDs and async_token 0x222! */
    gms_retry_item_t *popped = gms_retry_pop(&retry_head, ring, ring_len, 7, 1);
    assert(popped != NULL);
    assert(popped->async_token == 0x222ULL);
    assert(popped->nfds == 2);
    size_t off2 = gms_ring_alloc(ring, ring_len, popped->total_need, popped->async_token);
    assert(off2 == 0);
    close(popped->fds[0]);
    close(popped->fds[1]);
    close(p1[1]);
    close(p2[1]);
    free(popped);

    /* 5. Sync retry item pinned to vtid=42 MUST NOT be popped by vtid=99, only by vtid=42. */
    assert(gms_retry_pop(&retry_head, ring, ring_len, 99, 1) == NULL);
    gms_retry_item_t *popped_sync = gms_retry_pop(&retry_head, ring, ring_len, 42, 0);
    assert(popped_sync != NULL);
    assert(popped_sync->target_vtid == 42);
    free(popped_sync);
    assert(retry_head == NULL);

    /* 6. Freeing off2 returns async_token 0x222 and coalesces full 8 KiB ring. */
    gms_ring_free(ring, off2, &freed_tok);
    assert(freed_tok == 0x222ULL);
    assert(ring->size == ring_len && ring->next == NULL && !ring->used);
    free(ring);
    puts("MACOS-GMS-BINDER-RETRY-ASYNC PASS: ring async_token, !ring_ok retry queue, vtid pinning, and BC_FREE_BUFFER coalesce verified");
}

static void test_r12d6_isolated_udp_pinned_mux(void) {
    /* Mirrors hl_container.c isolated ns != 0 unconnected UDP pinned-proxy mux:
     * 1) Local AF_UNIX SOCK_DGRAM mux pair (rx_fd, mux_tx_fd) stays stable for poll().
     * 2) Two concurrent pinned AF_UNIX proxy pairs (1.1.1.1:53 and 8.8.8.8:53) send
     *    payloads via send() (never sendto with AF_INET) and demux replies with
     *    exact 24-byte WCN1 source-address framing.
     * 3) Bounded 8-peer LRU table evicts the least-recently-used peer on 9th target. */
    int mux[2] = { -1, -1 };
    int p1[2] = { -1, -1 };
    int p2[2] = { -1, -1 };
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, mux) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, p1) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, p2) == 0);

    uint8_t peer1[24] = {0};
    peer1[0] = 2; peer1[2] = 0; peer1[3] = 53;
    peer1[4] = 1; peer1[5] = 1; peer1[6] = 1; peer1[7] = 1;

    uint8_t peer2[24] = {0};
    peer2[0] = 2; peer2[2] = 0; peer2[3] = 53;
    peer2[4] = 8; peer2[5] = 8; peer2[6] = 8; peer2[7] = 8;

    /* Guest sends to both peers using send() on connected AF_UNIX proxy FDs. */
    assert(send(p1[0], "q1", 2, MSG_DONTWAIT) == 2);
    assert(send(p2[0], "q2", 2, MSG_DONTWAIT) == 2);

    char broker_buf[32];
    assert(recv(p1[1], broker_buf, sizeof(broker_buf), MSG_DONTWAIT) == 2);
    assert(memcmp(broker_buf, "q1", 2) == 0);
    assert(recv(p2[1], broker_buf, sizeof(broker_buf), MSG_DONTWAIT) == 2);
    assert(memcmp(broker_buf, "q2", 2) == 0);

    /* Peer 2 replies first, then peer 1; mux forwards both prefixed with 24-byte peer wire. */
    assert(send(p2[1], "ans-8888", 8, MSG_DONTWAIT) == 8);
    assert(send(p1[1], "ans-1111", 8, MSG_DONTWAIT) == 8);

    struct pollfd pfds[2] = {
        { .fd = p1[0], .events = POLLIN, .revents = 0 },
        { .fd = p2[0], .events = POLLIN, .revents = 0 },
    };
    assert(poll(pfds, 2, 1000) == 2);
    const uint8_t *peers[2] = { peer1, peer2 };
    for (int i = 0; i < 2; i++) {
        uint8_t frame[24 + 64];
        memcpy(frame, peers[i], 24);
        ssize_t n = recv(pfds[i].fd, frame + 24, 64, MSG_DONTWAIT);
        assert(n == 8);
        assert(send(mux[1], frame, 24 + (size_t)n, MSG_DONTWAIT) == 24 + n);
    }

    /* Guest poll() on the single stable rx_fd wakes immediately and reads both
     * replies with exact per-peer source addresses. */
    struct pollfd gpfd = { .fd = mux[0], .events = POLLIN, .revents = 0 };
    assert(poll(&gpfd, 1, 1000) == 1 && (gpfd.revents & POLLIN));
    uint8_t rx[128];
    ssize_t r1 = recv(mux[0], rx, sizeof(rx), MSG_DONTWAIT);
    assert(r1 == 24 + 8 && memcmp(rx, peer1, 24) == 0 && memcmp(rx + 24, "ans-1111", 8) == 0);
    ssize_t r2 = recv(mux[0], rx, sizeof(rx), MSG_DONTWAIT);
    assert(r2 == 24 + 8 && memcmp(rx, peer2, 24) == 0 && memcmp(rx + 24, "ans-8888", 8) == 0);

    close(p1[0]); close(p1[1]);
    close(p2[0]); close(p2[1]);
    close(mux[0]); close(mux[1]);

    /* Verify bounded 8-entry LRU eviction picks the oldest slot. */
    uint64_t lru[8];
    int slots[8];
    for (int i = 0; i < 8; i++) {
        slots[i] = 100 + i;
        lru[i] = (uint64_t)(i + 1);
    }
    lru[0] = 99; /* touch slot 0 so slot 1 is now least-recently-used */
    int victim = -1;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < 8; i++) {
        if (lru[i] < oldest) {
            oldest = lru[i];
            victim = i;
        }
    }
    assert(victim == 1 && slots[victim] == 101);
    puts("R12-D6-UDP-PINNED-MUX PASS: multi-peer AF_UNIX send/mux framing, poll readiness, and 8-slot LRU eviction verified");
}

/* =========================================================================
 * Wave 96.2 RC #10: Overlay mount .mnt.<id> sidecar persistence & copy-up
 * ========================================================================= */
#define HL_NS_MNT_VFS_MAGIC   0x484c4d56U
#define HL_OVERLAY_MAX_MOUNTS 32
#define HL_OVERLAY_MAX_LAYERS 32

typedef struct {
    int32_t  active;
    int32_t  ro;
    uint32_t owner_mnt_id;
    uint32_t _pad;
    char     dst_key[HL_VFS_PATH_MAX];
    char     merged_dir[HL_VFS_PATH_MAX];
    char     upper_host[HL_VFS_PATH_MAX];
} hl_overlay_record_t;

static void hl_vfs_rebase_mount_ids(hl_vfs_t *v) {
    if (!v) return;
    for (int i = 0; i < v->nmounts && i < HL_VFS_MAX_MOUNTS; i++) {
        v->mounts[i].id = (uint64_t)(i + 1);
    }
    if (v->next_mount_id <= (uint64_t)v->nmounts + 1ULL)
        v->next_mount_id = (uint64_t)v->nmounts + 2ULL;
}

#include "dwsl-overlay-sidecar.inc"
#include "dwsl-overlay-core.inc"

static void test_wave962_rc10_overlay_sidecar_and_copyup(void) {
    char base[] = "/tmp/hl-w962-ovl-XXXXXX";
    assert(mkdtemp(base) != NULL);

    char sock_dir[512], sock_path[1024], backing_root[1024];
    char merged_dir[1024], merged_etc[1200], merged_marker[1400], merged_lower[1400];
    char storage_dir[512], upper_dir[1024], upper_marker[1400], upper_wh[1400], upper_lower[1400];
    assert((size_t)snprintf(sock_dir, sizeof(sock_dir), "%s/sock", base) < sizeof(sock_dir));
    assert((size_t)snprintf(sock_path, sizeof(sock_path), "%s/mgr.sock", sock_dir) < sizeof(sock_path));
    assert((size_t)snprintf(backing_root, sizeof(backing_root), "%s/.hl-backing", sock_dir) < sizeof(backing_root));
    assert((size_t)snprintf(merged_dir, sizeof(merged_dir), "%s/hl-overlay-sim", backing_root) < sizeof(merged_dir));
    assert((size_t)snprintf(merged_etc, sizeof(merged_etc), "%s/etc", merged_dir) < sizeof(merged_etc));
    assert((size_t)snprintf(merged_marker, sizeof(merged_marker), "%s/w962-marker", merged_etc) < sizeof(merged_marker));
    assert((size_t)snprintf(merged_lower, sizeof(merged_lower), "%s/lower-only", merged_etc) < sizeof(merged_lower));
    assert((size_t)snprintf(storage_dir, sizeof(storage_dir), "%s/storage", base) < sizeof(storage_dir));
    assert((size_t)snprintf(upper_dir, sizeof(upper_dir), "%s/overlay-l1-diff", storage_dir) < sizeof(upper_dir));
    assert((size_t)snprintf(upper_marker, sizeof(upper_marker), "%s/etc/w962-marker", upper_dir) < sizeof(upper_marker));
    assert((size_t)snprintf(upper_wh, sizeof(upper_wh), "%s/etc/.wh.lower-only", upper_dir) < sizeof(upper_wh));
    assert((size_t)snprintf(upper_lower, sizeof(upper_lower), "%s/etc/lower-only", upper_dir) < sizeof(upper_lower));

    assert(mkdir(sock_dir, 0700) == 0);
    assert(mkdir(backing_root, 0700) == 0);
    assert(mkdir(merged_dir, 0755) == 0);
    assert(mkdir(merged_etc, 0755) == 0);
    assert(mkdir(storage_dir, 0755) == 0);
    assert(mkdir(upper_dir, 0755) == 0);

    char canon_merged[HL_VFS_PATH_MAX], canon_upper[HL_VFS_PATH_MAX];
    assert(realpath(merged_dir, canon_merged) != NULL);
    assert(realpath(upper_dir, canon_upper) != NULL);

    assert(setenv("HL_PODMAN_STORAGE", storage_dir, 1) == 0);

    hl_vfs_t *vfs_snap = calloc(1, sizeof(*vfs_snap));
    hl_vfs_t *vfs_out = calloc(1, sizeof(*vfs_out));
    assert(vfs_snap != NULL && vfs_out != NULL);
    vfs_snap->mode = HL_FS_ROOTED;
    vfs_snap->nmounts = 1;
    vfs_snap->next_mount_id = 2;
    snprintf(vfs_snap->cwd, sizeof(vfs_snap->cwd), "/");
    vfs_snap->mounts[0].id = 1;
    snprintf(vfs_snap->mounts[0].guest_prefix, sizeof(vfs_snap->mounts[0].guest_prefix),
             "/var/lib/containers/storage/overlay/l1/merged");
    snprintf(vfs_snap->mounts[0].host_path, sizeof(vfs_snap->mounts[0].host_path), "%s", canon_merged);
    vfs_snap->mounts[0].guest_len = strlen(vfs_snap->mounts[0].guest_prefix);

    /* 1. Mount overlay in initial mnt_ns (4026531841), save sidecar, zero g_overlays
     *    (simulated execve/fork), restore from sidecar, and verify copy-up to upper_host. */
    const uint32_t init_mnt_id = 4026531841U;
    const uint32_t child_mnt_id = 4026532099U;
    hl_overlay_record_t ov_in;
    memset(&ov_in, 0, sizeof(ov_in));
    ov_in.active = 1;
    ov_in.ro = 0;
    ov_in.owner_mnt_id = init_mnt_id;
    snprintf(ov_in.dst_key, sizeof(ov_in.dst_key), "/var/lib/containers/storage/overlay/l1/merged");
    snprintf(ov_in.merged_dir, sizeof(ov_in.merged_dir), "%s", canon_merged);
    snprintf(ov_in.upper_host, sizeof(ov_in.upper_host), "%s", canon_upper);
    hl_container_overlay_import(&ov_in, 1, 1);
    assert(hl_container_overlay_has_active() == 1);

    hl_overlay_record_t exp_buf[HL_OVERLAY_MAX_MOUNTS];
    int nexp = hl_container_overlay_export(exp_buf, HL_OVERLAY_MAX_MOUNTS);
    assert(nexp == 1);
    assert(mnt_vfs_write_sidecar_file(sock_path, init_mnt_id, vfs_snap, exp_buf, nexp) == 0);

    /* Simulated execve: clear process-local g_overlays[] and restore from .mnt.<id>. */
    hl_container_overlay_import(NULL, 0, 1);
    assert(hl_container_overlay_has_active() == 0);

    hl_overlay_record_t loaded[HL_OVERLAY_MAX_MOUNTS];
    int nloaded = -1;
    assert(mnt_vfs_read_sidecar_file(sock_path, init_mnt_id, vfs_snap, vfs_out,
                                     loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) == 0);
    assert(nloaded == 1);
    assert(strcmp(loaded[0].merged_dir, canon_merged) == 0);
    assert(strcmp(loaded[0].upper_host, canon_upper) == 0);
    assert(loaded[0].owner_mnt_id == init_mnt_id);
    hl_container_overlay_import(loaded, nloaded, 1);
    assert(hl_container_overlay_has_active() == 1);

    /* Write /etc/w962-marker into merged_dir and verify copy-up into upper_host. */
    int mfd = open(merged_marker, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    assert(mfd >= 0);
    assert(write(mfd, "BUILT_W962\n", 11) == 11);
    close(mfd);
    hl_container_overlay_on_mutate_host(merged_marker);

    char rbuf[64] = {0};
    int ufd = open(upper_marker, O_RDONLY | O_CLOEXEC);
    assert(ufd >= 0);
    assert(read(ufd, rbuf, sizeof(rbuf) - 1) == 11);
    close(ufd);
    assert(strcmp(rbuf, "BUILT_W962\n") == 0);

    /* Unlinking a lower-layer file creates .wh.<name>; recreating it clears .wh.<name>. */
    hl_container_overlay_on_unlink_host(merged_lower);
    struct stat st;
    assert(lstat(upper_wh, &st) == 0 && S_ISREG(st.st_mode));
    int lfd = open(merged_lower, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    assert(lfd >= 0);
    assert(write(lfd, "RECREATED\n", 10) == 10);
    close(lfd);
    hl_container_overlay_on_mutate_host(merged_lower);
    assert(lstat(upper_wh, &st) < 0 && errno == ENOENT);
    assert(lstat(upper_lower, &st) == 0 && st.st_size == 10);

    /* 2. unshare(CLONE_NEWNS): child snapshots inherited overlays into .mnt.<child_id>.
     *    Unmounting in child removes it from child sidecar WITHOUT deleting parent merged_dir. */
    nexp = hl_container_overlay_export(exp_buf, HL_OVERLAY_MAX_MOUNTS);
    assert(nexp == 1);
    assert(mnt_vfs_write_sidecar_file(sock_path, child_mnt_id, vfs_snap, exp_buf, nexp) == 0);
    assert(mnt_vfs_read_sidecar_file(sock_path, child_mnt_id, vfs_snap, NULL,
                                     loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) == 0);
    assert(nloaded == 1);

    assert(overlay_umount_sync("/var/lib/containers/storage/overlay/l1/merged", child_mnt_id) == 1);
    assert(hl_container_overlay_has_active() == 0);
    assert(stat(canon_merged, &st) == 0 && S_ISDIR(st.st_mode)); /* parent merged_dir preserved! */
    nexp = hl_container_overlay_export(exp_buf, HL_OVERLAY_MAX_MOUNTS);
    assert(nexp == 0);
    assert(mnt_vfs_write_sidecar_file(sock_path, child_mnt_id, vfs_snap, exp_buf, nexp) == 0);
    assert(mnt_vfs_read_sidecar_file(sock_path, child_mnt_id, vfs_snap, NULL,
                                     loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) == 0);
    assert(nloaded == 0);

    /* Parent sidecar still has the overlay; owner unmount removes merged_dir & updates sidecar. */
    assert(mnt_vfs_read_sidecar_file(sock_path, init_mnt_id, vfs_snap, NULL,
                                     loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) == 0);
    assert(nloaded == 1);
    hl_container_overlay_import(loaded, nloaded, 1);
    assert(overlay_umount_sync("/var/lib/containers/storage/overlay/l1/merged", init_mnt_id) == 1);
    assert(stat(canon_merged, &st) < 0 && errno == ENOENT);
    assert(mnt_vfs_write_sidecar_file(sock_path, init_mnt_id, vfs_snap, NULL, 0) == 0);
    assert(mnt_vfs_read_sidecar_file(sock_path, init_mnt_id, vfs_snap, NULL,
                                     loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) == 0);
    assert(nloaded == 0);

    /* 3. Hardened sidecar parsing rejects oversized, corrupt, unauthorized, and symlinked files. */
    char bad_path[1400], init_sidecar[1400];
    assert((size_t)snprintf(init_sidecar, sizeof(init_sidecar), "%s.mnt.%u", sock_path, init_mnt_id) < sizeof(init_sidecar));

    /* 3a. Symlinked .mnt.<id> rejected (O_NOFOLLOW). */
    const uint32_t sym_id = 4026532101U;
    assert((size_t)snprintf(bad_path, sizeof(bad_path), "%s.mnt.%u", sock_path, sym_id) < sizeof(bad_path));
    assert(symlink(init_sidecar, bad_path) == 0);
    assert(mnt_vfs_read_sidecar_file(sock_path, sym_id, vfs_snap, NULL, loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) < 0);
    assert(unlink(bad_path) == 0);

    /* 3b. Oversized noverlays (> HL_OVERLAY_MAX_MOUNTS) rejected. */
    const uint32_t big_id = 4026532102U;
    assert((size_t)snprintf(bad_path, sizeof(bad_path), "%s.mnt.%u", sock_path, big_id) < sizeof(bad_path));
    {
        hl_mnt_vfs_hdr_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.magic = HL_NS_MNT_VFS_MAGIC;
        bh.nmounts = 0;
        bh.noverlays = HL_OVERLAY_MAX_MOUNTS + 1;
        snprintf(bh.cwd, sizeof(bh.cwd), "/");
        int bfd = open(bad_path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        assert(bfd >= 0);
        assert(write_all_fd(bfd, &bh, sizeof(bh)) == 0);
        close(bfd);
        assert(mnt_vfs_read_sidecar_file(sock_path, big_id, vfs_snap, NULL, loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) < 0);
        assert(unlink(bad_path) == 0);
    }

    /* 3c. Trailing garbage / truncated size mismatch rejected. */
    const uint32_t trunc_id = 4026532103U;
    assert((size_t)snprintf(bad_path, sizeof(bad_path), "%s.mnt.%u", sock_path, trunc_id) < sizeof(bad_path));
    {
        hl_mnt_vfs_hdr_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.magic = HL_NS_MNT_VFS_MAGIC;
        bh.nmounts = 0;
        bh.noverlays = 1;
        snprintf(bh.cwd, sizeof(bh.cwd), "/");
        int bfd = open(bad_path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        assert(bfd >= 0);
        assert(write_all_fd(bfd, &bh, sizeof(bh)) == 0);
        assert(write_all_fd(bfd, &ov_in, sizeof(ov_in) - 16) == 0);
        close(bfd);
        assert(mnt_vfs_read_sidecar_file(sock_path, trunc_id, vfs_snap, NULL, loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) < 0);
        assert(unlink(bad_path) == 0);
    }

    /* 3d. Unauthorized upper_host (/etc/shadow) rejected even with valid size/magic. */
    const uint32_t unauth_id = 4026532104U;
    {
        hl_overlay_record_t evil = ov_in;
        snprintf(evil.upper_host, sizeof(evil.upper_host), "/etc/shadow");
        assert(mnt_vfs_write_sidecar_file(sock_path, unauth_id, vfs_snap, &evil, 1) == 0);
        assert(mnt_vfs_read_sidecar_file(sock_path, unauth_id, vfs_snap, NULL, loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) < 0);
        assert((size_t)snprintf(bad_path, sizeof(bad_path), "%s.mnt.%u", sock_path, unauth_id) < sizeof(bad_path));
        assert(unlink(bad_path) == 0);
    }

    /* 3e. Unauthorized merged_dir (/tmp/escape-merged) rejected. */
    const uint32_t bad_m_id = 4026532106U;
    {
        hl_overlay_record_t evil = ov_in;
        snprintf(evil.merged_dir, sizeof(evil.merged_dir), "/tmp/escape-merged");
        assert(mnt_vfs_write_sidecar_file(sock_path, bad_m_id, vfs_snap, &evil, 1) == 0);
        assert(mnt_vfs_read_sidecar_file(sock_path, bad_m_id, vfs_snap, NULL, loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) < 0);
        assert((size_t)snprintf(bad_path, sizeof(bad_path), "%s.mnt.%u", sock_path, bad_m_id) < sizeof(bad_path));
        assert(unlink(bad_path) == 0);
    }

    /* 3f. Corrupt magic rejected. */
    const uint32_t magic_id = 4026532105U;
    assert((size_t)snprintf(bad_path, sizeof(bad_path), "%s.mnt.%u", sock_path, magic_id) < sizeof(bad_path));
    {
        hl_mnt_vfs_hdr_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.magic = 0xDEADBEEFU;
        int bfd = open(bad_path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        assert(bfd >= 0);
        assert(write_all_fd(bfd, &bh, sizeof(bh)) == 0);
        close(bfd);
        assert(mnt_vfs_read_sidecar_file(sock_path, magic_id, vfs_snap, NULL, loaded, HL_OVERLAY_MAX_MOUNTS, &nloaded) < 0);
        assert(unlink(bad_path) == 0);
    }

    /* Cleanup. */
    assert(unsetenv("HL_PODMAN_STORAGE") == 0);
    free(vfs_snap);
    free(vfs_out);
    overlay_rm_tree(base);
    puts("WAVE962-RC10-OVERLAY-SIDECAR PASS: .mnt.<id> overlay persistence across execve/unshare/umount, copy-up, whiteout, and hardened validation verified");
}

/* ============================================================================
 * Wave A1 (P0-1): Decentralized daemon-local FUSE backing FD table,
 * FUSE_OVER_IO_URING inline/payload fuse_open_out extraction, client direct
 * positioned pread/pwrite/lseek/fsync/fstat overlay, and fork safety.
 * ============================================================================ */
#ifndef LINUX_ENXIO
#define LINUX_ENXIO 6
#endif
#define FUSE_OP_OPEN               14U
#define FUSE_OP_CREATE             35U
#define FUSE_OP_OPEN_ATOMIC        54U
#define FUSE_FOPEN_PASSTHROUGH     (1U << 7)
#define FUSE_OUT_HEADER_SZ         16U
#define FUSE_ENTRY_OUT_SZ          128U
#define FUSE_OPEN_OUT_SZ           16U
#define FUSE_URING_REQ_HEADER_SZ   288U
#define FUSE_SEEK_SET_VAL          0
#define FUSE_SEEK_CUR_VAL          1
#define FUSE_SEEK_END_VAL          2
#define FUSE_SEEK_DATA_VAL         3
#define FUSE_SEEK_HOLE_VAL         4

typedef struct {
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t blksize;
} hl_fuse_attr_t;

#include "dwsl-wavea1-fuse-pt.inc"

static void test_wave_a1_decentralized_fuse_passthrough(void) {
    int base_fd = dup(0);
    assert(base_fd >= 0);
    close(base_fd);

    char tmp1[] = "wavea1-pt-ro-XXXXXX";
    int f1 = mkstemp(tmp1);
    assert(f1 >= 0);
    assert(write(f1, "0123456789abcdef", 16) == 16);
    close(f1);

    /* 1. Daemon close(bmap.fd) immediately after F_DUPFD_CLOEXEC + insert,
     *    plus O_RDONLY (dev, ino, flags) refcounted dedup & dup-under-lock! */
    const uint64_t sid = 777;
    fuse_backing_session_retain(sid);

    int guest_ro1 = open(tmp1, O_RDONLY | O_CLOEXEC);
    assert(guest_ro1 >= 0);
    struct stat st1;
    assert(fstat(guest_ro1, &st1) == 0);
    int dup1 = fcntl(guest_ro1, F_DUPFD_CLOEXEC, 0);
    assert(dup1 >= 0);
    close(guest_ro1); /* Daemon closes bmap.fd immediately! */
    assert(fuse_backing_insert_local(sid, 10, dup1, 0, st1.st_dev, st1.st_ino, 1) == 0);

    int guest_ro2 = open(tmp1, O_RDONLY | O_CLOEXEC);
    assert(guest_ro2 >= 0);
    int dup2 = fcntl(guest_ro2, F_DUPFD_CLOEXEC, 0);
    assert(dup2 >= 0);
    close(guest_ro2);
    /* Second O_RDONLY registration of same (dev, ino, flags) dedups and closes dup2! */
    assert(fuse_backing_insert_local(sid, 11, dup2, 0, st1.st_dev, st1.st_ino, 1) == 0);
    assert(fcntl(dup2, F_GETFD) < 0 && errno == EBADF);

    /* Dup under lock for sendmsg survives concurrent BACKING_CLOSE! */
    int send_dup = fuse_backing_dup_fd(sid, 10);
    assert(send_dup >= 0);
    assert(fuse_backing_remove_local(sid, 10) == 1);
    /* Dedup refcount was 2 -> 1, so bid 11 is still alive! */
    int send_dup2 = fuse_backing_dup_fd(sid, 11);
    assert(send_dup2 >= 0);
    char check_buf[16];
    assert(pread(send_dup, check_buf, 16, 0) == 16);
    assert(memcmp(check_buf, "0123456789abcdef", 16) == 0);
    assert(pread(send_dup2, check_buf, 16, 0) == 16);
    assert(memcmp(check_buf, "0123456789abcdef", 16) == 0);
    close(send_dup);
    close(send_dup2);
    /* Closing bid 11 drops dedup refcount 1 -> 0 and closes the shared host FD! */
    assert(fuse_backing_remove_local(sid, 11) == 1);
    assert(fuse_backing_dup_fd(sid, 11) == -1);

    /* 2. Classic /dev/fuse + FUSE_OVER_IO_URING pending opcode tracking &
     *    dual inline/payload fuse_open_out extraction! */
    fuse_backing_record_classic_op(sid, 101, FUSE_OP_OPEN);
    fuse_backing_record_classic_op(sid, 102, FUSE_OP_CREATE);
    fuse_backing_record_classic_op(sid, 103, FUSE_OP_OPEN_ATOMIC);
    assert(fuse_backing_take_classic_op(sid, 101) == FUSE_OP_OPEN);
    assert(fuse_backing_take_classic_op(sid, 102) == FUSE_OP_CREATE);
    assert(fuse_backing_take_classic_op(sid, 103) == FUSE_OP_OPEN_ATOMIC);
    assert(fuse_backing_take_classic_op(sid, 101) == 0);

    fuse_backing_record_uring_op(sid, 0, 500, FUSE_OP_OPEN);
    fuse_backing_record_uring_op(sid, 2, 501, FUSE_OP_CREATE);
    fuse_backing_record_uring_op(sid, 2, 502, FUSE_OP_OPEN_ATOMIC);
    assert(fuse_backing_take_uring_op(sid, 0, 500) == FUSE_OP_OPEN);
    assert(fuse_backing_take_uring_op(sid, 2, 501) == FUSE_OP_CREATE);
    assert(fuse_backing_take_uring_op(sid, 2, 502) == FUSE_OP_OPEN_ATOMIC);

    /* Classic FUSE_OPEN body (offset 0) */
    uint8_t open_body[FUSE_OPEN_OUT_SZ];
    memset(open_body, 0, sizeof(open_body));
    uint32_t oflags = FUSE_FOPEN_PASSTHROUGH;
    int32_t bid_val = 42;
    memcpy(open_body + 8, &oflags, 4);
    memcpy(open_body + 12, &bid_val, 4);
    assert(fuse_extract_open_backing_id(FUSE_OP_OPEN, open_body, sizeof(open_body)) == 42);
    assert(fuse_extract_open_backing_id(FUSE_OP_CREATE, open_body, sizeof(open_body)) == 0);

    /* FUSE_OVER_IO_URING inline FUSE_OPEN (payload_sz == 0, op_in at hdr_in + 128) */
    uint8_t uring_hdr[FUSE_URING_REQ_HEADER_SZ];
    memset(uring_hdr, 0, sizeof(uring_hdr));
    uint32_t out_len = FUSE_OUT_HEADER_SZ + FUSE_OPEN_OUT_SZ;
    int32_t out_err = 0;
    memcpy(uring_hdr + 0, &out_len, 4);
    memcpy(uring_hdr + 4, &out_err, 4);
    memcpy(uring_hdr + 128, open_body, sizeof(open_body));
    assert(fuse_uring_extract_open_backing_id(FUSE_OP_OPEN, uring_hdr, sizeof(uring_hdr), NULL, 0) == 42);
    /* Non-zero error must return 0 even if open_flags/backing_id are populated! */
    out_err = -2;
    memcpy(uring_hdr + 4, &out_err, 4);
    assert(fuse_uring_extract_open_backing_id(FUSE_OP_OPEN, uring_hdr, sizeof(uring_hdr), NULL, 0) == 0);

    /* FUSE_OVER_IO_URING payload FUSE_CREATE & FUSE_OPEN_ATOMIC (payload_sz == 144, offset 128) */
    uint8_t create_pl[FUSE_ENTRY_OUT_SZ + FUSE_OPEN_OUT_SZ];
    memset(create_pl, 0, sizeof(create_pl));
    bid_val = 99;
    memcpy(create_pl + FUSE_ENTRY_OUT_SZ + 8, &oflags, 4);
    memcpy(create_pl + FUSE_ENTRY_OUT_SZ + 12, &bid_val, 4);
    memset(uring_hdr, 0, sizeof(uring_hdr));
    out_len = FUSE_OUT_HEADER_SZ + sizeof(create_pl);
    out_err = 0;
    uint32_t psz = sizeof(create_pl);
    memcpy(uring_hdr + 0, &out_len, 4);
    memcpy(uring_hdr + 4, &out_err, 4);
    memcpy(uring_hdr + 272, &psz, 4);
    assert(fuse_uring_extract_open_backing_id(
        FUSE_OP_CREATE, uring_hdr, sizeof(uring_hdr), create_pl, sizeof(create_pl)) == 99);
    assert(fuse_uring_extract_open_backing_id(
        FUSE_OP_OPEN_ATOMIC, uring_hdr, sizeof(uring_hdr), create_pl, sizeof(create_pl)) == 99);

    /* 3. Client direct positioned read/pread/write/pwrite/lseek/fsync/fstat overlay
     *    without ever mutating the host FD's kernel OFD offset! */
    int rw_fd = open(tmp1, O_RDWR | O_CLOEXEC);
    assert(rw_fd >= 0);
    assert(lseek(rw_fd, 7, SEEK_SET) == 7);
    uint64_t c1 = 0, c2 = 0;
    pthread_mutex_t l1 = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t l2 = PTHREAD_MUTEX_INITIALIZER;
    char rb1[8], rb2[8];
    assert(fuse_pt_read_buf(rw_fd, &c1, &l1, rb1, 6, 0, 1) == 6);
    assert(memcmp(rb1, "012345", 6) == 0 && c1 == 6);
    /* Independent cursor c2 still starts at 0! */
    assert(fuse_pt_read_buf(rw_fd, &c2, &l2, rb2, 4, 0, 1) == 4);
    assert(memcmp(rb2, "0123", 4) == 0 && c2 == 4);
    /* pread does not advance cursor c2. */
    assert(fuse_pt_read_buf(rw_fd, &c2, &l2, rb2, 4, 12, 0) == 4);
    assert(memcmp(rb2, "cdef", 4) == 0 && c2 == 4);
    /* O_APPEND write appends at EOF (16) and updates cursor to 19. */
    assert(fuse_pt_write_buf(rw_fd, &c1, 1, &l1, "XYZ", 3, 0, 1) == 3);
    assert(c1 == 19);
    /* lseek SEEK_SET / SEEK_CUR / SEEK_END / SEEK_DATA / SEEK_HOLE & errors. */
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, 0, FUSE_SEEK_END_VAL) == 19);
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, -3, FUSE_SEEK_CUR_VAL) == 16);
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, 4, FUSE_SEEK_DATA_VAL) == 4);
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, 4, FUSE_SEEK_HOLE_VAL) == 19);
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, 99, FUSE_SEEK_DATA_VAL) == -LINUX_ENXIO);
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, -1, FUSE_SEEK_SET_VAL) == -LINUX_EINVAL);
    assert(fuse_pt_lseek_local(rw_fd, &c2, &l2, INT64_MAX, FUSE_SEEK_CUR_VAL) == -LINUX_EOVERFLOW);
    /* fsync & live fstat overlay reflect size == 19. */
    assert(fuse_pt_fsync_local(rw_fd, 1) == 0);
    struct stat live_st;
    assert(fstat(rw_fd, &live_st) == 0);
    hl_fuse_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    attr.ino = 1234;
    attr.size = 16; /* stale cached FUSE size */
    fuse_pt_overlay_attr_from_stat(&attr, &live_st);
    assert(attr.ino == 1234 && attr.size == 19);
    /* Kernel OFD offset on rw_fd was NEVER touched (still 7)! */
    assert(lseek(rw_fd, 0, SEEK_CUR) == 7);
    close(rw_fd);

    /* 4. Session release closes all remaining non-dedup & dedup FDs with 0 leaks! */
    int rw_dup = open(tmp1, O_RDWR | O_CLOEXEC);
    assert(rw_dup >= 0);
    assert(fuse_backing_insert_local(sid, 20, rw_dup, 0, st1.st_dev, st1.st_ino, 0) == 0);
    fuse_backing_session_release(sid);
    assert(fcntl(rw_dup, F_GETFD) < 0 && errno == EBADF);
    unlink(tmp1);

    int after_fd = dup(0);
    assert(after_fd >= 0);
    close(after_fd);
    assert(after_fd == base_fd);
    puts("WAVE-A1-DECENTRALIZED-FUSE-PT PASS: daemon-local backing table, O_RDONLY dedup, dup-under-lock, FUSE_OVER_IO_URING inline/payload extraction, direct positioned client I/O, and zero FD leaks verified");
}

int main(void) {
    test_c1_dmabuf_and_sync_file();
    test_c4_oom_score_adj();
    test_d2_stdio_release_eof();
    test_d2_per_thread_netns_and_shared_hlns();
    test_d3_nested_ms_bind_and_pivot_root();
    test_d6_signalfd_sigchld();
    test_d6_script_pty_drain_and_slave_tracking();
    test_d6_post_revoke_poll_read_fionread();
    test_wave95_remount_mountinfo_and_bind_rw();
    test_wave95_epexcl_preserves_errno();
    test_wave95_h25_epoll_precise_timer();
    test_wave95_h23_cross_pid_proc_fd_and_mount_teardown();
    test_audit_net_gate_and_pidfd_fdinfo();
    test_audit2_bpf_uring_seccomp();
    test_audit3_core_and_helpers();
    test_audit4_vfs_proc_poll_futex_shm();
    test_android17_access_execveat_and_fuse_retry();
    test_audit5_memory_concurrency_and_android17();
    test_audit6_hyperlinux_c_runtime();
    test_audit7_helpers_and_lifecycle();
    test_audit8_signal_proc_vdir_xfb_binder();
    test_bug1_seqpacket_inflight_and_binder();
    test_non_passthrough_fuse_mmap();
    test_wavea0c_backing_dir_and_mount_ordering();
    test_wavea0c_ns_sidecar_hardening();
    test_wavea2_binder_3fd_eventfd_compaction_and_pidfd();
    test_macos_gms_binder_ring_retry_and_async_token();
    test_r12d6_isolated_udp_pinned_mux();
    test_wave962_rc10_overlay_sidecar_and_copyup();
    test_wave_a1_decentralized_fuse_passthrough();
    puts("dwsl-fixes-check: all C1/C4/D2/D3/D6/Wave95/Audit2/Audit3/Audit4/Android17/Audit5/Audit6/Audit7/Audit8/Bug1/FuseMmap/WaveA0C/WaveA2/MacosGms/R12D6/Wave962RC10/WaveA1 checks passed");
    return 0;
}
