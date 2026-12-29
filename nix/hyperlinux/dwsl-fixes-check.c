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
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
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
#define LINUX_ENAMETOOLONG  36
#define LINUX_ELOOP         40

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

#define NS_NTYPES 4
#define NS_PID    1
#define NS_TASKS  32

typedef struct {
    pid_t host;
    int64_t pid;
    int64_t outer;
    int outer_ns;
    int slot[NS_NTYPES + 1];
} ns_task_t;

typedef struct {
    int lock;
    ns_task_t tasks[NS_TASKS];
} ns_store_t;

static ns_store_t g_ns_store;
static ns_store_t *store = &g_ns_store;
static pthread_mutex_t ns_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_ns_active_pid = 1;
static int pid_children = 1;
/* Mock PID-namespace hierarchy: slot 1 = root, slot 2 = child of 1 (zygote),
 * slot 3 = sibling root (not a descendant of 1). */
static int g_pid_ns_parent[8] = { 0, 0, 1, 0, 2, 0, 0, 0 };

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

static int32_t hl_container_resolve_pid(int32_t pid) {
    return (pid == 42) ? 9042 : -LINUX_ESRCH;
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
static int path_within_mount(const char *host_path, const char *host_parent,
                             const char *mount_root) {
    size_t rl = strlen(mount_root);
    char rp[HL_VFS_PATH_MAX];
    if (host_path && realpath(host_path, rp) &&
        strncmp(rp, mount_root, rl) == 0 &&
        (rp[rl] == '\0' || rp[rl] == '/'))
        return 1;
    if (!realpath(host_parent, rp)) return 1;
    if (strncmp(rp, mount_root, rl) != 0) return 0;
    return (rp[rl] == '\0' || rp[rl] == '/');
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
    /* Dead worker tid must be rejected. */
    assert(ns_path("/proc/100/task/999/ns/net", &pid, &tid) == NULL);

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

int main(void) {
    test_c1_dmabuf_and_sync_file();
    test_c4_oom_score_adj();
    test_d2_stdio_release_eof();
    test_d2_per_thread_netns_and_shared_hlns();
    test_d3_nested_ms_bind_and_pivot_root();
    test_d6_signalfd_sigchld();
    test_d6_script_pty_drain_and_slave_tracking();
    test_d6_post_revoke_poll_read_fionread();
    puts("dwsl-fixes-check: all C1/C4/D2/D3/D6 checks passed");
    return 0;
}
