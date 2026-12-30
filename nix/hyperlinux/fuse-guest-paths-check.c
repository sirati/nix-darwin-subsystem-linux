/* Host C unit check for Wave 93.2 HyperLinux FUSE passthrough guest-path
 * tracking (/proc/self/fd/N, /proc/thread-self/fd/N, /proc/<pid>/fd/N,
 * readlinkat(fd, ""), /proc/self/exe, mmap VMA pathnames) and virtual
 * /proc & /sys precedence over a "/" FUSE mount.
 * Compiled on Linux with -Wall -Wextra -Werror against exact slices extracted
 * from the patched hl C tree. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MAXPATHLEN
#define MAXPATHLEN 4096
#endif
#ifndef F_GETPATH
#define F_GETPATH 50
#endif
#ifndef O_EVTONLY
#define O_EVTONLY 0x8000
#endif

#define LINUX_PATH_MAX      4096
#define HL_VFS_PATH_MAX     4096
#define LINUX_AT_FDCWD      (-100)
#define LINUX_EBADF         9
#define LINUX_EINVAL        22
#define LINUX_ENOMEM        12
#define LINUX_EMFILE        24
#define LINUX_EACCES        13
#define LINUX_ENOENT        2
#define LINUX_EFBIG         27
#define LINUX_ENAMETOOLONG  36
#define LINUX_EOPNOTSUPP    95

static int linux_errno(void) { return -errno; }

#define LINUX_O_RDONLY      0
#define LINUX_O_APPEND      0x0400
#define LINUX_O_DIRECTORY   0x4000
#define LINUX_O_NOFOLLOW    0x8000
#define LINUX_O_CLOEXEC     0x80000
#define LINUX_O_PATH        0x200000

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
#define FD_VIRTUAL_DIR      11
#define FD_DEVICE           14
#define FD_FUSE             15
#define FD_IO_URING         16
#define FD_FUSE_FILE        17

typedef struct guest { int unused; } guest_t;

typedef struct hl_open_file hl_open_file_t;
typedef struct hl_descriptor hl_descriptor_t;

typedef struct {
    int type;
    int host_fd;
    int linux_flags;
    void *dir;
    hl_descriptor_t *desc;
    hl_open_file_t *of;
} fd_entry_t;

typedef struct {
    void (*destroy)(hl_open_file_t *of);
} hl_fd_ops_t;

struct hl_open_file {
    atomic_uint refcount;
    uint64_t object_id;
    int kind;
    const hl_fd_ops_t *ops;
    atomic_uint status_flags;
    void *state;
    char *guest_path_hint;
};

struct hl_descriptor {
    hl_descriptor_t *owner;
    atomic_uint refcount;
    hl_open_file_t *of;
    int host_fd;
    atomic_uint fd_flags;
    atomic_bool removed;
    void *dir;
    int type;
};

typedef struct hl_fd_ref {
    hl_descriptor_t *desc;
    hl_open_file_t *of;
    int host_fd;
    int guest_fd;
    int owns_host_fd;
    int kind;
    uint32_t fd_flags;
} hl_fd_ref_t;

typedef struct hl_fd_detached {
    hl_descriptor_t *desc;
    int host_fd;
    int type;
    void *dir;
    hl_open_file_t *of;
} hl_fd_detached_t;

typedef struct {
    uint64_t handle_id;
    int      is_dir;
    int      is_passthrough;
    int      owner_sock;
    uint32_t dev_minor;
    uint64_t pt_cursor;
    uint8_t  pt_append;
    pthread_mutex_t pt_lock;
    char     guest_path[LINUX_PATH_MAX];
} hl_fuse_file_state_t;

static fd_entry_t fd_table[FD_TABLE_SIZE];
static pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_ullong g_obj_id = 1;
static int g_destroy_count = 0;

static void fuse_test_destroy(hl_open_file_t *of) {
    g_destroy_count++;
    free(of->state);
    of->state = NULL;
}

static const hl_fd_ops_t fuse_file_fd_ops = {
    .destroy = fuse_test_destroy,
};

static hl_open_file_t *hl_open_file_create(int kind, const hl_fd_ops_t *ops,
                                           uint32_t status_flags, void *state) {
    hl_open_file_t *of = calloc(1, sizeof(*of));
    if (!of) return NULL;
    atomic_store(&of->refcount, 1);
    of->object_id = atomic_fetch_add(&g_obj_id, 1);
    of->kind = kind;
    of->ops = ops;
    atomic_store(&of->status_flags, status_flags);
    of->state = state;
    return of;
}

static void hl_open_file_retain(hl_open_file_t *of) {
    if (of) atomic_fetch_add(&of->refcount, 1);
}

static void hl_open_file_release(hl_open_file_t *of) {
    if (!of) return;
    if (atomic_fetch_sub(&of->refcount, 1) == 1) {
        if (of->ops && of->ops->destroy) of->ops->destroy(of);
        free(of->guest_path_hint);
        free(of);
    }
}

static hl_descriptor_t *hl_descriptor_create(hl_open_file_t *of, int host_fd,
                                             uint32_t fd_flags, int type, void *dir) {
    hl_descriptor_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    atomic_store(&d->refcount, 1);
    d->of = of;
    d->host_fd = host_fd;
    atomic_store(&d->fd_flags, fd_flags);
    atomic_store(&d->removed, false);
    d->dir = dir;
    d->type = type;
    return d;
}

static void hl_descriptor_retain(hl_descriptor_t *d) {
    if (d) atomic_fetch_add(&d->refcount, 1);
}

static void hl_descriptor_release(hl_descriptor_t *d) {
    if (!d) return;
    if (atomic_fetch_sub(&d->refcount, 1) == 1) {
        if (d->host_fd >= 0 && d->type != FD_STDIO) close(d->host_fd);
        hl_open_file_release(d->of);
        free(d);
    }
}

static void hl_fd_sync_legacy(int gfd) {
    hl_descriptor_t *d = fd_table[gfd].desc;
    if (!d) {
        memset(&fd_table[gfd], 0, sizeof(fd_table[gfd]));
        fd_table[gfd].host_fd = -1;
        return;
    }
    fd_table[gfd].type = d->type;
    fd_table[gfd].host_fd = d->host_fd;
    fd_table[gfd].of = d->of;
    fd_table[gfd].dir = d->dir;
    fd_table[gfd].linux_flags = (int)atomic_load(&d->fd_flags);
    if (d->of)
        fd_table[gfd].linux_flags |= (int)(atomic_load(&d->of->status_flags) & ~LINUX_O_CLOEXEC);
}

static int hl_fd_get_pinned(int gfd, hl_fd_ref_t *out) {
    memset(out, 0, sizeof(*out));
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return -1;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].type == FD_CLOSED) {
        pthread_mutex_unlock(&fd_lock);
        return -1;
    }
    hl_descriptor_t *d = fd_table[gfd].desc;
    if (d) {
        hl_descriptor_retain(d);
        if (d->of) hl_open_file_retain(d->of);
        out->desc = d;
        out->of = d->of;
        out->host_fd = d->host_fd;
        out->guest_fd = gfd;
        out->kind = d->type;
        out->fd_flags = atomic_load(&d->fd_flags);
        pthread_mutex_unlock(&fd_lock);
        return 0;
    }
    out->of = fd_table[gfd].of;
    if (out->of) hl_open_file_retain(out->of);
    out->host_fd = fd_table[gfd].host_fd;
    out->guest_fd = gfd;
    out->kind = fd_table[gfd].type;
    out->fd_flags = (uint32_t)(fd_table[gfd].linux_flags & LINUX_O_CLOEXEC);
    pthread_mutex_unlock(&fd_lock);
    return 0;
}

static void hl_fd_put(hl_fd_ref_t *ref) {
    if (!ref) return;
    if (ref->of) { hl_open_file_release(ref->of); ref->of = NULL; }
    if (ref->desc) { hl_descriptor_release(ref->desc); ref->desc = NULL; }
    ref->host_fd = -1;
    ref->kind = FD_CLOSED;
}

static int hl_fd_install_from(hl_open_file_t *of, int host_fd, uint32_t fd_flags, int minfd) {
    hl_descriptor_t *d = hl_descriptor_create(of, host_fd, fd_flags, of->kind, NULL);
    if (!d) return -1;
    pthread_mutex_lock(&fd_lock);
    int slot = -1;
    for (int i = minfd; i < FD_TABLE_SIZE; i++) {
        if (fd_table[i].type == FD_CLOSED) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&fd_lock);
        hl_descriptor_release(d);
        return -1;
    }
    fd_table[slot].desc = d;
    hl_fd_sync_legacy(slot);
    pthread_mutex_unlock(&fd_lock);
    return slot;
}

static int hl_fd_install_at(int gfd, hl_open_file_t *of, int host_fd,
                            uint32_t fd_flags, bool replace) {
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return -1;
    hl_descriptor_t *d = hl_descriptor_create(of, host_fd, fd_flags, of->kind, NULL);
    if (!d) return -1;
    hl_descriptor_t *old = NULL;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].type != FD_CLOSED && !replace) {
        pthread_mutex_unlock(&fd_lock);
        hl_descriptor_release(d);
        return -1;
    }
    old = fd_table[gfd].desc;
    if (!old && fd_table[gfd].type != FD_CLOSED && fd_table[gfd].host_fd >= 0)
        close(fd_table[gfd].host_fd);
    fd_table[gfd].desc = d;
    hl_fd_sync_legacy(gfd);
    pthread_mutex_unlock(&fd_lock);
    if (old) hl_descriptor_release(old);
    return gfd;
}

static int hl_fd_remove(int gfd, hl_fd_detached_t *out) {
    memset(out, 0, sizeof(*out));
    if (gfd < 0 || gfd >= FD_TABLE_SIZE) return -1;
    pthread_mutex_lock(&fd_lock);
    if (fd_table[gfd].type == FD_CLOSED) {
        pthread_mutex_unlock(&fd_lock);
        return -1;
    }
    out->desc = fd_table[gfd].desc;
    out->host_fd = fd_table[gfd].host_fd;
    out->type = fd_table[gfd].type;
    fd_table[gfd].desc = NULL;
    hl_fd_sync_legacy(gfd);
    pthread_mutex_unlock(&fd_lock);
    return 0;
}

static void hl_fd_detached_finish(hl_fd_detached_t *d) {
    if (d->desc) { hl_descriptor_release(d->desc); d->desc = NULL; }
    else if (d->host_fd >= 0) { close(d->host_fd); d->host_fd = -1; }
}

static int test_dup_from(int oldfd, int minfd, int cloexec) {
    hl_fd_ref_t ref;
    if (hl_fd_get_pinned(oldfd, &ref) < 0) return -LINUX_EBADF;
    int nhfd = dup(ref.host_fd);
    if (nhfd < 0) { hl_fd_put(&ref); return -errno; }
    hl_open_file_retain(ref.of);
    int gfd = hl_fd_install_from(ref.of, nhfd, cloexec ? LINUX_O_CLOEXEC : 0, minfd);
    hl_fd_put(&ref);
    return gfd;
}

static int test_dup3(int oldfd, int newfd, int flags) {
    hl_fd_ref_t ref;
    if (hl_fd_get_pinned(oldfd, &ref) < 0) return -LINUX_EBADF;
    int nhfd = dup(ref.host_fd);
    if (nhfd < 0) { hl_fd_put(&ref); return -errno; }
    hl_open_file_retain(ref.of);
    int rc = hl_fd_install_at(newfd, ref.of, nhfd,
                              (flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0, true);
    hl_fd_put(&ref);
    return rc;
}

static int test_close(int gfd) {
    hl_fd_detached_t d;
    if (hl_fd_remove(gfd, &d) < 0) return -LINUX_EBADF;
    hl_fd_detached_finish(&d);
    return 0;
}

/* -------- Mock VFS + FUSE mounts + symlinks for exact hl_fuse_uring.c slices -------- */
#define HL_FS_ROOTED 1
static int hl_vfs_mode(void) { return HL_FS_ROOTED; }

typedef struct {
    char guest_abs[HL_VFS_PATH_MAX];
    char host_path[HL_VFS_PATH_MAX];
    int  is_virtual;
    int  phase;
} hl_vfs_resolve_t;

static int hl_vfs_resolve_at(int dirfd, const char *path, int follow, int create,
                             hl_vfs_resolve_t *out) {
    (void)dirfd; (void)follow; (void)create;
    memset(out, 0, sizeof(*out));
    if (strcmp(path, "/bin") == 0) {
        snprintf(out->guest_abs, sizeof(out->guest_abs), "/system/bin");
        return 0;
    }
    if (strncmp(path, "/bin/", 5) == 0) {
        snprintf(out->guest_abs, sizeof(out->guest_abs), "/system/bin/%.4000s", path + 5);
        return -LINUX_ENOENT;
    }
    snprintf(out->guest_abs, sizeof(out->guest_abs), "%s", path);
    return -LINUX_ENOENT;
}

static int hl_vfs_host_to_guest(const char *host, char *guest, size_t cap) {
    const char *prefix = "/fake-sysroot";
    size_t plen = strlen(prefix);
    if (strncmp(host, prefix, plen) == 0 && (host[plen] == '/' || host[plen] == '\0')) {
        snprintf(guest, cap, "%s", host[plen] ? host + plen : "/");
        return 0;
    }
    return -1;
}

#define HL_FUSE_MAX_MOUNTS 32
static pthread_mutex_t g_fuse_mnt_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_fuse_mounts[HL_FUSE_MAX_MOUNTS][LINUX_PATH_MAX];
static int g_fuse_mount_count = 0;

static int get_fuse_sock_path(char *out, size_t cap) {
    snprintf(out, cap, "/tmp/test-w932.fuse");
    return 0;
}

static void fuse_refresh_mounts_locked(int force) { (void)force; }

static uint32_t fuse_mount_dev_minor(const char *mp) {
    uint32_t h = 2166136261U;
    for (const unsigned char *p = (const unsigned char *)mp; *p; p++) {
        h ^= *p;
        h *= 16777619U;
    }
    return 0x40U + (h & 0x3FU);
}

static const char *g_bind_mounts[8] = { "/" };
static int g_bind_mount_count = 1;

static int bind_matches(const char *path, const char *mp) {
    size_t mlen = strlen(mp);
    if (mlen == 0) return 0;
    if (mlen == 1 && mp[0] == '/') return path[0] == '/';
    if (strncmp(path, mp, mlen) != 0) return 0;
    return path[mlen] == '\0' || path[mlen] == '/';
}

static size_t hl_vfs_best_mount_prefix_len(const char *path) {
    size_t best = 0;
    for (int i = 0; i < g_bind_mount_count; i++) {
        if (bind_matches(path, g_bind_mounts[i])) {
            size_t len = strlen(g_bind_mounts[i]);
            if (len > best) best = len;
        }
    }
    return best;
}

/* Mock FUSE readlink table for symlink tests. */
static int hl_fuse_readlink(const char *path, char *buf, size_t bufsiz) {
    const char *target = NULL;
    if (strcmp(path, "/system/bin/sh") == 0)
        target = "toybox";
    else if (strcmp(path, "/system/lib64/libtest.link") == 0)
        target = "libtest.so";
    else if (strcmp(path, "/system/lib64/libc.so") == 0)
        target = "/apex/com.android.runtime/lib64/bionic/libc.so";
    else if (strcmp(path, "/system/bin/loop1") == 0)
        target = "loop2";
    else if (strcmp(path, "/system/bin/loop2") == 0)
        target = "loop1";
    else if (strcmp(path, "/system/bin/huge") == 0) {
        /* Return a symlink target large enough that joined overflows LINUX_PATH_MAX. */
        static char big[LINUX_PATH_MAX];
        if (big[0] == '\0') {
            big[0] = '/';
            memset(big + 1, 'a', sizeof(big) - 2);
            big[sizeof(big) - 1] = '\0';
        }
        target = big;
    }
    else {
        errno = EINVAL;
        return -1;
    }
    size_t len = strlen(target);
    if (len > bufsiz) len = bufsiz;
    memcpy(buf, target, len);
    return (int)len;
}

int hl_fuse_reopen_host_ro_fd(int host_fd);

static char g_last_fuse_open_path[LINUX_PATH_MAX];
static int g_shared_backing_fd = -1;
static int g_fail_fuse_open_enoent = 0;

static int64_t hl_fuse_openat(int dirfd, const char *path, int linux_flags, int mode) {
    (void)dirfd; (void)mode;
    snprintf(g_last_fuse_open_path, sizeof(g_last_fuse_open_path), "%s", path);
    if (g_fail_fuse_open_enoent) return -LINUX_ENOENT;
    /* Mimic wc-hl-manager sending a dup of the shared passthrough backing_fd OFD. */
    int hfd = (g_shared_backing_fd >= 0)
        ? fcntl(g_shared_backing_fd, F_DUPFD_CLOEXEC, 0)
        : open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (hfd < 0) return -LINUX_ENOENT;
    hl_fuse_file_state_t *st = calloc(1, sizeof(*st));
    st->handle_id = 77;
    st->is_passthrough = 1;
    st->owner_sock = -1;
    snprintf(st->guest_path, sizeof(st->guest_path), "%s", path);
    hl_open_file_t *of = hl_open_file_create(FD_FUSE_FILE, &fuse_file_fd_ops,
                                             (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), st);
    of->guest_path_hint = strdup(path);
    return hl_fd_install_from(of, hfd, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0, 3);
}

static int hl_fuse_export_exec_fd(int guest_fd, struct stat *st_out) {
    hl_fd_ref_t ref;
    if (hl_fd_get_pinned(guest_fd, &ref) < 0) return -LINUX_EBADF;
    int ind_fd = hl_fuse_reopen_host_ro_fd(ref.host_fd);
    if (st_out) {
        memset(st_out, 0, sizeof(*st_out));
        st_out->st_mode = S_IFREG | 0755;
    }
    hl_fd_put(&ref);
    return ind_fd;
}

/* Exact slices extracted from patched src/hl_fuse_uring.c */
#include "w932-fuse-prefix.inc"
#include "w932-fuse-guest-paths.inc"

/* Mock memfd / proc / fcntl(F_GETPATH) for exact mmap_resolve_region_name +
 * proc_open_exe + proc_alias_own_pid + /proc/self/fd + /proc/self/exe slices. */
static int hl_wc_is_memfd(hl_open_file_t *of) { (void)of; return 0; }
static int hl_wc_memfd_link(int fd, char *out, size_t cap) {
    (void)fd; (void)out; (void)cap; return -1;
}
static int hl_wc_memfd_reopen(int fd, int acc) { (void)fd; (void)acc; return -1; }

static char g_elf_path[LINUX_PATH_MAX];
static const char *proc_get_elf_path(void) { return g_elf_path[0] ? g_elf_path : NULL; }
static int64_t proc_get_pid(void) { return 4242; }
typedef struct { int64_t guest_tid; } test_thread_t;
static test_thread_t g_thr = { .guest_tid = 4242 };
static test_thread_t *current_thread = &g_thr;

/* Emulate macOS fcntl(fd, F_GETPATH, buf) returning a raw host backing path
 * outside --sysroot so any fallback to F_GETPATH fails assertions immediately. */
static int test_fcntl_hook(int fd, int cmd, void *arg) {
    if (cmd == F_GETPATH) {
        snprintf((char *)arg, LINUX_PATH_MAX,
                 "/Users/sirati/Library/Caches/carbonsnow/store/fake-hash/system/lib64/libsqlite.so");
        return 0;
    }
    return fcntl(fd, cmd, arg);
}
#define fcntl(fd, cmd, ...) test_fcntl_hook((fd), (cmd), (void *)(uintptr_t)(__VA_ARGS__))

#include "w932-mmap-name.inc"
#undef fcntl

#include "w932-proc-alias.inc"

static int exe_fd = -1;
static void proc_commit_exe_fd(int fd) {
    if (exe_fd >= 0) close(exe_fd);
    exe_fd = fd;
}
#include "w932-proc-open-exe.inc"

static int install_fake_fuse_fd(const char *guest_path, int linux_flags, int is_pt, int is_dir) {
    int hfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(hfd >= 0);
    hl_fuse_file_state_t *st = calloc(1, sizeof(*st));
    assert(st != NULL);
    st->handle_id = 100;
    st->is_passthrough = is_pt;
    st->is_dir = is_dir;
    st->owner_sock = -1;
    st->dev_minor = 0x45;
    snprintf(st->guest_path, sizeof(st->guest_path), "%s", guest_path);
    hl_open_file_t *of = hl_open_file_create(FD_FUSE_FILE, &fuse_file_fd_ops,
                                             (uint32_t)(linux_flags & ~LINUX_O_CLOEXEC), st);
    assert(of != NULL);
    of->guest_path_hint = strdup(guest_path);
    int gfd = hl_fd_install_from(of, hfd, (linux_flags & LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0, 3);
    assert(gfd >= 3);
    return gfd;
}

static void test_fd_lifecycle_and_dup_fork_exec(void) {
    g_fuse_mount_count = 2;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/system");
    snprintf(g_fuse_mounts[1], sizeof(g_fuse_mounts[1]), "/apex");
    g_destroy_count = 0;

    int fd = install_fake_fuse_fd("/system/lib64/libsqlite.so", LINUX_O_RDONLY, 1, 0);
    char out[LINUX_PATH_MAX];
    assert(hl_fuse_fd_guest_path(fd, out, sizeof(out), 0) == 1);
    assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);
    assert(hl_fuse_fd_guest_path(fd, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);

    /* dup / dup3(CLOEXEC) / fcntl(F_DUPFD) / fcntl(F_DUPFD_CLOEXEC) */
    int fd_dup = test_dup_from(fd, 0, 0);
    assert(fd_dup >= 0 && fd_dup != fd);
    int fd_dup3 = test_dup3(fd, 12, LINUX_O_CLOEXEC);
    assert(fd_dup3 == 12);
    int fd_fdup = test_dup_from(fd, 20, 0);
    assert(fd_fdup >= 20);
    int fd_fdup_ce = test_dup_from(fd, 25, 1);
    assert(fd_fdup_ce >= 25);

    /* Close original fd: dup'd fds must still report the guest path. */
    assert(test_close(fd) == 0);
    assert(hl_fuse_fd_guest_path(fd, out, sizeof(out), 1) == 0);
    assert(g_destroy_count == 0);

    int live[] = { fd_dup, fd_dup3, fd_fdup, fd_fdup_ce };
    for (size_t i = 0; i < 4; i++) {
        assert(hl_fuse_fd_guest_path(live[i], out, sizeof(out), 1) == 1);
        assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);
    }

    /* Fork export & restore into a new slot (including pt_cursor & pt_append). */
    char exp_path[LINUX_PATH_MAX];
    int is_pt = 0, is_dir = 0;
    uint64_t exp_cursor = 0;
    int exp_append = 0;
    {
        hl_fuse_file_state_t *fst = (hl_fuse_file_state_t *)fd_table[fd_fdup].of->state;
        pthread_mutex_init(&fst->pt_lock, NULL);
        fst->pt_cursor = 4096U;
        fst->pt_append = 1U;
    }
    assert(hl_fuse_fd_fork_export(fd_fdup, exp_path, sizeof(exp_path), &is_pt, &is_dir) == 1);
    assert(strcmp(exp_path, "/system/lib64/libsqlite.so") == 0);
    assert(is_pt == 1 && is_dir == 0);
    assert(hl_fuse_fd_fork_export_ex(fd_fdup, exp_path, sizeof(exp_path), &is_pt, &is_dir,
                                     &exp_cursor, &exp_append) == 1);
    assert(exp_cursor == 4096U && exp_append == 1);

    /* Simulate child table holding transferred host_fd before fork restore. */
    int child_slot = 30;
    fd_table[child_slot].type = FD_FUSE_FILE;
    fd_table[child_slot].host_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(fd_table[child_slot].host_fd >= 0);
    assert(hl_fuse_fd_fork_restore_ex(child_slot, exp_path, LINUX_O_RDONLY, is_pt, is_dir,
                                      exp_cursor, exp_append) == 0);
    {
        hl_fuse_file_state_t *cst = (hl_fuse_file_state_t *)fd_table[child_slot].of->state;
        assert(cst->pt_cursor == 4096U && cst->pt_append == 1U);
    }
    assert(hl_fuse_fd_guest_path(child_slot, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);
    assert(fd_table[child_slot].of && fd_table[child_slot].of->guest_path_hint &&
           strcmp(fd_table[child_slot].of->guest_path_hint, "/system/lib64/libsqlite.so") == 0);

    /* Simulate execve O_CLOEXEC sweep: CLOEXEC slots closed, non-CLOEXEC survive. */
    for (int i = 0; i < FD_TABLE_SIZE; i++) {
        if (fd_table[i].type != FD_CLOSED && (fd_table[i].linux_flags & LINUX_O_CLOEXEC))
            assert(test_close(i) == 0);
    }
    assert(hl_fuse_fd_guest_path(fd_dup3, out, sizeof(out), 1) == 0);
    assert(hl_fuse_fd_guest_path(fd_fdup_ce, out, sizeof(out), 1) == 0);
    assert(hl_fuse_fd_guest_path(fd_dup, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);
    assert(hl_fuse_fd_guest_path(fd_fdup, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);
    assert(hl_fuse_fd_guest_path(child_slot, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libsqlite.so") == 0);

    /* Close remaining descriptors and verify clean refcount teardown. */
    assert(test_close(fd_dup) == 0);
    assert(test_close(fd_fdup) == 0);
    assert(test_close(child_slot) == 0);
    assert(g_destroy_count == 2); /* original open-file + fork-restored open-file */
}

static void test_readlink_and_exe_and_mmap_names(void) {
    g_fuse_mount_count = 2;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/system");
    snprintf(g_fuse_mounts[1], sizeof(g_fuse_mounts[1]), "/apex");

    /* Symlink canonicalization in guest space (relative, cross-mount, loop-safe). */
    char canon[LINUX_PATH_MAX];
    assert(hl_fuse_canonicalize_guest_path("/system/bin/sh", canon, sizeof(canon), 1) == 1);
    assert(strcmp(canon, "/system/bin/toybox") == 0);
    assert(hl_fuse_canonicalize_guest_path("/bin/sh", canon, sizeof(canon), 1) == 1);
    assert(strcmp(canon, "/system/bin/toybox") == 0);
    assert(hl_fuse_canonicalize_guest_path("/system/lib64/libc.so", canon, sizeof(canon), 1) == 1);
    assert(strcmp(canon, "/apex/com.android.runtime/lib64/bionic/libc.so") == 0);
    assert(hl_fuse_canonicalize_guest_path("/system/bin/sh", canon, sizeof(canon), 0) == 1);
    assert(strcmp(canon, "/system/bin/sh") == 0);
    assert(hl_fuse_canonicalize_guest_path("/system/bin/loop1", canon, sizeof(canon), 1) == 1);
    {
        int looped = 0;
        assert(hl_fuse_canonicalize_guest_path_ex("/system/bin/sh", canon, sizeof(canon), 1, &looped) == 1);
        assert(looped == 0 && strcmp(canon, "/system/bin/toybox") == 0);
        assert(hl_fuse_canonicalize_guest_path_ex("/system/bin/loop1", canon, sizeof(canon), 1, &looped) == 1);
        assert(looped == 1);
    }
    /* fuse_normalize_abs_path must not corrupt output on overflow and must reject >256 segments. */
    {
        char sentinel[8] = "KEEPME!";
        assert(fuse_normalize_abs_path("/alpha/beta/gamma", sentinel, sizeof(sentinel)) == 0);
        assert(strcmp(sentinel, "KEEPME!") == 0);
        char deep[1024];
        size_t dp = 0;
        for (int i = 0; i < 260 && dp + 3 < sizeof(deep); i++) {
            deep[dp++] = '/';
            deep[dp++] = 'a';
        }
        deep[dp] = '\0';
        char norm_deep[1024];
        assert(fuse_normalize_abs_path(deep, norm_deep, sizeof(norm_deep)) == 0);
    }

    /* Open symlink without O_NOFOLLOW vs O_PATH|O_NOFOLLOW vs O_PATH (follow). */
    int fd_follow = install_fake_fuse_fd("/system/bin/sh", LINUX_O_RDONLY, 1, 0);
    int fd_opath = install_fake_fuse_fd("/system/bin/sh", LINUX_O_PATH | LINUX_O_NOFOLLOW, 0, 0);
    int fd_opath_lib = install_fake_fuse_fd("/system/lib64/libtest.link", LINUX_O_PATH | LINUX_O_NOFOLLOW, 0, 0);
    int fd_opath_parent_sym = install_fake_fuse_fd("/bin/sh", LINUX_O_PATH | LINUX_O_NOFOLLOW, 0, 0);
    int fd_opath_follow = install_fake_fuse_fd("/system/lib64/libtest.link", LINUX_O_PATH, 0, 0);
    int fd_reg = install_fake_fuse_fd("/system/lib64/libsqlite.so", LINUX_O_RDONLY, 1, 0);

    char out[LINUX_PATH_MAX];
    assert(hl_fuse_fd_guest_path(fd_follow, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/bin/toybox") == 0);
    assert(hl_fuse_fd_guest_path(fd_opath, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/bin/sh") == 0);
    assert(hl_fuse_fd_guest_path(fd_opath_lib, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libtest.link") == 0);
    /* Parent symlink (/bin -> /system/bin) resolved while final symlink preserved. */
    assert(hl_fuse_fd_guest_path(fd_opath_parent_sym, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/bin/sh") == 0);
    /* O_PATH without O_NOFOLLOW followed libtest.link -> libtest.so. */
    assert(hl_fuse_fd_guest_path(fd_opath_follow, out, sizeof(out), 1) == 1);
    assert(strcmp(out, "/system/lib64/libtest.so") == 0);

    /* readlinkat(fd, "") on O_PATH|O_NOFOLLOW FUSE symlink fds vs followed/regular FUSE fds. */
    int rl = hl_fuse_fd_readlink_empty(fd_opath, out, sizeof(out) - 1);
    assert(rl == 6);
    out[rl] = '\0';
    assert(strcmp(out, "toybox") == 0);

    rl = hl_fuse_fd_readlink_empty(fd_opath_lib, out, sizeof(out) - 1);
    assert(rl == 10);
    out[rl] = '\0';
    assert(strcmp(out, "libtest.so") == 0);

    rl = hl_fuse_fd_readlink_empty(fd_opath_parent_sym, out, sizeof(out) - 1);
    assert(rl == 6);
    out[rl] = '\0';
    assert(strcmp(out, "toybox") == 0);

    errno = 0;
    assert(hl_fuse_fd_readlink_empty(fd_opath_follow, out, sizeof(out) - 1) == -1);
    assert(errno == EINVAL);

    errno = 0;
    assert(hl_fuse_fd_readlink_empty(fd_reg, out, sizeof(out) - 1) == -1);
    assert(errno == EINVAL);

    /* /proc/thread-self/fd/N and /proc/<self_pid>/fd/N alias normalization. */
    char alias[LINUX_PATH_MAX];
    assert(strcmp(proc_alias_own_pid("/proc/thread-self/fd/7", alias, sizeof(alias)), "/proc/self/fd/7") == 0);
    assert(strcmp(proc_alias_own_pid("/proc/4242/fd/7", alias, sizeof(alias)), "/proc/self/fd/7") == 0);
    assert(strcmp(proc_alias_own_pid("/proc/thread-self/exe", alias, sizeof(alias)), "/proc/self/exe") == 0);
    assert(strcmp(proc_alias_own_pid("/proc/4242/exe", alias, sizeof(alias)), "/proc/self/exe") == 0);

    /* /proc/self/exe open in forked child (exe_fd == -1) on FUSE binary. */
    snprintf(g_elf_path, sizeof(g_elf_path), "/system/bin/init");
    proc_commit_exe_fd(-1);
    g_last_fuse_open_path[0] = '\0';
    int pfd = proc_open_exe();
    assert(pfd >= 0);
    assert(strcmp(g_last_fuse_open_path, "/system/bin/init") == 0);
    close(pfd);

    /* mmap VMA pathname resolution for FUSE passthrough fd never leaks /Users/... */
    hl_fd_ref_t ref;
    assert(hl_fd_get_pinned(fd_reg, &ref) == 0);
    char vma_name[LINUX_PATH_MAX];
    const char *rn = mmap_resolve_region_name(fd_reg, &ref, vma_name, sizeof(vma_name));
    assert(rn != NULL);
    assert(strcmp(rn, "/system/lib64/libsqlite.so") == 0);
    hl_fd_put(&ref);

    assert(test_close(fd_follow) == 0);
    assert(test_close(fd_opath) == 0);
    assert(test_close(fd_opath_lib) == 0);
    assert(test_close(fd_opath_parent_sym) == 0);
    assert(test_close(fd_opath_follow) == 0);
    assert(test_close(fd_reg) == 0);
}

static void assert_reads_elf_magic_and_drain(int fd) {
    unsigned char buf[64];
    ssize_t n = read(fd, buf, 4);
    assert(n == 4);
    assert(buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F');
    /* Drain remaining bytes to EOF (simulating Python BufferedReader 8KB read). */
    while ((n = read(fd, buf, sizeof(buf))) > 0) {}
    assert(n == 0);
}

static void test_proc_open_exe_independent_offsets_and_fork(void) {
    g_fuse_mount_count = 1;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/system");
    snprintf(g_elf_path, sizeof(g_elf_path), "/system/bin/testbin");

    /* Create a real backing file holding an ELF header + payload, simulating
     * wc-hl-manager's shared passthrough backing_fd OFD. */
    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !tmpdir[0]) tmpdir = "/tmp";
    char tmpl[LINUX_PATH_MAX];
    assert((size_t)snprintf(tmpl, sizeof(tmpl), "%s/w932-proc-exe-XXXXXX", tmpdir) < sizeof(tmpl));
    int backing_rw = mkstemp(tmpl);
    assert(backing_rw >= 0);
    const unsigned char payload[] = "\x7f" "ELF\x02\x01\x01\x00WAVE93_2_1_TESTBIN_PAYLOAD";
    assert(write(backing_rw, payload, sizeof(payload) - 1) == (ssize_t)(sizeof(payload) - 1));
    close(backing_rw);

    g_shared_backing_fd = open(tmpl, O_RDONLY | O_CLOEXEC);
    assert(g_shared_backing_fd >= 0);
    assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == 0);

    /* Commit an exported exec fd as exec_image() does. */
    int exec_fd = hl_fuse_open_exec_host_fd("/system/bin/testbin", NULL);
    assert(exec_fd >= 0);
    proc_commit_exe_fd(exec_fd);

    /* 1. Sequential repeated opens of /proc/self/exe must read \x7fELF every time. */
    for (int round = 0; round < 5; round++) {
        int fd = proc_open_exe();
        assert(fd >= 0);
        assert_reads_elf_magic_and_drain(fd);
        close(fd);
        assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == 0);
    }

    /* 2. Interleaved opens must have independent kernel file offsets starting at 0. */
    int fd_a = proc_open_exe();
    int fd_b = proc_open_exe();
    assert(fd_a >= 0 && fd_b >= 0);
    assert_reads_elf_magic_and_drain(fd_a);
    /* Reading fd_a to EOF must NOT move fd_b or g_shared_backing_fd. */
    assert(lseek(fd_b, 0, SEEK_CUR) == 0);
    assert_reads_elf_magic_and_drain(fd_b);
    close(fd_a);
    close(fd_b);
    assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == 0);

    /* 3. Even if g_shared_backing_fd is externally advanced to EOF, proc_open_exe()
     *    still returns a fresh OFD at offset 0. */
    assert(lseek(g_shared_backing_fd, 0, SEEK_END) == (off_t)(sizeof(payload) - 1));
    int fd_after_eof = proc_open_exe();
    assert(fd_after_eof >= 0);
    assert_reads_elf_magic_and_drain(fd_after_eof);
    close(fd_after_eof);
    assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == (off_t)(sizeof(payload) - 1));

    /* 4. Across fork(): child opens /proc/self/exe and reads \x7fELF to EOF;
     *    parent opens /proc/self/exe afterwards and still reads \x7fELF at offset 0. */
    assert(lseek(g_shared_backing_fd, 0, SEEK_SET) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        for (int i = 0; i < 3; i++) {
            int cfd = proc_open_exe();
            if (cfd < 0) _exit(10);
            unsigned char magic[4];
            if (read(cfd, magic, 4) != 4 ||
                magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F')
                _exit(11);
            unsigned char drain[64];
            while (read(cfd, drain, sizeof(drain)) > 0) {}
            close(cfd);
        }
        _exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == 0);

    int fd_post_fork = proc_open_exe();
    assert(fd_post_fork >= 0);
    assert_reads_elf_magic_and_drain(fd_post_fork);
    close(fd_post_fork);
    assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == 0);

    /* 5. Unlinked backing file fallback: pread-copies into an unlinked temp fd
     *    without moving g_shared_backing_fd or exe_fd offset. */
    assert(unlink(tmpl) == 0);
    assert(lseek(g_shared_backing_fd, 0, SEEK_END) == (off_t)(sizeof(payload) - 1));
    int fd_unlinked_1 = proc_open_exe();
    int fd_unlinked_2 = proc_open_exe();
    assert(fd_unlinked_1 >= 0 && fd_unlinked_2 >= 0);
    assert_reads_elf_magic_and_drain(fd_unlinked_1);
    assert_reads_elf_magic_and_drain(fd_unlinked_2);
    close(fd_unlinked_1);
    close(fd_unlinked_2);
    assert(lseek(g_shared_backing_fd, 0, SEEK_CUR) == (off_t)(sizeof(payload) - 1));

    /* 6. Unlinked FUSE path (hl_fuse_openat -> -ENOENT) with live exe_fd:
     *    proc_open_exe() falls back to hl_fuse_reopen_host_ro_fd(exe_fd) with
     *    independent offsets across repeated opens. */
    g_fail_fuse_open_enoent = 1;
    int fd_enoent_1 = proc_open_exe();
    int fd_enoent_2 = proc_open_exe();
    assert(fd_enoent_1 >= 0 && fd_enoent_2 >= 0);
    assert_reads_elf_magic_and_drain(fd_enoent_1);
    assert_reads_elf_magic_and_drain(fd_enoent_2);
    close(fd_enoent_1);
    close(fd_enoent_2);
    g_fail_fuse_open_enoent = 0;

    proc_commit_exe_fd(-1);
    close(g_shared_backing_fd);
    g_shared_backing_fd = -1;
}

static void test_root_fuse_virtual_proc_sys_precedence(void) {
    g_fuse_mount_count = 1;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/");
    g_bind_mounts[0] = "/";
    g_bind_mount_count = 1;

    assert(hl_fuse_has_exact_mount("/") == 1);
    assert(hl_fuse_has_exact_mount("/proc") == 0);
    assert(hl_fuse_path_is_mounted("/proc") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/status") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/task") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/fd/5") == 0);
    assert(hl_fuse_path_is_mounted("/sys") == 0);
    assert(hl_fuse_path_is_mounted("/sys/devices/system/cpu") == 0);
    assert(hl_fuse_path_is_mounted("/system/bin/init") == 1);
    assert(hl_fuse_path_is_mounted("/etc/hosts") == 1);
}

static void test_canonicalize_truncation_returns_zero(void) {
    g_fuse_mount_count = 1;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/system");
    g_bind_mounts[0] = "/";
    g_bind_mount_count = 1;

    /* Symlink expansion hits joined >= LINUX_PATH_MAX fallback:
     * must return 0 when caller output buffer is too small for cur, and 1 when it fits. */
    char tiny[8];
    assert(hl_fuse_canonicalize_guest_path("/system/bin/huge/tail", tiny, sizeof(tiny), 1) == 0);
    char full[LINUX_PATH_MAX];
    assert(hl_fuse_canonicalize_guest_path("/system/bin/huge/tail", full, sizeof(full), 1) == 1);
    assert(strcmp(full, "/system/bin/huge/tail") == 0);
}

int main(void) {
    for (int i = 0; i < FD_TABLE_SIZE; i++) fd_table[i].host_fd = -1;
    test_fd_lifecycle_and_dup_fork_exec();
    test_readlink_and_exe_and_mmap_names();
    test_proc_open_exe_independent_offsets_and_fork();
    test_root_fuse_virtual_proc_sys_precedence();
    test_canonicalize_truncation_returns_zero();
    printf("PASS: wave93.2 fuse passthrough guest-path tracking + /proc/self/exe + mmap VMA + /proc /sys precedence\n");
    return 0;
}
