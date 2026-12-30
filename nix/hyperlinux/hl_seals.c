#if !defined(_GNU_SOURCE) && !defined(__APPLE__)
#define _GNU_SOURCE
#endif
/* Guest seal enforcement. Darwin does NOT provide Linux kernel file seals.
 * The immutable token capability is separate bounded metadata; native importers
 * use its retained registry owner, not a synthetic F_GET_SEALS assertion.
 * Reserved xattrs live on the backing inode, so dup, SCM_RIGHTS and sibling hl
 * processes consult the same state. A native global flock serializes mutations.
 * Its path is outside the rooted guest's binds. No frame payload is copied. */
#include "hl_seals.h"
#include "wc_hyperlinux.h"
#ifndef HL_WC_SEAL_TEST
#include "hl_shared.h"
#endif
#ifndef HL_WC_SEAL_TEST
#include "syscall_internal.h"
#include "fd_object.h"
#else
#include <errno.h>
#define LINUX_EINVAL EINVAL
#define LINUX_EPERM EPERM
#define LINUX_EBUSY EBUSY
static int64_t linux_errno(void) { return -errno; }
#endif
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdatomic.h>
#ifdef __APPLE__
#define ATTR HL_WC_XATTR_PREFIX "seals.v1"
#define native_getattr(fd, ptr, len) fgetxattr(fd, ATTR, ptr, len, 0, 0)
#define native_setattr(fd, ptr, len, options) fsetxattr(fd, ATTR, ptr, len, 0, options)
#else
#define ATTR "user." HL_WC_XATTR_PREFIX "seals.v1"
#define ENOATTR ENODATA
#define native_getattr(fd, ptr, len) fgetxattr(fd, ATTR, ptr, len)
#define native_setattr(fd, ptr, len, options) fsetxattr(fd, ATTR, ptr, len, options)
#endif
#define MAGIC_V1 0x314c4145534c4857ULL
#define MAGIC_V2 0x324c4145534c4857ULL
#define SEAL_SEAL 1u
#define SEAL_SHRINK 2u
#define SEAL_GROW 4u
#define SEAL_WRITE 8u
#define SEAL_FUTURE_WRITE 16u
#define MAX_MAPS_V1 128
#define MAX_MAPS 512
#define MAX_ID ((1ULL << 48) - 1ULL)
#define TOKEN_MAX 448
typedef struct {
    uint64_t magic, next_id;
    uint32_t seals, token_len;
    uint8_t token[TOKEN_MAX];
} metadata_header;
struct range_v1 { uint64_t id, offset, len; };
typedef struct {
    metadata_header hdr;
    struct range_v1 writable[MAX_MAPS_V1];
} metadata_v1;
/* Compact 12-byte entry keeps 512 slots under 8 KiB (472 + 512*12 = 6616 B).
 * id uses 48 bits; offset is clamped to TOKEN_MAX since only offset < token_len
 * is consulted. pid <= 0 marks legacy v1 entries that are never auto-pruned. */
struct range { uint32_t id_lo, id_hi_off; int32_t pid; };
typedef struct {
    metadata_header hdr;
    struct range writable[MAX_MAPS];
} metadata;
_Static_assert(sizeof(struct range) == 12, "compact range entry must be 12 bytes");
_Static_assert(offsetof(metadata, writable) == sizeof(metadata_header), "v2 header padding");
_Static_assert(offsetof(metadata_v1, writable) == sizeof(metadata_header), "v1 header padding");
_Static_assert(sizeof(metadata) >= sizeof(metadata_v1), "v2 buffer must fit v1 xattr");
_Static_assert(sizeof(metadata) <= 8192, "metadata xattr must stay within 8 KiB");
_Static_assert(TOKEN_MAX <= 0xffffu, "clamped offset must fit in 16 bits");
static uint64_t range_id(const struct range *r) {
    return (uint64_t)r->id_lo | ((uint64_t)(r->id_hi_off & 0xffffu) << 32);
}
static uint32_t range_offset(const struct range *r) {
    return r->id_hi_off >> 16;
}
static struct range make_range(uint64_t id, uint64_t offset, int32_t pid) {
    uint32_t clamped = offset >= TOKEN_MAX ? TOKEN_MAX : (uint32_t)offset;
    return (struct range){
        .id_lo = (uint32_t)id,
        .id_hi_off = (uint32_t)((id >> 32) & 0xffffu) | (clamped << 16),
        .pid = pid,
    };
}
static size_t compact_writable(metadata *m) {
    size_t out = 0;
    for (int i = 0; i < MAX_MAPS; i++) {
        if (!range_id(&m->writable[i])) continue;
        if ((int)out != i) m->writable[out] = m->writable[i];
        out++;
    }
    if (out < MAX_MAPS)
        memset(&m->writable[out], 0, (MAX_MAPS - out) * sizeof(m->writable[0]));
    return out;
}
static int prune_dead(metadata *m) {
    pid_t self = getpid();
    int pruned = 0;
    for (int i = 0; i < MAX_MAPS; i++) {
        if (!range_id(&m->writable[i])) continue;
        int32_t pid = m->writable[i].pid;
        if (pid <= 0 || (pid_t)pid == self) continue;
        if (kill((pid_t)pid, 0) < 0 && errno == ESRCH) {
            memset(&m->writable[i], 0, sizeof(m->writable[i]));
            pruned = 1;
        }
    }
    return pruned;
}
static int load(int fd, metadata *m) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if ((st.st_mode & S_IFMT) != S_IFREG) return 0;
    ssize_t n = native_getattr(fd, m, sizeof(*m));
    if (n < 0 && (errno == ENOATTR || errno == ENOTSUP || errno == EOPNOTSUPP || errno == EINVAL)) return 0;
    if (n < (ssize_t)sizeof(metadata_header)) {
        if (n >= 0) errno = EINVAL;
        return -1;
    }
    if (m->hdr.magic == MAGIC_V2) {
        size_t tail = (size_t)n - sizeof(metadata_header);
        if (tail % sizeof(struct range) != 0) { errno = EINVAL; return -1; }
        size_t count = tail / sizeof(struct range);
        if (count > MAX_MAPS || m->hdr.token_len > TOKEN_MAX || (m->hdr.seals & ~31u)) {
            errno = EINVAL; return -1;
        }
        if (count < MAX_MAPS)
            memset(&m->writable[count], 0, (MAX_MAPS - count) * sizeof(m->writable[0]));
        return 1;
    }
    if (m->hdr.magic == MAGIC_V1 && n == (ssize_t)sizeof(metadata_v1)) {
        if (m->hdr.token_len > TOKEN_MAX || (m->hdr.seals & ~31u)) {
            errno = EINVAL; return -1;
        }
        struct range_v1 old[MAX_MAPS_V1];
        memcpy(old, m->writable, sizeof(old));
        memset(m->writable, 0, sizeof(m->writable));
        m->hdr.magic = MAGIC_V2;
        size_t out = 0;
        for (int i = 0; i < MAX_MAPS_V1; i++) {
            if (!old[i].id) continue;
            if (old[i].id > MAX_ID) { errno = EINVAL; return -1; }
            m->writable[out++] = make_range(old[i].id, old[i].offset, 0);
        }
        return 1;
    }
    errno = EINVAL;
    return -1;
}
int hl_wc_seal_init(int fd, int allow) {
    metadata_header h = { .magic = MAGIC_V2, .seals = allow ? 0 : SEAL_SEAL };
    return native_setattr(fd, &h, sizeof(h), XATTR_CREATE);
}
#ifndef HL_WC_SEAL_TEST
int hl_wc_seal_guest(int guestfd, int op, uint64_t value, hl_wc_seal_guard *g) {
    pthread_mutex_lock(&fd_lock);
    int fd = guestfd >= 0 && guestfd < FD_TABLE_SIZE && fd_table[guestfd].type != FD_CLOSED
        ? fcntl(fd_table[guestfd].host_fd, F_DUPFD_CLOEXEC, 0) : -1;
    pthread_mutex_unlock(&fd_lock);
    if (fd < 0) { errno = EBADF; return -1; }
    if (op == HL_WC_SEAL_PIN) {
        g->lockfd = -1; g->fd = fd; g->metadata = NULL; g->dirty = 0; g->ownfd = 1;
        return 0;
    }
    int result = hl_wc_seal_begin(fd, op, value, g);
    g->ownfd = 1;
    return result;
}
#endif
static ssize_t pread_full(int fd, void *buf, size_t len, off_t offset) {
    size_t got = 0;
    while (got < len) {
        ssize_t n;
        do {
            n = pread(fd, (uint8_t *)buf + got, len - got, offset + (off_t)got);
        } while (n < 0 && errno == EINTR);
        if (n < 0) return -1;
        if (n == 0) break;
        got += (size_t)n;
    }
    return (ssize_t)got;
}
static int seal_check_write_grow(int fd, const metadata *m, int has_offset, off_t offset, uint64_t len) {
    if (has_offset && offset < 0) { errno = EINVAL; return -1; }
    if (!m || !(m->hdr.seals & SEAL_GROW) || len == 0) return 0;
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (st.st_size < 0) { errno = EINVAL; return -1; }
    uint64_t pos;
    if (has_offset) {
        pos = (uint64_t)offset;
    } else {
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0) return -1;
        if (fl & O_APPEND) {
            pos = (uint64_t)st.st_size;
        } else {
            off_t cur = lseek(fd, 0, SEEK_CUR);
            if (cur < 0) return -1;
            pos = (uint64_t)cur;
        }
    }
    if (pos > (uint64_t)st.st_size || len > (uint64_t)st.st_size - pos) {
        errno = EPERM;
        return -1;
    }
    return 0;
}
static int seal_iov_total(const struct iovec *iov, int count, uint64_t *total_out) {
    if (count < 0 || (count > 0 && !iov)) { errno = EINVAL; return -1; }
    uint64_t total = 0;
    for (int i = 0; i < count; i++) {
        uint64_t l = (uint64_t)iov[i].iov_len;
        if (l > (uint64_t)SSIZE_MAX - total) { errno = EINVAL; return -1; }
        total += l;
    }
    *total_out = total;
    return 0;
}
int hl_wc_seal_begin(int fd, int op, uint64_t value, hl_wc_seal_guard *guard) {
    guard->lockfd = -1; guard->metadata = NULL; guard->fd = fd; guard->dirty = 0; guard->ownfd = 0;
    metadata *m = calloc(1, sizeof(*m));
    if (!m) { errno = ENOMEM; return -1; }
    int present = load(fd, m);
    if (present <= 0) { free(m); return present < 0 ? -1 : 0; }
    char path[PATH_MAX];
#ifdef HL_WC_SEAL_TEST
    const char *base = getenv("HL_SEAL_TEST_DIR");
    if (!base || !base[0]) { free(m); errno = EINVAL; return -1; }
#else
    const char *base = "/var/tmp";
#endif
    int pn = snprintf(path, sizeof(path), "%s/.waycompose-hl-seals-%u.lock", base, (unsigned)geteuid());
    if (pn < 0 || (size_t)pn >= sizeof(path)) { free(m); errno = ENAMETOOLONG; return -1; }
    int lockfd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    struct stat st;
    if (lockfd < 0 || fstat(lockfd, &st) < 0 || st.st_uid != geteuid() ||
        (st.st_mode & S_IFMT) != S_IFREG || (st.st_mode & 077) != 0) {
        int e = lockfd < 0 ? errno : EACCES;
        if (lockfd >= 0) close(lockfd);
        free(m); errno = e; return -1;
    }
    int frc;
    do {
        frc = flock(lockfd, LOCK_EX);
    } while (frc < 0 && errno == EINTR);
    if (frc < 0) {
        int e = errno;
        close(lockfd);
        free(m); errno = e; return -1;
    }
    guard->lockfd = lockfd; guard->metadata = m;
    if (load(fd, m) != 1) { errno = EINVAL; goto fail; }
    if ((op == HL_WC_SEAL_WRITE || (op == HL_WC_SEAL_MAP && value)) &&
        (m->hdr.seals & (SEAL_WRITE | SEAL_FUTURE_WRITE))) { errno = EPERM; goto fail; }
    if (op == HL_WC_SEAL_RESIZE) {
        if ((int64_t)value < 0) { errno = EINVAL; goto fail; }
        if (fstat(fd, &st) < 0) goto fail;
        if (st.st_size < 0) { errno = EINVAL; goto fail; }
        if ((value < (uint64_t)st.st_size && (m->hdr.seals & SEAL_SHRINK)) ||
            (value > (uint64_t)st.st_size && (m->hdr.seals & SEAL_GROW))) { errno = EPERM; goto fail; }
    }
    return 0;
fail: {
    int e = errno;
    free(m);
    guard->metadata = NULL;
    close(lockfd);
    guard->lockfd = -1;
    errno = e;
    return -1;
}}
void hl_wc_seal_end(hl_wc_seal_guard *g) {
    int saved = errno;
    if (g->metadata && g->dirty) {
        metadata *m = g->metadata;
        size_t size = sizeof(metadata_header) + compact_writable(m) * sizeof(struct range);
        /* A metadata persistence failure cannot silently enable mutations. */
        if (native_setattr(g->fd, m, size, XATTR_REPLACE) < 0) abort();
    }
    free(g->metadata); g->metadata = NULL;
    if (g->lockfd >= 0) close(g->lockfd);
    g->lockfd = -1;
    if (g->ownfd) close(g->fd);
    g->ownfd = 0;
    errno = saved;
}
int hl_wc_seal_writable(const hl_wc_seal_guard *g) {
    const metadata *m = g->metadata;
    return !m || !(m->hdr.seals & (SEAL_WRITE | SEAL_FUTURE_WRITE));
}
int hl_wc_seal_track(hl_wc_seal_guard *g, uint64_t offset, uint64_t len, int write, uint64_t *id) {
    (void)len;
    *id = 0;
    if (!write || !g->metadata) return 0;
    metadata *m = g->metadata;
    if (prune_dead(m)) g->dirty = 1;
    for (int i = 0; i < MAX_MAPS; i++) if (!range_id(&m->writable[i])) {
        if (m->hdr.next_id >= MAX_ID) { errno = EOVERFLOW; return -1; }
        *id = ++m->hdr.next_id;
        m->writable[i] = make_range(*id, offset, (int32_t)getpid());
        g->dirty = 1; return 0;
    }
    errno = ENOMEM; return -1;
}
void hl_wc_seal_untrack(int fd, uint64_t id) {
    if (!id) return;
    hl_wc_seal_guard guard __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, 0, 0, &guard) < 0 || !guard.metadata) return;
    metadata *m = guard.metadata;
    for (int i = 0; i < MAX_MAPS; i++) if (range_id(&m->writable[i]) == id) {
        memset(&m->writable[i], 0, sizeof(m->writable[i])); guard.dirty = 1; break;
    }
}
int hl_wc_token_snapshot(int fd, uint8_t *out, uint64_t cap) {
    if (!out) return -EINVAL;
    hl_wc_seal_guard guard __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, 0, 0, &guard) < 0) return -errno;
    metadata *m = guard.metadata;
    if (!m || !m->hdr.token_len || cap < m->hdr.token_len) return -EINVAL;
    uint8_t current[TOKEN_MAX];
    if (pread_full(fd, current, m->hdr.token_len, 0) != (ssize_t)m->hdr.token_len ||
        memcmp(current, m->hdr.token, m->hdr.token_len)) return -EINVAL;
    memcpy(out, m->hdr.token, m->hdr.token_len);
    return (int)m->hdr.token_len;
}
int64_t hl_wc_seal_fcntl(int fd, int cmd, uint64_t arg) {
    if (cmd != 1033 && cmd != 1034) return -LINUX_EINVAL;
    hl_wc_seal_guard guard __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, 0, 0, &guard) < 0) return linux_errno();
    metadata *m = guard.metadata;
    if (!m) return -LINUX_EINVAL;
    if (cmd == 1034) return m->hdr.seals;
    if (arg & ~31ULL) return -LINUX_EINVAL;
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) return linux_errno();
    if ((fl & O_ACCMODE) == O_RDONLY) return -LINUX_EPERM;
    if (m->hdr.seals & SEAL_SEAL) return -LINUX_EPERM;
    if (prune_dead(m)) guard.dirty = 1;
    if (arg & SEAL_WRITE) for (int i = 0; i < MAX_MAPS; i++)
        if (range_id(&m->writable[i])) return -LINUX_EBUSY;
    /* Canonicalize only actual PRIME headers. Generic memfds retain seal
     * enforcement without being accepted as a graphics capability. */
    unsigned char bytes[TOKEN_MAX];
    ssize_t n = pread_full(fd, bytes, sizeof(bytes), 0);
    uint32_t token_len = n >= 16 ? ((uint32_t)bytes[12] | (uint32_t)bytes[13]<<8 |
        (uint32_t)bytes[14]<<16 | (uint32_t)bytes[15]<<24) : 0;
    unsigned resulting = m->hdr.seals | (unsigned)arg;
    if ((resulting & 7u) == 7u && (resulting & (SEAL_WRITE | SEAL_FUTURE_WRITE)) && n >= 44 &&
        memcmp(bytes, "SVDMABF1", 8) == 0 && token_len <= (uint32_t)n && token_len <= TOKEN_MAX) {
        for (int i = 0; i < MAX_MAPS; i++)
            if (range_id(&m->writable[i]) && range_offset(&m->writable[i]) < token_len)
                return -LINUX_EBUSY;
        /* Rust validates every encoded field and canonical byte exactly. */
        if (wc_hl_token_validate(bytes, token_len) < 0) return -LINUX_EINVAL;
        memcpy(m->hdr.token, bytes, token_len); m->hdr.token_len = token_len;
    }
    m->hdr.seals |= (uint32_t)arg; guard.dirty = 1;
    return 0;
}
/* An open description owns a local native registry reference. Adopt is also
 * used after SCM_RIGHTS and fork to rebuild process-local state from the same
 * protected inode metadata. No Rust pointer crosses processes. */
#ifndef HL_WC_SEAL_TEST
static void seal_file_destroy(hl_open_file_t *of) {
    if (of->state) wc_hl_prime_release(of->state);
    free(of->guest_path_hint);
    of->guest_path_hint = NULL;
}
static const hl_fd_ops_t seal_file_ops = { .destroy = seal_file_destroy };
int hl_wc_is_memfd(const hl_open_file_t *of) { return of && of->ops == &seal_file_ops; }
int hl_wc_memfd_adopt(hl_open_file_t *of, int fd) {
    metadata m;
    int present = load(fd, &m);
    if (present <= 0) return present;
    void *prime = NULL;
    if (m.hdr.token_len) {
        uint8_t bytes[TOKEN_MAX];
        int n = hl_wc_token_snapshot(fd, bytes, sizeof(bytes));
        if (n < 0) { errno = -n; return -1; }
        int rc = wc_hl_prime_register(fd, bytes, (uint64_t)n, &prime);
        if (rc < 0) { errno = -rc; return -1; }
    }
    if (prime) hl_wc_prime_attach(fd, prime);
    pthread_mutex_lock(&fd_lock);
    void *old = (of->ops == &seal_file_ops) ? of->state : NULL;
    of->ops = &seal_file_ops;
    of->state = prime;
    pthread_mutex_unlock(&fd_lock);
    wc_hl_prime_release(old);
    return 1;
}
/* Failure cleanup is conditional on the retained descriptor. An intercepted
 * open is already visible to other guest threads by the time restore runs. */
static int restore_failed(hl_fd_ref_t *expected) {
    int saved = errno;
    hl_fd_detached_t detached;
    if (hl_fd_remove_exact(expected->guest_fd, expected->desc, &detached) == 0)
        hl_fd_detached_finish(&detached);
    errno = saved;
    return -1;
}
int hl_wc_memfd_restore(int gfd) {
    /* Restore may race a guest close/dup2 after the intercepted open has
     * published its slot. Pin the native alias for metadata and require the
     * same descriptor identity when publishing the adopted open file. */
    hl_fd_ref_t expected __attribute__((cleanup(hl_fd_put))) = {0};
    if (hl_fd_get_replaceable(gfd, &expected) < 0) return -1;
    int fd = expected.host_fd;
    if (fd < 0) { errno = EBADF; return restore_failed(&expected); }
    metadata m;
    int present = load(fd, &m);
    if (present < 0) return restore_failed(&expected);
    if (!present) return 0;
    int alias = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (alias < 0) return restore_failed(&expected);
    uint32_t flags = atomic_load(&expected.of->status_flags);
    if (expected.fd_flags & LINUX_O_CLOEXEC) flags |= LINUX_O_CLOEXEC;
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &seal_file_ops, flags, NULL);
    if (!of) { close(alias); errno = ENOMEM; return restore_failed(&expected); }
    if (hl_wc_memfd_adopt(of, alias) < 0) { int saved = errno; hl_open_file_release(of); close(alias); errno = saved; return restore_failed(&expected); }
    if (hl_fd_install_if_current(&expected, of, alias, flags & LINUX_O_CLOEXEC) < 0) {
        if (errno == EAGAIN) return 0;
        return restore_failed(&expected);
    }
    return 1;
}

#endif

/* Lock only the native mutation, never guest memory resolution. Resolver
 * readers take the mapping-view lock, while unmap takes that lock before
 * retiring its writable reservation. Holding the seal lock across a guest
 * read/write would invert those locks. */
ssize_t hl_wc_write(int fd, const void *data, size_t len) {
    hl_wc_seal_guard g __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, HL_WC_SEAL_WRITE, 0, &g) < 0) return -1;
    if (seal_check_write_grow(fd, g.metadata, 0, 0, (uint64_t)len) < 0) return -1;
    return write(fd, data, len);
}
ssize_t hl_wc_pwrite(int fd, const void *data, size_t len, off_t offset) {
    if (offset < 0) { errno = EINVAL; return -1; }
    hl_wc_seal_guard g __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, HL_WC_SEAL_WRITE, 0, &g) < 0) return -1;
    if (seal_check_write_grow(fd, g.metadata, 1, offset, (uint64_t)len) < 0) return -1;
    return pwrite(fd, data, len, offset);
}
ssize_t hl_wc_writev(int fd, const struct iovec *iov, int count) {
    uint64_t total = 0;
    if (seal_iov_total(iov, count, &total) < 0) return -1;
    hl_wc_seal_guard g __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, HL_WC_SEAL_WRITE, 0, &g) < 0) return -1;
    if (seal_check_write_grow(fd, g.metadata, 0, 0, total) < 0) return -1;
    return writev(fd, iov, count);
}
ssize_t hl_wc_pwritev(int fd, const struct iovec *iov, int count, off_t offset) {
    if (offset < 0) { errno = EINVAL; return -1; }
    uint64_t total = 0;
    if (seal_iov_total(iov, count, &total) < 0) return -1;
    hl_wc_seal_guard g __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, HL_WC_SEAL_WRITE, 0, &g) < 0) return -1;
    if (seal_check_write_grow(fd, g.metadata, 1, offset, total) < 0) return -1;
    return pwritev(fd, iov, count, offset);
}
int hl_wc_ftruncate(int fd, off_t length) {
    if (length < 0) { errno = EINVAL; return -1; }
    hl_wc_seal_guard g __attribute__((cleanup(hl_wc_seal_end))) = { .lockfd = -1 };
    if (hl_wc_seal_begin(fd, HL_WC_SEAL_RESIZE, (uint64_t)length, &g) < 0) return -1;
    return ftruncate(fd, length);
}

#ifndef HL_WC_SEAL_TEST
/* memfd backings stay linked in a private per-user host directory, outside
 * every guest bind. Linux reopens a memfd through /proc/self/fd/N as a new
 * open description (Firefox's read-only freeze does exactly this), and a
 * read-only MAP_SHARED view needs write authority on the same inode, which
 * any hl process of this user can then regain by path. Every hl open
 * description of a backing holds a shared flock; a backing no description
 * holds anywhere is garbage and is unlinked by the next reaper pass. */
#include <dirent.h>
#include <sys/param.h>
#include <time.h>
#ifndef O_SHLOCK
#define O_SHLOCK 0
#define O_EXLOCK 0
#define HL_WC_MEMFD_FLOCK 1
#endif
#ifdef __APPLE__
#define NAME_ATTR HL_WC_XATTR_PREFIX "memfd.name"
#define name_set(fd, p, n) fsetxattr(fd, NAME_ATTR, p, n, 0, XATTR_CREATE)
#define name_get(fd, p, n) fgetxattr(fd, NAME_ATTR, p, n, 0, 0)
#else
#define NAME_ATTR "user." HL_WC_XATTR_PREFIX "memfd.name"
#define name_set(fd, p, n) fsetxattr(fd, NAME_ATTR, p, n, XATTR_CREATE)
#define name_get(fd, p, n) fgetxattr(fd, NAME_ATTR, p, n)
#endif
static int memfd_dir(char *dir, size_t n) {
    const char *base = getenv("HL_WC_MEMFD_DIR_BASE");
    int w = snprintf(dir, n, "%s/hl-memfd-%u", base ? base : "/tmp", (unsigned)geteuid());
    if (w < 0 || (size_t)w >= n) { errno = ENAMETOOLONG; return -1; }
    if (mkdir(dir, 0700) < 0 && errno != EEXIST) return -1;
    struct stat st;
    if (lstat(dir, &st) < 0) return -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) { errno = EACCES; return -1; }
    /* F_GETPATH reports canonical paths (Darwin /tmp is /private/tmp). */
    char real[MAXPATHLEN];
    if (!realpath(dir, real)) return -1;
    w = snprintf(dir, n, "%s", real);
    if (w < 0 || (size_t)w >= n) { errno = ENAMETOOLONG; return -1; }
    return 0;
}
static int lock_shared(int fd) {
#ifdef HL_WC_MEMFD_FLOCK
    return flock(fd, LOCK_SH);
#else
    (void)fd; return 0;
#endif
}
/* Unlink backings that no open description holds. Exclusive open fails
 * immediately while any description (in any process) holds its shared lock. */
static void memfd_reap(const char *dir, int force) {
    static _Atomic long last;
    long now = (long)time(NULL);
    if (!force && now - atomic_load(&last) < 2) return;
    atomic_store(&last, now);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return; }
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "m-", 2)) continue;
        int fd = openat(dirfd(d), e->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_EXLOCK | O_NONBLOCK);
        if (fd < 0) continue;
#ifdef HL_WC_MEMFD_FLOCK
        if (flock(fd, LOCK_EX | LOCK_NB) < 0) { close(fd); continue; }
#endif
        struct stat st, now_st;
        if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
            !fstatat(dirfd(d), e->d_name, &now_st, AT_SYMLINK_NOFOLLOW) &&
            now_st.st_dev == st.st_dev && now_st.st_ino == st.st_ino)
            unlinkat(dirfd(d), e->d_name, 0);
        close(fd);
    }
    closedir(d);
}
int hl_wc_memfd_backing_path(int host_fd, char *buf, size_t n) {
    if (host_fd < 0 || !buf || n == 0) return 0;
    buf[0] = '\0';
    char dir[MAXPATHLEN], path[MAXPATHLEN];
    if (memfd_dir(dir, sizeof(dir)) < 0) return 0;
    size_t dn = strlen(dir);
    if (fcntl(host_fd, F_GETPATH, path) < 0 ||
        strncmp(path, dir, dn) != 0 || path[dn] != '/' ||
        strncmp(path + dn + 1, "m-", 2) != 0)
        return 0;
    if ((size_t)snprintf(buf, n, "%s", path) >= n) {
        buf[0] = '\0';
        return 0;
    }
    return 1;
}
void hl_wc_memfd_reap_path(const char *path) {
    if (!path || !path[0]) return;
    int saved = errno;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_EXLOCK | O_NONBLOCK);
    if (fd >= 0) {
#ifdef HL_WC_MEMFD_FLOCK
        if (flock(fd, LOCK_EX | LOCK_NB) < 0) { close(fd); errno = saved; return; }
#endif
        struct stat st, now_st;
        if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
            !lstat(path, &now_st) &&
            now_st.st_dev == st.st_dev && now_st.st_ino == st.st_ino)
            unlink(path);
        close(fd);
    }
    errno = saved;
}
void hl_wc_memfd_reap_stale(void) {
    int saved = errno;
    char dir[MAXPATHLEN];
    if (memfd_dir(dir, sizeof(dir)) == 0)
        memfd_reap(dir, 1);
    errno = saved;
}
int hl_wc_memfd_backing(const char *name) {
    char dir[MAXPATHLEN], path[MAXPATHLEN];
    if (memfd_dir(dir, sizeof(dir)) < 0) return -1;
    memfd_reap(dir, 0);
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        uint64_t r[2]; arc4random_buf(r, sizeof(r));
        int w = snprintf(path, sizeof(path), "%s/m-%016llx%016llx", dir, (unsigned long long)r[0], (unsigned long long)r[1]);
        if (w < 0 || (size_t)w >= sizeof(path)) { errno = ENAMETOOLONG; return -1; }
        int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_SHLOCK, 0600);
        if (fd < 0) { if (errno == EEXIST) continue; return -1; }
        /* Linux memfds are executable by default. Keep the host backing
         * owner-only, independent of the caller's umask. */
        if (fchmod(fd, 0700) < 0 || lock_shared(fd) < 0 || (name && name_set(fd, name, strnlen(name, 249)) < 0 && errno != ENOTSUP)) {
            int saved = errno; unlink(path); close(fd); errno = saved; return -1;
        }
        return fd;
    }
    errno = EEXIST; return -1;
}
/* A new open description of the same backing with the requested access, as
 * Linux /proc/self/fd/N open gives: separate offset and genuinely read-only
 * when asked, so every write path fails natively. */
int hl_wc_memfd_reopen(int host_fd, int access) {
    if ((access & ~O_ACCMODE) != 0) { errno = EINVAL; return -1; }
    char dir[MAXPATHLEN], path[MAXPATHLEN];
    struct stat want, st;
    if (memfd_dir(dir, sizeof(dir)) < 0 || fstat(host_fd, &want) < 0) return -1;
    size_t dn = strlen(dir);
    if (fcntl(host_fd, F_GETPATH, path) < 0 || strncmp(path, dir, dn) || path[dn] != '/' ||
        strncmp(path + dn + 1, "m-", 2) != 0 || strchr(path + dn + 1, '/') != NULL ||
        lstat(path, &st) < 0 || !S_ISREG(st.st_mode) || st.st_dev != want.st_dev || st.st_ino != want.st_ino) {
        errno = ENXIO; return -1;
    }
    int fd = open(path, access | O_NOFOLLOW | O_CLOEXEC | O_SHLOCK | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &st) < 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_dev != want.st_dev || st.st_ino != want.st_ino) {
        close(fd); errno = ENXIO; return -1;
    }
    if (lock_shared(fd) < 0 || fcntl(fd, F_SETFL, 0) < 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    return fd;
}
/* Linux names a memfd "/memfd:NAME (deleted)"; never expose the host path. */
int hl_wc_memfd_link(int host_fd, char *buf, size_t n) {
    if (!buf || n == 0) { errno = EINVAL; return -1; }
    char name[256];
    ssize_t len = name_get(host_fd, name, sizeof(name) - 1);
    if (len < 0) return -1;
    name[len] = 0;
    return snprintf(buf, n, "/memfd:%s (deleted)", name);
}
#endif
