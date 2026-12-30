/* Connected AF_UNIX stream credentials. Identity comes only from Darwin.
 * The option is shared storage owned by the open description, never an fd
 * number. Native fd transfer preserves that storage for fork/hl peers. */
#include "hl_socket.h"
#include "hl_container.h"
#include "hl_drm.h"
#include "hl_fuse_uring.h"
#include "vfs.h"
#include "syscall.h"
#include "syscall_internal.h"
#include "syscall_fs.h"
#include "syscall_poll.h"
#include "syscall_proc.h"
#include "syscall_signal.h"
#include "hl_seals.h"
#include "thread.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/ioctl.h>
#include <dirent.h>
#include <limits.h>
#include <poll.h>
#include <libproc.h>
#include <pthread.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <stddef.h>
#include <time.h>
#define ATTR HL_WC_XATTR_PREFIX "socket.v1"
#define MAGIC UINT64_C(0x5743534f434b3033)
#define NAMED_SEQP_MAGIC UINT32_C(0x53455150)
#define DGRAM_CRED_MAGIC UINT64_C(0x5743444743524532)
#define DGRAM_CRED_CAP   1024u
#define DGRAM_CRED_MASK  (DGRAM_CRED_CAP - 1u)
typedef struct {
    _Atomic uint32_t seq;
    int32_t  pid;
    uint32_t uid;
    uint32_t gid;
} dgram_cred_slot;
typedef struct {
    uint64_t magic;
    _Atomic uint32_t head;
    _Atomic uint32_t tail;
    uint32_t reserved;
    dgram_cred_slot slots[DGRAM_CRED_CAP];
} dgram_cred_ring;
typedef struct { uint64_t magic; _Atomic uint32_t refs; _Atomic uint32_t passcred; _Atomic uint32_t seqpacket; uint64_t endpoints[2]; uint64_t dgram_peer[2]; uint64_t dgram_ring_ino; _Atomic uint32_t recv_gen[2]; _Atomic uint8_t read_shutdown[2]; _Atomic uint8_t seq_passcred[2]; _Atomic uint8_t seq_nonblock[2]; _Atomic uint8_t peer_same_runtime; _Atomic uint8_t named_seqpacket; _Atomic uint8_t recv_notify; } shared_option;
typedef struct {
    int fd;
    shared_option *option;
    int side;
    dgram_cred_ring *dgram_ring;
    dgram_cred_ring *dgram_peer_ring;
    uint64_t dgram_peer_ring_dev;
    uint64_t dgram_peer_ring_ino;
    pthread_mutex_t seq_tx_lock;
    pthread_mutex_t seq_rx_lock;
} socket_state;
static pthread_mutex_t state_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;
/* POSIX inode locks are process-owned and any close releases them. Every
 * private-state close uses this same local mutex, including ancillary cleanup.
 * The inode lock supplies interprocess exclusion and is released on death. */
int hl_wc_socket_native_close(int fd) {
    pthread_mutex_lock(&state_lock);
    int result = close(fd), saved = errno;
    pthread_mutex_unlock(&state_lock);
    errno = saved; return result;
}
#define close hl_wc_socket_native_close
static int pair_lock(socket_state *s, int type) {
    struct flock lock = { .l_type = type, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1 };
    return fcntl(s->fd, F_SETLK, &lock);
}
/* Acquire the cross-process pair inode lock without holding state_lock across
 * a blocking wait or stalling thread_quiesce_begin(). Fast path is nonblocking
 * F_SETLK under state_lock; on contention, drop state_lock, park guest, wait
 * briefly, and re-resolve of->socket_state. */
static socket_state *pair_lock_acquire(hl_open_file_t *of) {
    unsigned backoff_us = 50;
    for (;;) {
        socket_state *s = of ? of->socket_state : NULL;
        if (!s || !atomic_load(&s->option->seqpacket)) {
            errno = EINVAL;
            return NULL;
        }
        if (pair_lock(s, F_WRLCK) == 0)
            return s;
        if (errno != EACCES && errno != EAGAIN && errno != EINTR)
            return NULL;
        pthread_mutex_unlock(&state_lock);
        struct timespec ts = { 0, (long)backoff_us * 1000L };
        thread_guest_leave();
        nanosleep(&ts, NULL);
        thread_guest_enter();
        if (backoff_us < 500) backoff_us *= 2;
        pthread_mutex_lock(&state_lock);
    }
}
static int fstat_socket_ino(int fd, struct stat *st) {
    if (fstat(fd, st) < 0) return -1;
    /* XNU assigns synthetic socket inodes lazily; retry once if zero. */
    if (!st->st_ino && fstat(fd, st) < 0) return -1;
    return st->st_ino ? 0 : -1;
}
static int stream_socket(int fd) {
    int type; socklen_t n = sizeof(type);
    struct sockaddr_storage addr; socklen_t len = sizeof(addr);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) return -1;
    if (type != SOCK_STREAM || addr.ss_family != AF_UNIX) { errno = EOPNOTSUPP; return -1; }
    return 0;
}
static int unix_cred_socket(int fd) {
    int type; socklen_t n = sizeof(type);
    struct sockaddr_storage addr; socklen_t len = sizeof(addr);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) < 0) return -1;
    if ((type != SOCK_STREAM && type != SOCK_DGRAM) || addr.ss_family != AF_UNIX) {
        errno = EOPNOTSUPP; return -1;
    }
    return 0;
}
int hl_wc_socket_peer(int fd, hl_wc_ucred *cred) {
    if (!cred) { errno = EINVAL; return -1; }
    uid_t uid; gid_t gid; pid_t pid; socklen_t n = sizeof(pid);
    if (stream_socket(fd) < 0 || getpeereid(fd, &uid, &gid) < 0 ||
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &n) < 0) return -1;
    if (n != sizeof(pid) || pid <= 0) { errno = EOPNOTSUPP; return -1; }
    *cred = (hl_wc_ucred){ .pid = pid, .uid = uid, .gid = gid };
    return 0;
}
int hl_wc_socket_same_runtime(int fd) {
    hl_wc_ucred peer;
    char own[PROC_PIDPATHINFO_MAXSIZE], other[PROC_PIDPATHINFO_MAXSIZE];
    struct stat a, b;
    return hl_wc_socket_peer(fd, &peer) == 0 && peer.uid == geteuid() &&
        proc_pidpath(getpid(), own, sizeof(own)) > 0 &&
        proc_pidpath(peer.pid, other, sizeof(other)) > 0 &&
        stat(own, &a) == 0 && stat(other, &b) == 0 &&
        a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
int hl_wc_socket_is_state(int fd) {
    uint64_t magic = 0, contents = 0;
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        st.st_nlink == 0 && (st.st_mode & 0777) == 0600 && st.st_size == sizeof(shared_option) &&
        pread(fd, &contents, sizeof(contents), 0) == sizeof(contents) && contents == MAGIC &&
        fgetxattr(fd, ATTR, &magic, sizeof(magic), 0, 0) == sizeof(magic) && magic == MAGIC;
}
static socket_state *adopt(int fd) {
    socket_state *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (s->fd < 0) { free(s); return NULL; }
    s->option = mmap(NULL, sizeof(*s->option), PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0);
    if (s->option == MAP_FAILED) { close(s->fd); free(s); return NULL; }
    pthread_mutex_init(&s->seq_tx_lock, NULL);
    pthread_mutex_init(&s->seq_rx_lock, NULL);
    atomic_fetch_add_explicit(&s->option->refs, 1, memory_order_acq_rel);
    return s;
}
static int match_side(socket_state *s, int native) {
    if (!atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) { s->side = 0; return 0; }
    struct stat st;
    if (fstat_socket_ino(native, &st) < 0) return -1;
    for (int side = 0; side < 2; side++) if (s->option->endpoints[side] == (uint64_t)st.st_ino) {
        s->side = side; return 0;
    }
    errno = EPROTO; return -1;
}
/* Linux SO_PASSCRED is per socket. Stream state is already per open
 * description; a seqpacket pair shares one page, so each end has its byte. */
static int passcred_load(socket_state *s) {
    if (atomic_load_explicit(&s->option->seqpacket, memory_order_acquire))
        return atomic_load_explicit(&s->option->seq_passcred[s->side], memory_order_acquire);
    return atomic_load_explicit(&s->option->passcred, memory_order_acquire);
}
static void dgram_cred_path(uint64_t dev, uint64_t ino, char *buf, size_t sz) {
    snprintf(buf, sz, "/tmp/hl-dgram-cred-%u-%llu-%llu",
             (unsigned)geteuid(), (unsigned long long)dev, (unsigned long long)ino);
}
static socket_state *ensure_state_locked(hl_open_file_t *of) {
    if (!of) return NULL;
    socket_state *s = of->socket_state;
    if (s) return s;
    int backing = hl_wc_socket_private_file();
    if (backing >= 0) {
        uint64_t magic = MAGIC;
        if (ftruncate(backing, sizeof(shared_option)) == 0 &&
            fsetxattr(backing, ATTR, &magic, sizeof(magic), 0, XATTR_CREATE) == 0) {
            s = adopt(backing);
            if (s) { s->option->magic = MAGIC; of->socket_state = s; }
        }
        close(backing);
    }
    return s;
}
static void dgram_ring_attach_locked(socket_state *s, uint64_t dev, uint64_t ino, int create) {
    if (!s || s->dgram_ring || (!dev && !ino)) return;
    char path[128];
    dgram_cred_path(dev, ino, path, sizeof(path));
    /* First try attaching an already-live ring (e.g. bound before execve or
     * shared across socket activation) so queued credentials are preserved. */
    {
        int efd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        if (efd >= 0) {
            struct stat est;
            if (fstat(efd, &est) == 0 && S_ISREG(est.st_mode) && est.st_uid == geteuid() &&
                (est.st_mode & 0777) == 0600 && est.st_size == (off_t)sizeof(dgram_cred_ring)) {
                dgram_cred_ring *er = mmap(NULL, sizeof(*er), PROT_READ | PROT_WRITE, MAP_SHARED, efd, 0);
                close(efd);
                if (er != MAP_FAILED) {
                    if (er->magic == DGRAM_CRED_MAGIC) {
                        s->dgram_ring = er;
                        s->option->dgram_ring_ino = (uint64_t)est.st_ino;
                        return;
                    }
                    munmap(er, sizeof(*er));
                }
            } else {
                close(efd);
            }
        }
    }
    if (create) {
        char tmp[] = "/tmp/hl-dgram-cred-tmp-XXXXXX";
        int fd = mkstemp(tmp);
        if (fd < 0) return;
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (ftruncate(fd, (off_t)sizeof(dgram_cred_ring)) < 0) {
            close(fd); unlink(tmp); return;
        }
        struct stat cst;
        uint64_t ring_ino = (fstat(fd, &cst) == 0) ? (uint64_t)cst.st_ino : 0;
        dgram_cred_ring *r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);
        if (r == MAP_FAILED) { unlink(tmp); return; }
        memset(r, 0, sizeof(*r));
        atomic_init(&r->head, 0);
        atomic_init(&r->tail, 0);
        for (uint32_t i = 0; i < DGRAM_CRED_CAP; i++)
            atomic_init(&r->slots[i].seq, i);
        r->magic = DGRAM_CRED_MAGIC;
        atomic_thread_fence(memory_order_release);
        int linked = (link(tmp, path) == 0);
        int link_err = linked ? 0 : errno;
        unlink(tmp);
        if (!linked) {
            munmap(r, sizeof(*r));
            if (link_err == EEXIST) {
                int efd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
                if (efd >= 0) {
                    struct stat est;
                    if (fstat(efd, &est) == 0 && S_ISREG(est.st_mode) && est.st_uid == geteuid() &&
                        (est.st_mode & 0777) == 0600 && est.st_size == (off_t)sizeof(dgram_cred_ring)) {
                        dgram_cred_ring *er = mmap(NULL, sizeof(*er), PROT_READ | PROT_WRITE, MAP_SHARED, efd, 0);
                        close(efd);
                        if (er != MAP_FAILED) {
                            if (er->magic == DGRAM_CRED_MAGIC) {
                                s->dgram_ring = er;
                                s->option->dgram_ring_ino = (uint64_t)est.st_ino;
                                return;
                            }
                            munmap(er, sizeof(*er));
                        }
                    } else {
                        close(efd);
                    }
                }
            }
            return;
        }
        s->dgram_ring = r;
        s->option->dgram_ring_ino = ring_ino;
        return;
    }
}
static void free_state(socket_state *s) {
    if (!s) return;
    if (s->dgram_peer_ring) {
        munmap(s->dgram_peer_ring, sizeof(*s->dgram_peer_ring));
        s->dgram_peer_ring = NULL;
    }
    if (s->dgram_ring) {
        munmap(s->dgram_ring, sizeof(*s->dgram_ring));
        s->dgram_ring = NULL;
    }
    uint32_t prev = atomic_fetch_sub_explicit(&s->option->refs, 1, memory_order_acq_rel);
    if (prev == 1 &&
        !atomic_load_explicit(&s->option->seqpacket, memory_order_acquire) &&
        (s->option->endpoints[0] || s->option->endpoints[1]) &&
        s->option->dgram_ring_ino != 0) {
        char path[128];
        dgram_cred_path(s->option->endpoints[0], s->option->endpoints[1], path, sizeof(path));
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == geteuid() && (uint64_t)st.st_ino == s->option->dgram_ring_ino)
            unlink(path);
    }
    pthread_mutex_destroy(&s->seq_tx_lock);
    pthread_mutex_destroy(&s->seq_rx_lock);
    munmap(s->option, sizeof(*s->option)); close(s->fd); free(s);
}
static void inflight_detach_option(const shared_option *opt);
void hl_wc_socket_drop(hl_open_file_t *of) {
    if (!of) return;
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    of->socket_state = NULL;
    atomic_store_explicit(&of->is_seqpacket, 0, memory_order_release);
    atomic_store_explicit(&of->is_named_seqpacket, 0, memory_order_release);
    if (s && s->option) inflight_detach_option(s->option);
    pthread_mutex_unlock(&state_lock);
    free_state(s);
}
int hl_wc_socket_set(int fd, int enabled) {
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return -1;
    if (!ref.of || unix_cred_socket(ref.host_fd) < 0) { hl_fd_put(&ref); errno = EOPNOTSUPP; return -1; }
    pthread_mutex_lock(&state_lock);
    socket_state *s = ensure_state_locked(ref.of);
    if (s && atomic_load_explicit(&s->option->seqpacket, memory_order_acquire))
        atomic_store_explicit(&s->option->seq_passcred[s->side], !!enabled, memory_order_release);
    else if (s) {
        atomic_store_explicit(&s->option->passcred, !!enabled, memory_order_release);
        if (enabled) {
            if (!s->option->endpoints[0] && !s->option->endpoints[1]) {
                int stype = 0; socklen_t tlen = sizeof(stype);
                struct sockaddr_un sun; socklen_t slen = sizeof(sun);
                memset(&sun, 0, sizeof(sun));
                if (getsockopt(ref.host_fd, SOL_SOCKET, SO_TYPE, &stype, &tlen) == 0 &&
                    stype == SOCK_DGRAM) {
                    struct stat st;
                    char spath[sizeof(sun.sun_path) + 1];
                    spath[0] = '\0';
                    if (getsockname(ref.host_fd, (struct sockaddr *)&sun, &slen) == 0 &&
                        sun.sun_family == AF_UNIX &&
                        slen > (socklen_t)offsetof(struct sockaddr_un, sun_path)) {
                        size_t plen = (size_t)slen - offsetof(struct sockaddr_un, sun_path);
                        if (plen > sizeof(sun.sun_path)) plen = sizeof(sun.sun_path);
                        memcpy(spath, sun.sun_path, plen);
                        spath[plen] = '\0';
                    }
                    if (spath[0] == '/' &&
                        stat(spath, &st) == 0 && S_ISSOCK(st.st_mode)) {
                        s->option->endpoints[0] = (uint64_t)st.st_dev;
                        s->option->endpoints[1] = (uint64_t)st.st_ino;
                    } else if (ref.of->guest_path_hint && ref.of->guest_path_hint[0]) {
                        /* Rooted-mode unix_confine_begin() binds relative leaf
                         * paths so getsockname() lacks a leading '/'. Resolve
                         * guest_path_hint to find the bound socket's dev/ino. */
                        hl_vfs_resolve_t r;
                        if (hl_vfs_mode() == HL_FS_ROOTED &&
                            hl_vfs_resolve_at(LINUX_AT_FDCWD, ref.of->guest_path_hint,
                                              0, 0, &r) == 0 &&
                            !r.is_virtual && r.host_path[0] &&
                            stat(r.host_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
                            s->option->endpoints[0] = (uint64_t)st.st_dev;
                            s->option->endpoints[1] = (uint64_t)st.st_ino;
                        }
                    }
                }
            }
            if (s->option->endpoints[0] || s->option->endpoints[1]) {
                dgram_ring_attach_locked(s, s->option->endpoints[0], s->option->endpoints[1], 1);
            }
        }
    }
    pthread_mutex_unlock(&state_lock);
    hl_fd_put(&ref);
    return s ? 0 : -1;
}
void hl_wc_socket_dgram_bind(hl_open_file_t *of, uint64_t dev, uint64_t ino) {
    if (!of || (!dev && !ino)) return;
    pthread_mutex_lock(&state_lock);
    socket_state *s = ensure_state_locked(of);
    if (s && !atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) {
        if (s->dgram_ring) {
            munmap(s->dgram_ring, sizeof(*s->dgram_ring));
            s->dgram_ring = NULL;
        }
        s->option->endpoints[0] = dev;
        s->option->endpoints[1] = ino;
        s->option->dgram_ring_ino = 0;
        if (passcred_load(s))
            dgram_ring_attach_locked(s, dev, ino, 1);
    }
    pthread_mutex_unlock(&state_lock);
}
static void dgram_ring_push_mapped(dgram_cred_ring *r, const hl_wc_ucred *cred) {
    if (!r || r->magic != DGRAM_CRED_MAGIC || !cred) return;
    uint32_t pos = atomic_load_explicit(&r->head, memory_order_relaxed);
    for (int tries = 0; tries < 32; tries++) {
        dgram_cred_slot *slot = &r->slots[pos & DGRAM_CRED_MASK];
        uint32_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int32_t diff = (int32_t)(seq - pos);
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &r->head, &pos, pos + 1,
                    memory_order_relaxed, memory_order_relaxed)) {
                slot->pid = cred->pid;
                slot->uid = cred->uid;
                slot->gid = cred->gid;
                atomic_store_explicit(&slot->seq, pos + 1, memory_order_release);
                break;
            }
        } else if (diff < 0) {
            break;
        } else {
            pos = atomic_load_explicit(&r->head, memory_order_relaxed);
        }
    }
}
static dgram_cred_ring *dgram_ring_open_existing(uint64_t dev, uint64_t ino) {
    if (!dev && !ino) return NULL;
    char path[128];
    dgram_cred_path(dev, ino, path, sizeof(path));
    int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 || st.st_size != (off_t)sizeof(dgram_cred_ring)) {
        close(fd);
        return NULL;
    }
    dgram_cred_ring *r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (r == MAP_FAILED) return NULL;
    if (r->magic != DGRAM_CRED_MAGIC) {
        munmap(r, sizeof(*r));
        return NULL;
    }
    return r;
}
void hl_wc_socket_dgram_connect(hl_open_file_t *of, uint64_t dev, uint64_t ino) {
    if (!of || (!dev && !ino)) return;
    pthread_mutex_lock(&state_lock);
    socket_state *s = ensure_state_locked(of);
    if (s && !atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) {
        if (s->dgram_peer_ring &&
            (s->dgram_peer_ring_dev != dev || s->dgram_peer_ring_ino != ino)) {
            munmap(s->dgram_peer_ring, sizeof(*s->dgram_peer_ring));
            s->dgram_peer_ring = NULL;
            s->dgram_peer_ring_dev = 0;
            s->dgram_peer_ring_ino = 0;
        }
        s->option->dgram_peer[0] = dev;
        s->option->dgram_peer[1] = ino;
    }
    pthread_mutex_unlock(&state_lock);
}
int hl_wc_socket_dgram_peer_id(hl_open_file_t *of, uint64_t *dev_out, uint64_t *ino_out) {
    if (!of || !dev_out || !ino_out) return 0;
    int hit = 0;
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    if (s && !atomic_load_explicit(&s->option->seqpacket, memory_order_acquire) &&
        (s->option->dgram_peer[0] || s->option->dgram_peer[1])) {
        *dev_out = s->option->dgram_peer[0];
        *ino_out = s->option->dgram_peer[1];
        hit = 1;
    }
    pthread_mutex_unlock(&state_lock);
    return hit;
}
void hl_wc_socket_dgram_cred_push(uint64_t dev, uint64_t ino, const hl_wc_ucred *cred) {
    if ((!dev && !ino) || !cred) return;
    dgram_cred_ring *r = dgram_ring_open_existing(dev, ino);
    if (!r) return;
    dgram_ring_push_mapped(r, cred);
    munmap(r, sizeof(*r));
}
void hl_wc_socket_dgram_write_cred(hl_open_file_t *of, const hl_wc_ucred *cred) {
    if (!of || !cred) return;
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    if (s && !atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) {
        uint64_t dev = s->option->dgram_peer[0];
        uint64_t ino = s->option->dgram_peer[1];
        if (dev || ino) {
            if (s->dgram_peer_ring &&
                (s->dgram_peer_ring_dev != dev || s->dgram_peer_ring_ino != ino ||
                 s->dgram_peer_ring->magic != DGRAM_CRED_MAGIC)) {
                munmap(s->dgram_peer_ring, sizeof(*s->dgram_peer_ring));
                s->dgram_peer_ring = NULL;
                s->dgram_peer_ring_dev = 0;
                s->dgram_peer_ring_ino = 0;
            }
            if (!s->dgram_peer_ring) {
                dgram_cred_ring *r = dgram_ring_open_existing(dev, ino);
                if (r) {
                    s->dgram_peer_ring = r;
                    s->dgram_peer_ring_dev = dev;
                    s->dgram_peer_ring_ino = ino;
                }
            }
            if (s->dgram_peer_ring)
                dgram_ring_push_mapped(s->dgram_peer_ring, cred);
        }
    }
    pthread_mutex_unlock(&state_lock);
}
int hl_wc_socket_dgram_cred_pop(hl_open_file_t *of, hl_wc_ucred *cred_out) {
    if (!of || !cred_out) return 0;
    int popped = 0;
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    if (s && !atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) {
        if (!s->dgram_ring && (s->option->endpoints[0] || s->option->endpoints[1])) {
            dgram_ring_attach_locked(s, s->option->endpoints[0], s->option->endpoints[1],
                                     passcred_load(s) ? 1 : 0);
        }
        dgram_cred_ring *r = s->dgram_ring;
        if (r && r->magic == DGRAM_CRED_MAGIC) {
            uint32_t pos = atomic_load_explicit(&r->tail, memory_order_relaxed);
            for (int tries = 0; tries < 32; tries++) {
                dgram_cred_slot *slot = &r->slots[pos & DGRAM_CRED_MASK];
                uint32_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
                int32_t diff = (int32_t)(seq - (pos + 1));
                if (diff == 0) {
                    if (atomic_compare_exchange_weak_explicit(
                            &r->tail, &pos, pos + 1,
                            memory_order_relaxed, memory_order_relaxed)) {
                        cred_out->pid = slot->pid;
                        cred_out->uid = slot->uid;
                        cred_out->gid = slot->gid;
                        atomic_store_explicit(&slot->seq, pos + DGRAM_CRED_CAP, memory_order_release);
                        popped = 1;
                        break;
                    }
                } else if (diff < 0) {
                    break;
                } else {
                    pos = atomic_load_explicit(&r->tail, memory_order_relaxed);
                }
            }
        }
    }
    pthread_mutex_unlock(&state_lock);
    return popped;
}
int hl_wc_socket_get(int fd, int *enabled) {
    if (!enabled) { errno = EINVAL; return -1; }
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return -1;
    if (unix_cred_socket(ref.host_fd) < 0) { hl_fd_put(&ref); return -1; }
    pthread_mutex_lock(&state_lock);
    socket_state *s = ref.of ? ref.of->socket_state : NULL;
    *enabled = s ? passcred_load(s) : 0;
    pthread_mutex_unlock(&state_lock);
    hl_fd_put(&ref); return 0;
}
static int export_option(hl_open_file_t *of) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    int result = s ? fcntl(s->fd, F_DUPFD_CLOEXEC, 0) : -1;
    if (s && result < 0) result = -2;
    pthread_mutex_unlock(&state_lock);
    return result;
}
/* Caller owns this private alias and must use native_close, because closing
 * any alias would otherwise release an active process-owned inode lock. */
int hl_wc_socket_state_watch(hl_open_file_t *of) {
    int result = export_option(of);
    if (result == -2) return -1;
    if (result < 0) errno = EINVAL;
    return result;
}
int hl_wc_socket_export(int fd) {
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return -2;
    int result = export_option(ref.of);
    hl_fd_put(&ref); return result;
}
int hl_wc_socket_import(int fd, int backing) {
    if (!hl_wc_socket_is_state(backing)) { errno = EINVAL; return -1; }
    /* Fork import reconstructs legacy host aliases before option records. */
    pthread_mutex_lock(&fd_lock);
    if (fd >= 0 && fd < FD_TABLE_SIZE && fd_table[fd].type == FD_SOCKET && !fd_table[fd].desc) {
        int flags = fcntl(fd_table[fd].host_fd, F_GETFL);
        if (flags < 0) { pthread_mutex_unlock(&fd_lock); return -1; }
        hl_open_file_t *of = hl_open_file_create(FD_SOCKET, &hl_fd_ops_host_file,
            mac_to_linux_status_flags(flags), NULL);
        hl_descriptor_t *desc = of ? hl_descriptor_create(of, fd_table[fd].host_fd,
            fd_table[fd].linux_flags & LINUX_O_CLOEXEC, FD_SOCKET, NULL) : NULL;
        if (desc) { fd_table[fd].of = of; fd_table[fd].desc = desc; }
        else if (of) hl_open_file_release(of);
    }
    pthread_mutex_unlock(&fd_lock);
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return -1;
    if (!ref.of || unix_cred_socket(ref.host_fd) < 0) { hl_fd_put(&ref); return -1; }
    socket_state *s = adopt(backing);
    if (!s) { hl_fd_put(&ref); return -1; }
    if (match_side(s, ref.host_fd) < 0) { free_state(s); hl_fd_put(&ref); return -1; }
    pthread_mutex_lock(&state_lock);
    hl_wc_socket_drop(ref.of);
    ref.of->socket_state = s;
    if (atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) {
        atomic_store_explicit(&ref.of->is_seqpacket, 1, memory_order_release);
        uint32_t sf = atomic_load(&ref.of->status_flags);
        if (atomic_load_explicit(&s->option->seq_nonblock[s->side & 1], memory_order_acquire))
            sf |= LINUX_O_NONBLOCK;
        else
            sf &= ~(uint32_t)LINUX_O_NONBLOCK;
        atomic_store(&ref.of->status_flags, sf);
    }
    if (atomic_load_explicit(&s->option->named_seqpacket, memory_order_acquire))
        atomic_store_explicit(&ref.of->is_named_seqpacket, 1, memory_order_release);
    pthread_mutex_unlock(&state_lock);
    hl_fd_put(&ref); return 0;
}
/* XNU unp_gc() treats an in-flight AF_UNIX socket with zero process fd-table
 * refs (f_count == f_msgcount) that holds queued SCM_RIGHTS FDs as a dead
 * cycle and calls sorflush(), wiping its receive buffer. Pin a private
 * FD_CLOEXEC dup until the receiver installs the socket (recv_gen advances)
 * or the pin TTL elapses. inflight_lock is a leaf lock; never hold it
 * across close() or hl_open_file_release() (which acquire state_lock). */
#define INFLIGHT_CAP 512
#define INFLIGHT_REAP_BATCH 64
#define INFLIGHT_TTL_NS UINT64_C(10000000000)
#define INFLIGHT_STATELESS_TTL_NS UINT64_C(2000000000)
#define INFLIGHT_SEQ_EMPTY_TTL_NS UINT64_C(2000000000)
typedef struct {
    int dup_fd;
    hl_open_file_t *of;
    shared_option *opt;
    hl_open_file_t *chan_of;
    shared_option *chan_opt;
    uint32_t target_gen;
    uint8_t side;
    uint8_t chan_side;
    uint8_t used;
    uint64_t expire_ns;
    uint64_t max_expire_ns;
} inflight_pin;
typedef struct {
    int dup_fd;
    hl_open_file_t *of;
    hl_open_file_t *chan_of;
} inflight_release;
static pthread_mutex_t inflight_lock = PTHREAD_MUTEX_INITIALIZER;
static inflight_pin inflight_slots[INFLIGHT_CAP];
static _Atomic uint32_t inflight_active = 0;

static void inflight_detach_option(const shared_option *opt) {
    if (!opt || atomic_load_explicit(&inflight_active, memory_order_acquire) == 0)
        return;
    pthread_mutex_lock(&inflight_lock);
    for (unsigned i = 0; i < INFLIGHT_CAP; i++) {
        if (!inflight_slots[i].used) continue;
        if (inflight_slots[i].opt == opt) inflight_slots[i].opt = NULL;
        if (inflight_slots[i].chan_opt == opt) inflight_slots[i].chan_opt = NULL;
    }
    pthread_mutex_unlock(&inflight_lock);
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}
static inline int gen_reached(uint32_t cur, uint32_t target) {
    return (int32_t)(cur - target) >= 0;
}
static void release_inflight_one(int dup_fd, hl_open_file_t *of, hl_open_file_t *chan_of) {
    if (dup_fd >= 0) close(dup_fd);
    if (of) hl_open_file_release(of);
    if (chan_of) hl_open_file_release(chan_of);
}
static int inflight_fd_has_queued_data(int fd) {
    if (fd < 0) return 0;
    int avail = 0;
    return ioctl(fd, FIONREAD, &avail) == 0 && avail > 0;
}
static inline int same_shared_option(const shared_option *a, const shared_option *b) {
    if (!a || !b) return 0;
    if (a == b) return 1;
    return atomic_load_explicit(&a->seqpacket, memory_order_acquire) &&
        atomic_load_explicit(&b->seqpacket, memory_order_acquire) &&
        a->endpoints[0] != 0 &&
        a->endpoints[0] == b->endpoints[0] &&
        a->endpoints[1] == b->endpoints[1];
}
int hl_wc_socket_has_self_inflight(hl_open_file_t *of) {
    if (!of || atomic_load_explicit(&inflight_active, memory_order_acquire) == 0)
        return 0;
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    shared_option *opt = (s && atomic_load_explicit(&s->option->seqpacket, memory_order_acquire))
        ? s->option : NULL;
    uint8_t peer_side = s ? (uint8_t)((s->side ^ 1) & 1) : 0;
    uint64_t ep0 = opt ? opt->endpoints[0] : 0;
    uint64_t ep1 = opt ? opt->endpoints[1] : 0;
    pthread_mutex_unlock(&state_lock);
    if (!opt || !ep0) return 0;
    int found = 0;
    pthread_mutex_lock(&inflight_lock);
    for (unsigned i = 0; i < INFLIGHT_CAP; i++) {
        shared_option *iopt = inflight_slots[i].opt;
        if (inflight_slots[i].used && iopt && inflight_slots[i].side == peer_side &&
            (iopt == opt || (atomic_load_explicit(&iopt->seqpacket, memory_order_acquire) &&
                iopt->endpoints[0] == ep0 && iopt->endpoints[1] == ep1))) {
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&inflight_lock);
    return found;
}
void hl_wc_socket_reap_inflight(void) {
    if (atomic_load_explicit(&inflight_active, memory_order_acquire) == 0)
        return;
    int saved = errno;
    uint64_t now = monotonic_ns();
    inflight_release dead[INFLIGHT_REAP_BATCH];

    for (;;) {
        unsigned ndead = 0;
        int more = 0;

        pthread_mutex_lock(&inflight_lock);
        uint32_t alive = 0;
        for (unsigned i = 0; i < INFLIGHT_CAP; i++) {
            if (!inflight_slots[i].used) continue;
            int done = 0;
            if (now != 0 && now >= inflight_slots[i].expire_ns) {
                if (inflight_slots[i].max_expire_ns > inflight_slots[i].expire_ns &&
                    now < inflight_slots[i].max_expire_ns &&
                    inflight_fd_has_queued_data(inflight_slots[i].dup_fd)) {
                    inflight_slots[i].expire_ns = inflight_slots[i].max_expire_ns;
                } else {
                    done = 1;
                }
            }
            if (!done && inflight_slots[i].opt) {
                uint32_t cur = atomic_load_explicit(
                    &inflight_slots[i].opt->recv_gen[inflight_slots[i].side],
                    memory_order_acquire);
                if (gen_reached(cur, inflight_slots[i].target_gen)) done = 1;
            }
            if (!done && inflight_slots[i].chan_opt) {
                if (atomic_load_explicit(
                        &inflight_slots[i].chan_opt->read_shutdown[inflight_slots[i].chan_side ^ 1],
                        memory_order_acquire))
                    done = 1;
            }
            if (!done && inflight_slots[i].dup_fd >= 0) {
                /* On Darwin XNU, poll(.events = 0) never reports POLLHUP; use
                 * POLLIN. Only reap on POLLHUP when FIONREAD == 0 so a peer
                 * that wrote data and closed (e.g. ForkServer execParent ->
                 * execChild) stays pinned until the receiver drains it. */
                struct pollfd pfd = { .fd = inflight_slots[i].dup_fd, .events = POLLIN, .revents = 0 };
                if (poll(&pfd, 1, 0) > 0) {
                    if (pfd.revents & (POLLERR | POLLNVAL)) {
                        done = 1;
                    } else if (pfd.revents & POLLHUP) {
                        int avail = -1;
                        if (ioctl(inflight_slots[i].dup_fd, FIONREAD, &avail) == 0 && avail == 0)
                            done = 1;
                    }
                }
            }
            if (done) {
                if (ndead < INFLIGHT_REAP_BATCH) {
                    dead[ndead].dup_fd = inflight_slots[i].dup_fd;
                    dead[ndead].of = inflight_slots[i].of;
                    dead[ndead].chan_of = inflight_slots[i].chan_of;
                    ndead++;
                    memset(&inflight_slots[i], 0, sizeof(inflight_slots[i]));
                } else {
                    alive++;
                    more = 1;
                }
            } else {
                alive++;
            }
        }
        atomic_store_explicit(&inflight_active, alive, memory_order_release);
        pthread_mutex_unlock(&inflight_lock);

        for (unsigned i = 0; i < ndead; i++)
            release_inflight_one(dead[i].dup_fd, dead[i].of, dead[i].chan_of);
        if (!more) break;
    }
    errno = saved;
}
#define DEV_INFLIGHT_NONE     0u
#define DEV_INFLIGHT_DRM      1u
#define DEV_INFLIGHT_EVDEV    2u
#define DEV_INFLIGHT_FD_INDEX UINT16_MAX

static void cancel_dev_transfer_ref(uint8_t kind, hl_open_file_t *of) {
    if (!of) return;
    if (kind == DEV_INFLIGHT_DRM) hl_wc_drm_cancel_send_fd(of);
    else if (kind == DEV_INFLIGHT_EVDEV) hl_container_evdev_cancel_send_fd(of);
}

static uint32_t inflight_next_target(shared_option *opt, uint8_t side,
    uint32_t pre_gen, const hl_wc_socket_transfers *t) {
    uint32_t best = pre_gen;
    if (atomic_load_explicit(&inflight_active, memory_order_acquire) != 0) {
        pthread_mutex_lock(&inflight_lock);
        for (unsigned i = 0; i < INFLIGHT_CAP; i++) {
            if (inflight_slots[i].used && same_shared_option(inflight_slots[i].opt, opt) &&
                inflight_slots[i].side == side &&
                (int32_t)(inflight_slots[i].target_gen - best) > 0) {
                best = inflight_slots[i].target_gen;
            }
        }
        pthread_mutex_unlock(&inflight_lock);
    }
    if (t->inflight_count > 0) {
        pthread_mutex_lock(&state_lock);
        for (unsigned i = 0; i < t->inflight_count; i++) {
            if (t->inflight[i].fd_index == DEV_INFLIGHT_FD_INDEX) continue;
            hl_open_file_t *prev_of = t->inflight[i].of;
            if (!prev_of) continue;
            socket_state *ps = prev_of->socket_state;
            if (ps && same_shared_option(ps->option, opt) && t->inflight[i].side == side &&
                (int32_t)(t->inflight[i].target_gen - best) > 0) {
                best = t->inflight[i].target_gen;
            }
        }
        pthread_mutex_unlock(&state_lock);
    }
    return best + 1;
}
void hl_wc_socket_transfer_commit(hl_wc_socket_transfers *t) {
    if (!t || t->inflight_count == 0) return;
    int saved = errno;
    hl_wc_socket_reap_inflight();
    uint64_t now = monotonic_ns();

    for (unsigned i = 0; i < t->inflight_count; i++) {
        hl_wc_socket_inflight_ref *ref = &t->inflight[i];
        hl_open_file_t *of = ref->of;
        hl_open_file_t *chan_of = ref->chan_of;
        ref->of = NULL;
        ref->chan_of = NULL;
        if (ref->fd_index == DEV_INFLIGHT_FD_INDEX) {
            /* sendmsg() succeeded: daemon keeps its in-flight ref until the
             * receiver calls OP_DRM_ATTACH/OP_EVDEV_ATTACH (or 30s TTL). */
            if (of) hl_open_file_release(of);
            if (chan_of) hl_open_file_release(chan_of);
            continue;
        }
        unsigned idx = ref->fd_index;
        if (idx >= t->count || t->fds[idx] < 0) {
            if (of) hl_open_file_release(of);
            if (chan_of) hl_open_file_release(chan_of);
            continue;
        }
        shared_option *opt = NULL;
        shared_option *chan_opt = NULL;
        int already_reached = 0;
        int chan_shutdown = 0;
        if (of || chan_of) {
            pthread_mutex_lock(&state_lock);
            if (of) {
                socket_state *s = of->socket_state;
                if (s) {
                    opt = s->option;
                    uint32_t cur = atomic_load_explicit(
                        &opt->recv_gen[ref->side], memory_order_acquire);
                    if (gen_reached(cur, ref->target_gen)) already_reached = 1;
                }
            }
            if (chan_of) {
                socket_state *cs = chan_of->socket_state;
                if (cs && atomic_load_explicit(&cs->option->seqpacket, memory_order_acquire)) {
                    chan_opt = cs->option;
                    if (atomic_load_explicit(
                            &chan_opt->read_shutdown[ref->chan_side ^ 1], memory_order_acquire))
                        chan_shutdown = 1;
                }
            }
            pthread_mutex_unlock(&state_lock);
        }
        if (chan_of && !chan_opt) {
            hl_open_file_release(chan_of);
            chan_of = NULL;
        }
        if (already_reached || chan_shutdown) {
            if (of) hl_open_file_release(of);
            if (chan_of) hl_open_file_release(chan_of);
            continue;
        }

        uint64_t ttl = !opt ? INFLIGHT_STATELESS_TTL_NS
            : (ref->short_ttl ? INFLIGHT_SEQ_EMPTY_TTL_NS : INFLIGHT_TTL_NS);
        uint64_t max_ttl = !opt ? INFLIGHT_STATELESS_TTL_NS : INFLIGHT_TTL_NS;
        uint64_t expire = now ? now + ttl : 0;
        uint64_t max_expire = now ? now + max_ttl : 0;
        int dup_fd = t->fds[idx];
        t->fds[idx] = -1;
        inflight_release evicted = { -1, NULL, NULL };

        pthread_mutex_lock(&inflight_lock);
        int slot = -1;
        int oldest_stateless_empty = -1;
        int oldest_stateless = -1;
        int oldest_empty = -1;
        int oldest = 0;
        for (int k = 0; k < INFLIGHT_CAP; k++) {
            if (!inflight_slots[k].used) { slot = k; break; }
            int has_data = inflight_fd_has_queued_data(inflight_slots[k].dup_fd);
            if (!inflight_slots[k].opt) {
                if (!has_data && (oldest_stateless_empty < 0 ||
                    inflight_slots[k].expire_ns < inflight_slots[oldest_stateless_empty].expire_ns))
                    oldest_stateless_empty = k;
                if (oldest_stateless < 0 ||
                    inflight_slots[k].expire_ns < inflight_slots[oldest_stateless].expire_ns)
                    oldest_stateless = k;
            }
            if (!has_data && (oldest_empty < 0 ||
                inflight_slots[k].expire_ns < inflight_slots[oldest_empty].expire_ns))
                oldest_empty = k;
            if (inflight_slots[k].expire_ns < inflight_slots[oldest].expire_ns)
                oldest = k;
        }
        if (slot < 0) {
            if (oldest_stateless_empty >= 0) slot = oldest_stateless_empty;
            else if (oldest_stateless >= 0) slot = oldest_stateless;
            else if (oldest_empty >= 0) slot = oldest_empty;
            else slot = oldest;
            evicted.dup_fd = inflight_slots[slot].dup_fd;
            evicted.of = inflight_slots[slot].of;
            evicted.chan_of = inflight_slots[slot].chan_of;
        } else {
            atomic_fetch_add_explicit(&inflight_active, 1, memory_order_release);
        }
        inflight_slots[slot] = (inflight_pin){
            .dup_fd = dup_fd,
            .of = of,
            .opt = opt,
            .chan_of = chan_of,
            .chan_opt = chan_opt,
            .target_gen = ref->target_gen,
            .side = ref->side,
            .chan_side = ref->chan_side,
            .used = 1,
            .expire_ns = expire,
            .max_expire_ns = max_expire,
        };
        pthread_mutex_unlock(&inflight_lock);

        if (evicted.dup_fd >= 0 || evicted.of || evicted.chan_of)
            release_inflight_one(evicted.dup_fd, evicted.of, evicted.chan_of);
    }
    t->inflight_count = 0;
    errno = saved;
}
void hl_wc_socket_transfer_end(hl_wc_socket_transfers *t) {
    if (!t) return;
    int saved = errno;
    for (unsigned i = 0; i < t->inflight_count; i++) {
        if (t->inflight[i].of) {
            if (t->inflight[i].fd_index == DEV_INFLIGHT_FD_INDEX) {
                cancel_dev_transfer_ref(t->inflight[i].side, t->inflight[i].of);
            }
            hl_open_file_release(t->inflight[i].of);
            t->inflight[i].of = NULL;
        }
        if (t->inflight[i].chan_of) {
            hl_open_file_release(t->inflight[i].chan_of);
            t->inflight[i].chan_of = NULL;
        }
    }
    t->inflight_count = 0;
    for (unsigned i = 0; i < t->count; i++) {
        if (t->fds[i] >= 0) close(t->fds[i]);
    }
    t->count = 0;
    errno = saved;
}
/* Prepare an in-flight pin for an AF_UNIX / SOCK_SEQPACKET socket transferred
 * over Android Binder (wc-hl-manager). Without this pin, closing the sender's
 * fd before the receiver installs it lets XNU unp_gc() see f_count == f_msgcount
 * with queued SCM_RIGHTS records and call sorflush(). Commit after Binder send
 * succeeds via hl_wc_socket_transfer_commit(), and always finalize/abort via
 * hl_wc_socket_transfer_end(). */
int hl_wc_socket_binder_prepare_send(hl_open_file_t *of, int host_fd,
    hl_wc_socket_transfers *t) {
    if (!t || host_fd < 0) return 0;
    hl_wc_socket_reap_inflight();
    if (t->count >= HL_WC_SCM_NATIVE_MAX || t->inflight_count >= HL_WC_SCM_MAX)
        return 0;

    int saved_err = errno;
    shared_option *opt = NULL;
    uint8_t side = 0;
    uint32_t pre_gen = 0;
    hl_open_file_t *pin_of = NULL;

    if (of) {
        pthread_mutex_lock(&state_lock);
        socket_state *s = of->socket_state;
        if (s && s->option) {
            opt = s->option;
            side = (uint8_t)(s->side & 1);
            pre_gen = atomic_load_explicit(&opt->recv_gen[side], memory_order_acquire);
            hl_open_file_retain(of);
            pin_of = of;
        }
        pthread_mutex_unlock(&state_lock);
    }

    if (!pin_of) {
        int is_unix = (unix_cred_socket(host_fd) == 0);
        errno = saved_err;
        if (!is_unix) return 0;
    }

    int pin_fd = fcntl(host_fd, F_DUPFD_CLOEXEC, 0);
    if (pin_fd < 0) {
        int err = errno;
        if (pin_of) hl_open_file_release(pin_of);
        errno = err;
        return -1;
    }

    unsigned alias_idx = t->count;
    t->fds[t->count++] = pin_fd;
    uint32_t target = opt ? inflight_next_target(opt, side, pre_gen, t) : 0;
    t->inflight[t->inflight_count++] = (hl_wc_socket_inflight_ref){
        .of = pin_of,
        .chan_of = NULL,
        .target_gen = target,
        .fd_index = (uint16_t)alias_idx,
        .side = side,
        .chan_side = 0,
        .short_ttl = 0,
    };
    errno = saved_err;
    return 0;
}
/* Publish receiver adoption for an imported socket (SCM_RIGHTS or Binder) so
 * the sender's in-flight pin is released promptly and any sleeping poll/epoll
 * vnode watcher wakes to reap it. */
void hl_wc_socket_note_received(hl_open_file_t *of) {
    if (!of) return;
    int saved = errno;
    pthread_mutex_lock(&state_lock);
    socket_state *s = of->socket_state;
    if (s && s->option) {
        atomic_fetch_add_explicit(&s->option->recv_gen[s->side & 1], 1, memory_order_release);
        if (atomic_load_explicit(&s->option->seqpacket, memory_order_acquire) && s->fd >= 0) {
            uint8_t ping = 1;
            ssize_t w;
            do {
                w = pwrite(s->fd, &ping, sizeof(ping), offsetof(shared_option, recv_notify));
            } while (w < 0 && errno == EINTR);
            (void)w;
        }
    }
    pthread_mutex_unlock(&state_lock);
    errno = saved;
}
static int is_self_sent_socket(int channel, hl_open_file_t *channel_of,
    shared_option *chan_opt, uint8_t chan_side,
    int *chan_st_checked, int *have_chan_st, struct stat *chan_st,
    hl_open_file_t *of, shared_option *opt, uint8_t side, int alias) {
    if (channel_of && of && channel_of == of) return 1;
    if (same_shared_option(chan_opt, opt) && chan_side == side) return 1;
    int saved_err = errno;
    if (!*chan_st_checked) {
        *chan_st_checked = 1;
        *have_chan_st = (fstat_socket_ino(channel, chan_st) == 0);
    }
    int match = 0;
    if (*have_chan_st) {
        struct stat st;
        if (fstat_socket_ino(alias, &st) == 0 &&
            st.st_dev == chan_st->st_dev && st.st_ino == chan_st->st_ino)
            match = 1;
    }
    errno = saved_err;
    return match;
}
static int channel_allows_state_receive(int channel, int trusted);
/* Keep native sendmsg FD count within host kernel SCM_MAX_FD limits
 * (253 on Linux, 2*253=506 on XNU macOS). */
#ifdef __linux__
#define HL_WC_SCM_SEND_MAX HL_WC_SCM_MAX
#else
#define HL_WC_SCM_SEND_MAX HL_WC_SCM_NATIVE_MAX
#endif
int hl_wc_socket_transfer(int channel, hl_open_file_t *channel_of,
    const int *guest, unsigned count, int *native, unsigned *out,
    hl_wc_socket_transfers *t, int seqpacket, int same_runtime) {
    if (!native || !out || !t || (count > 0 && !guest)) { errno = EINVAL; return -1; }
    if (count > HL_WC_SCM_MAX) { errno = EMSGSIZE; return -1; }
    hl_wc_socket_reap_inflight();
    shared_option *chan_opt = NULL;
    uint8_t chan_side = 0;
    if (channel_of) {
        pthread_mutex_lock(&state_lock);
        socket_state *cs = channel_of->socket_state;
        if (cs) {
            chan_opt = cs->option;
            chan_side = (uint8_t)(cs->side & 1);
        }
        pthread_mutex_unlock(&state_lock);
    }
    int chan_st_checked = 0, have_chan_st = 0;
    struct stat chan_st;
    unsigned n = 0;
    for (unsigned i = 0; i < count; i++) {
        pthread_mutex_lock(&fd_lock);
        int gfd = guest[i];
        if (gfd < 0 || gfd >= FD_TABLE_SIZE || fd_table[gfd].type == FD_CLOSED) {
            pthread_mutex_unlock(&fd_lock); errno = EBADF; return -1;
        }
        int kind = fd_table[gfd].type;
        if (seqpacket && kind != FD_REGULAR && kind != FD_DIR && kind != FD_STDIO && kind != FD_PIPE && kind != FD_SOCKET) {
            pthread_mutex_unlock(&fd_lock); errno = EOPNOTSUPP; return -1;
        }
        hl_open_file_t *of = fd_table[gfd].of;
        if (of) hl_open_file_retain(of);
        int efd_fds[3] = { -1, -1, -1 };
        int efd_rc = hl_container_eventfd_export_fds(of, efd_fds);
        int dev_alias = (efd_rc == 0) ? hl_container_pidfd_send_fd(of) : -2;
        int fallback_alias = -1;
        int fallback_errno = 0;
        if (efd_rc == 0 && dev_alias == -2) {
            fallback_alias = fcntl(fd_table[gfd].host_fd, F_DUPFD_CLOEXEC, 0);
            if (fallback_alias < 0) fallback_errno = errno;
        }
        pthread_mutex_unlock(&fd_lock);

        if (efd_rc < 0) {
            int saved_err = errno;
            if (of) hl_open_file_release(of);
            errno = saved_err;
            return -1;
        }
        if (efd_rc == 1) {
            /* Peer-to-peer 3-FD CrossEventFd [backing, read, write]: only send to
             * same-runtime hl peers and stay inside host kernel SCM_MAX_FD limits. */
            if (!seqpacket && !same_runtime) {
                if (!channel_allows_state_receive(channel, 0)) {
                    close(efd_fds[0]); close(efd_fds[1]); close(efd_fds[2]);
                    if (of) hl_open_file_release(of);
                    errno = EOPNOTSUPP;
                    return -1;
                }
                if (channel_of) hl_wc_socket_mark_same_runtime(channel_of);
                same_runtime = 1;
            }
            if (t->count + 3U > HL_WC_SCM_SEND_MAX || n + 3U > HL_WC_SCM_SEND_MAX) {
                close(efd_fds[0]); close(efd_fds[1]); close(efd_fds[2]);
                if (of) hl_open_file_release(of);
                errno = EMSGSIZE;
                return -1;
            }
            for (int k = 0; k < 3; k++) {
                native[n++] = efd_fds[k];
                t->fds[t->count++] = efd_fds[k];
            }
            if (of) hl_open_file_release(of);
            continue;
        }

        uint8_t dev_xfer_kind = DEV_INFLIGHT_NONE;
        if (dev_alias == -2) {
            dev_alias = hl_wc_drm_send_fd(of);
            if (dev_alias != -2) dev_xfer_kind = DEV_INFLIGHT_DRM;
        }
        if (dev_alias == -2) {
            dev_alias = hl_container_evdev_send_fd(of);
            if (dev_alias != -2) dev_xfer_kind = DEV_INFLIGHT_EVDEV;
        }
        int fuse_owner = -1;
        if (dev_alias == -2 && kind == FD_FUSE) {
            dev_alias = hl_fuse_send_fd(of, &fuse_owner);
        }
        int alias;
        if (dev_alias != -2) {
            int send_err = errno;
            if (fallback_alias >= 0) close(fallback_alias);
            errno = send_err;
            alias = dev_alias;
        } else {
            alias = fallback_alias;
            if (alias < 0) errno = fallback_errno;
        }
        int state = -1;
        uint8_t side = 0;
        uint32_t pre_gen = 0;
        shared_option *opt = NULL;
        if (fuse_owner >= 0) {
            state = fuse_owner;
        } else if (dev_xfer_kind == DEV_INFLIGHT_NONE && alias >= 0) {
            pthread_mutex_lock(&state_lock);
            socket_state *s = of ? of->socket_state : NULL;
            if (s) {
                state = fcntl(s->fd, F_DUPFD_CLOEXEC, 0);
                if (state < 0) state = -2;
                else {
                    side = (uint8_t)(s->side & 1);
                    opt = s->option;
                    pre_gen = atomic_load_explicit(&opt->recv_gen[side], memory_order_acquire);
                }
            }
            pthread_mutex_unlock(&state_lock);
        }
        if (alias < 0) {
            int saved_err = errno;
            if (fuse_owner >= 0) close(fuse_owner);
            if (of) hl_open_file_release(of);
            errno = saved_err;
            return -1;
        }
        if (t->count >= HL_WC_SCM_SEND_MAX || n >= HL_WC_SCM_SEND_MAX ||
            (dev_xfer_kind != DEV_INFLIGHT_NONE && t->inflight_count >= HL_WC_SCM_MAX)) {
            if (dev_xfer_kind != DEV_INFLIGHT_NONE) cancel_dev_transfer_ref(dev_xfer_kind, of);
            close(alias); if (state >= 0) close(state); if (of) hl_open_file_release(of);
            errno = EMSGSIZE; return -1;
        }
        unsigned alias_idx = t->count;
        native[n++] = alias; t->fds[t->count++] = alias;

        if (fuse_owner >= 0) {
            if (t->count >= HL_WC_SCM_SEND_MAX || n >= HL_WC_SCM_SEND_MAX) {
                close(state); if (of) hl_open_file_release(of);
                errno = EMSGSIZE; return -1;
            }
            native[n++] = state; t->fds[t->count++] = state;
            if (of) hl_open_file_release(of);
            continue;
        }

        if (state == -2) {
            int saved_err = errno;
            if (of) hl_open_file_release(of);
            errno = saved_err;
            return -1;
        }
        if (state < 0) {
            if (dev_xfer_kind != DEV_INFLIGHT_NONE && of) {
                t->inflight[t->inflight_count++] = (hl_wc_socket_inflight_ref){
                    .of = of,
                    .chan_of = NULL,
                    .target_gen = 0,
                    .fd_index = DEV_INFLIGHT_FD_INDEX,
                    .side = dev_xfer_kind,
                    .chan_side = 0,
                    .short_ttl = 0,
                };
                of = NULL;
            } else if (kind == FD_SOCKET && t->inflight_count < HL_WC_SCM_MAX) {
                int saved_err = errno;
                int is_unix = (unix_cred_socket(alias) == 0);
                errno = saved_err;
                if (is_unix && !is_self_sent_socket(channel, channel_of, chan_opt, chan_side,
                        &chan_st_checked, &have_chan_st, &chan_st, of, NULL, 0, alias)) {
                    hl_open_file_t *pin_chan = NULL;
                    if (seqpacket && channel_of && chan_opt) {
                        hl_open_file_retain(channel_of);
                        pin_chan = channel_of;
                    }
                    t->inflight[t->inflight_count++] = (hl_wc_socket_inflight_ref){
                        .of = NULL,
                        .chan_of = pin_chan,
                        .target_gen = 0,
                        .fd_index = (uint16_t)alias_idx,
                        .side = 0,
                        .chan_side = chan_side,
                        .short_ttl = 0,
                    };
                }
            }
            if (of) hl_open_file_release(of);
            continue;
        }
        /* A native consumer cannot preserve our option's shared identity.
         * Refuse rather than silently returning a false option on reimport. */
        if (!seqpacket && !same_runtime) {
            if (!channel_allows_state_receive(channel, 0)) {
                close(state); if (of) hl_open_file_release(of);
                errno = EOPNOTSUPP; return -1;
            }
            if (channel_of) hl_wc_socket_mark_same_runtime(channel_of);
            same_runtime = 1;
        }
        if (t->count >= HL_WC_SCM_SEND_MAX || n >= HL_WC_SCM_SEND_MAX) {
            close(state); if (of) hl_open_file_release(of);
            errno = EMSGSIZE; return -1;
        }
        native[n++] = state; t->fds[t->count++] = state;

        if (t->inflight_count < HL_WC_SCM_MAX && opt && of) {
            int skip_pin = is_self_sent_socket(channel, channel_of, chan_opt, chan_side,
                &chan_st_checked, &have_chan_st, &chan_st, of, opt, side, alias);
            if (!skip_pin) {
                uint8_t short_ttl = 0;
                if (seqpacket && atomic_load_explicit(&opt->seqpacket, memory_order_acquire)) {
                    int saved_err = errno;
                    int avail = -1;
                    if (ioctl(alias, FIONREAD, &avail) == 0 && avail == 0)
                        short_ttl = 1;
                    errno = saved_err;
                }
                hl_open_file_t *pin_chan = NULL;
                if (seqpacket && channel_of && chan_opt) {
                    hl_open_file_retain(channel_of);
                    pin_chan = channel_of;
                }
                uint32_t target = inflight_next_target(opt, side, pre_gen, t);
                t->inflight[t->inflight_count++] = (hl_wc_socket_inflight_ref){
                    .of = of,
                    .chan_of = pin_chan,
                    .target_gen = target,
                    .fd_index = (uint16_t)alias_idx,
                    .side = side,
                    .chan_side = chan_side,
                    .short_ttl = short_ttl,
                };
                of = NULL;
            }
        }
        if (of) hl_open_file_release(of);
    }
    *out = n; return 0;
}
static int channel_allows_state_receive(int channel, int trusted) {
    if (trusted) return 1;
    errno = 0;
    if (hl_wc_socket_same_runtime(channel)) return 1;
    int err = errno;
    if (err == ENOTCONN || err == ESRCH) {
        uid_t euid; gid_t egid;
        if (getpeereid(channel, &euid, &egid) == 0 && euid == geteuid())
            return 1;
    }
    errno = err ? err : EOPNOTSUPP;
    return 0;
}
static int alloc_socket(int, int, int, hl_descriptor_t **);
int hl_wc_socket_receive(int channel, int *native, unsigned count, int *guest, unsigned *out,
    int cloexec, int trusted, hl_wc_socket_transfers *received) {
    if (!guest || !out || !received || (count > 0 && !native)) { errno = EINVAL; return -1; }
    if (count > HL_WC_SCM_NATIVE_MAX) {
        for (unsigned i = 0; i < count; i++) if (native[i] >= 0) { close(native[i]); native[i] = -1; }
        errno = EMSGSIZE; return -1;
    }
    unsigned n = 0, start = received->count;
    for (unsigned i = 0; i < count; i++) {
        int fd = native[i]; native[i] = -1;
        if (fd < 0) { errno = EBADF; goto fail; }
        if (hl_wc_socket_is_state(fd)) { close(fd); errno = EPROTO; goto fail; }
        if (received->count == HL_WC_SCM_NATIVE_MAX || n == HL_WC_SCM_NATIVE_MAX) { close(fd); errno = EMSGSIZE; goto fail; }
        int type; socklen_t len = sizeof(type);
        int is_socket = getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
        if (fcntl(fd, F_SETFD, cloexec ? FD_CLOEXEC : 0) < 0) { close(fd); goto fail; }
        int gfd; hl_descriptor_t *identity = NULL;
        if (is_socket) {
            int backing = -1;
            if (i + 1 < count && native[i + 1] >= 0 && hl_wc_socket_is_state(native[i + 1])) {
                if (!channel_allows_state_receive(channel, trusted)) { close(fd); goto fail; }
                backing = native[++i]; native[i] = -1;
            }
            gfd = alloc_socket(fd, 0, backing, &identity);
            if (backing >= 0) {
                int saved_err = errno;
                close(backing);
                if (gfd < 0) errno = saved_err;
            }
            if (gfd >= 0 && backing >= 0 && identity && identity->of) {
                hl_wc_socket_note_received(identity->of);
            }
        } else {
            gfd = -2;
            if (hl_fuse_is_xfer_fd(fd)) {
                int owner_sock = -1;
                if (i + 1 < count) {
                    owner_sock = native[++i];
                    native[i] = -1;
                }
                gfd = hl_fuse_adopt_fd(fd, owner_sock, cloexec, &identity);
                if (gfd < 0) {
                    if (owner_sock >= 0) close(owner_sock);
                    close(fd);
                    goto fail;
                }
            }
            /* Probe 1-FD pidfd first, then 3-FD peer-to-peer CrossEventFd [backing, read, write]. */
            if (gfd == -2) gfd = hl_container_pidfd_adopt_fd(fd, cloexec, &identity);
            if (gfd == -2 && hl_container_eventfd_is_backing_fd(fd)) {
                if (!channel_allows_state_receive(channel, trusted)) {
                    close(fd);
                    goto fail;
                }
                if (i + 2 >= count || native[i + 1] < 0 || native[i + 2] < 0) {
                    close(fd);
                    errno = EPROTO;
                    goto fail;
                }
                int rfd = native[++i]; native[i] = -1;
                int wfd = native[++i]; native[i] = -1;
                gfd = hl_container_eventfd_adopt_fds(fd, rfd, wfd, cloexec, &identity);
                if (gfd < 0) {
                    int saved_err = errno;
                    close(fd);
                    close(rfd);
                    close(wfd);
                    errno = saved_err;
                    goto fail;
                }
            }
            if (gfd == -2) gfd = hl_wc_drm_adopt_fd(fd, cloexec, &identity);
            if (gfd == -2) gfd = hl_container_evdev_adopt_fd(fd, cloexec, &identity);
            if (gfd == -2) {
                int native_flags = fcntl(fd, F_GETFL);
                if (native_flags < 0) { close(fd); goto fail; }
                struct stat st;
                if (fstat(fd, &st) < 0) { close(fd); goto fail; }
                if (S_ISDIR(st.st_mode)) {
                    hl_open_file_t *of = hl_open_file_create(FD_DIR, &hl_fd_ops_host_dir,
                        mac_to_linux_status_flags(native_flags), NULL);
                    if (!of) { close(fd); goto fail; }
                    DIR *dir = NULL;
                    int dir_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
                    if (dir_fd >= 0) {
                        dir = fdopendir(dir_fd);
                        if (!dir) close(dir_fd);
                    }
                    hl_descriptor_t *d = hl_descriptor_create(of, fd, cloexec ? LINUX_O_CLOEXEC : 0, FD_DIR, dir);
                    if (!d) {
                        if (dir) closedir(dir);
                        hl_open_file_release(of);
                        close(fd);
                        errno = ENOMEM;
                        goto fail;
                    }
                    hl_descriptor_retain(d);
                    identity = d;
                    gfd = fd_alloc_descriptor(d);
                    if (gfd < 0) {
                        hl_descriptor_release(identity);
                        identity = NULL;
                        hl_descriptor_release(d);
                        errno = EMFILE;
                    }
                } else {
                    hl_open_file_t *of = hl_open_file_create(S_ISFIFO(st.st_mode) ? FD_PIPE : FD_REGULAR, &hl_fd_ops_host_file, mac_to_linux_status_flags(native_flags), NULL);
                    if (!of) { close(fd); goto fail; }
                    if (hl_wc_memfd_adopt(of, fd) < 0) { hl_open_file_release(of); close(fd); goto fail; }
                    gfd = hl_fd_install_retained(of, fd, cloexec ? LINUX_O_CLOEXEC : 0, &identity);
                }
            } else if (gfd < 0) {
                close(fd);
                goto fail;
            }
        }
        if (gfd < 0) goto fail;
        received->fds[received->count] = gfd;
        received->descriptors[received->count++] = identity;
        guest[n++] = gfd;
    }
    hl_wc_socket_reap_inflight();
    *out = n; return 0;
fail: {
    int saved = errno;
    for (unsigned i = 0; i < count; i++) if (native[i] >= 0) { close(native[i]); native[i] = -1; }
    for (unsigned i = start; i < received->count; i++) hl_wc_socket_received_close(received, received->fds[i]);
    received->count = start;
    errno = saved; return -1;
}}

static socket_state *new_state(void) {
    int backing = hl_wc_socket_private_file();
    if (backing < 0) return NULL;
    uint64_t magic = MAGIC;
    socket_state *state = NULL;
    if (ftruncate(backing, sizeof(shared_option)) == 0 &&
        fsetxattr(backing, ATTR, &magic, sizeof(magic), 0, XATTR_CREATE) == 0) {
        state = adopt(backing);
        if (state) state->option->magic = MAGIC;
    }
    int saved = errno; close(backing); errno = saved; return state;
}
int hl_wc_socket_pair_metadata(int pair[2]) {
    socket_state *s = new_state();
    if (!s) return -1;
    for (int i = 0; i < 2; i++) {
        struct stat st;
        if (fstat(pair[i], &st) < 0) { free_state(s); return -1; }
        /* XNU assigns its first synthetic inode lazily; reject zero. */
        if (!st.st_ino && fstat(pair[i], &st) < 0) { free_state(s); return -1; }
        if (!st.st_ino) { free_state(s); errno = EOPNOTSUPP; return -1; }
        s->option->endpoints[i] = (uint64_t)st.st_ino;
    }
    if (s->option->endpoints[0] == s->option->endpoints[1]) { free_state(s); errno = EOPNOTSUPP; return -1; }
    atomic_store_explicit(&s->option->seqpacket, 1, memory_order_release);
    int backing = s->fd;
    atomic_fetch_sub_explicit(&s->option->refs, 1, memory_order_acq_rel);
    pthread_mutex_destroy(&s->seq_tx_lock);
    pthread_mutex_destroy(&s->seq_rx_lock);
    munmap(s->option, sizeof(*s->option)); free(s);
    return backing;
}
static int alloc_socket(int native, int seqpacket, int backing, hl_descriptor_t **identity) {
    hl_open_file_t *of = hl_open_file_create(FD_SOCKET, &hl_fd_ops_host_file, 0, NULL);
    if (!of) { close(native); return -1; }
    int flags = fcntl(native, F_GETFL);
    if (flags < 0) { hl_open_file_release(of); close(native); return -1; }
    atomic_store(&of->status_flags, mac_to_linux_status_flags(flags));
    if (stream_socket(native) == 0) {
        socket_state *s = backing >= 0 ? adopt(backing) : new_state();
        if (!s) { hl_open_file_release(of); close(native); return -1; }
        of->socket_state = s;
        if (seqpacket && !atomic_load(&s->option->seqpacket)) { hl_open_file_release(of); close(native); errno = EPROTO; return -1; }
        if (match_side(s, native) < 0) { hl_open_file_release(of); close(native); return -1; }
        if (atomic_load_explicit(&s->option->seqpacket, memory_order_acquire)) {
            atomic_store_explicit(&of->is_seqpacket, 1, memory_order_release);
            uint32_t sf = (uint32_t)mac_to_linux_status_flags(flags & ~O_NONBLOCK);
            if (atomic_load_explicit(&s->option->seq_nonblock[s->side & 1], memory_order_acquire))
                sf |= LINUX_O_NONBLOCK;
            atomic_store(&of->status_flags, sf);
        }
        if (atomic_load_explicit(&s->option->named_seqpacket, memory_order_acquire))
            atomic_store_explicit(&of->is_named_seqpacket, 1, memory_order_release);
    } else if (!seqpacket && backing >= 0 && unix_cred_socket(native) == 0) {
        socket_state *s = adopt(backing);
        if (!s) { hl_open_file_release(of); close(native); return -1; }
        of->socket_state = s;
        if (match_side(s, native) < 0) { hl_open_file_release(of); close(native); return -1; }
        if (atomic_load_explicit(&s->option->seqpacket, memory_order_acquire))
            atomic_store_explicit(&of->is_seqpacket, 1, memory_order_release);
        if (atomic_load_explicit(&s->option->named_seqpacket, memory_order_acquire))
            atomic_store_explicit(&of->is_named_seqpacket, 1, memory_order_release);
    } else if (seqpacket || backing >= 0) {
        hl_open_file_release(of); close(native); errno = EINVAL; return -1;
    }
    int cloexec = fcntl(native, F_GETFD);
    return hl_fd_install_retained(of, native, cloexec >= 0 && (cloexec & FD_CLOEXEC) ? LINUX_O_CLOEXEC : 0, identity);
}
int hl_wc_socket_alloc(int native) { return alloc_socket(native, 0, -1, NULL); }
int hl_wc_socket_alloc_retained(int native, int seqpacket, int backing, hl_descriptor_t **identity) { return alloc_socket(native, seqpacket, backing, identity); }

void hl_wc_socket_received_close(hl_wc_socket_transfers *t, int fd) {
    for (unsigned i = 0; i < t->count; i++) if (t->fds[i] == fd && t->descriptors[i]) {
        hl_fd_detached_t detached = {0};
        if (hl_fd_remove_exact(fd, t->descriptors[i], &detached) == 0) hl_fd_detached_finish(&detached);
        hl_descriptor_release(t->descriptors[i]); t->descriptors[i] = NULL; t->fds[i] = -1;
        return;
    }
}
void hl_wc_socket_received_end(hl_wc_socket_transfers *t) {
    if (!t) return;
    for (unsigned i = 0; i < t->count; i++) hl_wc_socket_received_close(t, t->fds[i]);
    t->count = 0;
}
void hl_wc_socket_received_commit(hl_wc_socket_transfers *t) {
    if (!t) return;
    for (unsigned i = 0; i < t->count; i++) if (t->descriptors[i]) hl_descriptor_release(t->descriptors[i]);
    t->count = 0;
}

int hl_wc_socket_enabled(hl_open_file_t *of) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    int enabled = s ? passcred_load(s) : 0;
    pthread_mutex_unlock(&state_lock);
    return enabled;
}

void hl_wc_socket_mark_same_runtime(hl_open_file_t *of) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    if (s) atomic_store_explicit(&s->option->peer_same_runtime, 1, memory_order_release);
    pthread_mutex_unlock(&state_lock);
}
int hl_wc_socket_is_same_runtime_of(hl_open_file_t *of) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    int result = s && atomic_load_explicit(&s->option->peer_same_runtime, memory_order_acquire);
    pthread_mutex_unlock(&state_lock); return result;
}
int hl_wc_socket_seqpacket_of(hl_open_file_t *of) {
    return of && atomic_load_explicit(&of->is_seqpacket, memory_order_acquire);
}
int hl_wc_socket_seqpacket(int fd) {
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return 0;
    int result = hl_wc_socket_seqpacket_of(ref.of);
    hl_fd_put(&ref); return result;
}
void hl_wc_socket_mark_named_seqpacket(hl_open_file_t *of) {
    if (!of) return;
    pthread_mutex_lock(&state_lock);
    socket_state *s = ensure_state_locked(of);
    if (s) atomic_store_explicit(&s->option->named_seqpacket, 1, memory_order_release);
    atomic_store_explicit(&of->is_named_seqpacket, 1, memory_order_release);
    pthread_mutex_unlock(&state_lock);
}
int hl_wc_socket_named_seqpacket_of(hl_open_file_t *of) {
    return of && atomic_load_explicit(&of->is_named_seqpacket, memory_order_acquire);
}
typedef struct {
    uint32_t magic;
    uint32_t len;
} named_seqp_hdr_t;

static socket_state *named_seqp_state(hl_open_file_t *of) {
    if (!of) return NULL;
    pthread_mutex_lock(&state_lock);
    socket_state *s = ensure_state_locked(of);
    pthread_mutex_unlock(&state_lock);
    return s;
}

static int named_seqp_may_block(int host_fd, int mac_flags) {
    if (mac_flags & MSG_DONTWAIT) return 0;
    int fl = fcntl(host_fd, F_GETFL);
    return !(fl >= 0 && (fl & O_NONBLOCK));
}

static uint64_t named_seqp_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int named_seqp_poll_wait(int host_fd, short events, int timeo_opt) {
    if (atomic_load(&exit_group_requested) || thread_seccomp_terminated() ||
        signal_wait_interrupt_pending()) {
        errno = EINTR;
        return -1;
    }
    int has_deadline = 0;
    uint64_t deadline_ms = 0;
    if (timeo_opt != 0) {
        struct timeval tv = { 0, 0 };
        socklen_t tvlen = sizeof(tv);
        if (getsockopt(host_fd, SOL_SOCKET, timeo_opt, &tv, &tvlen) == 0 &&
            (tv.tv_sec > 0 || tv.tv_usec > 0)) {
            uint64_t dur = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)((tv.tv_usec + 999) / 1000);
            if (dur == 0) dur = 1;
            has_deadline = 1;
            deadline_ms = named_seqp_now_ms() + dur;
        }
    }
    struct pollfd pfds[2] = {
        { .fd = host_fd, .events = events, .revents = 0 },
        { .fd = wakeup_pipe_rd, .events = POLLIN, .revents = 0 },
    };
    nfds_t npfds = (wakeup_pipe_rd >= 0) ? 2 : 1;
    if (npfds == 2) wakeup_pipe_waiter_enter();
    for (;;) {
        int timeout_ms = -1;
        if (has_deadline) {
            uint64_t now = named_seqp_now_ms();
            if (now >= deadline_ms) {
                if (npfds == 2) wakeup_pipe_waiter_leave();
                errno = EAGAIN;
                return -1;
            }
            uint64_t rem = deadline_ms - now;
            timeout_ms = rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem;
        }
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        thread_guest_leave();
        int prc = poll(pfds, npfds, timeout_ms);
        int pe = errno;
        thread_guest_enter();
        if (prc < 0) {
            if (npfds == 2) wakeup_pipe_waiter_leave();
            errno = pe;
            return -1;
        }
        if (prc == 0) {
            if (npfds == 2) wakeup_pipe_waiter_leave();
            errno = EAGAIN;
            return -1;
        }
        if (npfds == 2 && (pfds[1].revents & POLLIN)) {
            uint8_t drain;
            (void)read(wakeup_pipe_rd, &drain, 1);
            if (pfds[0].revents != 0) break;
            if (atomic_load(&exit_group_requested) || thread_seccomp_terminated() ||
                signal_wait_interrupt_pending()) {
                wakeup_pipe_waiter_leave();
                errno = EINTR;
                return -1;
            }
            continue;
        }
        break;
    }
    if (npfds == 2) wakeup_pipe_waiter_leave();
    return 0;
}

static void named_seqp_copy_into_iov(const struct iovec *iov, int iovlen,
                                     const uint8_t *src, size_t n) {
    size_t off = 0;
    for (int i = 0; i < iovlen && off < n; i++) {
        size_t chunk = iov[i].iov_len;
        if (chunk > n - off) chunk = n - off;
        if (chunk > 0) {
            memcpy(iov[i].iov_base, src + off, chunk);
            off += chunk;
        }
    }
}

ssize_t hl_wc_named_seqpacket_send(hl_open_file_t *of, int host_fd,
                                   const struct msghdr *msg, int mac_flags) {
    if (!msg || msg->msg_iovlen < 0 || msg->msg_iovlen > IOV_MAX ||
        (msg->msg_iovlen > 0 && !msg->msg_iov)) { errno = EINVAL; return -1; }
    socket_state *s = named_seqp_state(of);
    if (!s) { errno = ENOMEM; return -1; }

    size_t total_len = 0;
    int non_empty = 0;
    for (int i = 0; i < (int)msg->msg_iovlen; i++) {
        size_t l = msg->msg_iov[i].iov_len;
        if (l > (size_t)UINT32_MAX - total_len) { errno = EMSGSIZE; return -1; }
        total_len += l;
        if (l > 0) non_empty++;
    }

    named_seqp_hdr_t hdr = {
        .magic = NAMED_SEQP_MAGIC,
        .len = (uint32_t)total_len,
    };

    int all_cnt = 1 + non_empty;
    struct iovec stack_iov[64];
    struct iovec *all_iov = stack_iov;
    if (all_cnt > 64) {
        all_iov = malloc((size_t)all_cnt * sizeof(*all_iov));
        if (!all_iov) { errno = ENOMEM; return -1; }
    }
    all_iov[0].iov_base = &hdr;
    all_iov[0].iov_len = sizeof(hdr);
    int k = 1;
    for (int i = 0; i < (int)msg->msg_iovlen; i++) {
        if (msg->msg_iov[i].iov_len > 0) {
            all_iov[k++] = msg->msg_iov[i];
        }
    }

    int may_block = named_seqp_may_block(host_fd, mac_flags);
    int base_flags = (mac_flags & ~(MSG_EOR | MSG_DONTWAIT)) | MSG_DONTWAIT;
    size_t wire_total = sizeof(hdr) + total_len;
    size_t wire_sent = 0;
    int idx = 0;
    size_t off = 0;
    int saved_err = 0;

    pthread_mutex_lock(&s->seq_tx_lock);
    while (wire_sent < wire_total) {
        struct iovec chunk[64];
        int ccnt = 0;
        int ti = idx;
        size_t toff = off;
        while (ti < all_cnt && ccnt < 64) {
            chunk[ccnt].iov_base = (uint8_t *)all_iov[ti].iov_base + toff;
            chunk[ccnt].iov_len = all_iov[ti].iov_len - toff;
            ccnt++;
            ti++;
            toff = 0;
        }
        struct msghdr cmsg = {
            .msg_iov = chunk,
            .msg_iovlen = ccnt,
        };
        if (wire_sent == 0 && msg->msg_control && msg->msg_controllen > 0) {
            cmsg.msg_control = msg->msg_control;
            cmsg.msg_controllen = msg->msg_controllen;
        }
        ssize_t n = sendmsg(host_fd, &cmsg, base_flags);
        if (n > 0) {
            size_t adv = (size_t)n;
            wire_sent += adv;
            while (adv > 0 && idx < all_cnt) {
                size_t rem_cur = all_iov[idx].iov_len - off;
                if (adv < rem_cur) {
                    off += adv;
                    adv = 0;
                } else {
                    adv -= rem_cur;
                    idx++;
                    off = 0;
                }
            }
            continue;
        }
        if (n == 0) {
            saved_err = EPIPE;
            break;
        }
        int err = errno;
        if (err == EINTR) {
            if (wire_sent == 0) {
                saved_err = EINTR;
                break;
            }
            if (atomic_load(&exit_group_requested) || thread_seccomp_terminated()) {
                saved_err = EINTR;
                break;
            }
            continue;
        }
        if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS) {
            if (wire_sent == 0) {
                if (!may_block) {
                    saved_err = EAGAIN;
                    break;
                }
                pthread_mutex_unlock(&s->seq_tx_lock);
                int wr = named_seqp_poll_wait(host_fd, POLLOUT, SO_SNDTIMEO);
                int werr = errno;
                pthread_mutex_lock(&s->seq_tx_lock);
                if (wr < 0) {
                    saved_err = werr;
                    break;
                }
                continue;
            }
            /* Header already committed on the stream: keep waiting for POLLOUT
             * until the rest of this record flushes so framing never desyncs. */
            if (named_seqp_poll_wait(host_fd, POLLOUT, 0) < 0) {
                if (errno == EINTR && !atomic_load(&exit_group_requested) &&
                    !thread_seccomp_terminated())
                    continue;
                saved_err = errno;
                break;
            }
            continue;
        }
        saved_err = err;
        break;
    }
    pthread_mutex_unlock(&s->seq_tx_lock);
    if (all_iov != stack_iov) free(all_iov);
    if (wire_sent < wire_total) {
        errno = saved_err ? saved_err : EIO;
        return -1;
    }
    return (ssize_t)total_len;
}

static void named_seqp_discard_ctrl(void *ctrl, socklen_t ctrllen) {
    if (!ctrl || ctrllen == 0) return;
    struct msghdr cleanup_msg = {
        .msg_control = ctrl,
        .msg_controllen = ctrllen,
    };
    hl_wc_socket_native_guard guard = { &cleanup_msg };
    hl_wc_socket_native_end(&guard);
}

ssize_t hl_wc_named_seqpacket_recv(hl_open_file_t *of, int host_fd,
                                   struct msghdr *msg, int mac_flags,
                                   int full_length, int *got_record_out) {
    if (got_record_out) *got_record_out = 0;
    if (!msg || msg->msg_iovlen < 0 || msg->msg_iovlen > IOV_MAX ||
        (msg->msg_iovlen > 0 && !msg->msg_iov)) { errno = EINVAL; return -1; }
    socket_state *s = named_seqp_state(of);
    if (!s) { errno = ENOMEM; return -1; }

    void *orig_ctrl = msg->msg_control;
    socklen_t orig_ctrllen = msg->msg_controllen;
    msg->msg_flags = 0;

    size_t guest_cap = 0;
    for (int i = 0; i < (int)msg->msg_iovlen; i++) {
        size_t l = msg->msg_iov[i].iov_len;
        if (l > (size_t)SSIZE_MAX - guest_cap) {
            msg->msg_controllen = 0;
            errno = EINVAL;
            return -1;
        }
        guest_cap += l;
    }

    int may_block = named_seqp_may_block(host_fd, mac_flags);

    if (mac_flags & MSG_PEEK) {
        named_seqp_hdr_t hdr;
        unsigned partial_backoff_us = 50;
        int has_peek_deadline = 0;
        uint64_t peek_deadline_ms = 0;
        if (may_block) {
            struct timeval tv = { 0, 0 };
            socklen_t tvlen = sizeof(tv);
            if (getsockopt(host_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &tvlen) == 0 &&
                (tv.tv_sec > 0 || tv.tv_usec > 0)) {
                uint64_t dur = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)((tv.tv_usec + 999) / 1000);
                if (dur == 0) dur = 1;
                has_peek_deadline = 1;
                peek_deadline_ms = named_seqp_now_ms() + dur;
            }
        }
        pthread_mutex_lock(&s->seq_rx_lock);
        for (;;) {
            ssize_t r = recv(host_fd, &hdr, sizeof(hdr), MSG_PEEK | MSG_DONTWAIT);
            if (r == 0) {
                pthread_mutex_unlock(&s->seq_rx_lock);
                msg->msg_controllen = 0;
                return 0;
            }
            if (r == (ssize_t)sizeof(hdr)) break;
            if (r > 0) {
                if (!may_block) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EAGAIN;
                    return -1;
                }
                /* Partial header already in recv buffer: poll(POLLIN) would return
                 * immediately and busy-spin (or hang forever on peer EOF). Check
                 * POLLHUP/POLLERR and back off briefly before re-peeking. */
                struct pollfd hpfd = { .fd = host_fd, .events = POLLIN, .revents = 0 };
                if (poll(&hpfd, 1, 0) > 0 && (hpfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
                    ssize_t r2 = recv(host_fd, &hdr, sizeof(hdr), MSG_PEEK | MSG_DONTWAIT);
                    if (r2 == (ssize_t)sizeof(hdr)) break;
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EPROTO;
                    return -1;
                }
                if (atomic_load(&exit_group_requested) || thread_seccomp_terminated() ||
                    signal_wait_interrupt_pending()) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EINTR;
                    return -1;
                }
                if (has_peek_deadline && named_seqp_now_ms() >= peek_deadline_ms) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EAGAIN;
                    return -1;
                }
                pthread_mutex_unlock(&s->seq_rx_lock);
                struct timespec ts = { 0, (long)partial_backoff_us * 1000L };
                thread_guest_leave();
                nanosleep(&ts, NULL);
                thread_guest_enter();
                if (partial_backoff_us < 1000) partial_backoff_us *= 2;
                pthread_mutex_lock(&s->seq_rx_lock);
                continue;
            } else {
                int err = errno;
                if (err == EINTR) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EINTR;
                    return -1;
                }
                if (err != EAGAIN && err != EWOULDBLOCK) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = err;
                    return -1;
                }
                if (!may_block) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EAGAIN;
                    return -1;
                }
            }
            pthread_mutex_unlock(&s->seq_rx_lock);
            if (named_seqp_poll_wait(host_fd, POLLIN, SO_RCVTIMEO) < 0) {
                msg->msg_controllen = 0;
                return -1;
            }
            pthread_mutex_lock(&s->seq_rx_lock);
        }
        if (hdr.magic != NAMED_SEQP_MAGIC) {
            pthread_mutex_unlock(&s->seq_rx_lock);
            msg->msg_controllen = 0;
            errno = EPROTO;
            return -1;
        }
        if (got_record_out) *got_record_out = 1;
        size_t copy_want = (size_t)hdr.len < guest_cap ? (size_t)hdr.len : guest_cap;
        if (copy_want > 0) {
            size_t total_peek = sizeof(hdr) + copy_want;
            uint8_t stack_buf[4104];
            uint8_t *pbuf = stack_buf;
            if (total_peek > sizeof(stack_buf)) {
                pbuf = malloc(total_peek);
                if (!pbuf) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    errno = ENOMEM;
                    return -1;
                }
            }
            ssize_t pr = recv(host_fd, pbuf, total_peek, MSG_PEEK | MSG_DONTWAIT);
            if (pr > (ssize_t)sizeof(hdr)) {
                size_t avail = (size_t)pr - sizeof(hdr);
                if (avail > copy_want) avail = copy_want;
                named_seqp_copy_into_iov(msg->msg_iov, (int)msg->msg_iovlen,
                                         pbuf + sizeof(hdr), avail);
                copy_want = avail;
            } else {
                copy_want = 0;
            }
            if (pbuf != stack_buf) free(pbuf);
        }
        if ((size_t)hdr.len > guest_cap) msg->msg_flags |= MSG_TRUNC;
        msg->msg_controllen = 0;
        pthread_mutex_unlock(&s->seq_rx_lock);
        return full_length ? (ssize_t)hdr.len : (ssize_t)copy_want;
    }

    named_seqp_hdr_t hdr;
    size_t hdr_got = 0;
    socklen_t out_ctrllen = 0;
    int out_flags = 0;

    pthread_mutex_lock(&s->seq_rx_lock);
    while (hdr_got < sizeof(hdr)) {
        struct iovec hiov = {
            .iov_base = (uint8_t *)&hdr + hdr_got,
            .iov_len = sizeof(hdr) - hdr_got,
        };
        struct msghdr hmsg = {
            .msg_iov = &hiov,
            .msg_iovlen = 1,
        };
        if (hdr_got == 0 && orig_ctrl && orig_ctrllen > 0) {
            hmsg.msg_control = orig_ctrl;
            hmsg.msg_controllen = orig_ctrllen;
        }
        ssize_t r = recvmsg(host_fd, &hmsg, MSG_DONTWAIT);
        if (r > 0) {
            if (hdr_got == 0 && orig_ctrl && orig_ctrllen > 0) {
                out_ctrllen = hmsg.msg_controllen;
                out_flags = hmsg.msg_flags;
            }
            hdr_got += (size_t)r;
            continue;
        }
        if (r == 0) {
            named_seqp_discard_ctrl(orig_ctrl, out_ctrllen);
            pthread_mutex_unlock(&s->seq_rx_lock);
            msg->msg_controllen = 0;
            if (hdr_got == 0) return 0;
            errno = EPROTO;
            return -1;
        }
        int err = errno;
        if (err == EINTR) {
            if (hdr_got == 0) {
                pthread_mutex_unlock(&s->seq_rx_lock);
                msg->msg_controllen = 0;
                errno = EINTR;
                return -1;
            }
            if (atomic_load(&exit_group_requested) || thread_seccomp_terminated()) {
                named_seqp_discard_ctrl(orig_ctrl, out_ctrllen);
                pthread_mutex_unlock(&s->seq_rx_lock);
                msg->msg_controllen = 0;
                errno = EINTR;
                return -1;
            }
            continue;
        }
        if (err == EAGAIN || err == EWOULDBLOCK) {
            if (hdr_got == 0) {
                if (!may_block) {
                    pthread_mutex_unlock(&s->seq_rx_lock);
                    msg->msg_controllen = 0;
                    errno = EAGAIN;
                    return -1;
                }
                pthread_mutex_unlock(&s->seq_rx_lock);
                if (named_seqp_poll_wait(host_fd, POLLIN, SO_RCVTIMEO) < 0) {
                    msg->msg_controllen = 0;
                    return -1;
                }
                pthread_mutex_lock(&s->seq_rx_lock);
                continue;
            }
            if (named_seqp_poll_wait(host_fd, POLLIN, 0) < 0) {
                if (errno == EINTR && !atomic_load(&exit_group_requested) &&
                    !thread_seccomp_terminated())
                    continue;
                int pe = errno;
                named_seqp_discard_ctrl(orig_ctrl, out_ctrllen);
                pthread_mutex_unlock(&s->seq_rx_lock);
                msg->msg_controllen = 0;
                errno = pe;
                return -1;
            }
            continue;
        }
        named_seqp_discard_ctrl(orig_ctrl, out_ctrllen);
        pthread_mutex_unlock(&s->seq_rx_lock);
        msg->msg_controllen = 0;
        errno = err;
        return -1;
    }

    if (hdr.magic != NAMED_SEQP_MAGIC) {
        named_seqp_discard_ctrl(orig_ctrl, out_ctrllen);
        pthread_mutex_unlock(&s->seq_rx_lock);
        msg->msg_controllen = 0;
        errno = EPROTO;
        return -1;
    }

    if (got_record_out) *got_record_out = 1;
    msg->msg_controllen = out_ctrllen;
    msg->msg_flags = out_flags & MSG_CTRUNC;

    size_t rem = (size_t)hdr.len;
    size_t copied = 0;
    int iov_idx = 0;
    size_t iov_off = 0;

    while (rem > 0) {
        while (iov_idx < (int)msg->msg_iovlen && iov_off >= msg->msg_iov[iov_idx].iov_len) {
            iov_idx++;
            iov_off = 0;
        }
        ssize_t r;
        if (iov_idx < (int)msg->msg_iovlen) {
            struct iovec chunk[64];
            int ccnt = 0;
            size_t want = rem;
            int ti = iov_idx;
            size_t toff = iov_off;
            while (ti < (int)msg->msg_iovlen && ccnt < 64 && want > 0) {
                size_t avail = msg->msg_iov[ti].iov_len - toff;
                if (avail > want) avail = want;
                if (avail > 0) {
                    chunk[ccnt].iov_base = (uint8_t *)msg->msg_iov[ti].iov_base + toff;
                    chunk[ccnt].iov_len = avail;
                    ccnt++;
                    want -= avail;
                }
                ti++;
                toff = 0;
            }
            struct msghdr pmsg = {
                .msg_iov = chunk,
                .msg_iovlen = ccnt,
            };
            r = recvmsg(host_fd, &pmsg, MSG_DONTWAIT);
            if (r > 0) {
                size_t adv = (size_t)r;
                copied += adv;
                rem -= adv;
                while (adv > 0 && iov_idx < (int)msg->msg_iovlen) {
                    size_t avail = msg->msg_iov[iov_idx].iov_len - iov_off;
                    if (adv < avail) {
                        iov_off += adv;
                        adv = 0;
                    } else {
                        adv -= avail;
                        iov_idx++;
                        iov_off = 0;
                    }
                }
                continue;
            }
        } else {
            msg->msg_flags |= MSG_TRUNC;
            uint8_t drain[4096];
            size_t dlen = rem < sizeof(drain) ? rem : sizeof(drain);
            r = recv(host_fd, drain, dlen, MSG_DONTWAIT);
            if (r > 0) {
                rem -= (size_t)r;
                continue;
            }
        }
        if (r == 0) break;
        int err = errno;
        if (err == EINTR) {
            if (atomic_load(&exit_group_requested) || thread_seccomp_terminated()) break;
            continue;
        }
        if (err == EAGAIN || err == EWOULDBLOCK) {
            if (named_seqp_poll_wait(host_fd, POLLIN, 0) < 0) {
                if (errno == EINTR && !atomic_load(&exit_group_requested) &&
                    !thread_seccomp_terminated())
                    continue;
                break;
            }
            continue;
        }
        break;
    }

    pthread_mutex_unlock(&s->seq_rx_lock);
    return full_length ? (ssize_t)hdr.len : (ssize_t)copied;
}

ssize_t hl_wc_named_seqpacket_io(hl_open_file_t *of, int host_fd,
                                 struct iovec *iov, int iovlen, int writing) {
    struct msghdr msg = {
        .msg_iov = iov,
        .msg_iovlen = iovlen,
    };
    return writing
        ? hl_wc_named_seqpacket_send(of, host_fd, &msg, 0)
        : hl_wc_named_seqpacket_recv(of, host_fd, &msg, 0, 0, NULL);
}
int hl_wc_socket_seqpacket_nonblock_get(hl_open_file_t *of) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    int result = s && atomic_load_explicit(&s->option->seqpacket, memory_order_acquire) &&
        atomic_load_explicit(&s->option->seq_nonblock[s->side & 1], memory_order_acquire);
    pthread_mutex_unlock(&state_lock);
    return result;
}
void hl_wc_socket_seqpacket_nonblock_set(hl_open_file_t *of, int enabled) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    if (s && atomic_load_explicit(&s->option->seqpacket, memory_order_acquire))
        atomic_store_explicit(&s->option->seq_nonblock[s->side & 1], !!enabled, memory_order_release);
    pthread_mutex_unlock(&state_lock);
    if (of) {
        if (enabled) atomic_fetch_or(&of->status_flags, LINUX_O_NONBLOCK);
        else atomic_fetch_and(&of->status_flags, ~(uint32_t)LINUX_O_NONBLOCK);
    }
}

/* Mode zero at creation closes the mkstemp-before-unlink pathname race.
 * Restore owner permissions only after unlink for native xattr authorization.
 * The seqpacket caller refuses native root, which bypasses inode checks.
 * Guest fd tables never
 * expose these fds. No writable pathname alias exists after unlink. */
int hl_wc_socket_private_file(void) {
    char path[96];
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        uint64_t random[2]; arc4random_buf(random, sizeof(random));
        snprintf(path, sizeof(path), "/tmp/hl-private-%016llx%016llx",
            (unsigned long long)random[0], (unsigned long long)random[1]);
        int fd = open(path, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0);
        if (fd < 0) { if (errno == EEXIST) continue; return -1; }
        if (unlink(path) < 0) { int saved = errno; close(fd); errno = saved; return -1; }
        if (fchmod(fd, 0600) < 0) { int saved = errno; close(fd); errno = saved; return -1; }
        return fd;
    }
    errno = EEXIST; return -1;
}

void hl_wc_socket_native_end(hl_wc_socket_native_guard *guard) {
    if (!guard || !guard->message || !guard->message->msg_control ||
        guard->message->msg_controllen == 0) return;
    int saved = errno;
    const unsigned char *ctrl_base = (const unsigned char *)guard->message->msg_control;
    const unsigned char *ctrl_end = ctrl_base + guard->message->msg_controllen;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(guard->message); c; c = CMSG_NXTHDR(guard->message, c)) {
        if ((const unsigned char *)c < ctrl_base ||
            (size_t)(ctrl_end - (const unsigned char *)c) < sizeof(*c)) break;
        if (c->cmsg_len < CMSG_LEN(0)) break;
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
        unsigned char *data = CMSG_DATA(c);
        if (data > ctrl_end) break;
        size_t avail = (size_t)(ctrl_end - data);
        size_t claimed = (size_t)c->cmsg_len - CMSG_LEN(0);
        size_t data_bytes = claimed < avail ? claimed : avail;
        size_t count = data_bytes / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd = -1;
            memcpy(&fd, data + i * sizeof(int), sizeof(fd));
            if (fd >= 0) {
                close(fd);
                fd = -1;
                memcpy(data + i * sizeof(int), &fd, sizeof(fd));
            }
        }
    }
    errno = saved;
}

int hl_wc_socket_read_closed(hl_open_file_t *of, int peer) {
    pthread_mutex_lock(&state_lock);
    socket_state *s = of ? of->socket_state : NULL;
    int result = s && atomic_load_explicit(&s->option->seqpacket, memory_order_acquire) &&
        atomic_load_explicit(&s->option->read_shutdown[s->side ^ !!peer], memory_order_acquire);
    pthread_mutex_unlock(&state_lock); return result;
}
/* Each native attempt is nonblocking while holding the pair inode lock.
 * A sender cannot commit after a receiver observes logical shutdown and an
 * empty queue. Blocking callers release the lock before waiting for readiness. */
ssize_t hl_wc_socket_record_attempt(hl_open_file_t *of, int native,
    struct msghdr *message, int flags, int writing) {
    if (!of || !message) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&state_lock);
    socket_state *s = pair_lock_acquire(of);
    if (!s) {
        int saved = errno; pthread_mutex_unlock(&state_lock);
        /* A connected SOCK_SEQPACKET pair whose shared state was dropped or
         * torn down reports EPIPE on send (never EINVAL) and EOF (0) on recv. */
        if (of->kind == FD_SOCKET &&
            (saved == EINVAL || saved == ENOTCONN || saved == EBADF)) {
            if (writing) { errno = EPIPE; return -1; }
            return 0;
        }
        errno = saved; return -1;
    }
    ssize_t result;
    if (writing && atomic_load_explicit(&s->option->read_shutdown[s->side ^ 1], memory_order_acquire)) {
        result = -1; errno = EPIPE;
    } else {
        result = writing ? sendmsg(native, message, flags | MSG_DONTWAIT)
                         : recvmsg(native, message, flags | MSG_DONTWAIT);
        if (writing && result < 0 &&
            (errno == ENOTCONN || errno == ECONNRESET)) {
            errno = EPIPE;
        } else if (!writing && result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
            atomic_load_explicit(&s->option->read_shutdown[s->side], memory_order_acquire)) {
            result = 0;
        }
    }
    int saved = errno;
    pair_lock(s, F_UNLCK);
    pthread_mutex_unlock(&state_lock);
    errno = saved; return result;
}
int hl_wc_socket_shutdown_pair(hl_open_file_t *of, int native, int how) {
    if (how < 0 || how > 2) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&state_lock);
    socket_state *s = pair_lock_acquire(of);
    if (!s) {
        int saved = errno; pthread_mutex_unlock(&state_lock); errno = saved; return -1;
    }
    /* Darwin SHUT_RD destroys queued records and their rights. Preserve the
     * queue, mark logical shutdown, then let receives drain it before EOF. */
    int result = 0;
    if (how != SHUT_WR) {
        /* A single-byte write both publishes the shared mmap marker and
         * emits NOTE_WRITE. No committed store can precede a failed wake.
         * Byte-sized flags avoid a partially visible multi-byte update.
         * Darwin's coherent MAP_SHARED file mapping is the reader view;
         * no native userspace stores compete with these kernel byte writes. */
        uint8_t closed = 1;
        ssize_t written;
        do { written = pwrite(s->fd, &closed, sizeof(closed),
            offsetof(shared_option, read_shutdown) + s->side); } while (written < 0 && errno == EINTR);
        if (written != sizeof(closed)) { if (written >= 0) errno = EIO; result = -1; }
    }
    if (!result && how != SHUT_RD) result = shutdown(native, SHUT_WR);
    if (result < 0 && errno == ENOTCONN) result = 0;
    int saved = errno;
    pair_lock(s, F_UNLCK);
    pthread_mutex_unlock(&state_lock);
    errno = saved; return result;
}
