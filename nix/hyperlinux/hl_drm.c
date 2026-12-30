/* Native calls into the existing portable sv-drm ioctl/KMS state machine.
 * Exposes both /dev/dri/card0 (primary KMS, 226:0) and /dev/dri/renderD128
 * (render, 226:128) backed by one process-wide SharedDrm so GEM/PRIME handles,
 * DRM master state, vblank events, and dumb-buffer scanout stay unified. */
#include "hl_drm.h"
#include "wc_hyperlinux.h"
#include "hl_shared.h"
#include "hl_seals.h"
#include "device.h"
#include "syscall_fs.h"
#include "syscall_internal.h"
#include "syscall_poll.h"
#include "syscall_proc.h"
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <stdatomic.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>

_Static_assert(sizeof(wc_hl_drm_dumb_info) == 48,
               "wc_hl_drm_dumb_info ABI size mismatch");
_Static_assert(sizeof(wc_hl_drm_scanout_commit) == 616,
               "wc_hl_drm_scanout_commit ABI size mismatch");

#define DRM_PRIME_CACHE_MAX 64
#define DRM_TOKEN_MIN_LEN   44u
#define DRM_TOKEN_MAX_LEN   448u
#define DRM_TOKEN_NONCE_OFF 24u
#define DRM_TOKEN_NONCE_LEN 16u
#define DRM_EVENT_BUF_CAP   8192u

/* Seal fcntl constants matching hl_seals.c (F_ADD_SEALS = 1033). */
#define HL_DRM_F_ADD_SEALS  1033
#define HL_DRM_SEAL_ALL     (1u | 2u | 4u | 8u)

static atomic_int open_count;

typedef struct {
    wc_hl_drm *drm;
    int peer;        /* write end of local O_NONBLOCK wakeup pipe, or -1 in remote mode */
    int transfer_fd; /* 4096-byte DevTransferHeader token fd for SCM_RIGHTS, or -1 */
    int is_primary;  /* 1 for /dev/dri/card0, 0 for /dev/dri/renderD128 */
    int is_remote;   /* 1 when backed by wc-hl-manager DrmBroker */
    pthread_mutex_t io_lock;
} drm_open;

typedef struct {
    int valid;
    uint8_t nonce[DRM_TOKEN_NONCE_LEN];
    int host_fd;
} drm_prime_cache_entry;

static drm_prime_cache_entry prime_cache[DRM_PRIME_CACHE_MAX];
static unsigned prime_cache_next;
static pthread_mutex_t prime_cache_lock = PTHREAD_MUTEX_INITIALIZER;

int hl_wc_drm_has_open(void) { return atomic_load(&open_count) != 0; }

static void prime_cache_store(const uint8_t nonce[DRM_TOKEN_NONCE_LEN], int native_fd) {
    int dup_fd = fcntl(native_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return;
    int old_fd = -1;
    pthread_mutex_lock(&prime_cache_lock);
    for (unsigned i = 0; i < DRM_PRIME_CACHE_MAX; i++) {
        if (prime_cache[i].valid &&
            memcmp(prime_cache[i].nonce, nonce, DRM_TOKEN_NONCE_LEN) == 0) {
            old_fd = prime_cache[i].host_fd;
            prime_cache[i].host_fd = dup_fd;
            pthread_mutex_unlock(&prime_cache_lock);
            if (old_fd >= 0) close(old_fd);
            return;
        }
    }
    unsigned slot = prime_cache_next % DRM_PRIME_CACHE_MAX;
    prime_cache_next++;
    if (prime_cache[slot].valid) old_fd = prime_cache[slot].host_fd;
    prime_cache[slot].valid = 1;
    memcpy(prime_cache[slot].nonce, nonce, DRM_TOKEN_NONCE_LEN);
    prime_cache[slot].host_fd = dup_fd;
    pthread_mutex_unlock(&prime_cache_lock);
    if (old_fd >= 0) close(old_fd);
}

static int prime_cache_dup(const uint8_t nonce[DRM_TOKEN_NONCE_LEN]) {
    int dup_fd = -1;
    pthread_mutex_lock(&prime_cache_lock);
    for (unsigned i = 0; i < DRM_PRIME_CACHE_MAX; i++) {
        if (prime_cache[i].valid &&
            memcmp(prime_cache[i].nonce, nonce, DRM_TOKEN_NONCE_LEN) == 0) {
            dup_fd = fcntl(prime_cache[i].host_fd, F_DUPFD_CLOEXEC, 0);
            break;
        }
    }
    pthread_mutex_unlock(&prime_cache_lock);
    return dup_fd;
}

static int drm_dumb_ensure_backing_fd(uint64_t gem_id, uint64_t size, int *out_fd) {
    *out_fd = -1;
    int32_t fd = -1;
    int32_t rc = wc_hl_drm_dumb_get_backing_fd(gem_id, &fd);
    if (rc == 0 && fd >= 0) {
        *out_fd = (int)fd;
        return 0;
    }
    if (rc != -ENOENT) return (int)rc;
    if (size == 0 || size > (uint64_t)INT64_MAX) return -EINVAL;
    int tmp = hl_wc_memfd_backing("drm-dumb");
    if (tmp < 0) return -(errno ? errno : ENOMEM);
    if (ftruncate(tmp, (off_t)size) < 0) {
        int saved = errno ? errno : EIO;
        close(tmp);
        return -saved;
    }
    rc = wc_hl_drm_dumb_attach_backing_fd(gem_id, tmp, &fd);
    close(tmp);
    if (rc < 0) return (int)rc;
    *out_fd = (int)fd;
    return 0;
}

static int guest_range(const guest_t *g, uint64_t addr, uint64_t len, int prot) {
    if (!addr || len > UINT64_MAX - addr) return 0;
    uint64_t end = addr + len;
    while (addr < end) {
        uint64_t next = addr;
        for (int i = 0; i < g->nregions; i++) {
            const guest_region_t *r = &g->regions[i];
            if (r->start <= addr && addr < r->end && (r->prot & prot) == prot) {
                next = r->end < end ? r->end : end;
                break;
            }
        }
        if (next == addr) return 0;
        addr = next;
    }
    return 1;
}

static int32_t read_guest(void *context, uint64_t addr, uint8_t *out, uint64_t len) {
    guest_t *g = context;
    pthread_mutex_lock(&mmap_lock);
    int ok = guest_range(g, addr, len, LINUX_PROT_READ) && guest_read(g, addr, out, len) == 0;
    pthread_mutex_unlock(&mmap_lock);
    return ok ? 0 : -EFAULT;
}

static int32_t write_guest(void *context, uint64_t addr, const uint8_t *data, uint64_t len) {
    guest_t *g = context;
    pthread_mutex_lock(&mmap_lock);
    int ok = guest_range(g, addr, len, LINUX_PROT_WRITE) && guest_write(g, addr, data, len) == 0;
    pthread_mutex_unlock(&mmap_lock);
    return ok ? 0 : -EFAULT;
}

static int32_t token_guest(void *g, int32_t fd, uint8_t *out, uint64_t cap) {
    (void)g;
    pthread_mutex_lock(&fd_lock);
    int native = fd >= 0 && fd < FD_TABLE_SIZE && fd_table[fd].type != FD_CLOSED
        ? fcntl(fd_table[fd].host_fd, F_DUPFD_CLOEXEC, 0) : -1;
    pthread_mutex_unlock(&fd_lock);
    if (native < 0) return -EBADF;
    int result = hl_wc_token_snapshot(native, out, cap);
    if (result >= (int)DRM_TOKEN_MIN_LEN && (uint64_t)result <= cap) {
        prime_cache_store(out + DRM_TOKEN_NONCE_OFF, native);
    }
    close(native);
    return result;
}

static int32_t token_fd_guest(void *ctx, int32_t fd, uint8_t *out, uint64_t cap,
                              int32_t *out_host_fd) {
    (void)ctx;
    if (out_host_fd) *out_host_fd = -1;
    pthread_mutex_lock(&fd_lock);
    int native = fd >= 0 && fd < FD_TABLE_SIZE && fd_table[fd].type != FD_CLOSED
        ? fcntl(fd_table[fd].host_fd, F_DUPFD_CLOEXEC, 0) : -1;
    pthread_mutex_unlock(&fd_lock);
    if (native < 0) return -EBADF;
    int result = hl_wc_token_snapshot(native, out, cap);
    if (result >= (int)DRM_TOKEN_MIN_LEN && (uint64_t)result <= cap) {
        prime_cache_store(out + DRM_TOKEN_NONCE_OFF, native);
        if (out_host_fd) {
            *out_host_fd = native;
            return result;
        }
    }
    close(native);
    return result;
}

static int32_t prime_adopt_export_guest(void *context, uint32_t pid, uint64_t gem_id,
                                        uint8_t is_dumb, uint32_t flags,
                                        int32_t host_fd, const uint8_t *token_bytes,
                                        uint64_t token_len, uint64_t dumb_size) {
    (void)context;
    (void)pid;
    (void)gem_id;
    (void)dumb_size;
    if (host_fd < 0) return -EBADF;
    const uint32_t allowed = (uint32_t)(LINUX_O_CLOEXEC | LINUX_O_RDWR);
    if (flags & ~allowed) {
        close(host_fd);
        return -EINVAL;
    }
    int hfd = host_fd;
    if (is_dumb && (flags & (uint32_t)LINUX_O_RDWR) == 0) {
        int ro = hl_wc_memfd_reopen(hfd, O_RDONLY);
        if (ro >= 0) {
            close(hfd);
            hfd = ro;
        }
    }
    if (!is_dumb && token_bytes && token_len >= DRM_TOKEN_MIN_LEN) {
        prime_cache_store(token_bytes + DRM_TOKEN_NONCE_OFF, hfd);
    }
    uint32_t status = (flags & (uint32_t)LINUX_O_RDWR)
        ? (uint32_t)LINUX_O_RDWR : (uint32_t)LINUX_O_RDONLY;
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file, status, NULL);
    if (!of) {
        close(hfd);
        return -ENOMEM;
    }
    if (!is_dumb) {
        const char *prime_sock = getenv("WC_HL_PRIME");
        if (prime_sock && *prime_sock) {
            (void)hl_wc_memfd_adopt(of, hfd);
        }
    }
    int gfd = hl_fd_install(of, hfd, (flags & (uint32_t)LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -EMFILE;
    return (int32_t)gfd;
}

static int32_t prime_export_guest(void *context, uint32_t pid, uint64_t gem_id,
                                  uint8_t is_dumb, uint32_t flags,
                                  const uint8_t *token_bytes, uint64_t token_len,
                                  uint64_t dumb_offset, uint64_t dumb_size) {
    (void)context;
    (void)pid;
    (void)dumb_offset;
    const uint32_t allowed = (uint32_t)(LINUX_O_CLOEXEC | LINUX_O_RDWR);
    if (flags & ~allowed) return -EINVAL;

    int hfd = -1;
    if (is_dumb) {
        int rc = drm_dumb_ensure_backing_fd(gem_id, dumb_size, &hfd);
        if (rc < 0) return (int32_t)rc;
        if ((flags & (uint32_t)LINUX_O_RDWR) == 0) {
            int ro = hl_wc_memfd_reopen(hfd, O_RDONLY);
            if (ro >= 0) {
                close(hfd);
                hfd = ro;
            }
        }
    } else {
        if (!token_bytes || token_len < DRM_TOKEN_MIN_LEN || token_len > DRM_TOKEN_MAX_LEN) {
            return -EINVAL;
        }
        hfd = prime_cache_dup(token_bytes + DRM_TOKEN_NONCE_OFF);
        if (hfd < 0) {
            hfd = hl_wc_memfd_backing("sv-prime-export");
            if (hfd < 0) return -(errno ? errno : ENOMEM);
            uint64_t fsize = dumb_size > token_len ? dumb_size : 8192ULL;
            if (fsize > (uint64_t)INT64_MAX) {
                close(hfd);
                return -EINVAL;
            }
            errno = 0;
            if (pwrite(hfd, token_bytes, (size_t)token_len, 0) != (ssize_t)token_len ||
                ftruncate(hfd, (off_t)fsize) < 0 ||
                hl_wc_seal_init(hfd, 1) < 0 ||
                hl_wc_seal_fcntl(hfd, HL_DRM_F_ADD_SEALS, HL_DRM_SEAL_ALL) < 0) {
                int saved = errno ? errno : EIO;
                close(hfd);
                return -saved;
            }
        }
    }

    uint32_t status = (flags & (uint32_t)LINUX_O_RDWR)
        ? (uint32_t)LINUX_O_RDWR : (uint32_t)LINUX_O_RDONLY;
    hl_open_file_t *of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file, status, NULL);
    if (!of) {
        close(hfd);
        return -ENOMEM;
    }
    if (!is_dumb) {
        const char *prime_sock = getenv("WC_HL_PRIME");
        if (prime_sock && *prime_sock) {
            (void)hl_wc_memfd_adopt(of, hfd);
        }
    }
    int gfd = hl_fd_install(of, hfd, (flags & (uint32_t)LINUX_O_CLOEXEC) ? LINUX_O_CLOEXEC : 0);
    if (gfd < 0) return -EMFILE;
    return (int32_t)gfd;
}

/* Same algorithm as sv-drm relay_api::service_name, including long-path hash. */
static int service_matches(const uint8_t *name, uint64_t len, const char *prefix, const char *path) {
    if (!path) return 0;
    char expected[512];
    int n = snprintf(expected, sizeof(expected), "%s%s", prefix, path);
    if (n >= 64) {
        uint64_t hash = 0xcbf29ce484222325ULL;
        for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
            hash ^= *p;
            hash *= 0x100000001b3ULL;
        }
        n = snprintf(expected, sizeof(expected), "%s#%016llx", prefix, (unsigned long long)hash);
    }
    return n > 0 && (uint64_t)n == len && memcmp(name, expected, len) == 0;
}

static int32_t relay_guest(void *g, int32_t fd, const uint8_t *name, uint64_t len) {
    (void)g;
    const char *gpu = getenv("SV_SOCKET"), *bell = getenv("SV_BELL");
    unsigned char tag;
    if (service_matches(name, len, "sv-gpu:", gpu)) tag = 1;
    else if (service_matches(name, len, "sv-bell:", bell)) tag = 2;
    else return -ENOENT;
    const char *endpoint = getenv("WC_HL_RELAY");
    if (!endpoint || !*endpoint) return -ENOENT;
    pthread_mutex_lock(&fd_lock);
    int native = fd >= 0 && fd < FD_TABLE_SIZE && fd_table[fd].type == FD_SOCKET
        ? fcntl(fd_table[fd].host_fd, F_DUPFD_CLOEXEC, 0) : -1;
    pthread_mutex_unlock(&fd_lock);
    if (native < 0) return -EBADF;
    uid_t uid;
    gid_t gid;
    int type = 0;
    socklen_t size = sizeof(type);
    struct sockaddr_storage addr;
    socklen_t addrlen = sizeof(addr);
    if (getpeereid(native, &uid, &gid) != 0 || uid != geteuid() ||
        getsockopt(native, SOL_SOCKET, SO_TYPE, &type, &size) != 0 || type != SOCK_STREAM ||
        getsockname(native, (struct sockaddr *)&addr, &addrlen) != 0 || addr.ss_family != AF_UNIX) {
        close(native);
        return -EPERM;
    }
    int control = socket(AF_UNIX, SOCK_STREAM, 0);
    if (control < 0) {
        int e = errno;
        close(native);
        return -e;
    }
    fcntl(control, F_SETFD, FD_CLOEXEC);
    int no_sigpipe = 1;
    setsockopt(control, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    if (strlen(endpoint) >= sizeof(un.sun_path)) {
        close(control);
        close(native);
        return -ENAMETOOLONG;
    }
    strcpy(un.sun_path, endpoint);
    if (connect(control, (struct sockaddr *)&un, sizeof(un)) < 0) {
        int e = errno;
        close(control);
        close(native);
        return -e;
    }
    struct iovec iov = { .iov_base = &tag, .iov_len = 1 };
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } ancillary = {0};
    struct msghdr message = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = ancillary.bytes,
        .msg_controllen = sizeof(ancillary.bytes)
    };
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &native, sizeof(native));
    struct timeval timeout = { .tv_sec = 5 };
    setsockopt(control, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    unsigned char ack = 1;
    int result = sendmsg(control, &message, 0) == 1 ? 0 : -errno;
    if (result == 0 && (read(control, &ack, 1) != 1 || ack != 0)) result = -EIO;
    close(control);
    close(native);
    return result;
}

static int64_t drm_ioctl(hl_open_file_t *of, int host, guest_t *g, uint64_t cmd, uint64_t arg) {
    (void)host;
    drm_open *state = of->state;
    wc_hl_drm_callbacks callbacks = { g, read_guest, write_guest, token_guest, relay_guest };
    int rc = wc_hl_drm_ioctl(state->drm, (uint32_t)geteuid(), (uint32_t)proc_get_pid(),
                             (uint32_t)cmd, arg, callbacks);
    if (rc >= 0) return rc;
    errno = -rc;
    return linux_errno();
}

static int64_t drm_read(hl_open_file_t *of, int host, guest_t *g, uint64_t addr, uint64_t count) {
    drm_open *state = of->state;
    if (!state || !state->is_primary) return -LINUX_EINVAL;
    if (count == 0) return 0;
    size_t cap = count > DRM_EVENT_BUF_CAP ? DRM_EVENT_BUF_CAP : (size_t)count;
    size_t probe = cap < 32u ? cap : 32u;
    pthread_mutex_lock(&mmap_lock);
    int writable = guest_range(g, addr, (uint64_t)probe, LINUX_PROT_WRITE);
    pthread_mutex_unlock(&mmap_lock);
    if (!writable) return -LINUX_EFAULT;
    int nonblock = (atomic_load(&of->status_flags) & LINUX_O_NONBLOCK) != 0;
    uint8_t evbuf[DRM_EVENT_BUF_CAP];

    for (;;) {
        pthread_mutex_lock(&state->io_lock);
        int32_t n = wc_hl_drm_read_events(state->drm, evbuf, cap);
        if (!state->is_remote) {
            uint8_t drain[64];
            while (read(host, drain, sizeof(drain)) > 0) {
            }
            /* Re-arm local pipe if more events remain (or raced with the drain above). */
            if (state->peer >= 0 && wc_hl_drm_poll_events(state->drm, -1) != 0) {
                uint8_t one = 1;
                ssize_t wr = write(state->peer, &one, 1);
                (void)wr;
            }
        }
        pthread_mutex_unlock(&state->io_lock);

        if (n >= 0) {
            if (n == 0) return 0;
            if ((size_t)n > cap) n = (int32_t)cap;
            pthread_mutex_lock(&mmap_lock);
            int ok = guest_range(g, addr, (uint64_t)n, LINUX_PROT_WRITE) &&
                     guest_write(g, addr, evbuf, (size_t)n) == 0;
            pthread_mutex_unlock(&mmap_lock);
            return ok ? (int64_t)n : -LINUX_EFAULT;
        }
        if (n != -EAGAIN || nonblock) {
            errno = -n;
            return linux_errno();
        }

        struct pollfd pfds[2];
        nfds_t npfds = 1;
        pfds[0].fd = host;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (wakeup_pipe_rd >= 0) {
            pfds[1].fd = wakeup_pipe_rd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            npfds = 2;
        }
        int pr = poll(pfds, npfds, 100);
        if (pr < 0) {
            if (errno == EINTR) return -LINUX_EINTR;
            return linux_errno();
        }
        if (atomic_load(&exit_group_requested)) return -LINUX_EINTR;
        if (npfds == 2 && (pfds[1].revents & POLLIN)) return -LINUX_EINTR;
    }
}

static int64_t drm_write(hl_open_file_t *of, int host, guest_t *g, uint64_t addr, uint64_t count) {
    (void)of;
    (void)host;
    (void)g;
    (void)addr;
    (void)count;
    return -LINUX_EINVAL;
}

static int drm_poll_host_fd(hl_open_file_t *of, int descriptor_host_fd) {
    drm_open *state = of->state;
    if (state && state->is_primary) {
        if (state->is_remote) {
            (void)wc_hl_drm_poll_events(state->drm, -1);
        } else if (state->peer >= 0 && wc_hl_drm_poll_events(state->drm, state->peer) != 0) {
            uint8_t one = 1;
            ssize_t wr = write(state->peer, &one, 1);
            (void)wr;
        }
    }
    return descriptor_host_fd;
}

static void drm_destroy(hl_open_file_t *of) {
    drm_open *state = of->state;
    wc_hl_drm_release(state->drm);
    if (state->peer >= 0) close(state->peer);
    if (state->transfer_fd >= 0) close(state->transfer_fd);
    pthread_mutex_destroy(&state->io_lock);
    free(state);
    atomic_fetch_sub(&open_count, 1);
}

static const hl_fd_ops_t drm_ops = {
    .ioctl = drm_ioctl,
    .read = drm_read,
    .write = drm_write,
    .poll_host_fd = drm_poll_host_fd,
    .destroy = drm_destroy,
};

int64_t hl_wc_drm_mmap(guest_t *g, int fd, uint64_t addr, uint64_t length,
                       int prot, int flags, int64_t offset) {
    if (fd < 0 || fd >= FD_TABLE_SIZE) return INT64_MIN;
    hl_fd_ref_t ref;
    if (hl_fd_get(fd, &ref) < 0) return INT64_MIN;
    if (!ref.of || ref.of->ops != &drm_ops || !ref.of->state) {
        hl_fd_put(&ref);
        return INT64_MIN;
    }
    drm_open *state = ref.of->state;
    if (!state->is_primary) {
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    if (length == 0 || offset < 0 || (offset & 4095) != 0 ||
        length > UINT64_MAX - 4095ULL || (flags & LINUX_MAP_SHARED) == 0) {
        hl_fd_put(&ref);
        return -LINUX_EINVAL;
    }
    wc_hl_drm_dumb_info info;
    memset(&info, 0, sizeof(info));
    uint64_t aligned = (length + 4095ULL) & ~4095ULL;
    int backing_fd = -1;
    if (state->is_remote) {
        int32_t rc = wc_hl_drm_dumb_mmap(state->drm, (uint64_t)offset, &info, &backing_fd);
        hl_fd_put(&ref);
        if (rc < 0) {
            errno = -rc;
            return linux_errno();
        }
        if (aligned > info.size || backing_fd < 0) {
            if (backing_fd >= 0) close(backing_fd);
            return -LINUX_EINVAL;
        }
    } else {
        int32_t rc = wc_hl_drm_dumb_mmap_info(state->drm, (uint64_t)offset, &info);
        if (rc < 0) {
            hl_fd_put(&ref);
            errno = -rc;
            return linux_errno();
        }
        if (aligned > info.size) {
            hl_fd_put(&ref);
            return -LINUX_EINVAL;
        }
        int brc = drm_dumb_ensure_backing_fd(info.gem_id, info.size, &backing_fd);
        hl_fd_put(&ref);
        if (brc < 0) {
            errno = -brc;
            return linux_errno();
        }
    }

    /* Map the shared memfd backing via hl_wc_mmap at offset 0 (offset was the
     * fake MAP_DUMB cookie). hl_wc_mmap duplicates and retains its own Backing. */
    hl_open_file_t *tmp_of = hl_open_file_create(FD_REGULAR, &hl_fd_ops_host_file,
                                                 LINUX_O_RDWR, NULL);
    if (!tmp_of) {
        close(backing_fd);
        return -LINUX_ENOMEM;
    }
    hl_descriptor_t *tmp_desc = NULL;
    int tmp_gfd = hl_fd_install_retained(tmp_of, backing_fd, LINUX_O_CLOEXEC, &tmp_desc);
    if (tmp_gfd < 0) return -LINUX_EMFILE;

    int64_t gva = hl_wc_mmap(g, addr, aligned, prot, flags, tmp_gfd, 0);
    hl_fd_detached_t detached = {0};
    if (hl_fd_remove_exact(tmp_gfd, tmp_desc, &detached) == 0) {
        hl_fd_detached_finish(&detached);
    }
    if (tmp_desc) hl_descriptor_release(tmp_desc);
    return gva;
}

static int drm_install_fd(drm_open *state, int wake_rd, int status_flags,
                          int cloexec, hl_descriptor_t **identity) {
    hl_open_file_t *of = hl_open_file_create(FD_DEVICE, &drm_ops,
        (uint32_t)status_flags, state);
    if (!of) {
        wc_hl_drm_release(state->drm);
        if (state->peer >= 0) close(state->peer);
        if (state->transfer_fd >= 0) close(state->transfer_fd);
        close(wake_rd);
        pthread_mutex_destroy(&state->io_lock);
        free(state);
        errno = ENOMEM;
        return -1;
    }
    atomic_fetch_add(&open_count, 1);
    int fd = identity
        ? hl_fd_install_retained(of, wake_rd, cloexec ? LINUX_O_CLOEXEC : 0, identity)
        : hl_fd_install(of, wake_rd, cloexec ? LINUX_O_CLOEXEC : 0);
    if (fd >= 0) {
        const hl_device_node_t *node = hl_device_lookup(
            state->is_primary ? "/dev/dri/card0" : "/dev/dri/renderD128");
        pthread_mutex_lock(&fd_lock);
        if (fd_table[fd].of == of) {
            fd_table[fd].dir = (void *)(uintptr_t)node;
            if (fd_table[fd].desc) fd_table[fd].desc->dir = (void *)(uintptr_t)node;
        }
        pthread_mutex_unlock(&fd_lock);
        return fd;
    }
    errno = EMFILE;
    return -1;
}

int hl_wc_drm_send_fd(hl_open_file_t *of) {
    if (!of || of->ops != &drm_ops || !of->state) return -2;
    drm_open *state = of->state;
    if (state->transfer_fd < 0) return -2;
    int dup_fd = fcntl(state->transfer_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return -1;
    if (state->is_remote && state->drm) {
        int32_t rc = wc_hl_drm_transfer_ref(state->drm, +1);
        if (rc < 0) {
            close(dup_fd);
            errno = -rc;
            return -1;
        }
    }
    return dup_fd;
}

void hl_wc_drm_cancel_send_fd(hl_open_file_t *of) {
    if (!of || of->ops != &drm_ops || !of->state) return;
    drm_open *state = of->state;
    if (state->is_remote && state->drm) {
        (void)wc_hl_drm_transfer_ref(state->drm, -1);
    }
}

int hl_wc_drm_adopt_fd(int host_fd, int cloexec, hl_descriptor_t **identity) {
    if (!wc_hl_container_is_connected()) return -2;
    uint8_t kind = 0;
    uint32_t major = 0, minor = 0;
    uint64_t handle_id = 0;
    int32_t probe = wc_hl_dev_probe_transfer_fd(host_fd, &kind, &major, &minor, &handle_id);
    if (probe <= 0) return -2;
    if (kind != WC_HL_DEV_TRANSFER_DRM_PRIMARY && kind != WC_HL_DEV_TRANSFER_DRM_RENDER) {
        return -2;
    }
    wc_hl_drm *drm = NULL;
    int32_t is_primary = 0;
    int32_t wake_rd = -1;
    int32_t xfer_fd = -1;
    int32_t rc = wc_hl_drm_attach_fd(handle_id, host_fd, &drm, &is_primary, &wake_rd, &xfer_fd);
    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    drm_open *state = calloc(1, sizeof(*state));
    if (!state) {
        wc_hl_drm_release(drm);
        if (wake_rd >= 0) close(wake_rd);
        if (xfer_fd >= 0) close(xfer_fd);
        errno = ENOMEM;
        return -1;
    }
    state->drm = drm;
    state->peer = -1;
    state->transfer_fd = xfer_fd;
    state->is_primary = is_primary ? 1 : 0;
    state->is_remote = 1;
    pthread_mutex_init(&state->io_lock, NULL);
    (void)wc_hl_drm_set_prime_token_fd_fn(state->drm, token_fd_guest, state);
    (void)wc_hl_drm_set_prime_adopt_exporter(state->drm, prime_adopt_export_guest, state);

    int gfd = drm_install_fd(state, wake_rd, LINUX_O_RDWR | LINUX_O_NONBLOCK, cloexec, identity);
    if (gfd >= 0) close(host_fd);
    return gfd;
}

static int64_t drm_open_node(const char *name, int flags, int mode) {
    (void)mode;
    if ((flags & 3) == 1) return -LINUX_EACCES;
    int is_primary = (name && strcmp(name, "dri/card0") == 0);
    drm_open *state = calloc(1, sizeof(*state));
    if (!state) return -LINUX_ENOMEM;
    state->is_primary = is_primary;
    state->peer = -1;
    state->transfer_fd = -1;
    pthread_mutex_init(&state->io_lock, NULL);

    int rc = is_primary
        ? wc_hl_drm_open_primary((uint32_t)geteuid(), (uint32_t)proc_get_pid(), &state->drm)
        : wc_hl_drm_open((uint32_t)geteuid(), (uint32_t)proc_get_pid(), &state->drm);
    if (rc < 0) {
        pthread_mutex_destroy(&state->io_lock);
        free(state);
        errno = -rc;
        return linux_errno();
    }

    int wake_rd = -1;
    if (wc_hl_container_is_connected()) {
        int32_t wfd = wc_hl_drm_export_wake_fd(state->drm);
        int32_t xfd = wc_hl_drm_export_transfer_fd(state->drm);
        if (wfd < 0 || xfd < 0) {
            if (wfd >= 0) close(wfd);
            if (xfd >= 0) close(xfd);
            wc_hl_drm_release(state->drm);
            pthread_mutex_destroy(&state->io_lock);
            free(state);
            errno = (wfd < 0) ? -wfd : -xfd;
            return linux_errno();
        }
        wake_rd = (int)wfd;
        state->transfer_fd = (int)xfd;
        state->is_remote = 1;
        (void)wc_hl_drm_set_prime_token_fd_fn(state->drm, token_fd_guest, state);
        (void)wc_hl_drm_set_prime_adopt_exporter(state->drm, prime_adopt_export_guest, state);
    } else {
        int pair[2];
        if (pipe(pair) < 0) {
            int saved = errno;
            wc_hl_drm_release(state->drm);
            pthread_mutex_destroy(&state->io_lock);
            free(state);
            errno = saved;
            return linux_errno();
        }
        fcntl(pair[0], F_SETFD, FD_CLOEXEC);
        fcntl(pair[1], F_SETFD, FD_CLOEXEC);
        fcntl(pair[0], F_SETFL, O_NONBLOCK);
        fcntl(pair[1], F_SETFL, O_NONBLOCK);
        wake_rd = pair[0];
        state->peer = pair[1];
        (void)wc_hl_drm_poll_events(state->drm, state->peer);
        (void)wc_hl_drm_set_prime_exporter(state->drm, prime_export_guest, state);
    }

    int fd = drm_install_fd(state, wake_rd, flags & ~LINUX_O_CLOEXEC,
                            (flags & LINUX_O_CLOEXEC) != 0, NULL);
    return fd < 0 ? linux_errno() : fd;
}

static const hl_device_ops_t node_ops = { .open = drm_open_node };

void hl_wc_drm_register(void) {
    static const hl_device_node_t render_node = {
        "dri/renderD128", &node_ops, S_IFCHR | 0666, 226, 128
    };
    static const hl_device_node_t primary_node = {
        "dri/card0", &node_ops, S_IFCHR | 0660, 226, 0
    };
    hl_device_register(&render_node);
    hl_device_register(&primary_node);
}
