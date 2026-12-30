/* Linux seqpacket socketpair ABI over atomic native stream tokens.
 * The token byte and its SCM_RIGHTS are a single kernel sendmsg operation.
 * A receiver requests exactly one byte, never a byte stream frame.
 *
 * Quota: SO_SNDBUF is fixed at 256 and guest resizing is refused. XNU's
 * AF_UNIX stream send charges each token byte to sender hiwat; receive
 * restores the charge. At most 256 one-byte records can therefore be
 * queued per direction, <=4MiB backing payload and <=16640 native rights.
 * The independent control-mbuf budget makes the actual limit smaller.
 * There can additionally be one <=16KiB temporary per active send syscall.
 * Guest fd lookup never accepts arbitrary native numbers. Protected xattrs
 * cannot be created or changed through guest syscalls. Internal record fds
 * are never installed in the guest table or exported as application rights.
 */
#include "hl_seqpacket.h"
#include "hl_container.h"
#include "hl_ns.h"
#include "thread.h"
#include "hl_seals.h"
#include "syscall_proc.h"
#include <sys/stat.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/event.h>
#define close hl_wc_socket_native_close
#define RECORD_ATTR HL_WC_XATTR_PREFIX "seqpacket.record.v1"
#define RECORD_MAGIC UINT64_C(0x5743534551523031)
#define RIGHTS_MAX 64u
/* The sending runtime writes its own guest pid and native uid/gid. Guest
 * SCM_CREDENTIALS are validated against the same identity before send. */
typedef struct { uint64_t magic, length; int32_t pid; uint32_t uid, gid, reserved; } record_header;
static int marker_set(int fd) {
    uint64_t magic = RECORD_MAGIC;
#ifdef __APPLE__
    return fsetxattr(fd, RECORD_ATTR, &magic, sizeof(magic), 0, XATTR_CREATE);
#else
    return fsetxattr(fd, "user." RECORD_ATTR, &magic, sizeof(magic), XATTR_CREATE);
#endif
}
static int marker_get(int fd) {
    uint64_t magic = 0;
#ifdef __APPLE__
    ssize_t n = fgetxattr(fd, RECORD_ATTR, &magic, sizeof(magic), 0, 0);
#else
    ssize_t n = fgetxattr(fd, "user." RECORD_ATTR, &magic, sizeof(magic));
#endif
    return n == sizeof(magic) && magic == RECORD_MAGIC;
}
static int full_io(int fd, void *buf, size_t size, off_t offset, int writing) {
    size_t done = 0;
    while (done < size) {
        ssize_t n = writing ? pwrite(fd, (char *)buf + done, size - done, offset + done)
                            : pread(fd, (char *)buf + done, size - done, offset + done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = EIO; return -1; }
        done += (size_t)n;
    }
    return 0;
}
int hl_wc_seqpacket_pair(int pair[2]) {
    if (geteuid() == 0) { errno = EOPNOTSUPP; return -1; }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) return -1;
    for (unsigned i = 0; i < 2; i++) {
        int size = HL_WC_SEQPACKET_BUFFER;
        if (setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) < 0) goto fail;
        socklen_t length = sizeof(size);
        if (getsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &size, &length) < 0) goto fail;
        if (length != sizeof(size) || size > HL_WC_SEQPACKET_BUFFER || size <= 0) { errno = EOPNOTSUPP; goto fail; }
#ifdef SO_NOSIGPIPE
        int one = 1;
        if (setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) < 0) goto fail;
#endif
        /* Keep native seqpacket endpoints O_NONBLOCK so XNU sosend() cannot
         * ignore MSG_DONTWAIT and block while holding state_lock + pair_lock.
         * Guest-visible O_NONBLOCK is tracked separately in shared_option. */
        int fl = fcntl(pair[i], F_GETFL);
        if (fl < 0 || fcntl(pair[i], F_SETFL, fl | O_NONBLOCK) < 0) goto fail;
    }
    return 0;
fail: {
    int saved = errno; close(pair[0]); close(pair[1]); errno = saved; return -1;
}}
/* Register the metadata vnode before retrying I/O. Shutdown publishes its
 * marker and explicitly writes this inode, so no cross-process wake is lost. */
static ssize_t record_io(hl_open_file_t *of, int fd, struct msghdr *message, int flags, int writing) {
    int nonblock = (flags & MSG_DONTWAIT) || hl_wc_socket_seqpacket_nonblock_get(of);
    int queue = -1, watch = -1;
    unsigned write_spin = 0;
    ssize_t result;
    for (;;) {
        size_t capacity = message->msg_controllen;
        result = hl_wc_socket_record_attempt(of, fd, message, flags, writing);
        if (result >= 0 || nonblock || (errno != EAGAIN && errno != EWOULDBLOCK)) break;
        message->msg_controllen = capacity;
        if (queue < 0) {
            watch = hl_wc_socket_state_watch(of);
            if (watch < 0) {
                if (of && of->kind == FD_SOCKET && errno == EINVAL) {
                    if (writing) { errno = EPIPE; result = -1; }
                    else { result = 0; }
                }
                break;
            }
            queue = kqueue();
            if (queue < 0) break;
            if (fcntl(queue, F_SETFD, FD_CLOEXEC) < 0) break;
            struct kevent changes[2];
            EV_SET(&changes[0], fd, writing ? EVFILT_WRITE : EVFILT_READ, EV_ADD, 0, 0, NULL);
            EV_SET(&changes[1], watch, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0, NULL);
            if (kevent(queue, changes, 2, NULL, 0, NULL) < 0) break;
            /* Shutdown can precede registration. Recheck before waiting. */
            continue;
        }
        struct kevent event;
        struct timespec self_pin_wait = { 0, 50000000L }; /* 50 ms */
        const struct timespec *timeout = (!writing && hl_wc_socket_has_self_inflight(of))
            ? &self_pin_wait : NULL;
        thread_guest_leave();
        int kev_rc = kevent(queue, NULL, 0, &event, 1, timeout);
        int kev_err = errno;
        if (kev_rc > 0 && writing && !(event.flags & EV_ERROR) && write_spin > 0) {
            /* EVFILT_WRITE can report writable while a multi-FD control message
             * still exceeds remaining sbspace; back off briefly so the peer can drain. */
            unsigned us = write_spin < 4 ? (50u << write_spin) : 1000u;
            struct timespec pause = { 0, (long)us * 1000L };
            nanosleep(&pause, NULL);
        }
        thread_guest_enter();
        if (kev_rc < 0) { errno = kev_err; break; }
        if (kev_rc == 0) { hl_wc_socket_reap_inflight(); continue; }
        if (event.flags & EV_ERROR) { errno = event.data ? (int)event.data : EIO; break; }
        if (writing && write_spin < 8) write_spin++;
    }
    int saved = errno;
    if (queue >= 0) close(queue);
    if (watch >= 0) close(watch);
    errno = saved; return result;
}
ssize_t hl_wc_seqpacket_send(hl_open_file_t *of, int fd, const struct msghdr *message, int flags) {
    if (!of || !message || message->msg_iovlen < 0 ||
        (message->msg_iovlen > 0 && !message->msg_iov)) {
        errno = EINVAL; return -1;
    }
    hl_wc_socket_reap_inflight();
    if (flags & (MSG_PEEK | MSG_OOB) || message->msg_name || message->msg_namelen) {
        errno = EOPNOTSUPP; return -1;
    }
    if (hl_wc_socket_read_closed(of, 1)) { errno = EPIPE; return -1; }
    size_t size = 0;
    for (int i = 0; i < message->msg_iovlen; i++) {
        if (message->msg_iov[i].iov_len > HL_WC_SEQPACKET_MAX - size) { errno = EMSGSIZE; return -1; }
        size += message->msg_iov[i].iov_len;
    }
    int rights[RIGHTS_MAX + 1]; unsigned count = 1;
    struct msghdr control = *message;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&control); c; c = CMSG_NXTHDR(&control, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) {
            errno = EOPNOTSUPP; return -1;
        }
        size_t bytes = c->cmsg_len - CMSG_LEN(0);
        if (bytes % sizeof(int) || bytes / sizeof(int) > RIGHTS_MAX + 1 - count) { errno = EMSGSIZE; return -1; }
        memcpy(rights + count, CMSG_DATA(c), bytes); count += bytes / sizeof(int);
    }
    /* Control plus token must fit even an empty socket. Otherwise a
     * blocking native stream can wait forever when control equals hiwat. */
    if (CMSG_SPACE(count * sizeof(int)) >= HL_WC_SEQPACKET_BUFFER) { errno = EMSGSIZE; return -1; }
    int backing = hl_wc_socket_private_file();
    if (backing < 0) return -1;
    int result_errno = 0;
    uint32_t cred_uid = hl_container_vcred_active() ? hl_container_geteuid() : (uint32_t)geteuid();
    uint32_t cred_gid = hl_container_vcred_active() ? hl_container_getegid() : (uint32_t)getegid();
    record_header header = { .magic = RECORD_MAGIC, .length = size,
        .pid = (int32_t)proc_get_pid(), .uid = cred_uid, .gid = cred_gid,
        .reserved = (uint32_t)getpid() };
    if (fcntl(backing, F_SETFD, FD_CLOEXEC) < 0 ||
        marker_set(backing) < 0 || full_io(backing, &header, sizeof(header), 0, 1) < 0) goto fail;
    off_t offset = sizeof(header);
    for (int i = 0; i < message->msg_iovlen; i++) {
        if (full_io(backing, message->msg_iov[i].iov_base, message->msg_iov[i].iov_len, offset, 1) < 0) goto fail;
        offset += message->msg_iov[i].iov_len;
    }
    rights[0] = backing;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(rights))]; } ancillary;
    memset(&ancillary, 0, sizeof(ancillary));
    char token = 1; struct iovec iov = { &token, 1 };
    struct msghdr native = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = ancillary.bytes, .msg_controllen = CMSG_SPACE(count * sizeof(int)) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&native);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(count * sizeof(int));
    memcpy(CMSG_DATA(c), rights, count * sizeof(int));
    ssize_t n = record_io(of, fd, &native, flags & ~(MSG_EOR | MSG_WAITALL), 1);
    if (n != 1) {
        if (n >= 0) errno = EIO;
        goto fail;
    }
    close(backing); return (ssize_t)size;
fail:
    result_errno = errno; close(backing); errno = result_errno; return -1;
}
ssize_t hl_wc_seqpacket_recv_cred(hl_open_file_t *of, int fd, struct msghdr *message, int flags, int full_length, hl_wc_ucred *sender) {
    if (!of || !message || message->msg_iovlen < 0 ||
        (message->msg_iovlen > 0 && !message->msg_iov)) {
        errno = EINVAL; return -1;
    }
    hl_wc_socket_reap_inflight();
    /* Darwin MSG_PEEK does not externalize SCM_RIGHTS. Refuse before receive. */
    if (flags & (MSG_PEEK | MSG_OOB)) { errno = EOPNOTSUPP; return -1; }
    int rights[RIGHTS_MAX + 1]; unsigned count = 0;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(rights))]; } ancillary;
    memset(&ancillary, 0, sizeof(ancillary));
    char token = 0; struct iovec iov = { &token, 1 };
    struct msghdr native = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = ancillary.bytes, .msg_controllen = sizeof(ancillary.bytes) };
    ssize_t n = record_io(of, fd, &native, flags & ~(MSG_WAITALL | MSG_EOR), 0);
    if (n < 0) return -1;
    message->msg_flags = 0; message->msg_namelen = 0;
    if (!n) { message->msg_controllen = 0; return 0; }
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&native); c; c = CMSG_NXTHDR(&native, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
        size_t bytes = c->cmsg_len - CMSG_LEN(0);
        if (bytes % sizeof(int) || bytes / sizeof(int) > RIGHTS_MAX + 1 - count) { errno = EPROTO; goto fail; }
        memcpy(rights + count, CMSG_DATA(c), bytes); count += bytes / sizeof(int);
    }
    record_header header; struct stat st;
    if (token != 1 || !count || native.msg_flags & MSG_CTRUNC ||
        fstat(rights[0], &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 0 || (st.st_mode & 0777) != 0600 ||
        !marker_get(rights[0]) || full_io(rights[0], &header, sizeof(header), 0, 0) < 0 ||
        header.magic != RECORD_MAGIC || header.length > HL_WC_SEQPACKET_MAX ||
        st.st_size != (off_t)(sizeof(header) + header.length)) { errno = EPROTO; goto fail; }
    size_t copied = 0;
    for (int i = 0; i < message->msg_iovlen && copied < header.length; i++) {
        size_t bytes = message->msg_iov[i].iov_len;
        if (bytes > header.length - copied) bytes = header.length - copied;
        if (full_io(rights[0], message->msg_iov[i].iov_base, bytes, sizeof(header) + copied, 0) < 0) goto fail;
        copied += bytes;
    }
    if (copied < header.length) message->msg_flags |= MSG_TRUNC;
    if (sender) {
        int32_t peer_pid = header.reserved
            ? hl_ns_translate_host_pid((pid_t)header.reserved, header.pid)
            : header.pid;
        *sender = (hl_wc_ucred){ .pid = peer_pid, .uid = header.uid, .gid = header.gid };
    }
    close(rights[0]); rights[0] = -1;
    unsigned published = 0;
    if (count > 1 && message->msg_control && message->msg_controllen >= CMSG_LEN(sizeof(int))) {
        size_t room = (message->msg_controllen - CMSG_LEN(0)) / sizeof(int);
        published = count - 1; if (published > room) published = room;
        struct cmsghdr *c = CMSG_FIRSTHDR(message);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(published * sizeof(int));
        memcpy(CMSG_DATA(c), rights + 1, published * sizeof(int));
        message->msg_controllen = CMSG_SPACE(published * sizeof(int));
        if (message->msg_controllen > CMSG_LEN(room * sizeof(int)))
            message->msg_controllen = CMSG_LEN(published * sizeof(int));
    } else message->msg_controllen = 0;
    if (published < count - 1) message->msg_flags |= MSG_CTRUNC;
    for (unsigned i = 1 + published; i < count; i++) close(rights[i]);
    return full_length ? (ssize_t)header.length : (ssize_t)copied;
fail: {
    int saved = errno; for (unsigned i = 0; i < count; i++) if (rights[i] >= 0) close(rights[i]);
    errno = saved; return -1;
}}
ssize_t hl_wc_seqpacket_recv(hl_open_file_t *of, int fd, struct msghdr *message, int flags, int full_length) {
    return hl_wc_seqpacket_recv_cred(of, fd, message, flags, full_length, NULL);
}
ssize_t hl_wc_seqpacket_io(hl_open_file_t *of, int fd, const struct iovec *iov, int count, int writing) {
    struct msghdr message = { .msg_iov = (struct iovec *)iov, .msg_iovlen = count };
    return writing ? hl_wc_seqpacket_send(of, fd, &message, 0) : hl_wc_seqpacket_recv(of, fd, &message, 0, 0);
}
