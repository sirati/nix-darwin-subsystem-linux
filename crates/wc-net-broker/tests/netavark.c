#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define LINUX_EIO EIO
#define LINUX_EINVAL EINVAL
#define LINUX_EPERM EPERM
#define LINUX_EEXIST EEXIST
#define LINUX_EMSGSIZE EMSGSIZE
#define LINUX_EINPROGRESS EINPROGRESS
static int linux_errno(void) { return -errno; }
#ifdef __linux__
static int getpeereid(int fd, uid_t *uid, gid_t *gid) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len)) return -1;
    *uid = cred.uid;
    *gid = cred.gid;
    return 0;
}
#endif
static const char *hl_ns_net_suffix(void) { return ""; }
/* RPC */

#define LINUX_O_WRONLY O_WRONLY
#define LINUX_O_RDWR O_RDWR
#define LINUX_EACCES EACCES
#define net_vfs_install_file(path, data, len, sys, sink, ino, flags) (memcpy(out, data, len), (int)(len))
int64_t resolver(const char *fixture, char *out) {
    const char *norm = "/etc/resolv.conf";
    int linux_flags = O_RDONLY;
    /* DNS */
    return -EINVAL;
}
enum { FD_TABLE_SIZE = 8, NS_NET = 0 };
typedef struct { int type; uint64_t id; } ns_obj_t;
typedef struct { const int *ops; const ns_obj_t *state; } hl_open_file_t;
static pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
static const uint64_t ns_init_ids[] = {1};
static const int ns_ops;
static const ns_obj_t ns = {NS_NET, 123};
static struct { const hl_open_file_t *of; } fd_table[FD_TABLE_SIZE];

/* Model an existing nsfs bind in the guest mount namespace. Use hl_ns.c's
 * path lookup and expose its target as a typed open file to hl_ns_net_prefix. */
enum { NS_BINDS = 1 };
typedef struct { const char *path; int mnt; const ns_obj_t *target; } ns_bind_t;
static struct { ns_bind_t binds[NS_BINDS]; } fixture_store = {
    .binds = {{"/run/user/1000/netns/netns-test", 42, &ns}}
}, *store = &fixture_store;
/* BINDING */
int open_netns(const char *path) {
    static hl_open_file_t file;
    ns_bind_t *b = binding(path, 42);
    if (!b) return -ENOENT;
    file = (hl_open_file_t){&ns_ops, b->target};
    fd_table[7].of = &file;
    return 7;
}
/* PREFIX */

#define HL_LINUX_RTM_GETLINK 18
#define HL_LINUX_RTM_GETADDR 22
#define HL_LINUX_RTM_GETROUTE 26
#define HL_LINUX_RTM_GETRULE 34
#define LINUX_NETLINK_ROUTE 0
#define HL_LINUX_NLMSG_ERROR 2
#define LINUX_ENOMEM ENOMEM
static const int g_vpid = 42;
static int hl_ns_capable(int cap) { return cap == 12; }
static int hl_container_geteuid(void) { return 0; }
/* ROUTE */

int request(uint64_t id, const void *msg, size_t len, uint8_t *wire) {
    if (id && id != ns.id) return -EINVAL;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return -errno;
    container_netlink_t nl = { .net_space = id, .reply_fd = pair[0],
                               .protocol = LINUX_NETLINK_ROUTE };
    /* A dump must not need the namespace fd table. */
    linux_nlmsghdr_t h;
    memcpy(&h, msg, sizeof(h));
    int dump = (h.nlmsg_flags & 0x301) == 0x301;
    if (dump) pthread_mutex_lock(&fd_lock);
    nl_respond_locked(&nl, msg, len, len, NULL);
    if (dump) pthread_mutex_unlock(&fd_lock);
    int size = 0;
    while (size < NET_MAX) {
        ssize_t n = recv(pair[1], wire + size, NET_MAX - size, MSG_DONTWAIT);
        if (n <= 0) break;
        size += (int)n;
    }
    close(pair[0]);
    close(pair[1]);
    return size;
}
