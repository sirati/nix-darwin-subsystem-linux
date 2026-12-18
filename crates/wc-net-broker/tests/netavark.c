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
static const char *suffix = "";
static const char *hl_ns_net_suffix(void) { return suffix; }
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

#include <netinet/in.h>
#define IP_BOUND_IF 0
#define IPV6_BOUND_IF 0
#define LINUX_EFAULT EFAULT
#define LINUX_EPROTO EPROTO
#define LINUX_EBADF EBADF
#define LINUX_EOPNOTSUPP EOPNOTSUPP
typedef int guest_t;
typedef struct { int host_fd, desc, owns_host_fd; } hl_fd_ref_t;
static int guest_read(guest_t *g, uint64_t addr, void *out, size_t n) {
    (void)g;
    memcpy(out, (const void *)addr, n);
    return 0;
}
static int net_reserve(hl_fd_ref_t *ref, uint64_t id, const uint8_t *wire) {
    (void)ref; (void)id; (void)wire;
    return -EINVAL;
}
typedef uint64_t *hv_vcpu_t;
static uint64_t regs[9];
static struct { int vcpu_valid; hv_vcpu_t vcpu; } thread = {1, regs}, *current_thread = &thread;
enum { HV_REG_X3 = 3, HV_REG_X4, HV_REG_X5, HV_REG_X8 = 8, SYS_sendto = 206 };
static int hv_vcpu_get_reg(hv_vcpu_t cpu, int reg, uint64_t *out) {
    *out = cpu[reg];
    return 0;
}
/* INET */
int64_t dial(int fd, const void *sa, int size, const char *data) {
    hl_fd_ref_t ref = {.host_fd = fd, .desc = 1};
    suffix = "-net123";
    regs[8] = SYS_sendto;
    regs[4] = (uint64_t)sa;
    regs[5] = size;
    int64_t rc = data ? net_sendto(NULL, &ref, (uint64_t)data, strlen(data))
                      : net_inet(NULL, &ref, (uint64_t)sa, size, 1, NULL);
    suffix = "";
    return rc;
}
int policy(int internal) {
    uint8_t data[] = { internal, 'p','o','d','m','a','n','1' };
    return net_rpc(0, 21, data, sizeof(data), NULL, 0, NULL);
}
int private_routes(char *out) {
    suffix = "-net123";
    int n = proc_file("route", out);
    suffix = "";
    return n;
}
int external_path(void) {
    uint8_t wire[24] = {2, 0, 0, 80, 1, 1, 1, 1};
    uint32_t index = 0;
    int rc = net_rpc(123, NET_PATH, wire, sizeof(wire), &index, sizeof(index), NULL);
    return rc < 0 ? rc : (int)index;
}
