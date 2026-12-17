/* ARM64 Linux guest test: Cross-box eventfd over AF_UNIX SCM_RIGHTS +
 * cgroupfs v2 statfs/getdents64/inotify wake across two separate Hyper Linux
 * processes (exercising PipeWire/D-Bus/systemd IPC primitives). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/un.h>
#include <unistd.h>

static int die(const char *msg) {
    fprintf(stderr, "cross-ipc-client FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    return 1;
}

static int run_server(const char *sock_path) {
    /* 1. Verify cgroupfs v2 statfs magic + readdir + inotify watch on cgroup.events */
    struct statfs sfs;
    if (statfs("/sys/fs/cgroup", &sfs) != 0 || (uint64_t)sfs.f_type != 0x63677270ULL) {
        return die("statfs(/sys/fs/cgroup) missing CGROUP2_SUPER_MAGIC");
    }
    if (mkdir("/sys/fs/cgroup/ipc.slice", 0755) != 0 && errno != EEXIST) {
        return die("mkdir /sys/fs/cgroup/ipc.slice");
    }
    DIR *d = opendir("/sys/fs/cgroup");
    if (!d) return die("opendir /sys/fs/cgroup");
    int found_slice = 0, found_procs = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, "ipc.slice") == 0) found_slice = 1;
        if (strcmp(de->d_name, "cgroup.procs") == 0) found_procs = 1;
    }
    closedir(d);
    if (!found_slice || !found_procs) return die("readdir /sys/fs/cgroup missing entries");

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) return die("inotify_init1");
    int wd = inotify_add_watch(ifd, "/sys/fs/cgroup/ipc.slice/cgroup.events", IN_MODIFY);
    if (wd < 0) return die("inotify_add_watch cgroup.events");

    /* 2. Create AF_UNIX server socket and pass a cross-box eventfd via SCM_RIGHTS. */
    unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) return die("socket");
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", sock_path);
    if (bind(lfd, (struct sockaddr *)&un, sizeof(un)) != 0) return die("bind");
    if (listen(lfd, 4) != 0) return die("listen");

    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return die("accept");

    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return die("eventfd");

    char byte = 'E';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &efd, sizeof(int));
    if (sendmsg(cfd, &msg, 0) != 1) return die("sendmsg eventfd");

    /* Wait for client (in a separate HVF box!) to write 42 to the eventfd. */
    struct pollfd pfd = { .fd = efd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 5000) != 1 || !(pfd.revents & POLLIN)) return die("poll eventfd timeout");
    uint64_t val = 0;
    if (read(efd, &val, sizeof(val)) != 8 || val != 42) return die("eventfd value != 42");

    /* Wait for client to join ipc.slice -> triggers inotify IN_MODIFY on cgroup.events! */
    struct pollfd ipfd = { .fd = ifd, .events = POLLIN, .revents = 0 };
    if (poll(&ipfd, 1, 5000) != 1 || !(ipfd.revents & POLLIN)) return die("poll inotify cgroup.events");
    char ibuf[256];
    ssize_t in = read(ifd, ibuf, sizeof(ibuf));
    if (in < (ssize_t)sizeof(struct inotify_event)) return die("short inotify read");
    struct inotify_event *ev = (struct inotify_event *)ibuf;
    if (ev->wd != wd || !(ev->mask & IN_MODIFY)) return die("unexpected inotify event");

    close(efd);
    close(cfd);
    close(lfd);
    close(ifd);
    printf("CROSS_BOX_EVENTFD_INOTIFY_PASS\n");
    return 0;
}

static int run_client(const char *sock_path) {
    int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cfd < 0) return die("client socket");
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", sock_path);
    int connected = 0;
    for (int i = 0; i < 200; i++) {
        if (connect(cfd, (struct sockaddr *)&un, sizeof(un)) == 0) { connected = 1; break; }
        usleep(10000);
    }
    if (!connected) return die("client connect");

    char byte = 0;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    if (recvmsg(cfd, &msg, 0) != 1) return die("recvmsg eventfd");
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
        return die("missing SCM_RIGHTS eventfd");
    }
    int efd = -1;
    memcpy(&efd, CMSG_DATA(c), sizeof(int));
    if (efd < 0) return die("bad received eventfd");

    /* Signal server's eventfd across HVF box boundary! */
    uint64_t val = 42;
    if (write(efd, &val, sizeof(val)) != 8) return die("client write eventfd");

    /* Move self into ipc.slice -> wakes server's inotify watch on cgroup.events! */
    int pfd = open("/sys/fs/cgroup/ipc.slice/cgroup.procs", O_WRONLY);
    if (pfd < 0) return die("open ipc.slice/cgroup.procs");
    if (write(pfd, "0\n", 2) != 2) return die("write 0 to ipc.slice/cgroup.procs");
    close(pfd);

    close(efd);
    close(cfd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s server|client <sock-path>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "server") == 0) return run_server(argv[2]);
    if (strcmp(argv[1], "client") == 0) return run_client(argv[2]);
    return 2;
}
