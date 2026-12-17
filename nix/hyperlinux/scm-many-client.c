/* Firefox's IPC channel passes up to 200 descriptors in one sendmsg on a
 * nonblocking SOCK_STREAM pair; Linux allows SCM_MAX_FD (253). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(t) do { if (!(t)) { fprintf(stderr, "scm-many line %d: %s errno=%d\n", __LINE__, #t, errno); exit(1); } } while (0)
#define N 200
int main(void) {
    struct rlimit lim, low, high;
    CHECK(getrlimit(RLIMIT_NOFILE, &lim) == 0 && lim.rlim_cur >= 256 && lim.rlim_cur <= lim.rlim_max);
    low = lim; low.rlim_cur = 64; CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);
    CHECK(getrlimit(RLIMIT_NOFILE, &high) == 0 && high.rlim_cur == 64);
    high = lim; high.rlim_max = lim.rlim_max == RLIM_INFINITY ? lim.rlim_max : lim.rlim_max + 1;
    if (lim.rlim_max != RLIM_INFINITY && geteuid()) CHECK(setrlimit(RLIMIT_NOFILE, &high) == -1 && errno == EPERM);
    CHECK(setrlimit(RLIMIT_NOFILE, &lim) == 0);
    int sv[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) == 0);
    int p[2]; CHECK(pipe(p) == 0); CHECK(write(p[1], "z", 1) == 1);
    int fds[N]; for (int i = 0; i < N; i++) CHECK((fds[i] = dup(p[0])) >= 0);
    static char control[8192]; memset(control, 0, sizeof(control));
    char byte = 'm'; struct iovec io = { &byte, 1 };
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = control, .msg_controllen = CMSG_SPACE(N * sizeof(int)) };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m); h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(N * sizeof(int)); memcpy(CMSG_DATA(h), fds, sizeof(fds));
    CHECK(sendmsg(sv[0], &m, MSG_DONTWAIT) == 1);
    for (int i = 0; i < N; i++) CHECK(close(fds[i]) == 0);
    struct msghdr r = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control) };
    memset(control, 0, sizeof(control));
    CHECK(recvmsg(sv[1], &r, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == 1 && !(r.msg_flags & MSG_CTRUNC));
    h = CMSG_FIRSTHDR(&r); CHECK(h && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(N * sizeof(int)));
    int got[N]; memcpy(got, CMSG_DATA(h), sizeof(got));
    char c; CHECK(read(got[N - 1], &c, 1) == 1 && c == 'z');
    for (int i = 0; i < N; i++) CHECK((fcntl(got[i], F_GETFD) & FD_CLOEXEC) && close(got[i]) == 0);
    puts("SCM_RIGHTS 200 descriptors in one stream message PASS");
    return 0;
}
