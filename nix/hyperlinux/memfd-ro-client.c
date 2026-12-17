/* Firefox's frozen shared memory: memfd, seals, read-only reopen through
 * /proc/self/fd, read-only MAP_SHARED in this process and in a child that
 * receives the read-only descriptor over SCM_RIGHTS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(t) do { if (!(t)) { fprintf(stderr, "memfd-ro line %d: %s errno=%d\n", __LINE__, #t, errno); exit(1); } } while (0)
static void send_fd(int s, int fd) {
    char c = 'f'; struct iovec io = { &c, 1 };
    union { struct cmsghdr a; char b[CMSG_SPACE(sizeof(int))]; } u; memset(&u, 0, sizeof(u));
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof(u.b) };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m); h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int)); memcpy(CMSG_DATA(h), &fd, sizeof(int));
    CHECK(sendmsg(s, &m, 0) == 1);
}
static int recv_fd(int s) {
    char c; struct iovec io = { &c, 1 };
    union { struct cmsghdr a; char b[CMSG_SPACE(sizeof(int))]; } u; memset(&u, 0, sizeof(u));
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof(u.b) };
    CHECK(recvmsg(s, &m, MSG_CMSG_CLOEXEC) == 1);
    int fd; memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof(int)); return fd;
}
int main(void) {
    int rw = memfd_create("mozilla-ipc", MFD_CLOEXEC | MFD_ALLOW_SEALING); CHECK(rw >= 0);
    CHECK(ftruncate(rw, 16384) == 0);
    CHECK(fcntl(rw, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0);
    char *w = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, rw, 0); CHECK(w != MAP_FAILED);
    memcpy(w, "frozen-snapshot", 16);
    char path[64]; snprintf(path, sizeof(path), "/proc/self/fd/%d", rw);
    int ro = open(path, O_RDONLY | O_CLOEXEC); CHECK(ro >= 0);
    CHECK((fcntl(ro, F_GETFL) & O_ACCMODE) == O_RDONLY);
    CHECK(write(ro, "x", 1) == -1 && errno == EBADF);
    CHECK(lseek(rw, 100, SEEK_SET) == 100 && lseek(ro, 0, SEEK_CUR) == 0);
    char link[128] = {0}; CHECK(readlink(path, link, sizeof(link) - 1) > 0);
    CHECK(!strncmp(link, "/memfd:mozilla-ipc", 18));
    CHECK(mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0) == MAP_FAILED && errno == EACCES);
    const char *r = mmap(NULL, 16384, PROT_READ, MAP_SHARED, ro, 0); CHECK(r != MAP_FAILED);
    CHECK(!memcmp(r, "frozen-snapshot", 16));
    CHECK(mprotect((void *)r, 16384, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    w[0] = 'F'; CHECK(r[0] == 'F');
    CHECK(munmap(w, 16384) == 0 && close(rw) == 0);
    int sv[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        CHECK(close(sv[0]) == 0 && munmap((void *)r, 16384) == 0 && close(ro) == 0);
        int got = recv_fd(sv[1]);
        CHECK((fcntl(got, F_GETFL) & O_ACCMODE) == O_RDONLY);
        CHECK(mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, got, 0) == MAP_FAILED && errno == EACCES);
        const char *c = mmap(NULL, 16384, PROT_READ, MAP_SHARED, got, 0);
        if (c == MAP_FAILED || memcmp(c, "Frozen-snapshot", 16)) _exit(3);
        _exit(0);
    }
    CHECK(close(sv[1]) == 0);
    send_fd(sv[0], ro); CHECK(close(ro) == 0);
    int status; CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(!memcmp(r, "Frozen-snapshot", 16));
    puts("MEMFD read-only reopen, read-only MAP_SHARED here and in an SCM_RIGHTS child PASS");
    return 0;
}
