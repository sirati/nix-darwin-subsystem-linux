/* Exercises actual persistent metadata/locking, including a distinct process. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hl_seals.h"
#include "wc_hyperlinux.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
static int create_file(void) {
    char path[] = "/tmp/wc-hl-seal-test-XXXXXX";
    int fd = mkstemp(path); assert(fd >= 0); unlink(path);
    assert(ftruncate(fd, 8192) == 0);
    assert(hl_wc_seal_init(fd, 1) == 0);
    return fd;
}
static int operation(int fd, int op, uint64_t arg) {
    hl_wc_seal_guard g = { .lockfd = -1 };
    int r = hl_wc_seal_begin(fd, op, arg, &g), e = errno;
    hl_wc_seal_end(&g); errno = e;
    return r;
}
int main(void) {
    int fd = create_file(), alias = dup(fd);
    hl_wc_seal_guard g = { .lockfd = -1 };
    uint64_t id;
    assert(hl_wc_seal_begin(fd, 0, 0, &g) == 0);
    assert(hl_wc_seal_track(&g, 4096, 4096, 1, &id) == 0 && id != 0);
    hl_wc_seal_end(&g);
    assert(hl_wc_seal_fcntl(alias, 1033, 8) == -EBUSY);
    assert(hl_wc_seal_fcntl(fd, 1033, 2|4|16) == 0);
    assert(hl_wc_seal_fcntl(alias, 1034, 0) == (2|4|16));
    assert(operation(alias, HL_WC_SEAL_WRITE, 0) < 0 && errno == EPERM);
    assert(hl_wc_write(alias, "X", 1) < 0 && errno == EPERM);
    assert(hl_wc_pwrite(alias, "X", 1, 0) < 0 && errno == EPERM);
    assert(operation(alias, HL_WC_SEAL_MAP, 1) < 0 && errno == EPERM);
    assert(operation(alias, HL_WC_SEAL_MAP, 0) == 0);
    assert(operation(alias, HL_WC_SEAL_RESIZE, 4096) < 0 && errno == EPERM);
    assert(operation(alias, HL_WC_SEAL_RESIZE, 16384) < 0 && errno == EPERM);
    pid_t pid = fork(); assert(pid >= 0);
    if (!pid) {
        assert(hl_wc_seal_fcntl(alias, 1034, 0) == (2|4|16));
        assert(operation(alias, HL_WC_SEAL_WRITE, 0) < 0 && errno == EPERM);
        assert(hl_wc_pwrite(alias, "X", 1, 0) < 0 && errno == EPERM);
        _exit(0);
    }
    int status; assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    hl_wc_seal_untrack(fd, id);
    assert(hl_wc_seal_fcntl(fd, 1033, 8|1) == 0);
    assert(hl_wc_seal_fcntl(alias, 1033, 0) == -EPERM);
    close(fd); close(alias);
    /* A token cannot be registered while a prior mapping can rewrite header. */
    fd = create_file();
    unsigned char token[48] = {0};
    memcpy(token, "SVDMABF1", 8); token[8]=1; token[12]=48; token[17]=32;
    memset(token+24, 7, 16); token[40]=4; memcpy(token+44, "/okx", 4);
    assert(pwrite(fd, token, sizeof(token), 0) == sizeof(token));
    assert(hl_wc_seal_begin(fd, 0, 0, &g) == 0);
    assert(hl_wc_seal_track(&g, 0, 4096, 1, &id) == 0);
    hl_wc_seal_end(&g);
    assert(hl_wc_seal_fcntl(fd, 1033, 1|2|4|16) == -EBUSY);
    hl_wc_seal_untrack(fd, id);
    assert(hl_wc_seal_fcntl(fd, 1033, 1|2|4|16) == 0);
    unsigned char snapshot[448];
    assert(hl_wc_token_snapshot(fd, snapshot, sizeof(snapshot)) == sizeof(token));
    assert(memcmp(snapshot, token, sizeof(token)) == 0);
    /* Simulate a native writer outside the guest ABI. Import must reject it. */
    assert(pwrite(fd, "X", 1, 44) == 1);
    assert(hl_wc_token_snapshot(fd, snapshot, sizeof(snapshot)) == -EINVAL);
    assert(hl_wc_token_snapshot(fd, NULL, sizeof(snapshot)) == -EINVAL);
    close(fd);

    /* Audit #6: F_SEAL_GROW enforces write/pwrite/writev/pwritev growth,
     * O_RDONLY fd cannot add seals, unknown cmd rejected, and failed
     * hl_wc_seal_begin cleans up lockfd without deadlocking subsequent calls. */
    {
        char rpath[] = "/tmp/wc-hl-seal-grow-XXXXXX";
        int rw = mkstemp(rpath); assert(rw >= 0);
        int ro = open(rpath, O_RDONLY | O_CLOEXEC); assert(ro >= 0);
        assert(unlink(rpath) == 0);
        assert(ftruncate(rw, 16) == 0);
        assert(hl_wc_seal_init(rw, 1) == 0);
        assert(hl_wc_seal_fcntl(rw, 9999, 0) == -EINVAL);
        assert(hl_wc_seal_fcntl(ro, 1033, 4) == -EPERM);
        assert(hl_wc_seal_fcntl(ro, 1034, 0) == 0);
        assert(hl_wc_seal_fcntl(rw, 1033, 4) == 0); /* F_SEAL_GROW only */

        /* In-bounds overwrite succeeds, growth past EOF fails with EPERM. */
        assert(hl_wc_pwrite(rw, "abcd", 4, 0) == 4);
        assert(hl_wc_pwrite(rw, "abcd", 4, 14) < 0 && errno == EPERM);
        assert(hl_wc_pwrite(rw, "a", 1, -1) < 0 && errno == EINVAL);
        assert(lseek(rw, 12, SEEK_SET) == 12);
        assert(hl_wc_write(rw, "1234", 4) == 4);
        assert(hl_wc_write(rw, "x", 1) < 0 && errno == EPERM);
        struct iovec iov[2] = { { "ab", 2 }, { "cd", 2 } };
        assert(hl_wc_pwritev(rw, iov, 2, 12) == 4);
        assert(hl_wc_pwritev(rw, iov, 2, 13) < 0 && errno == EPERM);
        assert(hl_wc_pwritev(rw, iov, 2, -1) < 0 && errno == EINVAL);
        assert(hl_wc_writev(rw, NULL, 1) < 0 && errno == EINVAL);
        assert(hl_wc_writev(rw, iov, -1) < 0 && errno == EINVAL);
        assert(lseek(rw, 14, SEEK_SET) == 14);
        assert(hl_wc_writev(rw, iov, 2) < 0 && errno == EPERM);

        /* Failed hl_wc_seal_begin must NOT leave lockfd held or leak m. */
        hl_wc_seal_guard leak_check = { .lockfd = -1 };
        assert(hl_wc_seal_begin(rw, HL_WC_SEAL_RESIZE, 64, &leak_check) < 0 && errno == EPERM);
        assert(leak_check.lockfd == -1 && leak_check.metadata == NULL);
        /* Subsequent begin succeeds immediately without deadlock. */
        assert(hl_wc_seal_begin(rw, 0, 0, &leak_check) == 0);
        hl_wc_seal_end(&leak_check);
        close(ro); close(rw);
    }
    puts("seal aliases, fork, resize, writable maps, F_SEAL_GROW writes, O_RDONLY denial and token mutation rejection passed");
}
