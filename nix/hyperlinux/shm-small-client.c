/* Firefox IPC shared memory: an 8-byte file mapped MAP_SHARED, shared
 * live with a forked child, plus a read of the zeroed tail of its page. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(t) do { if (!(t)) { fprintf(stderr, "shm-small line %d: %s errno=%d\n", __LINE__, #t, errno); exit(1); } } while (0)
int main(void) {
    char path[] = "/tmp/hl-shm-small-XXXXXX";
    int fd = mkstemp(path); CHECK(fd >= 0); CHECK(unlink(path) == 0);
    CHECK(fallocate(fd, 0, 0, 8) == 0);
    volatile char *p = mmap(NULL, 8, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED);
    for (int i = 8; i < 4096; i++) CHECK(p[i] == 0);
    memcpy((char *)p, "parent!", 8);
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) { if (memcmp((char *)p, "parent!", 8)) _exit(2); memcpy((char *)p, "child!!", 8); _exit(0); }
    int status; CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(!memcmp((char *)p, "child!!", 8));
    char back[8]; CHECK(pread(fd, back, 8, 0) == 8 && !memcmp(back, "child!!", 8));
    CHECK(munmap((void *)p, 8) == 0 && close(fd) == 0);
    puts("SHM small MAP_SHARED file past EOF shared with child PASS");
    return 0;
}
