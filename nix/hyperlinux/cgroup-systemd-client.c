/* ARM64 Linux guest acceptance client exercising Rust-backed cgroupfs v2,
 * PR_SET_CHILD_SUBREAPER, virtual mount("cgroup2"), and /proc/self/cgroup
 * through Hyper Linux + wc-hl-manager.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (errno=%d %s)\n", __LINE__, #cond, errno, strerror(errno)); \
        return 1; \
    } \
} while (0)

static int read_all(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    int saved = errno;
    close(fd);
    if (n < 0) { errno = saved; return -1; }
    buf[n] = '\0';
    return (int)n;
}

static int write_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    int saved = errno;
    close(fd);
    if (n != (ssize_t)strlen(s)) { errno = saved; return -1; }
    return 0;
}

int main(void) {
    /* 1. PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER (required by systemd). */
    CHECK(prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0);
    int subreaper = 0;
    CHECK(prctl(PR_GET_CHILD_SUBREAPER, &subreaper, 0, 0, 0) == 0);
    CHECK(subreaper == 1);

    /* 2. Virtual mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL). */
    CHECK(mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL) == 0);

    /* 3. Verify cgroup.controllers and create systemd-style slice + service. */
    char buf[512];
    CHECK(read_all("/sys/fs/cgroup/cgroup.controllers", buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "pids") != NULL);

    CHECK(mkdir("/sys/fs/cgroup/system.slice", 0755) == 0);
    CHECK(mkdir("/sys/fs/cgroup/system.slice/demo.service", 0755) == 0);

    struct stat st;
    CHECK(stat("/sys/fs/cgroup/system.slice/demo.service", &st) == 0);
    CHECK(S_ISDIR(st.st_mode));

    /* 4. Move self into demo.service and verify cgroup.events + /proc/self/cgroup. */
    CHECK(write_str("/sys/fs/cgroup/system.slice/demo.service/cgroup.procs", "0\n") == 0);

    CHECK(read_all("/sys/fs/cgroup/system.slice/demo.service/cgroup.events", buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "populated 1") != NULL);

    CHECK(read_all("/proc/self/cgroup", buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "0::/system.slice/demo.service") != NULL);

    /* 5. Non-empty cgroup refuses rmdir with EBUSY. */
    errno = 0;
    CHECK(rmdir("/sys/fs/cgroup/system.slice/demo.service") < 0 && errno == EBUSY);

    /* 6. Move self back to root; populated drops to 0 and rmdir succeeds. */
    CHECK(write_str("/sys/fs/cgroup/cgroup.procs", "0\n") == 0);
    CHECK(read_all("/sys/fs/cgroup/system.slice/demo.service/cgroup.events", buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "populated 0") != NULL);

    CHECK(rmdir("/sys/fs/cgroup/system.slice/demo.service") == 0);
    CHECK(rmdir("/sys/fs/cgroup/system.slice") == 0);

    puts("CGROUP_SYSTEMD_RUST_PASSTHROUGH_PASS");
    return 0;
}
