/* Host C unit check for Wave 93 Linux /dev/fuse longest-prefix precedence
 * and ARM64 sys_openat2 LINUX_O_LARGEFILE handling.
 * Compiled on Linux against exact slices extracted from the patched hl tree. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/un.h>

/* Minimal Linux ARM64 constants matching src/syscall.h */
#define LINUX_PATH_MAX      4096
#define LINUX_AT_FDCWD      (-100)
#define LINUX_EINVAL        22
#define LINUX_E2BIG         7
#define LINUX_EFAULT        14
#define LINUX_EBADF         9
#define LINUX_EXDEV         18
#define LINUX_ELOOP         40

#define LINUX_O_CREAT       0x0040
#define LINUX_O_EXCL        0x0080
#define LINUX_O_NOCTTY      0x0100
#define LINUX_O_TRUNC       0x0200
#define LINUX_O_APPEND      0x0400
#define LINUX_O_NONBLOCK    0x0800
#define LINUX_O_DIRECTORY   0x4000
#define LINUX_O_NOFOLLOW    0x8000
#define LINUX_O_DIRECT      0x10000
#define LINUX_O_LARGEFILE   0x20000
#define LINUX_O_CLOEXEC     0x80000
#define LINUX_O_PATH        0x200000

#define FD_TABLE_SIZE       16
#define FD_CLOSED           0
#define FD_REGULAR          1

typedef struct {
    int type;
} fd_entry_t;

static fd_entry_t fd_table[FD_TABLE_SIZE];

typedef struct {
    const void *how_ptr;
    size_t how_len;
    const char *path_str;
} guest_t;

static int guest_read(guest_t *g, uint64_t gva, void *dst, size_t len) {
    if (!g || !gva || len > g->how_len) return -1;
    memcpy(dst, g->how_ptr, len);
    return 0;
}

static int guest_read_str(guest_t *g, uint64_t gva, char *dst, size_t cap) {
    if (!g || !gva || !g->path_str) return -LINUX_EFAULT;
    if ((size_t)snprintf(dst, cap, "%s", g->path_str) >= cap) return -LINUX_EINVAL;
    return 0;
}

static int g_last_openat_dirfd = 0;
static int g_last_openat_flags = 0;
static int g_last_openat_mode = 0;
static char g_last_openat_path[LINUX_PATH_MAX];

static int64_t sys_openat_cstr(guest_t *g, int dirfd, const char *path, int flags, int mode) {
    (void)g;
    g_last_openat_dirfd = dirfd;
    g_last_openat_flags = flags;
    g_last_openat_mode = mode;
    snprintf(g_last_openat_path, sizeof(g_last_openat_path), "%s", path);
    return 42;
}

static int g_mock_crosses_mount = 0;
static int g_last_xdev_dirfd = 0;
static int g_last_xdev_follow = -1;
static char g_last_xdev_path[LINUX_PATH_MAX];

static int openat2_dirfd_valid(int dirfd) {
    return dirfd >= 0 && dirfd < FD_TABLE_SIZE && fd_table[dirfd].type != FD_CLOSED;
}

static int64_t g_mock_validate_rc = 0;
static int g_last_val_dirfd = 0;
static uint64_t g_last_val_resolve = 0;
static int g_last_val_follow = -1;
static char g_last_val_path[LINUX_PATH_MAX];

static int64_t openat2_validate_resolve(int dirfd, const char *eff_path,
                                        uint64_t resolve, int follow_final) {
    g_last_val_dirfd = dirfd;
    g_last_val_resolve = resolve;
    g_last_val_follow = follow_final;
    snprintf(g_last_val_path, sizeof(g_last_val_path), "%s", eff_path ? eff_path : "");
    return g_mock_validate_rc;
}

static int openat2_crosses_mount(int dirfd, const char *path, int follow_final) {
    g_last_xdev_dirfd = dirfd;
    g_last_xdev_follow = follow_final;
    snprintf(g_last_xdev_path, sizeof(g_last_xdev_path), "%s", path ? path : "");
    return g_mock_crosses_mount;
}

#include "wave93-openat2.inc"

/* -------- Longest-prefix precedence slice from src/hl_fuse_uring.c -------- */
#define HL_FUSE_MAX_MOUNTS 32
static pthread_mutex_t g_fuse_mnt_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_fuse_mounts[HL_FUSE_MAX_MOUNTS][LINUX_PATH_MAX];
static int g_fuse_mount_count = 0;

static int get_fuse_sock_path(char *out, size_t cap) {
    snprintf(out, cap, "/tmp/test.fuse");
    return 0;
}

static void fuse_refresh_mounts_locked(int force) {
    (void)force;
}

static uint32_t fuse_mount_dev_minor(const char *mp) {
    uint32_t h = 2166136261U;
    for (const unsigned char *p = (const unsigned char *)mp; *p; p++) {
        h ^= *p;
        h *= 16777619U;
    }
    return 0x40U + (h & 0x3FU);
}

/* Mock VFS bind table providing hl_vfs_best_mount_prefix_len() */
static const char *g_bind_mounts[16];
static int g_bind_mount_count = 0;

static int bind_matches(const char *path, const char *mp) {
    size_t mlen = strlen(mp);
    if (mlen == 0) return 0;
    if (mlen == 1 && mp[0] == '/') return path[0] == '/';
    if (strncmp(path, mp, mlen) != 0) return 0;
    return path[mlen] == '\0' || path[mlen] == '/';
}

static size_t hl_vfs_best_mount_prefix_len(const char *path) {
    size_t best = 0;
    for (int i = 0; i < g_bind_mount_count; i++) {
        if (bind_matches(path, g_bind_mounts[i])) {
            size_t len = strlen(g_bind_mounts[i]);
            if (len > best) best = len;
        }
    }
    return best;
}

#include "wave93-fuse-prefix.inc"

static void test_openat2_arm64_flags(void) {
    linux_open_how_t how;
    memset(&how, 0, sizeof(how));
    guest_t g = { .how_ptr = &how, .how_len = sizeof(how), .path_str = "/system/bin/sh" };

    /* ARM64 O_LARGEFILE (0x20000) + O_CLOEXEC (0x80000) must succeed (rustix/cap-std). */
    how.flags = LINUX_O_LARGEFILE | LINUX_O_CLOEXEC;
    assert(sys_openat2(&g, LINUX_AT_FDCWD, 0x1000, 0x2000, sizeof(how)) == 42);
    assert(g_last_openat_flags == (LINUX_O_LARGEFILE | LINUX_O_CLOEXEC));

    /* ARM64 O_NOFOLLOW (0x8000) + O_DIRECTORY (0x4000) + O_DIRECT (0x10000) + O_LARGEFILE. */
    how.flags = LINUX_O_NOFOLLOW | LINUX_O_DIRECTORY | LINUX_O_DIRECT | LINUX_O_LARGEFILE;
    assert(sys_openat2(&g, LINUX_AT_FDCWD, 0x1000, 0x2000, sizeof(how)) == 42);
    assert((g_last_openat_flags & LINUX_O_NOFOLLOW) != 0);
    assert((g_last_openat_flags & LINUX_O_LARGEFILE) != 0);

    /* Unknown bit rejected with -EINVAL. */
    how.flags = (1ULL << 31);
    assert(sys_openat2(&g, LINUX_AT_FDCWD, 0x1000, 0x2000, sizeof(how)) == -LINUX_EINVAL);

    /* O_PATH combined with O_RDWR rejected with -EINVAL. */
    how.flags = LINUX_O_PATH | 0x2ULL;
    assert(sys_openat2(&g, LINUX_AT_FDCWD, 0x1000, 0x2000, sizeof(how)) == -LINUX_EINVAL);

    /* Non-zero mode without O_CREAT rejected with -EINVAL. */
    how.flags = LINUX_O_LARGEFILE;
    how.mode = 0644;
    assert(sys_openat2(&g, LINUX_AT_FDCWD, 0x1000, 0x2000, sizeof(how)) == -LINUX_EINVAL);

    /* H2-3: RESOLVE_NO_XDEV detects relative mount crossings (Buildah mountedByOpenat2). */
    fd_table[5].type = FD_REGULAR;
    guest_t g_rel = { .how_ptr = &how, .how_len = sizeof(how), .path_str = "rootfs" };
    memset(&how, 0, sizeof(how));
    how.flags = LINUX_O_PATH | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW;
    how.resolve = LINUX_RESOLVE_NO_XDEV;
    g_mock_crosses_mount = 1;
    assert(sys_openat2(&g_rel, 5, 0x1000, 0x2000, sizeof(how)) == -LINUX_EXDEV);
    assert(g_last_xdev_dirfd == 5 && g_last_xdev_follow == 0 &&
           strcmp(g_last_xdev_path, "rootfs") == 0);

    /* Same-mount relative lookup with RESOLVE_NO_XDEV succeeds. */
    g_mock_crosses_mount = 0;
    assert(sys_openat2(&g_rel, 5, 0x1000, 0x2000, sizeof(how)) == 42);

    /* RESOLVE_NO_XDEV combined with RESOLVE_IN_ROOT also enforces mount crossing. */
    how.resolve = LINUX_RESOLVE_NO_XDEV | LINUX_RESOLVE_IN_ROOT;
    g_mock_crosses_mount = 1;
    assert(sys_openat2(&g_rel, 5, 0x1000, 0x2000, sizeof(how)) == -LINUX_EXDEV);
    g_mock_crosses_mount = 0;

    /* Audit #3: RESOLVE_IN_ROOT must NOT bypass RESOLVE_NO_MAGICLINKS / RESOLVE_NO_SYMLINKS. */
    guest_t g_magic = { .how_ptr = &how, .how_len = sizeof(how), .path_str = "/proc/self/fd/0" };
    memset(&how, 0, sizeof(how));
    how.flags = LINUX_O_CLOEXEC;
    how.resolve = LINUX_RESOLVE_IN_ROOT | LINUX_RESOLVE_NO_MAGICLINKS;
    assert(sys_openat2(&g_magic, 5, 0x1000, 0x2000, sizeof(how)) == -LINUX_ELOOP);
    how.resolve = LINUX_RESOLVE_IN_ROOT | LINUX_RESOLVE_NO_SYMLINKS;
    assert(sys_openat2(&g_magic, 5, 0x1000, 0x2000, sizeof(how)) == -LINUX_ELOOP);

    /* Audit #3: RESOLVE_BENEATH symlink escape & RESOLVE_NO_SYMLINKS intermediate symlink
     * must be enforced via openat2_validate_resolve() before sys_openat_cstr(). */
    memset(&how, 0, sizeof(how));
    how.flags = LINUX_O_CLOEXEC;
    how.resolve = LINUX_RESOLVE_BENEATH;
    g_mock_validate_rc = -LINUX_EXDEV;
    assert(sys_openat2(&g_rel, 5, 0x1000, 0x2000, sizeof(how)) == -LINUX_EXDEV);
    assert(g_last_val_dirfd == 5 && g_last_val_resolve == LINUX_RESOLVE_BENEATH &&
           g_last_val_follow == 1 && strcmp(g_last_val_path, "rootfs") == 0);
    how.resolve = LINUX_RESOLVE_NO_SYMLINKS;
    g_mock_validate_rc = -LINUX_ELOOP;
    assert(sys_openat2(&g_rel, 5, 0x1000, 0x2000, sizeof(how)) == -LINUX_ELOOP);
    assert(g_last_val_follow == 0);
    g_mock_validate_rc = 0;
}

static void test_longest_prefix_precedence(void) {
    /* Scenario 1: FUSE at / with more-specific --bind mounts on /dev, /data, /apex */
    g_fuse_mount_count = 1;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/");
    g_bind_mounts[0] = "/";
    g_bind_mounts[1] = "/dev";
    g_bind_mounts[2] = "/data";
    g_bind_mounts[3] = "/apex";
    g_bind_mount_count = 4;

    assert(hl_fuse_path_is_mounted("/etc/hosts") == 1);
    assert(hl_fuse_dev_minor_for_path("/etc/hosts") != 0);
    assert(hl_fuse_path_is_mounted("/dev/null") == 0);
    assert(hl_fuse_dev_minor_for_path("/dev/null") == 0);
    assert(hl_fuse_path_is_mounted("/data/local/tmp") == 0);
    assert(hl_fuse_path_is_mounted("/apex/com.android.art") == 0);

    /* Scenario 2: --bind / with per-partition FUSE /system + /vendor + single-file HAL override */
    g_fuse_mount_count = 2;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/system");
    snprintf(g_fuse_mounts[1], sizeof(g_fuse_mounts[1]), "/vendor");
    g_bind_mounts[0] = "/";
    g_bind_mounts[1] = "/system/lib64/hal_override.so";
    g_bind_mount_count = 2;

    assert(hl_fuse_path_is_mounted("/system/bin/sh") == 1);
    assert(hl_fuse_dev_minor_for_path("/system/bin/sh") != 0);
    assert(hl_fuse_path_is_mounted("/vendor/lib64/libfoo.so") == 1);
    assert(hl_fuse_path_is_mounted("/bin/sh") == 0);
    assert(hl_fuse_path_is_mounted("/system/lib64/hal_override.so") == 0);
    assert(hl_fuse_dev_minor_for_path("/system/lib64/hal_override.so") == 0);

    /* Exact mount matching for umount2 */
    assert(hl_fuse_has_exact_mount("/system") == 1);
    assert(hl_fuse_has_exact_mount("/system/") == 1);
    assert(hl_fuse_has_exact_mount("/system/bin") == 0);
    assert(hl_fuse_has_exact_mount("/vendor") == 1);
    assert(hl_fuse_has_exact_mount("/") == 0);

    /* Scenario 3 (Wave 93.2): Virtual /proc and /sys unconditionally beat a
     * root "/" FUSE mount even when --sysroot has no /proc or /sys binds,
     * while sibling paths (/procfoo, /sysroot, /system/bin/init) still route
     * to "/" FUSE and explicit submounts under /proc/... or /sys/... work. */
    g_fuse_mount_count = 1;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/");
    g_bind_mounts[0] = "/";
    g_bind_mount_count = 1;

    assert(hl_fuse_path_is_mounted("/proc") == 0);
    assert(hl_fuse_path_is_mounted("/proc/") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/status") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/task") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/fd/3") == 0);
    assert(hl_fuse_path_is_mounted("/proc/self/exe") == 0);
    assert(hl_fuse_dev_minor_for_path("/proc/self/status") == 0);
    assert(hl_fuse_path_is_mounted("/sys") == 0);
    assert(hl_fuse_path_is_mounted("/sys/class/net") == 0);
    assert(hl_fuse_dev_minor_for_path("/sys/class/net") == 0);
    assert(hl_fuse_path_is_mounted("/etc/hosts") == 1);
    assert(hl_fuse_path_is_mounted("/system/bin/init") == 1);
    assert(hl_fuse_path_is_mounted("/procfoo/bar") == 1);
    assert(hl_fuse_path_is_mounted("/sysroot/bin/sh") == 1);

    /* Explicit FUSE submount under /proc/... or /sys/... still matches. */
    g_fuse_mount_count = 3;
    snprintf(g_fuse_mounts[0], sizeof(g_fuse_mounts[0]), "/");
    snprintf(g_fuse_mounts[1], sizeof(g_fuse_mounts[1]), "/proc/custom");
    snprintf(g_fuse_mounts[2], sizeof(g_fuse_mounts[2]), "/sys/fs/fuse");
    assert(hl_fuse_path_is_mounted("/proc/self/status") == 0);
    assert(hl_fuse_path_is_mounted("/proc/custom/entry") == 1);
    assert(hl_fuse_dev_minor_for_path("/proc/custom/entry") != 0);
    assert(hl_fuse_path_is_mounted("/sys/class/net") == 0);
    assert(hl_fuse_path_is_mounted("/sys/fs/fuse/connections") == 1);
    assert(hl_fuse_dev_minor_for_path("/sys/fs/fuse/connections") != 0);
}

int main(void) {
    test_openat2_arm64_flags();
    test_longest_prefix_precedence();
    printf("PASS: wave93 fuse longest-prefix + arm64 sys_openat2 O_LARGEFILE checks\n");
    return 0;
}
