/* Compile with -D_GNU_SOURCE -pthread. No HVF, guest or real Mac is used. */
#define HL_WC_SHARED_TEST
#include "hl_shared.c"
#include <dirent.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <termios.h>

static char primary[0x400000];
static guest_t guest={.host_base=primary};
static owner *add_view(int writable, int prot, uint64_t va) {
    owner *o = calloc(1,sizeof(*o));
    view *v = calloc(1,sizeof(*v));
    void *base = mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(base != MAP_FAILED);
    memcpy(base,"shared",7);
    if (!writable) assert(!mprotect(base,4096,PROT_READ));
    o->backing = malloc(sizeof(*o->backing));
    *o->backing = (wc_hl_backing){base,4096};
    o->map = (wc_hl_mapping){ .base=base,.mapped_len=4096,.len=4096 };
    o->refs=1; o->writable=writable; o->seal_fd=-1; o->ipa=va+0x200000; o->span=4096;
    *v=(view){.va=va,.end=va+4096,.prot=prot,.o=o,.next=views}; views=v;
    return o;
}
static pthread_mutex_t gate_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate=PTHREAD_COND_INITIALIZER;
static int acquired, removed;
static void *reader(void *unused) {
    (void)unused;
    hl_wc_access_scope scope;hl_wc_access_begin(&scope);
    int found;uint64_t avail;
    char *p=hl_wc_resolve(0x1000,&avail,0,&found);
    assert(found && p && avail==4096);
    pthread_mutex_lock(&gate_lock);acquired=1;pthread_cond_broadcast(&gate);
    while (!removed) pthread_cond_wait(&gate,&gate_lock);
    assert(released==0 && unmapped==1);
    assert(!memcmp(p,"shared",7)); /* Complete native use AFTER concurrent unmap. */
    pthread_mutex_unlock(&gate_lock);
    hl_wc_access_end(&scope);
    return NULL;
}
typedef struct {
    int ro_fd;
    struct stat st;
    pthread_barrier_t *barrier;
    dev_t got_dev;
    ino_t got_ino;
    int ok;
} ro_race_arg;

static void *ro_race_worker(void *argp) {
    ro_race_arg *a = argp;
    pthread_barrier_wait(a->barrier);
    int close_out = 0;
    int afd = admission_fd(a->ro_fd, O_RDONLY, &a->st, 1, &close_out);
    if (afd >= 0 && close_out == 1) {
        struct stat cst;
        if (fstat(afd, &cst) == 0 && S_ISREG(cst.st_mode) &&
            cst.st_uid == geteuid() && (cst.st_mode & 0777) == 0600 &&
            cst.st_size == a->st.st_size &&
            (fcntl(afd, F_GETFL) & O_ACCMODE) == O_RDWR) {
            a->got_dev = cst.st_dev;
            a->got_ino = cst.st_ino;
            a->ok = 1;
        }
        close(afd);
    }
    return NULL;
}

static void create_ro_file(const char *path, size_t size, unsigned char seed) {
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(fd >= 0);
    unsigned char *buf = malloc(size);
    assert(buf != NULL);
    for (size_t i = 0; i < size; i++)
        buf[i] = (unsigned char)((i * 31u + seed) & 0xffu);
    size_t off = 0;
    while (off < size) {
        ssize_t nw = write(fd, buf + off, size - off);
        assert(nw > 0);
        off += (size_t)nw;
    }
    free(buf);
    assert(fchmod(fd, 0444) == 0);
    assert(close(fd) == 0);
}

static void verify_file_contents(int fd, size_t size, unsigned char seed) {
    unsigned char *buf = malloc(size);
    assert(buf != NULL);
    size_t off = 0;
    while (off < size) {
        ssize_t nr = pread(fd, buf + off, size - off, (off_t)off);
        assert(nr > 0);
        off += (size_t)nr;
    }
    for (size_t i = 0; i < size; i++)
        assert(buf[i] == (unsigned char)((i * 31u + seed) & 0xffu));
    free(buf);
}

static void assert_no_tmp_files(const char *dir_path) {
    DIR *d = opendir(dir_path);
    assert(d != NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        assert(strncmp(de->d_name, ".tmp-", 5) != 0);
    }
    closedir(d);
}

static void cleanup_dir_entries(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    char child[PATH_MAX];
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        (void)chmod(child, 0600);
        (void)unlink(child);
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static void test_ro_cache(void) {
    char tmp_root[] = "/tmp/hl-ro-cache-test-XXXXXX";
    assert(mkdtemp(tmp_root) != NULL);

    char cache_dir[PATH_MAX];
    snprintf(cache_dir, sizeof(cache_dir), "%s/nested/cache", tmp_root);
    char src_path[PATH_MAX];
    snprintf(src_path, sizeof(src_path), "%s/libfoo.so", tmp_root);
    char race_path[PATH_MAX];
    snprintf(race_path, sizeof(race_path), "%s/libbar.so", tmp_root);
    char small_path[PATH_MAX];
    snprintf(small_path, sizeof(small_path), "%s/tiny.ro", tmp_root);

    const size_t file_sz = 32768;
    create_ro_file(src_path, file_sz, 0x3au);
    create_ro_file(race_path, file_sz, 0x7bu);
    create_ro_file(small_path, 4096, 0x11u);

    /* Sanity: non-root open(O_RDWR) on 0444 file must fail with EACCES. */
    assert(geteuid() != 0);
    errno = 0;
    assert(open(src_path, O_RDWR) == -1 && errno == EACCES);

    int ro_fd = open(src_path, O_RDONLY | O_CLOEXEC);
    assert(ro_fd >= 0);
    /* Advance seek offset to verify pread() copy never disturbs hfd offset. */
    assert(lseek(ro_fd, 1234, SEEK_SET) == 1234);
    struct stat src_st;
    assert(fstat(ro_fd, &src_st) == 0);

    assert(setenv("HL_RO_CACHE_DIR", cache_dir, 1) == 0);
    assert(unsetenv("HL_RO_CACHE_DISABLE") == 0);
    ro_cache_reset_for_test();

    /* (0) allow_ro_cache=0 refuses without poisoning adm_neg_cache. */
    int close_out = 0;
    errno = 0;
    assert(admission_fd(ro_fd, O_RDONLY, &src_st, 0, &close_out) == -1 && errno == ENODEV);
    assert(!adm_neg_lookup(&src_st));

    /* (a) Read-only 0444 file is admitted via the RO cache with O_RDWR + 0600. */
    int afd1 = admission_fd(ro_fd, O_RDONLY, &src_st, 1, &close_out);
    assert(afd1 >= 0 && close_out == 1);
    assert((fcntl(afd1, F_GETFL) & O_ACCMODE) == O_RDWR);
    assert(lseek(ro_fd, 0, SEEK_CUR) == 1234);
    assert(!adm_neg_lookup(&src_st));
    struct stat cst1;
    assert(fstat(afd1, &cst1) == 0);
    assert(S_ISREG(cst1.st_mode) && cst1.st_uid == geteuid());
    assert((cst1.st_mode & 0777) == 0600 && cst1.st_size == (off_t)file_sz);
    assert(cst1.st_ino != src_st.st_ino);
    verify_file_contents(afd1, file_sz, 0x3au);
    assert_no_tmp_files(cache_dir);

    /* (b) Sequential admission returns the exact same canonical cache inode. */
    int afd2 = admission_fd(ro_fd, O_RDONLY, &src_st, 1, &close_out);
    assert(afd2 >= 0 && close_out == 1);
    struct stat cst2;
    assert(fstat(afd2, &cst2) == 0);
    assert(cst2.st_dev == cst1.st_dev && cst2.st_ino == cst1.st_ino);
    assert(close(afd2) == 0);

    /* (c) link-race safety: existing canonical inode is never replaced. */
    char cache_name[128];
    snprintf(cache_name, sizeof(cache_name), "%llu-%llu-%llu-%lld-%ld.ro",
             (unsigned long long)src_st.st_dev,
             (unsigned long long)src_st.st_ino,
             (unsigned long long)src_st.st_size,
             (long long)HL_STAT_MTIME_SEC(&src_st),
             (long)HL_STAT_MTIME_NSEC(&src_st));
    int dirfd = open(cache_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dirfd >= 0);
    int rival = openat(dirfd, ".tmp-rival.ro", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(rival >= 0);
    errno = 0;
    assert(linkat(dirfd, ".tmp-rival.ro", dirfd, cache_name, 0) == -1 && errno == EEXIST);
    assert(unlinkat(dirfd, ".tmp-rival.ro", 0) == 0);
    assert(close(rival) == 0);
    struct stat dir_entry_st;
    assert(fstatat(dirfd, cache_name, &dir_entry_st, AT_SYMLINK_NOFOLLOW) == 0);
    assert(dir_entry_st.st_dev == cst1.st_dev && dir_entry_st.st_ino == cst1.st_ino);
    assert(close(dirfd) == 0);
    assert(close(afd1) == 0);

    /* (b+c) 8 concurrent threads racing on a cold cache entry all get one inode. */
    int race_fd = open(race_path, O_RDONLY | O_CLOEXEC);
    assert(race_fd >= 0);
    struct stat race_st;
    assert(fstat(race_fd, &race_st) == 0);
    enum { NTHREADS = 8 };
    pthread_t tids[NTHREADS];
    ro_race_arg args[NTHREADS];
    pthread_barrier_t barrier;
    assert(pthread_barrier_init(&barrier, NULL, NTHREADS) == 0);
    for (int i = 0; i < NTHREADS; i++) {
        args[i] = (ro_race_arg){ .ro_fd = race_fd, .st = race_st, .barrier = &barrier };
        assert(pthread_create(&tids[i], NULL, ro_race_worker, &args[i]) == 0);
    }
    for (int i = 0; i < NTHREADS; i++) {
        assert(pthread_join(tids[i], NULL) == 0);
        assert(args[i].ok == 1);
        assert(args[i].got_dev == args[0].got_dev && args[i].got_ino == args[0].got_ino);
    }
    pthread_barrier_destroy(&barrier);
    assert_no_tmp_files(cache_dir);
    assert(close(race_fd) == 0);

    /* Small file (< hl_wc_shared_file_min_bytes) is not cached. */
    int small_fd = open(small_path, O_RDONLY | O_CLOEXEC);
    assert(small_fd >= 0);
    struct stat small_st;
    assert(fstat(small_fd, &small_st) == 0);
    errno = 0;
    assert(admission_fd(small_fd, O_RDONLY, &small_st, 1, &close_out) == -1 && errno == ENODEV);
    assert(close(small_fd) == 0);

    /* (d) HL_RO_CACHE_DISABLE=1 disables RO cache cleanly. */
    assert(setenv("HL_RO_CACHE_DISABLE", "1", 1) == 0);
    ro_cache_reset_for_test();
    errno = 0;
    assert(admission_fd(ro_fd, O_RDONLY, &src_st, 1, &close_out) == -1 && errno == ENODEV);
    assert(adm_neg_lookup(&src_st));

    /* HL_RO_CACHE_DIR=off and =0 also disable cleanly. */
    assert(unsetenv("HL_RO_CACHE_DISABLE") == 0);
    assert(setenv("HL_RO_CACHE_DIR", "off", 1) == 0);
    ro_cache_reset_for_test();
    errno = 0;
    assert(admission_fd(ro_fd, O_RDONLY, &src_st, 1, &close_out) == -1 && errno == ENODEV);

    assert(setenv("HL_RO_CACHE_DIR", "0", 1) == 0);
    ro_cache_reset_for_test();
    errno = 0;
    assert(admission_fd(ro_fd, O_RDONLY, &src_st, 1, &close_out) == -1 && errno == ENODEV);

    assert(close(ro_fd) == 0);
    assert(unsetenv("HL_RO_CACHE_DIR") == 0);
    assert(unsetenv("HL_RO_CACHE_DISABLE") == 0);
    ro_cache_reset_for_test();

    cleanup_dir_entries(cache_dir);
    char nested_dir[PATH_MAX];
    snprintf(nested_dir, sizeof(nested_dir), "%s/nested", tmp_root);
    (void)rmdir(nested_dir);
    cleanup_dir_entries(tmp_root);
    puts("shared-access-check: RO mirror cache admission, concurrent canonical inode sharing, link-race safety, and disable switches passed");
}

static size_t count_ro_entries(const char *dir_path, uint64_t *bytes_out) {
    DIR *d = opendir(dir_path);
    assert(d != NULL);
    size_t count = 0;
    uint64_t total = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t len = strlen(de->d_name);
        if (de->d_name[0] == '.' || len < 4 || strcmp(de->d_name + len - 3, ".ro") != 0)
            continue;
        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        struct stat st;
        assert(lstat(full, &st) == 0);
        count++;
        total += (uint64_t)st.st_size;
    }
    closedir(d);
    if (bytes_out) *bytes_out = total;
    return count;
}

static void format_ro_cache_name(const struct stat *st, char *buf, size_t sz) {
    int n = snprintf(buf, sz, "%llu-%llu-%llu-%lld-%ld.ro",
                     (unsigned long long)st->st_dev,
                     (unsigned long long)st->st_ino,
                     (unsigned long long)st->st_size,
                     (long long)HL_STAT_MTIME_SEC(st),
                     (long)HL_STAT_MTIME_NSEC(st));
    assert(n > 0 && (size_t)n < sz);
}

static void path_join2(char *dst, size_t sz, const char *a, const char *b) {
    int n = snprintf(dst, sz, "%s/%s", a, b);
    assert(n > 0 && (size_t)n < sz);
}

static void test_ro_cache_probe_and_pruning(void) {
    char tmp_root[] = "/tmp/hl-ro-cache-prune-XXXXXX";
    assert(mkdtemp(tmp_root) != NULL);

    char fake_home[512];
    char fake_same_vol[512];
    char override_dir[512];
    path_join2(fake_home, sizeof(fake_home), tmp_root, "home");
    path_join2(fake_same_vol, sizeof(fake_same_vol), tmp_root, "nix-var-cache");
    path_join2(override_dir, sizeof(override_dir), tmp_root, "override");
    assert(mkdir(fake_home, 0700) == 0);
    assert(mkdir(fake_same_vol, 0755) == 0);

    const char *orig_home = getenv("HOME");
    char saved_home[PATH_MAX] = "";
    if (orig_home) snprintf(saved_home, sizeof(saved_home), "%s", orig_home);

    /* (1) Same-volume probe selects <probe>/hl-ro-cache-<uid> when writable. */
    assert(setenv("HOME", fake_home, 1) == 0);
    assert(unsetenv("HL_RO_CACHE_DIR") == 0);
    assert(unsetenv("HL_RO_CACHE_DISABLE") == 0);
    ro_cache_set_same_vol_parent_for_test(fake_same_vol);
    ro_cache_reset_for_test();

    int dirfd = ro_cache_open_dir();
    assert(dirfd >= 0);
    close(dirfd);
    char expected_same_vol[PATH_MAX];
    int en = snprintf(expected_same_vol, sizeof(expected_same_vol), "%s/hl-ro-cache-%lu",
                      fake_same_vol, (unsigned long)geteuid());
    assert(en > 0 && (size_t)en < sizeof(expected_same_vol));
    assert(strcmp(ro_cache_resolved_dir_for_test(), expected_same_vol) == 0);

    /* (2) HL_RO_CACHE_DIR override takes precedence over writable same-volume probe. */
    assert(setenv("HL_RO_CACHE_DIR", override_dir, 1) == 0);
    ro_cache_reset_for_test();
    dirfd = ro_cache_open_dir();
    assert(dirfd >= 0);
    close(dirfd);
    assert(strcmp(ro_cache_resolved_dir_for_test(), override_dir) == 0);

    /* (3) Unwritable or absent same-volume probe falls back to $HOME/Library/Caches/... */
    assert(unsetenv("HL_RO_CACHE_DIR") == 0);
    char missing_probe[512];
    path_join2(missing_probe, sizeof(missing_probe), tmp_root, "does-not-exist");
    ro_cache_set_same_vol_parent_for_test(missing_probe);
    ro_cache_reset_for_test();
    dirfd = ro_cache_open_dir();
    assert(dirfd >= 0);
    close(dirfd);
    char expected_home[PATH_MAX];
    path_join2(expected_home, sizeof(expected_home), fake_home,
               "Library/Caches/waycompose/hl-ro-cache");
    assert(strcmp(ro_cache_resolved_dir_for_test(), expected_home) == 0);

    char ro_probe[512];
    path_join2(ro_probe, sizeof(ro_probe), tmp_root, "ro-probe");
    assert(mkdir(ro_probe, 0555) == 0);
    ro_cache_set_same_vol_parent_for_test(ro_probe);
    ro_cache_reset_for_test();
    dirfd = ro_cache_open_dir();
    assert(dirfd >= 0);
    close(dirfd);
    assert(strcmp(ro_cache_resolved_dir_for_test(), expected_home) == 0);

    /* (4) Bounded LRU disk-cap pruning + live open-fd preservation. */
    char prune_dir[512];
    path_join2(prune_dir, sizeof(prune_dir), tmp_root, "prune-cap");
    assert(setenv("HL_RO_CACHE_DIR", prune_dir, 1) == 0);
    ro_cache_reset_for_test();
    const size_t file_sz = 32768;
    ro_cache_set_limits_for_test(2 * file_sz, HL_RO_CACHE_DEFAULT_MAX_AGE_SEC, 0);

    int src_fds[4];
    struct stat src_sts[4];
    char names[4][128];
    int open_oldest_fd = -1;
    time_t now = time(NULL);

    for (int i = 0; i < 4; i++) {
        char sp[512];
        int sn = snprintf(sp, sizeof(sp), "%s/src-%d.so", tmp_root, i);
        assert(sn > 0 && (size_t)sn < sizeof(sp));
        create_ro_file(sp, file_sz, (unsigned char)(0x20 + i * 7));
        src_fds[i] = open(sp, O_RDONLY | O_CLOEXEC);
        assert(src_fds[i] >= 0);
        assert(fstat(src_fds[i], &src_sts[i]) == 0);
        format_ro_cache_name(&src_sts[i], names[i], sizeof(names[i]));

        int close_out = 0;
        int afd = admission_fd(src_fds[i], O_RDONLY, &src_sts[i], 1, &close_out);
        assert(afd >= 0 && close_out == 1);
        /* Stamp staggered ages (oldest first: i=0 -> now-400s, i=1 -> now-300s, ...). */
        struct timespec ts[2] = {
            { .tv_sec = now - (400 - i * 100), .tv_nsec = 0 },
            { .tv_sec = now - (400 - i * 100), .tv_nsec = 0 },
        };
        char cached_path[PATH_MAX];
        path_join2(cached_path, sizeof(cached_path), prune_dir, names[i]);
        assert(utimensat(AT_FDCWD, cached_path, ts, AT_SYMLINK_NOFOLLOW) == 0);

        if (i == 0) {
            open_oldest_fd = afd; /* Keep open across eviction. */
        } else {
            assert(close(afd) == 0);
        }
    }

    uint64_t total_bytes = 0;
    size_t remaining = count_ro_entries(prune_dir, &total_bytes);
    assert(remaining == 2 && total_bytes == 2 * file_sz);

    /* Oldest entries (0 and 1) must have been evicted; newest (2 and 3) kept. */
    char p0[PATH_MAX], p1[PATH_MAX], p2[PATH_MAX], p3[PATH_MAX];
    path_join2(p0, sizeof(p0), prune_dir, names[0]);
    path_join2(p1, sizeof(p1), prune_dir, names[1]);
    path_join2(p2, sizeof(p2), prune_dir, names[2]);
    path_join2(p3, sizeof(p3), prune_dir, names[3]);
    assert(access(p0, F_OK) == -1 && errno == ENOENT);
    assert(access(p1, F_OK) == -1 && errno == ENOENT);
    assert(access(p2, F_OK) == 0);
    assert(access(p3, F_OK) == 0);
    /* POSIX unlinked-open-fd guarantee: evicted entry 0 remains intact via open fd. */
    verify_file_contents(open_oldest_fd, file_sz, 0x20u);
    assert(close(open_oldest_fd) == 0);

    /* (5) 14-day age expiry pruning evicts expired entries even under byte budget. */
    ro_cache_set_limits_for_test(16 * file_sz, HL_RO_CACHE_DEFAULT_MAX_AGE_SEC, 0);
    struct timespec expired_ts[2] = {
        { .tv_sec = now - (15LL * 24 * 3600), .tv_nsec = 0 },
        { .tv_sec = now - (15LL * 24 * 3600), .tv_nsec = 0 },
    };
    assert(utimensat(AT_FDCWD, p2, expired_ts, AT_SYMLINK_NOFOLLOW) == 0);

    char trigger_path[512];
    path_join2(trigger_path, sizeof(trigger_path), tmp_root, "src-trigger.so");
    create_ro_file(trigger_path, file_sz, 0x99u);
    int trig_fd = open(trigger_path, O_RDONLY | O_CLOEXEC);
    assert(trig_fd >= 0);
    struct stat trig_st;
    assert(fstat(trig_fd, &trig_st) == 0);
    int close_out = 0;
    int trig_afd = admission_fd(trig_fd, O_RDONLY, &trig_st, 1, &close_out);
    assert(trig_afd >= 0 && close_out == 1);
    assert(close(trig_afd) == 0);
    assert(close(trig_fd) == 0);

    assert(access(p2, F_OK) == -1 && errno == ENOENT);
    assert(access(p3, F_OK) == 0);
    assert(count_ro_entries(prune_dir, &total_bytes) == 2 && total_bytes == 2 * file_sz);

    for (int i = 0; i < 4; i++) assert(close(src_fds[i]) == 0);

    /* Restore environment and test hooks. */
    ro_cache_set_same_vol_parent_for_test(NULL);
    ro_cache_set_limits_for_test(HL_RO_CACHE_DEFAULT_BUDGET_BYTES,
                                 HL_RO_CACHE_DEFAULT_MAX_AGE_SEC,
                                 HL_RO_CACHE_DEFAULT_PRUNE_INTERVAL_SEC);
    assert(unsetenv("HL_RO_CACHE_DIR") == 0);
    if (saved_home[0]) assert(setenv("HOME", saved_home, 1) == 0);
    else assert(unsetenv("HOME") == 0);
    ro_cache_reset_for_test();

    (void)chmod(ro_probe, 0700);
    cleanup_dir_entries(prune_dir);
    cleanup_dir_entries(override_dir);
    cleanup_dir_entries(expected_same_vol);
    cleanup_dir_entries(fake_same_vol);
    cleanup_dir_entries(ro_probe);
    cleanup_dir_entries(expected_home);
    char tmp_sub[PATH_MAX];
    path_join2(tmp_sub, sizeof(tmp_sub), fake_home, "Library/Caches/waycompose");
    (void)rmdir(tmp_sub);
    path_join2(tmp_sub, sizeof(tmp_sub), fake_home, "Library/Caches");
    (void)rmdir(tmp_sub);
    path_join2(tmp_sub, sizeof(tmp_sub), fake_home, "Library");
    (void)rmdir(tmp_sub);
    (void)rmdir(fake_home);
    cleanup_dir_entries(tmp_root);
    puts("shared-access-check: same-volume probe, override precedence, LRU byte-cap pruning, and 14-day expiry passed");
}

static void test_pty_libvte_and_kpty_flows(void) {
    /* Verify both Linux terminal-emulator PTY contracts that hl emulates:
     * (1) GNOME Console (kgx/libvte): posix_openpt(O_NONBLOCK|O_CLOEXEC) +
     *     TIOCPKT + pre-slave poll() must NOT return POLLHUP + non-blocking
     *     read() must return EAGAIN + fork() -> setsid() -> TIOCGPTPEER ->
     *     TIOCSCTTY -> dup2(0/1/2) -> shell execution + TIOCPKT_DATA read +
     *     post-exit POLLHUP.
     * (2) KDE Konsole (KPty/KPtyDevice): posix_openpt + TIOCGPTN + TIOCSPTLCK +
     *     statfs("/dev/pts/N") DEVPTS_SUPER_MAGIC + open("/dev/pts/N") +
     *     tcsetpgrp + epoll + FIONREAD + read/write round-trip. */
    const char *shell = (access("/bin/bash", X_OK) == 0) ? "/bin/bash" : "/bin/sh";

    /* --- Flow 1: libvte / GNOME Console (kgx) --- */
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    assert(master >= 0);
    int one = 1;
    assert(ioctl(master, TIOCPKT, &one) == 0);
    assert(grantpt(master) == 0);
    assert(unlockpt(master) == 0);

    struct pollfd pre_pfd = { .fd = master, .events = POLLIN | POLLPRI | POLLHUP, .revents = 0 };
    assert(poll(&pre_pfd, 1, 0) == 0);
    assert((pre_pfd.revents & POLLHUP) == 0);
    char pre_buf[16];
    errno = 0;
    assert(read(master, pre_buf, sizeof(pre_buf)) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        if (setsid() < 0) _exit(10);
        int slave = ioctl(master, TIOCGPTPEER, O_RDWR | O_CLOEXEC);
        if (slave < 0) _exit(11);
        if (ioctl(slave, TIOCSCTTY, 0) < 0) _exit(12);
        if (tcgetpgrp(slave) != getpgrp()) _exit(13);
        if (dup2(slave, 0) != 0 || dup2(slave, 1) != 1 || dup2(slave, 2) != 2) _exit(14);
        close(slave);
        close(master);
        char *const argv[] = { (char *)shell, "-c", "printf 'VTE_OK\\n'; read line; printf 'ECHO:%s\\n' \"$line\"", NULL };
        execv(shell, argv);
        _exit(127);
    }

    char out[512];
    size_t out_len = 0;
    int saw_vte_ok = 0;
    int sent_input = 0;
    int saw_echo = 0;
    int saw_hup = 0;
    for (int iter = 0; iter < 200 && !saw_hup; iter++) {
        struct pollfd pfd = { .fd = master, .events = POLLIN | POLLPRI | POLLHUP, .revents = 0 };
        int pr = poll(&pfd, 1, 50);
        assert(pr >= 0);
        if (pr == 0) continue;
        if (pfd.revents & (POLLIN | POLLPRI)) {
            unsigned char pkt[256];
            ssize_t nr = read(master, pkt, sizeof(pkt));
            if (nr > 1 && pkt[0] == TIOCPKT_DATA) {
                size_t chunk = (size_t)(nr - 1);
                if (out_len + chunk < sizeof(out) - 1) {
                    memcpy(out + out_len, pkt + 1, chunk);
                    out_len += chunk;
                    out[out_len] = '\0';
                }
                if (!saw_vte_ok && strstr(out, "VTE_OK")) {
                    saw_vte_ok = 1;
                    if (!sent_input) {
                        const char *cmd = "hello_pty\n";
                        assert(write(master, cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
                        sent_input = 1;
                    }
                }
                if (strstr(out, "ECHO:hello_pty"))
                    saw_echo = 1;
            }
        }
        if ((pfd.revents & POLLHUP) && saw_echo)
            saw_hup = 1;
    }
    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid);
    assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    assert(saw_vte_ok && saw_echo && saw_hup);
    assert(close(master) == 0);

    /* --- Flow 2: KPty / KPtyDevice / Konsole --- */
    master = posix_openpt(O_RDWR | O_NOCTTY);
    assert(master >= 0);
    unsigned int ptn = 0;
    assert(ioctl(master, TIOCGPTN, &ptn) == 0);
    int zero = 0;
    assert(ioctl(master, TIOCSPTLCK, &zero) == 0);
    char pts_path[64];
    snprintf(pts_path, sizeof(pts_path), "/dev/pts/%u", ptn);
    struct statfs sfs;
    assert(statfs(pts_path, &sfs) == 0 && sfs.f_type == 0x1cd1);
    int slave = open(pts_path, O_RDWR | O_NOCTTY);
    assert(slave >= 0);
    assert(fcntl(master, F_SETFD, FD_CLOEXEC) == 0);
    assert(fcntl(slave, F_SETFD, FD_CLOEXEC) == 0);
    assert(fcntl(master, F_SETFL, O_NONBLOCK) == 0);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    assert(ep >= 0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = master };
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, master, &ev) == 0);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        if (setsid() < 0) _exit(20);
        if (ioctl(slave, TIOCSCTTY, 0) < 0) _exit(21);
        if (tcsetpgrp(slave, getpid()) < 0) _exit(22);
        if (dup2(slave, 0) != 0 || dup2(slave, 1) != 1 || dup2(slave, 2) != 2) _exit(23);
        close(slave);
        close(master);
        char *const argv[] = { (char *)shell, "-c", "printf 'KPTY_OK\\n'; read x; printf 'GOT:%s\\n' \"$x\"", NULL };
        execv(shell, argv);
        _exit(127);
    }
    assert(close(slave) == 0);

    out_len = 0;
    out[0] = '\0';
    int saw_kpty_ok = 0;
    int saw_got = 0;
    sent_input = 0;
    for (int iter = 0; iter < 200 && !saw_got; iter++) {
        struct epoll_event rev[4];
        int n = epoll_wait(ep, rev, 4, 50);
        assert(n >= 0);
        if (n == 0) continue;
        int avail = 0;
        assert(ioctl(master, FIONREAD, &avail) == 0);
        if (avail > 0) {
            char buf[256];
            size_t want = (size_t)avail < sizeof(buf) ? (size_t)avail : sizeof(buf);
            ssize_t nr = read(master, buf, want);
            if (nr > 0 && out_len + (size_t)nr < sizeof(out) - 1) {
                memcpy(out + out_len, buf, (size_t)nr);
                out_len += (size_t)nr;
                out[out_len] = '\0';
            }
            if (!saw_kpty_ok && strstr(out, "KPTY_OK")) {
                saw_kpty_ok = 1;
                if (!sent_input) {
                    const char *cmd = "konsole_ok\n";
                    assert(write(master, cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
                    sent_input = 1;
                }
            }
            if (strstr(out, "GOT:konsole_ok"))
                saw_got = 1;
        }
    }
    assert(waitpid(pid, &wstatus, 0) == pid);
    assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    assert(saw_kpty_ok && saw_got);
    assert(close(ep) == 0);
    assert(close(master) == 0);
    puts("shared-access-check: libvte (TIOCPKT/TIOCGPTPEER/pre-slave poll) and KPty (TIOCGPTN/DEVPTS/epoll/FIONREAD) PTY flows passed");
}

int main(int argc, char **argv) {
    int run_pty = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-pty") == 0) run_pty = 0;
    }
    add_view(1,LINUX_PROT_READ|LINUX_PROT_WRITE,0x1000);
    assert(hl_wc_fault_matches(0x1000,0x201000));
    assert(hl_wc_fault_matches(0x1fff,0x201fff));
    assert(!hl_wc_fault_matches(0x1000,0x202000));
    assert(!hl_wc_fault_matches(0x2000,0x202000));
    pthread_t thread;assert(!pthread_create(&thread,NULL,reader,NULL));
    pthread_mutex_lock(&gate_lock);
    while (!acquired) pthread_cond_wait(&gate,&gate_lock);
    assert(!hl_wc_unmap(&guest,0x1000,4096));
    assert(!views && retained && released==0 && unmapped==1);
    assert(!hl_wc_fault_matches(0x1000,0x201000));
    assert(hl_wc_ipa_busy(0x201000,4096));
    removed=1;pthread_cond_broadcast(&gate);pthread_mutex_unlock(&gate_lock);
    assert(!pthread_join(thread,NULL));
    assert(released==1 && !retained && !hl_wc_ipa_busy(0x201000,4096));

    add_view(0,LINUX_PROT_READ,0x3000); /* Genuine O_RDONLY-style native view. */
    hl_wc_access_scope scope;hl_wc_access_begin(&scope);
    int found;uint64_t avail;
    assert(hl_wc_resolve(0x3000,&avail,0,&found) && found);
    assert(!hl_wc_resolve(0x3000,&avail,1,&found) && found); /* EFAULT, no fallback. */
    assert(!hl_wc_protect(&guest,0x3000,4096,0));
    assert(!hl_wc_resolve(0x3000,&avail,0,&found) && found);
    assert(!hl_wc_resolve(0x3000,&avail,1,&found) && found);
    assert(hl_wc_protect(&guest,0x3000,4096,LINUX_PROT_WRITE)==-EACCES);
    hl_wc_access_end(&scope);
    assert(!hl_wc_unmap(&guest,0x3000,4096));assert(released==2);

    add_view(1,LINUX_PROT_READ,0x5000);
    assert(!hl_wc_resolve(0x5000,&avail,0,&found) && found); /* No raw pointer without scope. */
    hl_wc_access_begin(&scope);
    assert(!hl_wc_resolve(0x5000,&avail,1,&found) && found);
    assert(!hl_wc_protect(&guest,0x5000,4096,LINUX_PROT_READ|LINUX_PROT_WRITE));
    assert(hl_wc_resolve(0x5000,&avail,1,&found) && found);
    assert(!hl_wc_unmap(&guest,0x5000,4096));assert(released==2);
    hl_wc_access_end(&scope);assert(released==3 && !retained);

    /* Audit #6: NULL found pointer, wrapping IPA/protect/unmap ranges. */
    add_view(1,LINUX_PROT_READ|LINUX_PROT_WRITE,0x7000);
    hl_wc_access_begin(&scope);
    assert(hl_wc_resolve(0x7000,&avail,0,NULL) != NULL);
    assert(hl_wc_ipa_busy(0x207000, UINT64_MAX) == 1);
    assert(hl_wc_protect(&guest, UINT64_MAX - 0xfffULL, 0x2000ULL, LINUX_PROT_READ) == -EINVAL);
    assert(hl_wc_protect(&guest, UINT64_MAX - 0x100ULL, 0x100ULL, LINUX_PROT_READ) == -EINVAL);
    assert(hl_wc_unmap(&guest, UINT64_MAX - 0xfffULL, 0x2000ULL) == -EINVAL);
    hl_wc_access_end(&scope);
    assert(!hl_wc_unmap(&guest,0x7000,4096));assert(released==4 && !retained);
    puts("shared-access-check: concurrent unmap/pinned completion, overflow guards and read-only/PROT_NONE denial passed");
    test_ro_cache();
    test_ro_cache_probe_and_pruning();
    if (run_pty) test_pty_libvte_and_kpty_flows();
    return 0;
}
