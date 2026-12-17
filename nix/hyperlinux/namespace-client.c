/* Linux namespace semantics as Firefox's sandbox uses them. Every check is
 * Linux behavior: this client must pass unchanged as an unprivileged user on
 * native Linux and inside Hyper Linux. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { fprintf(stderr, "namespace line %d: %s errno=%d\n", __LINE__, #t, errno); _exit(10); } } while (0)
#define FAILS(call, err) do { errno = 0; long rc_ = (long)(call); \
    if (rc_ != -1 || errno != (err)) { fprintf(stderr, "namespace line %d: %s -> %ld errno=%d want %d\n", __LINE__, #call, rc_, errno, err); _exit(11); } } while (0)

static const char *ns_types[] = { "user", "pid", "net", "ipc", "mnt", "uts", "cgroup" };
#define NTYPES 7
static char self_path[4096];
static uid_t uid0;
static gid_t gid0;
static char tmpdir[256];

static void links(char out[NTYPES][64]) {
    for (int i = 0; i < NTYPES; i++) {
        char p[64];
        snprintf(p, sizeof(p), "/proc/self/ns/%s", ns_types[i]);
        ssize_t n = readlink(p, out[i], 63);
        CHECK(n > 0);
        out[i][n] = 0;
    }
}

static void wait_ok(pid_t pid, const char *what) {
    int st;
    CHECK(waitpid(pid, &st, 0) == pid);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) {
        fprintf(stderr, "%s: child status 0x%x\n", what, st);
        _exit(12);
    }
}

static void write_file(const char *path, const char *text, int want_errno) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { CHECK(want_errno && errno == want_errno); return; }
    ssize_t n = write(fd, text, strlen(text));
    if (want_errno) { CHECK(n == -1 && errno == want_errno); }
    else CHECK(n == (ssize_t)strlen(text));
    close(fd);
}

static void read_file(const char *path, char *buf, size_t len) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, len - 1);
    CHECK(n >= 0);
    buf[n] = 0;
    close(fd);
}

static void caps_get(uint64_t *eff, uint64_t *prm) {
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    CHECK(syscall(SYS_capget, &h, d) == 0);
    *eff = d[0].effective | ((uint64_t)d[1].effective << 32);
    *prm = d[0].permitted | ((uint64_t)d[1].permitted << 32);
}

static long caps_set(uint64_t eff, uint64_t prm) {
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {
        { (uint32_t)eff, (uint32_t)prm, 0 }, { (uint32_t)(eff >> 32), (uint32_t)(prm >> 32), 0 } };
    return syscall(SYS_capset, &h, d);
}

#define BIT(c) (1ULL << (c))

/* SandboxLaunch::ForkWithFlags: glibc clone() on a caller stack, the child
 * longjmps back onto its copy of the parent frame. */
static uintptr_t child_sp;
static uint8_t *stack_lo, *stack_hi;
static int clone_callee(void *arg) {
    volatile int here = 0;
    child_sp = (uintptr_t)&here;
    longjmp(*(jmp_buf *)arg, 1);
}
/* Like Firefox's DoClone: the mini stack lives in a deeper frame than the
 * setjmp context, so the child's longjmp goes to an outer frame (glibc's
 * __longjmp_chk refuses the opposite direction). */
__attribute__((noinline)) static pid_t do_clone(int flags, jmp_buf *ctx) {
    _Alignas(16) uint8_t stack[16384];
    stack_lo = stack; stack_hi = stack + sizeof(stack);
    return clone(clone_callee, stack + sizeof(stack), flags, ctx);
}
static pid_t fork_with_flags(int flags) {
    jmp_buf ctx;
    if (setjmp(ctx) == 0) return do_clone(flags | SIGCHLD, &ctx);
    return 0;
}

/* SandboxInfo::CanCreateUserNamespace, verbatim in effect. */
static void firefox_probe(void) {
    static const char *const paths[] = { "/proc/self/ns/user", "/proc/self/ns/pid",
                                         "/proc/self/ns/net", "/proc/self/ns/ipc" };
    for (int i = 0; i < 4; i++) CHECK(access(paths[i], F_OK) == 0);
    pid_t pid = (pid_t)syscall(SYS_clone, SIGCHLD | CLONE_NEWUSER, 0, 0, 0, 0);
    CHECK(pid >= 0);
    if (pid == 0) {
        int rv = unshare(CLONE_NEWPID);
        _exit(rv == 0 ? 0 : 1);
    }
    wait_ok(pid, "probe");
    puts("NS firefox user namespace probe PASS");
}

static void ns_files(void) {
    char a[NTYPES][64], b[NTYPES][64];
    links(a); links(b);
    for (int i = 0; i < NTYPES; i++) {
        char want[16];
        snprintf(want, sizeof(want), "%s:[", ns_types[i]);
        CHECK(!strncmp(a[i], want, strlen(want)) && a[i][strlen(a[i]) - 1] == ']');
        CHECK(!strcmp(a[i], b[i]));
        char p[64];
        snprintf(p, sizeof(p), "/proc/self/ns/%s", ns_types[i]);
        struct stat st, lst;
        CHECK(stat(p, &st) == 0 && lstat(p, &lst) == 0);
        CHECK(S_ISLNK(lst.st_mode));
        CHECK((unsigned long long)st.st_ino == strtoull(strchr(a[i], '[') + 1, NULL, 10));
        for (int j = 0; j < i; j++) CHECK(strcmp(strchr(a[i], '['), strchr(a[j], '[')));
    }
    FAILS(access("/proc/self/ns/none", F_OK), ENOENT);
    char buf[128];
    read_file("/proc/self/uid_map", buf, sizeof(buf));
    unsigned f, l, c;
    CHECK(sscanf(buf, "%u %u %u", &f, &l, &c) == 3 && f == 0 && l == 0 && c == 4294967295U);
    read_file("/proc/self/setgroups", buf, sizeof(buf));
    CHECK(!strcmp(buf, "allow\n"));
    /* Initial namespace: an unprivileged writer has nothing to write. */
    write_file("/proc/self/uid_map", "0 0 1\n", EPERM);
    FAILS(open("/proc/self/setgroups", O_WRONLY), EACCES);
    uint64_t eff, prm;
    caps_get(&eff, &prm);
    CHECK(eff == 0 && prm == 0);
    FAILS(chroot("/"), EPERM);
    FAILS(sethostname("x", 1), EPERM);
    FAILS(unshare(CLONE_NEWNET), EPERM);
    FAILS(syscall(SYS_clone, SIGCHLD | CLONE_NEWUSER | CLONE_FS, 0, 0, 0, 0), EINVAL);
    puts("NS proc ns links, initial maps and refusals PASS");
}

static void *sleeper(void *arg) { (void)arg; pause(); return NULL; }

static void unshare_threads(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        pthread_t t;
        CHECK(pthread_create(&t, NULL, sleeper, NULL) == 0);
        FAILS(unshare(CLONE_NEWUSER), EINVAL);
        _exit(0);
    }
    wait_ok(pid, "threads");
    puts("NS unshare user namespace refuses a multithreaded caller PASS");
}

static void map_identity(void) {
    char text[64];
    /* Before the maps: overflow ids, full capabilities. */
    CHECK(getuid() == 65534 && getgid() == 65534 && geteuid() == 65534);
    char path[300];
    snprintf(path, sizeof(path), "%s/owned", tmpdir);
    struct stat st;
    CHECK(stat(path, &st) == 0 && st.st_uid == 65534);
    char buf[128];
    read_file("/proc/self/uid_map", buf, sizeof(buf));
    CHECK(buf[0] == 0);
    uint64_t eff, prm;
    caps_get(&eff, &prm);
    CHECK(eff == prm && (eff & BIT(CAP_SYS_ADMIN)) && (eff & BIT(CAP_SYS_CHROOT)) &&
          (eff & BIT(CAP_SETUID)) && (eff & BIT(CAP_NET_ADMIN)));
    /* uid_map: syntax first, then an id that is not ours, then ours, once. */
    write_file("/proc/self/uid_map", "garbage\n", EINVAL);
    snprintf(text, sizeof(text), "%u %u 1\n", (unsigned)uid0, (unsigned)uid0 + 1);
    write_file("/proc/self/uid_map", text, EPERM);
    snprintf(text, sizeof(text), "%u %u 2\n", (unsigned)uid0, (unsigned)uid0);
    write_file("/proc/self/uid_map", text, EPERM);
    snprintf(text, sizeof(text), "%u %u 1\n", (unsigned)uid0, (unsigned)uid0);
    write_file("/proc/self/uid_map", text, 0);
    write_file("/proc/self/uid_map", text, EPERM);
    /* gid_map needs setgroups denied first. */
    snprintf(text, sizeof(text), "%u %u 1\n", (unsigned)gid0, (unsigned)gid0);
    write_file("/proc/self/gid_map", text, EPERM);
    write_file("/proc/self/setgroups", "deny", 0);
    write_file("/proc/self/gid_map", text, 0);
    write_file("/proc/self/setgroups", "allow", EPERM);
    read_file("/proc/self/setgroups", buf, sizeof(buf));
    CHECK(!strcmp(buf, "deny\n"));
    read_file("/proc/self/uid_map", buf, sizeof(buf));
    unsigned f, l, c;
    CHECK(sscanf(buf, "%u %u %u", &f, &l, &c) == 3 && f == uid0 && l == uid0 && c == 1);
    CHECK(getuid() == uid0 && getgid() == gid0);
    CHECK(stat(path, &st) == 0 && st.st_uid == uid0);
    FAILS(setgroups(0, NULL), EPERM);
}

/* The chroot helper: a CLONE_FS sibling chroots both processes. */
static void chroot_helper(void) {
    char held_path[300];
    snprintf(held_path, sizeof(held_path), "%s/owned", tmpdir);
    int held = open(held_path, O_RDONLY);
    CHECK(held >= 0);
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    mode_t old = umask(022);
    pid_t helper = fork_with_flags(CLONE_FS);
    CHECK(helper >= 0);
    if (helper == 0) {
        close(sv[0]);
        CHECK(caps_set(BIT(CAP_SYS_CHROOT), BIT(CAP_SYS_CHROOT)) == 0);
        umask(077);
        char cmd;
        CHECK(read(sv[1], &cmd, 1) == 1 && cmd == 'C');
        CHECK(chroot("/proc/self/fdinfo") == 0);
        CHECK(chdir("/") == 0);
        CHECK(caps_set(0, 0) == 0);
        CHECK(write(sv[1], "O", 1) == 1);
        _exit(0);
    }
    close(sv[1]);
    /* The helper shares our fs struct: its umask is ours. */
    CHECK(write(sv[0], "C", 1) == 1);
    char reply;
    CHECK(read(sv[0], &reply, 1) == 1 && reply == 'O');
    wait_ok(helper, "chroot helper");
    CHECK(umask(old) == 077);
    /* The root is the helper's /proc/<pid>/fdinfo and the helper is gone:
     * every lookup fails ESRCH; only stat("/") and getcwd() still answer.
     * Descriptors opened before keep working. */
    FAILS(open(held_path, O_RDONLY), ESRCH);
    FAILS(open("/proc/self/maps", O_RDONLY), ESRCH);
    FAILS(open("/etc/passwd", O_RDONLY), ESRCH);
    FAILS(open("owned", O_RDONLY), ESRCH);
    FAILS(open("/", O_RDONLY | O_DIRECTORY), ESRCH);
    FAILS(access("/", F_OK), ESRCH);
    FAILS(mkdir("/d", 0700), ESRCH);
    struct stat st;
    FAILS(stat("/dev/null", &st), ESRCH);
    CHECK(stat("/", &st) == 0 && S_ISDIR(st.st_mode));
    char cwd[64];
    CHECK(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, "/"));
    char b;
    CHECK(pread(held, &b, 1, 0) == 1 && b == 'x');
    close(held);
    close(sv[0]);
}

static void netns_checks(const char *abstract_name, const char *fs_sock) {
    /* A fresh netns: only "lo", and it is down. */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s >= 0);
    struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(1) };
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    FAILS(connect(s, (struct sockaddr *)&in, sizeof(in)), ENETUNREACH);
    close(s);
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(s >= 0);
    in.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&in, sizeof(in)) == 0 && listen(s, 4) == 0);
    FAILS(accept(s, NULL, NULL), EAGAIN);
    close(s);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(u >= 0);
    in.sin_port = htons(9);
    FAILS(sendto(u, "x", 1, 0, (struct sockaddr *)&in, sizeof(in)), ENETUNREACH);
    FAILS(connect(u, (struct sockaddr *)&in, sizeof(in)), ENETUNREACH);
    close(u);
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(s6 >= 0);
    struct sockaddr_in6 in6 = { .sin6_family = AF_INET6, .sin6_port = htons(1) };
    in6.sin6_addr = in6addr_loopback;
    FAILS(connect(s6, (struct sockaddr *)&in6, sizeof(in6)), EADDRNOTAVAIL);
    in6.sin6_port = 0;
    FAILS(bind(s6, (struct sockaddr *)&in6, sizeof(in6)), EADDRNOTAVAIL);
    in6.sin6_addr = in6addr_any;
    CHECK(bind(s6, (struct sockaddr *)&in6, sizeof(in6)) == 0);
    close(s6);
    u = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(u >= 0);
    in6.sin6_addr = in6addr_loopback; in6.sin6_port = htons(9);
    FAILS(sendto(u, "x", 1, 0, (struct sockaddr *)&in6, sizeof(in6)), EADDRNOTAVAIL);
    close(u);
    /* Abstract names belong to the network namespace. */
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    size_t alen = strlen(abstract_name);
    memcpy(un.sun_path + 1, abstract_name, alen);
    socklen_t ulen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + alen);
    int a = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(a >= 0);
    FAILS(connect(a, (struct sockaddr *)&un, ulen), ECONNREFUSED);
    close(a);
    a = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(a >= 0 && bind(a, (struct sockaddr *)&un, ulen) == 0);
    close(a);
    /* Filesystem sockets are unaffected. */
    struct sockaddr_un fsun = { .sun_family = AF_UNIX };
    CHECK(strlen(fs_sock) < sizeof(fsun.sun_path));
    memcpy(fsun.sun_path, fs_sock, strlen(fs_sock) + 1);
    int f = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(f >= 0 && connect(f, (struct sockaddr *)&fsun, sizeof(fsun)) == 0);
    close(f);
}

static void ipcns_checks(key_t key, int parent_id) {
    FAILS(shmget(key, 4096, 0600), ENOENT);
    int id = shmget(key, 4096, IPC_CREAT | 0600);
    CHECK(id >= 0 && id != parent_id);
    FAILS(shmat(parent_id, NULL, 0), EINVAL);
    char *p = shmat(id, NULL, 0);
    CHECK(p != (void *)-1);
    strcpy(p, "child");
    CHECK(shmget(key, 4096, 0600) == id);
    FAILS(shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600), EEXIST);
    CHECK(shmdt(p) == 0 && shmctl(id, IPC_RMID, NULL) == 0);
}

static void after_exec(char **argv) {
    char now[NTYPES][64];
    links(now);
    for (int i = 0; i < NTYPES; i++) CHECK(!strcmp(now[i], argv[2 + i]));
    CHECK(getuid() == (uid_t)strtoul(argv[9], NULL, 10));
    uint64_t eff, prm;
    caps_get(&eff, &prm);
    /* A non-root uid inside the namespace: exec clears the capabilities. */
    CHECK(eff == 0 && prm == 0);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(1) };
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    FAILS(connect(s, (struct sockaddr *)&in, sizeof(in)), ENETUNREACH);
    _exit(0);
}

static int seccomp_unshare_eperm(unsigned flags) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unshare, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
    struct sock_fprog prog = { 4, f };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
}

/* The sandboxed child: clone(NEWUSER|NEWIPC|NEWNET) on a caller stack. */
static void sandbox(const char *abstract_name, const char *fs_sock, key_t key, int shm_id) {
    char parent[NTYPES][64];
    links(parent);
    pid_t pid = fork_with_flags(CLONE_NEWUSER | CLONE_NEWIPC | CLONE_NEWNET);
    CHECK(pid >= 0);
    if (pid) { wait_ok(pid, "sandbox"); return; }

    CHECK(child_sp >= (uintptr_t)stack_lo && child_sp < (uintptr_t)stack_hi);
    char mine[NTYPES][64];
    links(mine);
    for (int i = 0; i < NTYPES; i++) {
        int fresh = i == 0 || i == 2 || i == 3; /* user, net, ipc */
        CHECK(fresh ? strcmp(mine[i], parent[i]) != 0 : strcmp(mine[i], parent[i]) == 0);
    }
    puts("NS clone on caller stack into new user/net/ipc namespaces PASS");
    map_identity();
    puts("NS uid_map gid_map setgroups and capabilities PASS");
    netns_checks(abstract_name, fs_sock);
    puts("NS network namespace loopback down and abstract names PASS");
    ipcns_checks(key, shm_id);
    puts("NS IPC namespace SysV keys PASS");

    /* Inherited by fork; exec keeps namespaces and clears capabilities. */
    pid_t f = fork();
    CHECK(f >= 0);
    if (f == 0) {
        char now[NTYPES][64];
        links(now);
        for (int i = 0; i < NTYPES; i++) CHECK(!strcmp(now[i], mine[i]));
        CHECK(getuid() == uid0);
        uint64_t eff, prm;
        caps_get(&eff, &prm);
        CHECK(eff & BIT(CAP_SYS_ADMIN));
        char uidtext[16];
        snprintf(uidtext, sizeof(uidtext), "%u", (unsigned)uid0);
        char *args[] = { self_path, "--after-exec", mine[0], mine[1], mine[2], mine[3],
                         mine[4], mine[5], mine[6], uidtext, NULL };
        execv(self_path, args);
        _exit(20);
    }
    wait_ok(f, "fork+exec");
    puts("NS namespaces survive fork and exec, exec clears capabilities PASS");

    /* UTS and mount namespaces owned by this user namespace. */
    f = fork();
    CHECK(f >= 0);
    if (f == 0) {
        CHECK(unshare(CLONE_NEWUTS | CLONE_NEWNS) == 0);
        CHECK(sethostname("hlns", 4) == 0);
        struct utsname u;
        CHECK(uname(&u) == 0 && !strcmp(u.nodename, "hlns"));
        char now[NTYPES][64];
        links(now);
        CHECK(strcmp(now[4], mine[4]) && strcmp(now[5], mine[5]));
        _exit(0);
    }
    wait_ok(f, "uts");
    struct utsname u;
    CHECK(uname(&u) == 0 && strcmp(u.nodename, "hlns"));
    puts("NS UTS and mount namespaces PASS");

    /* pid namespace: the first child is init; wait and kill cross it. */
    f = fork();
    CHECK(f >= 0);
    if (f == 0) {
        CHECK(unshare(CLONE_NEWPID) == 0);
        FAILS(unshare(CLONE_NEWPID), EINVAL);
        pthread_t t;
        CHECK(pthread_create(&t, NULL, sleeper, NULL) == EINVAL);
        pid_t me = getpid();
        int sv[2];
        CHECK(pipe(sv) == 0);
        pid_t init = fork();
        CHECK(init > 0 || init == 0);
        if (init == 0) {
            CHECK(getpid() == 1 && getppid() == 0);
            pid_t d = fork();
            CHECK(d >= 0);
            if (d == 0) { CHECK(getpid() == 2 && getppid() == 1); pause(); _exit(0); }
            CHECK(d == 2 && kill(d, 0) == 0 && kill(d, SIGKILL) == 0);
            int st;
            CHECK(waitpid(d, &st, 0) == d && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
            _exit(7);
        }
        CHECK(getpid() == me && init != 1 && kill(init, 0) == 0);
        int st;
        CHECK(waitpid(init, &st, 0) == init && WIFEXITED(st) && WEXITSTATUS(st) == 7);
        /* Its init is gone: the namespace takes no new members. */
        FAILS(fork(), ENOMEM);
        _exit(0);
    }
    wait_ok(f, "pidns");
    puts("NS pid namespace init, wait and kill across the boundary PASS");

    /* Firefox order: no_new_privs, then seccomp with TSYNC; inherited. */
    f = fork();
    CHECK(f >= 0);
    if (f == 0) {
        CHECK(seccomp_unshare_eperm(0) == 0); /* CAP_SYS_ADMIN here, no NNP needed */
        _exit(0);
    }
    wait_ok(f, "seccomp cap");
    /* chroot needs CAP_SYS_CHROOT in the caller's user namespace. */
    f = fork();
    CHECK(f >= 0);
    if (f == 0) { CHECK(caps_set(0, 0) == 0); FAILS(chroot("/"), EPERM); _exit(0); }
    wait_ok(f, "chroot cap");
    chroot_helper();
    puts("NS CLONE_FS chroot helper confines the sandboxed process PASS");
    uint64_t eff, prm;
    CHECK(caps_set(0, 0) == 0);
    caps_get(&eff, &prm);
    CHECK(eff == 0 && prm == 0);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    CHECK(seccomp_unshare_eperm(SECCOMP_FILTER_FLAG_TSYNC) == 0);
    FAILS(unshare(CLONE_NEWNET), EPERM);
    f = fork();
    CHECK(f >= 0);
    if (f == 0) { FAILS(unshare(CLONE_NEWUTS), EPERM); _exit(0); }
    wait_ok(f, "seccomp fork");
    puts("NS no_new_privs and seccomp TSYNC after namespace setup PASS");
    _exit(0);
}

int main(int argc, char **argv) {
    alarm(60);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 10 && !strcmp(argv[1], "--after-exec")) after_exec(argv);
    snprintf(self_path, sizeof(self_path), "%s", argv[0]);
    uid0 = getuid(); gid0 = getgid();
    const char *t = getenv("TMPDIR");
    snprintf(tmpdir, sizeof(tmpdir), "%s/hl-ns-%d", t && *t ? t : "/tmp", (int)getpid());
    CHECK(mkdir(tmpdir, 0700) == 0);
    char path[300];
    snprintf(path, sizeof(path), "%s/owned", tmpdir);
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1);
    close(fd);

    ns_files();
    firefox_probe();
    unshare_threads();

    /* Init-namespace endpoints the sandbox must or must not reach. */
    char abstract_name[64];
    snprintf(abstract_name, sizeof(abstract_name), "hl-ns-test-%d", (int)getpid());
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    memcpy(un.sun_path + 1, abstract_name, strlen(abstract_name));
    int la = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(la >= 0 && bind(la, (struct sockaddr *)&un,
        (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(abstract_name))) == 0 &&
        listen(la, 4) == 0);
    char fs_sock[300];
    snprintf(fs_sock, sizeof(fs_sock), "%s/sock", tmpdir);
    struct sockaddr_un fsun = { .sun_family = AF_UNIX };
    CHECK(strlen(fs_sock) < sizeof(fsun.sun_path));
    memcpy(fsun.sun_path, fs_sock, strlen(fs_sock) + 1);
    int lf = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(lf >= 0 && bind(lf, (struct sockaddr *)&fsun, sizeof(fsun)) == 0 && listen(lf, 4) == 0);
    /* Guest pids repeat across runs; pick a fresh key each time. */
    key_t key = 0;
    int shm_id = -1;
    for (int i = 0; i < 64 && shm_id < 0; i++) {
        uint32_t r;
        int rfd = open("/dev/urandom", O_RDONLY);
        CHECK(rfd >= 0 && read(rfd, &r, sizeof(r)) == (ssize_t)sizeof(r));
        close(rfd);
        key = (key_t)((r & 0x7fffffff) | 1);
        shm_id = shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600);
        CHECK(shm_id >= 0 || errno == EEXIST);
    }
    CHECK(shm_id >= 0);
    char *p = shmat(shm_id, NULL, 0);
    CHECK(p != (void *)-1);
    strcpy(p, "parent");

    sandbox(abstract_name, fs_sock, key, shm_id);

    CHECK(!strcmp(p, "parent"));
    CHECK(shmdt(p) == 0 && shmctl(shm_id, IPC_RMID, NULL) == 0);
    close(la); close(lf);
    unlink(fs_sock); unlink(path); rmdir(tmpdir);
    puts("NS ALL PASS");
    return 0;
}
