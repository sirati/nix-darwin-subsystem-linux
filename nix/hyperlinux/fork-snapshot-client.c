/* Linux fork snapshot semantics under concurrent and later parent writes. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <signal.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CHECK(t) do { if (!(t)) { fprintf(stderr, "fork-snapshot line %d: %s errno=%d\n", __LINE__, #t, errno); exit(1); } } while (0)
static volatile uint64_t heap_word = 1;
static _Atomic uint64_t counter;
static _Atomic int stop;
static void *spin(void *arg) { (void)arg; while (!atomic_load(&stop)) atomic_fetch_add(&counter, 1); return NULL; }
/* Parent writes after fork must not reach the child, from any CPU path. */
static void later_writes(void) {
    uint64_t *anon = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(anon != MAP_FAILED);
    for (int i = 0; i < (1 << 20) / 8; i += 512) anon[i] = 7;
    int go[2], done[2]; CHECK(pipe(go) == 0 && pipe(done) == 0);
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        char b; CHECK(read(go[0], &b, 1) == 1);
        for (int i = 0; i < (1 << 20) / 8; i += 512) if (anon[i] != 7) { fprintf(stderr, "anon[%d]=%llu\n", i, (unsigned long long)anon[i]); _exit(3); }
        if (heap_word != 1) _exit(4);
        anon[0] = 99; heap_word = 99;
        CHECK(write(done[1], "d", 1) == 1); _exit(0);
    }
    for (int i = 0; i < (1 << 20) / 8; i += 512) anon[i] = 8;
    heap_word = 2;
    CHECK(write(go[1], "g", 1) == 1);
    char b; CHECK(read(done[0], &b, 1) == 1);
    int status; CHECK(waitpid(child, &status, 0) == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status)) { fprintf(stderr, "later-writes child status 0x%x\n", status); exit(1); }
    CHECK(anon[0] == 8 && heap_word == 2);
    puts("FORK later parent writes invisible to child and child writes private PASS");
}
/* A forking thread with a running sibling: the child sees one frozen value. */
static void threaded(void) {
    pthread_t t; CHECK(pthread_create(&t, NULL, spin, NULL) == 0);
    while (atomic_load(&counter) < 1000) ;
    pid_t child = fork();
    if (child < 0) { fprintf(stderr, "FORK threaded fork errno=%d\n", errno); atomic_store(&stop, 1); pthread_join(t, NULL); exit(2); }
    if (!child) {
        uint64_t first = atomic_load(&counter);
        usleep(100000);
        uint64_t second = atomic_load(&counter);
        if (first != second || first < 1000) { fprintf(stderr, "child counter %llu then %llu\n", (unsigned long long)first, (unsigned long long)second); _exit(5); }
        _exit(0);
    }
    int status; CHECK(waitpid(child, &status, 0) == child);
    atomic_store(&stop, 1); CHECK(pthread_join(t, NULL) == 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status)) { fprintf(stderr, "threaded child status 0x%x\n", status); exit(1); }
    puts("FORK multithreaded parent snapshot frozen in child PASS");
}
/* File-private and PROT_NONE contents must survive two generations.
 * Repeated malloc/free in each generation also exercises the dynamic linker,
 * libc data, TLS, and the inherited allocator/page-table state. */
static void generations_and_shared(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char path[] = "hl-fork-file-XXXXXX";
    int fd = mkstemp(path); CHECK(fd >= 0); CHECK(unlink(path) == 0);
    CHECK(ftruncate(fd, (off_t)(4*page)) == 0);
    uint64_t *private = mmap(NULL, 4*page, PROT_READ|PROT_WRITE, MAP_PRIVATE, fd, 0);
    uint64_t *shared = mmap(NULL, 4*page, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(private != MAP_FAILED && shared != MAP_FAILED);
    private[0] = 11; private[2*page/8] = 19;
    CHECK(mprotect((char *)private+2*page, page, PROT_NONE) == 0);
    int id = shmget(IPC_PRIVATE, page, IPC_CREAT|0600); CHECK(id >= 0);
    uint64_t *sysv = shmat(id, NULL, 0); CHECK(sysv != (void *)-1);
    shared[0] = 21; sysv[0] = 31;
    int go[2], done[2]; CHECK(!pipe(go) && !pipe(done));
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        char b; CHECK(read(go[0], &b, 1) == 1);
        CHECK(private[0] == 11 && shared[0] == 22 && sysv[0] == 32);
        CHECK(mprotect((char *)private+2*page, page, PROT_READ|PROT_WRITE) == 0);
        CHECK(private[2*page/8] == 19);
        private[0] = 12;
        /* A fork before exec must use this child's own primary, including
         * dynamic ELF regions near interp_base and its page-table pool. */
        pid_t grandchild = fork(); CHECK(grandchild >= 0);
        if (!grandchild) {
            CHECK(private[0] == 12 && private[2*page/8] == 19);
            for (int i=0; i<128; i++) { void *p=malloc(8192+i); CHECK(p); memset(p, i, 8192+i); free(p); }
            private[0] = 13; shared[0] = 23; sysv[0] = 33;
            _exit(0);
        }
        int st; CHECK(waitpid(grandchild, &st, 0) == grandchild && WIFEXITED(st) && !WEXITSTATUS(st));
        CHECK(private[0] == 12 && shared[0] == 23 && sysv[0] == 33);
        CHECK(write(done[1], "d", 1) == 1); _exit(0);
    }
    private[0] = 14; shared[0] = 22; sysv[0] = 32;
    CHECK(write(go[1], "g", 1) == 1);
    char b; CHECK(read(done[0], &b, 1) == 1);
    int st; CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
    CHECK(private[0] == 14 && shared[0] == 23 && sysv[0] == 33);
    CHECK(mprotect((char *)private+2*page, page, PROT_READ) == 0);
    CHECK(private[2*page/8] == 19);
    CHECK(!munmap(private, 4*page) && !munmap(shared, 4*page) && !shmdt(sysv));
    CHECK(shmctl(id, IPC_RMID, NULL) == 0);
    close(fd); close(go[0]); close(go[1]); close(done[0]); close(done[1]);
    puts("FORK private file, PROT_NONE, nested dynamic fork and true shared file/SysV PASS");
}
static int read_pipe[2];
static unsigned char *read_buffer;
static _Atomic int read_started, read_interrupts;
static void *blocked_reader(void *unused) {
    (void)unused; atomic_store(&read_started, 1);
    size_t at = 0;
    while (at < (1U << 20)) {
        ssize_t n = read(read_pipe[0], read_buffer + at, (1U << 20) - at);
        if (n < 0 && errno == EINTR) { atomic_fetch_add(&read_interrupts, 1); continue; }
        CHECK(n > 0); at += (size_t)n;
    }
    return NULL;
}
/* Kernel writes through a host read must finish or park before copying. */
static void host_read_snapshot(void) {
    read_buffer = mmap(NULL, 1U << 20, PROT_READ|PROT_WRITE,
                       MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(read_buffer != MAP_FAILED); memset(read_buffer, 7, 1U << 20);
    CHECK(!pipe(read_pipe)); int go[2]; CHECK(!pipe(go));
    pthread_t worker; CHECK(!pthread_create(&worker, NULL, blocked_reader, NULL));
    while (!atomic_load(&read_started)) ;
    usleep(20000);
    pid_t child = fork();
    if (child < 0) CHECK(errno == EAGAIN);
    if (!child) {
        char b; CHECK(read(go[0], &b, 1) == 1);
        for (size_t i=0; i<(1U << 20); i++) CHECK(read_buffer[i] == 7);
        _exit(0);
    }
    unsigned char bytes[4096]; memset(bytes, 8, sizeof(bytes));
    for (size_t at=0; at<(1U << 20);) {
        ssize_t n=write(read_pipe[1], bytes, sizeof(bytes));
        if (n<0 && errno==EINTR) continue;
        CHECK(n>0); at+=(size_t)n;
    }
    CHECK(!pthread_join(worker, NULL));
    for (size_t i=0; i<(1U << 20); i++) CHECK(read_buffer[i] == 8);
    CHECK(!atomic_load(&read_interrupts));
    if (child > 0) {
        CHECK(write(go[1], "g", 1) == 1);
        int st; CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
    }
    close(read_pipe[0]); close(read_pipe[1]); close(go[0]); close(go[1]);
    CHECK(!munmap(read_buffer, 1U << 20));
    puts(child < 0 ? "FORK blocked host read refuses snapshot without guest EINTR PASS" :
         "FORK blocked host read cannot write into child's private snapshot PASS");
}
static void *child_syscall_loop(void *unused) {
    (void)unused;
    for (int i=0;i<128;i++) {CHECK(getpid()>0);usleep(100);}
    return NULL;
}
static _Thread_local uint64_t worker_tls;
static void *worker_fork(void *unused) {
    (void)unused; volatile uint64_t stack_word=0xaabbccdd;
    worker_tls=0x12345678;
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(stack_word==0xaabbccdd && worker_tls==0x12345678);
        pthread_t a,b;
        CHECK(!pthread_create(&a,NULL,child_syscall_loop,NULL));
        CHECK(!pthread_create(&b,NULL,child_syscall_loop,NULL));
        CHECK(!pthread_join(a,NULL) && !pthread_join(b,NULL));
        CHECK(stack_word==0xaabbccdd);_exit(0);
    }
    int st;CHECK(waitpid(child,&st,0)==child && WIFEXITED(st) && !WEXITSTATUS(st));
    return NULL;
}
static void worker_origin(void) {
    pthread_t worker;CHECK(!pthread_create(&worker,NULL,worker_fork,NULL));
    CHECK(!pthread_join(worker,NULL));
    puts("FORK worker caller retains TLS/EL1 frame and child can create fresh threads PASS");
}
extern char **environ;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static volatile sig_atomic_t child_seen, child_info_pid, child_info_code, child_info_status;
static void child_handler(int sig, siginfo_t *info, void *context) {
    (void)context;
    if (sig == SIGCHLD) {
        child_info_pid=info->si_pid; child_info_code=info->si_code;
        child_info_status=info->si_status; child_seen++;
    }
}
/* Wait for notification BEFORE any wait syscall. A signal-driven child
 * watcher must be woken while the guest identity remains waitable. */
static void child_notifications(void) {
    struct sigaction action={0}, old;
    action.sa_sigaction=child_handler; action.sa_flags=SA_SIGINFO|SA_RESTART;
    sigemptyset(&action.sa_mask); CHECK(!sigaction(SIGCHLD,&action,&old));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) _exit(42);
    double deadline=now()+2;
    while (!child_seen && now()<deadline) usleep(1000);
    CHECK(child_seen==1 && child_info_pid==child && child_info_code==CLD_EXITED && child_info_status==42);
    siginfo_t info; memset(&info,0,sizeof(info));
    CHECK(!waitid(P_PID,child,&info,WEXITED|WNOWAIT));
    CHECK(info.si_pid==child && info.si_code==CLD_EXITED && info.si_status==42);
    int st; CHECK(waitpid(child,&st,0)==child && WIFEXITED(st) && WEXITSTATUS(st)==42);
    usleep(20000); CHECK(child_seen==1);
    CHECK(!sigaction(SIGCHLD,&old,NULL));
    sigset_t mask, oldmask; sigemptyset(&mask); sigaddset(&mask,SIGCHLD);
    CHECK(!pthread_sigmask(SIG_BLOCK,&mask,&oldmask));
    int signal_fd=signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK); CHECK(signal_fd>=0);
    child=fork(); CHECK(child>=0); if(!child) _exit(43);
    struct pollfd pfd={.fd=signal_fd,.events=POLLIN}; CHECK(poll(&pfd,1,2000)==1);
    struct signalfd_siginfo received; CHECK(read(signal_fd,&received,sizeof(received))==(ssize_t)sizeof(received));
    CHECK(received.ssi_signo==SIGCHLD && received.ssi_pid==(uint32_t)child &&
          received.ssi_code==CLD_EXITED && received.ssi_status==43 && received.ssi_uid==(uint32_t)getuid());
    memset(&info,0,sizeof(info)); CHECK(!waitid(P_PID,child,&info,WEXITED|WNOWAIT));
    CHECK(info.si_pid==child && info.si_code==CLD_EXITED && info.si_status==43);
    CHECK(waitpid(child,&st,0)==child && WIFEXITED(st) && WEXITSTATUS(st)==43);
    CHECK(poll(&pfd,1,0)==0); close(signal_fd);
    CHECK(!pthread_sigmask(SIG_SETMASK,&oldmask,NULL));
    puts("FORK SIGCHLD handler and signalfd notify before wait, preserve child siginfo and WNOWAIT identity PASS");
}
/* posix_spawn (CLONE_VM|CLONE_VFORK): exit status, exec errors reported
 * through shared memory, and a vfork parent resuming at the child's exec. */
static void spawn(const char *self) {
    pthread_t t; atomic_store(&stop, 0);
    CHECK(pthread_create(&t, NULL, spin, NULL) == 0);
    pid_t pid; char *ok[] = { (char *)self, "--spawned", "7", NULL };
    CHECK(posix_spawn(&pid, self, NULL, NULL, ok, environ) == 0);
    int status; CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);
    char *missing[] = { "/nonexistent/hl-spawn-target", NULL };
    CHECK(posix_spawn(&pid, missing[0], NULL, NULL, missing, environ) == ENOENT);
    char *slow[] = { (char *)self, "--spawned-sleep", NULL };
    double start = now();
    pid_t child = vfork(); CHECK(child >= 0);
    if (!child) { execve(self, slow, environ); _exit(127); }
    double resumed = now() - start;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    if (resumed > 0.5) { fprintf(stderr, "vfork parent resumed after %.3fs\n", resumed); exit(1); }
    atomic_store(&stop, 1); CHECK(pthread_join(t, NULL) == 0);
    puts("FORK posix_spawn status, ENOENT and vfork resume at exec PASS");
}
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--spawned")) return atoi(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "--spawned-sleep")) { usleep(1500000); return 0; }
    alarm(60);
    child_notifications();
    if (argc==2 && !strcmp(argv[1], "--notifications-only")) return 0;
    later_writes();
    generations_and_shared();
    if (argc < 2 || strcmp(argv[1], "--single")) { threaded(); worker_origin(); host_read_snapshot(); spawn(argv[0]); }
    puts("FORK ALL PASS"); return 0;
}
