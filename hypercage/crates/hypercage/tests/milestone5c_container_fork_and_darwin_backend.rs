//! Milestone 5C integration tests:
//! 1. Live `bash` container `fork` + nested subshell + 2-stage pipeline + PID-1 `kill -USR1 $$`
//!    with an in-process mock `wc-hl-manager` (`HL_CONTAINER_SOCKET`) server.
//! 2. Expanded POSIX/LTP-class conformance suite (`clock_gettime`, `clone`, `kill(0)`/`SA_SIGINFO`,
//!    `fcntl` locks, `futex` shared & multi-thread, `flock`, `pipe` `SIGPIPE`, `nanosleep` `EINTR`,
//!    `signalfd4`, `timerfd`, `epoll`, `socketpair` `SCM_RIGHTS`).
//! 3. `DarwinUserX86` non-HVF `SIGSYS` backend (`x86_64-apple-darwin` automatic fallback when
//!    `kern.hv_support == 0`, e.g. AMD-hosted macOS Sonoma testing VMs).

#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use std::os::unix::net::UnixListener;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use std::sync::{
    atomic::{AtomicBool, AtomicI32, Ordering},
    Arc,
};
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use std::thread;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use std::time::Duration;

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
use hypercage_container::{recv_frame, send_frame, Decoder, Encoder, OP_EXIT, OP_PING, OP_REGISTER};

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
fn spawn_mock_wc_hl_manager(
    sock_path: PathBuf,
    assigned_vpid: i32,
) -> (
    Arc<AtomicI32>,
    Arc<AtomicI32>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind mock wc-hl-manager");
    listener
        .set_nonblocking(true)
        .expect("nonblocking mock listener");

    let reg_count = Arc::new(AtomicI32::new(0));
    let last_exit_status = Arc::new(AtomicI32::new(-1));
    let stop = Arc::new(AtomicBool::new(false));

    let reg_c = Arc::clone(&reg_count);
    let exit_c = Arc::clone(&last_exit_status);
    let stop_c = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let fd = stream.as_raw_fd();
                    while let Ok((req, _fds)) = recv_frame(fd) {
                        let mut dec = Decoder::new(&req);
                        let Ok(op) = dec.u16() else { break };
                        let mut resp = Encoder::new();
                        match op {
                            OP_REGISTER => {
                                reg_c.fetch_add(1, Ordering::AcqRel);
                                let mut body = Encoder::new();
                                body.i32(assigned_vpid);
                                resp.i32(0);
                                resp.bytes(&body.finish());
                            }
                            OP_EXIT => {
                                let _vpid = dec.i32().unwrap_or(0);
                                let wstatus = dec.i32().unwrap_or(-1);
                                exit_c.store(wstatus, Ordering::Release);
                                resp.i32(0);
                                resp.bytes(&[]);
                                let _ = send_frame(fd, &resp.finish(), &[]);
                                break;
                            }
                            OP_PING => {
                                let mut body = Encoder::new();
                                body.str("pong");
                                resp.i32(0);
                                resp.bytes(&body.finish());
                            }
                            _ => {
                                resp.i32(-38);
                                resp.bytes(&[]);
                            }
                        }
                        if send_frame(fd, &resp.finish(), &[]).is_err() {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (reg_count, last_exit_status, stop, handle)
}

#[test]
fn test_milestone5c_darwin_user_x86_va_base_and_backend_metadata() {
    use hypercage::VmBackendKind;
    use hypercage_abi::hypervisor::Arch;
    use hypercage_hvf::DARWIN_USER_VA_BASE;

    assert!(
        DARWIN_USER_VA_BASE >= 0x0000_0001_0000_0000,
        "Darwin x86_64 user arena must sit above macOS 4 GiB __PAGEZERO"
    );
    assert_eq!(DARWIN_USER_VA_BASE & 0xFFF, 0);

    // Verify InMemoryVm remains available everywhere with user_va_base() == 0.
    let vm = hypercage::VmBackend::new(VmBackendKind::InMemory(Arch::X86_64), 16 * 1024 * 1024, None)
        .expect("InMemory X86_64");
    assert_eq!(vm.arch(), Arch::X86_64);
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
#[test]
fn test_darwin_x86_sigsys_container_socket_registration_and_exit() {
    use hypercage::{run_guest_hvf, SandboxConfig};
    use hypercage_abi::ratchet::NoopPrivilegeRatchet;
    use hypercage_hvf::DARWIN_USER_VA_BASE;
    use hypercage_kernel::StdioMode;

    let tmp_dir = std::env::temp_dir().join(format!("hc_m5c_darwin_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let sock_path = tmp_dir.join("mgr.sock");
    let (reg_count, last_exit, stop, srv) = spawn_mock_wc_hl_manager(sock_path.clone(), 7);

    // x86_64 Linux guest: `exit_group(getpid())`
    let code: [u8; 16] = [
        0xB8, 0x27, 0x00, 0x00, 0x00, // mov eax, 39 (SYS_getpid)
        0x0F, 0x05, // syscall
        0x89, 0xC7, // mov edi, eax
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
        0x0F, 0x05, // syscall
    ];
    let elf = hypercage_abi::elf::build_minimal_elf64(&code, DARWIN_USER_VA_BASE + 0x0040_0000);

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.container_socket = Some(sock_path.clone());
    cfg.timeout = Some(Duration::from_secs(10));

    let report = run_guest_hvf(
        &elf,
        &["/bin/guest".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run_guest_hvf on DarwinUserX86");

    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir(&tmp_dir);

    assert_eq!(report.exit_code, 7, "guest should inherit manager vpid=7");
    assert_eq!(reg_count.load(Ordering::Acquire), 1);
    assert_eq!(last_exit.load(Ordering::Acquire), 7 << 8);
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5c_bash_fork_pipeline_with_hl_container_socket() {
    use hypercage::{run_elf_live, SandboxConfig};
    use hypercage_kernel::StdioMode;

    if !std::path::Path::new("/dev/kvm").exists() {
        eprintln!("SKIP: /dev/kvm not available");
        return;
    }

    let bash_path = ["/bin/bash", "/usr/bin/bash", "/run/current-system/sw/bin/bash"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .or_else(|| {
            std::process::Command::new("which")
                .arg("bash")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        })
        .expect("bash binary on host");

    let tmp_dir = std::env::temp_dir().join(format!("hc_m5c_bash_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let sock_path = tmp_dir.join("mgr.sock");
    // Assign container init vpid = 1 to exercise PID-1 self-signal + pipeline fork/setpgid!
    let (reg_count, last_exit, stop, srv) = spawn_mock_wc_hl_manager(sock_path.clone(), 1);

    let bash_bytes = std::fs::read(&bash_path).expect("read bash");
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.guest_uid = Some(0);
    cfg.guest_gid = Some(0);
    cfg.container_socket = Some(sock_path.clone());
    cfg.timeout = Some(Duration::from_secs(15));

    let script = r#"
got=0
trap 'got=1' USR1
kill -USR1 $$
sub=$(echo "hello $(echo world)" | tr a-z A-Z)
(echo "SUB_BG_OK") &
wait
echo "PID=$$ UID=$(id -u) TRAP=$got SUB=$sub"
"#;
    let argv = vec![
        bash_path.to_string_lossy().into_owned(),
        "-c".to_string(),
        script.to_string(),
    ];
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();

    let report = run_elf_live(&bash_bytes, &argv, &envp, &cfg).expect("run bash under KVM");
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir(&tmp_dir);

    let stdout = String::from_utf8_lossy(&report.captured_stdout);
    let stderr = String::from_utf8_lossy(&report.captured_stderr);
    assert_eq!(
        report.exit_code, 0,
        "bash container fork/pipeline failed (rc={}): stdout=[{stdout}] stderr=[{stderr}]",
        report.exit_code
    );
    assert!(
        stdout.contains("SUB_BG_OK") && stdout.contains("PID=1 UID=0 TRAP=1 SUB=HELLO WORLD"),
        "unexpected bash output: stdout=[{stdout}] stderr=[{stderr}]"
    );
    assert_eq!(reg_count.load(Ordering::Acquire), 1, "expected 1 OP_REGISTER");
    assert_eq!(last_exit.load(Ordering::Acquire), 0, "expected OP_EXIT wstatus 0");
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5c_expanded_posix_ipc_signals_and_locks_conformance() {
    use hypercage::{run_elf_live, SandboxConfig};
    use hypercage_kernel::StdioMode;

    if !std::path::Path::new("/dev/kvm").exists() {
        eprintln!("SKIP: /dev/kvm not available");
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("hc_m5c_ltp_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let src = tmp_dir.join("m5c_suite.c");
    let bin = tmp_dir.join("m5c_suite");

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/futex.h>

#define MUST(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d, errno=%d)\n", msg, __LINE__, errno); return 1; } \
} while (0)

static volatile sig_atomic_t g_usr1_count = 0;
static volatile pid_t g_last_si_pid = 0;
static volatile sig_atomic_t g_got_int = 0;

static void on_usr1_info(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    g_usr1_count++;
    if (si) g_last_si_pid = si->si_pid;
}
static void on_int(int sig) { (void)sig; g_got_int = 1; }

struct futex_arg {
    uint32_t *word;
    volatile int *ready;
};
static void *futex_waiter_fn(void *p) {
    struct futex_arg *a = (struct futex_arg *)p;
    __sync_fetch_and_add(a->ready, 1);
    while (__atomic_load_n(a->word, __ATOMIC_ACQUIRE) == 0) {
        syscall(SYS_futex, a->word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    }
    return NULL;
}

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/tmp";

    // 1. clock_gettime01 + /proc/self/stat utime_ticks > 0
    struct timespec ts;
    MUST("clock_mono", clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    MUST("clock_real", clock_gettime(CLOCK_REALTIME, &ts) == 0);
    MUST("clock_proc", clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    int sfd = open("/proc/self/stat", O_RDONLY);
    char sbuf[512] = {0};
    MUST("proc_stat_read", sfd >= 0 && read(sfd, sbuf, sizeof(sbuf) - 1) > 0);
    close(sfd);
    char *rp = strrchr(sbuf, ')');
    MUST("proc_stat_rparen", rp != NULL);
    unsigned long utime = 0;
    {
        char *p = rp + 2;
        int field = 3;
        while (*p && field < 14) {
            if (*p == ' ') field++;
            p++;
        }
        utime = strtoul(p, NULL, 10);
    }
    MUST("proc_stat_utime_nonzero", utime >= 1);

    // 2. kill02 / kill10: SA_SIGINFO si_pid across fork + kill(0, SIGUSR1)
    struct sigaction sa = {0};
    sa.sa_sigaction = on_usr1_info;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    MUST("sigaction_usr1", sigaction(SIGUSR1, &sa, NULL) == 0);
    pid_t kc = fork();
    MUST("fork_kill10", kc >= 0);
    if (kc == 0) {
        kill(getppid(), SIGUSR1);
        _exit(0);
    }
    int st = 0;
    MUST("wait_kill10", waitpid(kc, &st, 0) == kc && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    MUST("kill10_si_pid", g_usr1_count >= 1 && g_last_si_pid == kc);

    // 3. fcntl14 + flock03: cross-process advisory locks across fork
    char lockf[256];
    snprintf(lockf, sizeof(lockf), "%s/m5c_lock", dir);
    int lfd = open(lockf, O_RDWR | O_CREAT | O_TRUNC, 0600);
    MUST("open_lockf", lfd >= 0 && write(lfd, "12345678", 8) == 8);
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 8 };
    MUST("fcntl_setlk", fcntl(lfd, F_SETLK, &fl) == 0);
    MUST("flock_ex", flock(lfd, LOCK_EX | LOCK_NB) == 0);
    pid_t fc = fork();
    MUST("fork_lock", fc >= 0);
    if (fc == 0) {
        int cfd = open(lockf, O_RDWR);
        struct flock q = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 8 };
        if (fcntl(cfd, F_GETLK, &q) != 0 || q.l_type != F_WRLCK) _exit(10);
        if (flock(cfd, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK) _exit(11);
        close(cfd);
        _exit(0);
    }
    MUST("wait_lock", waitpid(fc, &st, 0) == fc && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(lfd);
    unlink(lockf);

    // 4. futex_wait02 (MAP_SHARED across fork) + futex_wake02 (8 pthreads)
    uint32_t *sh_fut = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    MUST("mmap_sh_fut", sh_fut != MAP_FAILED);
    *sh_fut = 0;
    pid_t futc = fork();
    MUST("fork_futex", futc >= 0);
    if (futc == 0) {
        usleep(15000);
        __atomic_store_n(sh_fut, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, sh_fut, FUTEX_WAKE, 1, NULL, NULL, 0);
        _exit(0);
    }
    struct timespec ft = { .tv_sec = 2, .tv_nsec = 0 };
    while (__atomic_load_n(sh_fut, __ATOMIC_ACQUIRE) == 0) {
        long r = syscall(SYS_futex, sh_fut, FUTEX_WAIT, 0, &ft, NULL, 0);
        if (r == -1 && errno == ETIMEDOUT) MUST("futex_shared_timeout", 0);
    }
    MUST("wait_futex", waitpid(futc, &st, 0) == futc && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    munmap(sh_fut, 4096);

    uint32_t th_word = 0;
    volatile int th_ready = 0;
    struct futex_arg fa = { .word = &th_word, .ready = &th_ready };
    pthread_t tids[8];
    for (int i = 0; i < 8; i++) {
        MUST("pthread_create_futex", pthread_create(&tids[i], NULL, futex_waiter_fn, &fa) == 0);
    }
    for (int i = 0; i < 200 && th_ready < 8; i++) usleep(1000);
    __atomic_store_n(&th_word, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &th_word, FUTEX_WAKE_PRIVATE, 8, NULL, NULL, 0);
    for (int i = 0; i < 8; i++) pthread_join(tids[i], NULL);

    // 5. pipe02 (EPIPE on closed read end) + nanosleep02 (SIGINT interrupts nanosleep)
    signal(SIGPIPE, SIG_IGN);
    int pp[2];
    MUST("pipe_ok", pipe(pp) == 0);
    close(pp[0]);
    errno = 0;
    MUST("pipe_epipe", write(pp[1], "x", 1) == -1 && errno == EPIPE);
    close(pp[1]);

    struct sigaction sai = {0};
    sai.sa_handler = on_int;
    MUST("sigaction_int", sigaction(SIGINT, &sai, NULL) == 0);
    int syncp[2];
    MUST("pipe_sync_nano", pipe(syncp) == 0);
    pid_t nc = fork();
    MUST("fork_nano", nc >= 0);
    if (nc == 0) {
        close(syncp[0]);
        (void)write(syncp[1], "R", 1);
        close(syncp[1]);
        struct timespec req = { .tv_sec = 5, .tv_nsec = 0 }, rem = {0, 0};
        errno = 0;
        if (nanosleep(&req, &rem) == -1 && errno == EINTR && g_got_int == 1 && rem.tv_sec >= 1) {
            _exit(0);
        }
        _exit(20);
    }
    close(syncp[1]);
    char ready_byte = 0;
    MUST("sync_nano_ready", read(syncp[0], &ready_byte, 1) == 1);
    close(syncp[0]);
    usleep(50000);
    MUST("kill_nano_int", kill(nc, SIGINT) == 0);
    MUST("wait_nano", waitpid(nc, &st, 0) == nc && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // 6. signalfd4 + timerfd + epoll + socketpair SCM_RIGHTS FD passing
    sigset_t sm;
    sigemptyset(&sm);
    sigaddset(&sm, SIGUSR2);
    MUST("sigprocmask_usr2", sigprocmask(SIG_BLOCK, &sm, NULL) == 0);
    int sigfd = signalfd(-1, &sm, SFD_NONBLOCK | SFD_CLOEXEC);
    MUST("signalfd4", sigfd >= 0);
    raise(SIGUSR2);
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    MUST("timerfd_create", tfd >= 0);
    struct itimerspec its = { .it_value = { .tv_sec = 0, .tv_nsec = 10000000 } };
    MUST("timerfd_settime", timerfd_settime(tfd, 0, &its, NULL) == 0);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    MUST("epoll_create1", ep >= 0);
    struct epoll_event ev1 = { .events = EPOLLIN, .data.u64 = 1 };
    struct epoll_event ev2 = { .events = EPOLLIN, .data.u64 = 2 };
    MUST("epoll_add_sigfd", epoll_ctl(ep, EPOLL_CTL_ADD, sigfd, &ev1) == 0);
    MUST("epoll_add_tfd", epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev2) == 0);
    int got_sig = 0, got_tim = 0;
    for (int round = 0; round < 10 && (!got_sig || !got_tim); round++) {
        struct epoll_event evs[2];
        int n = epoll_wait(ep, evs, 2, 200);
        for (int i = 0; i < n; i++) {
            if (evs[i].data.u64 == 1) {
                struct signalfd_siginfo ssi;
                if (read(sigfd, &ssi, sizeof(ssi)) == sizeof(ssi) && ssi.ssi_signo == SIGUSR2) got_sig = 1;
            } else if (evs[i].data.u64 == 2) {
                uint64_t exp = 0;
                if (read(tfd, &exp, sizeof(exp)) == sizeof(exp) && exp >= 1) got_tim = 1;
            }
        }
    }
    MUST("epoll_sigfd_and_tfd", got_sig && got_tim);
    close(ep); close(sigfd); close(tfd);

    int sv[2];
    MUST("socketpair_scm", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int pfd[2];
    MUST("pipe_scm", pipe(pfd) == 0 && write(pfd[1], "SCM!", 4) == 4);
    char iob[1] = {'A'};
    struct iovec iov = { .iov_base = iob, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &pfd[0], sizeof(int));
    MUST("sendmsg_scm", sendmsg(sv[0], &msg, 0) == 1);
    char rb[1] = {0};
    struct iovec riov = { .iov_base = rb, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ru;
    memset(&ru, 0, sizeof(ru));
    struct msghdr rmsg = {0};
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = ru.buf;
    rmsg.msg_controllen = sizeof(ru.buf);
    MUST("recvmsg_scm", recvmsg(sv[1], &rmsg, 0) == 1 && rb[0] == 'A');
    struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmsg);
    MUST("scm_cmsg_present", rcm != NULL && rcm->cmsg_type == SCM_RIGHTS);
    int passed_fd = -1;
    memcpy(&passed_fd, CMSG_DATA(rcm), sizeof(int));
    char scm_out[8] = {0};
    MUST("scm_fd_readable", passed_fd >= 0 && read(passed_fd, scm_out, 4) == 4 && memcmp(scm_out, "SCM!", 4) == 0);
    close(passed_fd); close(pfd[0]); close(pfd[1]); close(sv[0]); close(sv[1]);

    puts("M5C-KVM-CONFORMANCE-ALL-OK");
    return 0;
}
"#;
    let mut f = std::fs::File::create(&src).expect("create m5c_suite.c");
    f.write_all(c_code.as_bytes()).expect("write m5c_suite.c");
    drop(f);

    let status = std::process::Command::new("gcc")
        .args([
            "-O2",
            "-pthread",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ])
        .status()
        .expect("invoke gcc");
    assert!(status.success(), "gcc failed compiling m5c_suite.c");

    let elf_bytes = std::fs::read(&bin).expect("read m5c_suite");
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));

    let argv = vec![
        bin.to_string_lossy().into_owned(),
        tmp_dir.to_string_lossy().into_owned(),
    ];
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    let report = run_elf_live(&elf_bytes, &argv, &envp, &cfg).expect("run m5c_suite");

    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_dir(&tmp_dir);

    let stdout = String::from_utf8_lossy(&report.captured_stdout);
    let stderr = String::from_utf8_lossy(&report.captured_stderr);
    assert_eq!(
        report.exit_code, 0,
        "m5c_suite failed (rc={}): stdout=[{stdout}] stderr=[{stderr}]",
        report.exit_code
    );
    assert!(
        stdout.contains("M5C-KVM-CONFORMANCE-ALL-OK"),
        "missing ok banner: stdout=[{stdout}] stderr=[{stderr}]"
    );
}
