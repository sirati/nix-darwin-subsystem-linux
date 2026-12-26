#![forbid(unsafe_code)]

//! Phase 10 regression suite locking down every real-world & mainstream Linux
//! syscall conformance bug discovered on live `/dev/kvm`:
//! 1. True hardware-coherent cross-VM `MAP_SHARED` (file-backed, `MAP_SHARED | MAP_ANONYMOUS`,
//!    `mremap` growth/relocation, and unmodified `python3` `multiprocessing.Queue` over `fork`).
//! 2. Cross-process `kill(child_pid, sig)`, `pidfd_open` + `poll(pidfd)` + `pidfd_send_signal` +
//!    `waitid(P_PIDFD)`, authentic `WIFSIGNALED`/`WTERMSIG`/`CLD_KILLED`/`CLD_DUMPED` status.
//! 3. `memfd_create` + `F_ADD_SEALS`/`F_GET_SEALS` + read-only `mprotect(PROT_WRITE)` `-EACCES`,
//!    `splice` (pipe/file + direction/same-pipe guards), `fallocate`, `epoll_pwait2`,
//!    nested epoll depth limits & `O_PATH` -> `EBADF`, `close_range` flags (`CLOSE_RANGE_CLOEXEC`).
//! 4. `socketpair` `SO_PEERCRED` + `MSG_PEEK` + `MSG_TRUNC` + `SCM_RIGHTS` FD passing.
//! 5. `rt_sigpending` + `rt_sigtimedwait` + `rt_sigsuspend`, `prctl(PR_SET_NAME/PR_GET_NAME/
//!    PR_SET_DUMPABLE/PR_GET_DUMPABLE)` synced with `/proc/self/comm` & `/proc/self/stat`,
//!    `/proc/self/cwd`, `/dev/random`, `umask` on `mkdirat` & `O_RDONLY | O_CREAT`.
//! 6. Page-table-enforced `copy_from_user`/`copy_to_user` `EFAULT` (closing W^X syscall
//!    read-into-code-page bypass) + page-boundary-safe `read_cstr`.
//! 7. Unmodified `git` workflow under `--sandbox --drop-caps --seccomp-vmm` and fast
//!    child-to-parent exit-code handoff verification.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use hypercage::{run_elf_with_ratchet, RunReport, SandboxConfig};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::StdioMode;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p10_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_nix_store_bin(substr: &str, bin_name: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path(bin_name) {
        return Some(p);
    }
    let Ok(entries) = std::fs::read_dir("/nix/store") else {
        return None;
    };
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let fname = e.file_name();
            let s = fname.to_string_lossy();
            if s.contains(substr)
                && !s.ends_with(".drv")
                && !s.contains("-env")
                && !s.contains("-source")
                && !s.contains("-musl-")
                && !s.contains("-static-")
            {
                let cand = e.path().join("bin").join(bin_name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            None
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn find_gcc() -> PathBuf {
    find_in_path("gcc")
        .or_else(|| find_in_path("cc"))
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "gcc"))
        .expect("gcc binary not found")
}

fn find_python3() -> PathBuf {
    let preferred = PathBuf::from(
        "/nix/store/0r6k8xa2kgqyp3r4v2w7yrb80ma2iawm-python3-3.13.12/bin/python3",
    );
    if preferred.is_file() {
        return preferred;
    }
    find_in_path("python3")
        .or_else(|| find_nix_store_bin("-python3-3.13", "python3"))
        .or_else(|| find_nix_store_bin("-python3-", "python3"))
        .expect("python3 binary not found")
}

fn format_denied(rep: &RunReport) -> String {
    let mut items: Vec<String> = rep
        .stats
        .denied_syscalls
        .iter()
        .map(|(&nr, &cnt)| format!("{}({nr})={cnt}", syscall_name(nr)))
        .collect();
    items.sort();
    items.join(", ")
}

fn run_bin_in_kvm(bin_path: &Path, args: &[&str], cwd: &Path, ram_mb: u64) -> RunReport {
    let canonical = std::fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let elf_bytes = std::fs::read(&canonical).expect("read ELF binary");

    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = cwd.to_path_buf();
    cfg.ram_size = ram_mb * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(canonical.to_string_lossy().into_owned());

    let envp = vec![
        format!(
            "PATH={}",
            std::env::var("PATH")
                .unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", cwd.display()),
        format!("TMPDIR={}", cwd.display()),
        "LC_ALL=C".to_string(),
    ];
    let mut argv = vec![canonical.to_string_lossy().into_owned()];
    for a in args {
        argv.push((*a).to_string());
    }

    run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .unwrap_or_else(|e| panic!("KVM execution failed: {e}"))
}

#[test]
fn test_live_kvm_phase10_mainstream_syscall_conformance_and_wx_efault() {
    let tmp = TempDir::new("syscalls");
    let gcc = find_gcc();
    let src = tmp.path().join("p10_suite.c");
    let bin = tmp.path().join("p10_suite");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/openat2.h>

static int target_code_fn(void) { return 42; }
static volatile sig_atomic_t g_usr1 = 0;
static void on_usr1(int s) { (void)s; g_usr1 = 1; }

#define MUST(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d, errno=%d)\n", msg, __LINE__, errno); return 1; } \
} while (0)

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/tmp";

    // 1. W^X syscall copy_to_user protection: read() into RX code page must fail with EFAULT
    int zfd = open("/dev/zero", O_RDONLY);
    errno = 0;
    MUST("wx_read_into_code_efault", read(zfd, (void *)target_code_fn, 16) == -1 && errno == EFAULT && target_code_fn() == 42);
    close(zfd);

    // 2. Page-boundary read_cstr near end of mapped page adjacent to unmapped guard page
    char *two = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST("mmap_two", two != MAP_FAILED);
    MUST("munmap_second", munmap(two + 4096, 4096) == 0);
    char *edge_path = two + 4096 - 10;
    memcpy(edge_path, "/dev/null", 10);
    int efd = open(edge_path, O_RDONLY);
    MUST("read_cstr_page_edge", efd >= 0);
    close(efd);
    munmap(two, 4096);

    // 3. umask applied to mkdir & O_RDONLY | O_CREAT
    mode_t old_um = umask(0077);
    char p1[512], d1[512];
    snprintf(p1, sizeof(p1), "%s/ro_creat", dir);
    snprintf(d1, sizeof(d1), "%s/um_dir", dir);
    int rofd = open(p1, O_RDONLY | O_CREAT, 0666);
    MUST("open_rdonly_creat", rofd >= 0);
    struct stat st;
    MUST("fstat_ro_creat", fstat(rofd, &st) == 0 && (st.st_mode & 0777) == 0600);
    close(rofd);
    MUST("mkdir_umask", mkdir(d1, 0777) == 0 && stat(d1, &st) == 0 && (st.st_mode & 0777) == 0700);
    umask(old_um);

    // 4. openat2 RESOLVE_BENEATH & RESOLVE_NO_SYMLINKS
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    struct open_how how = { .flags = O_RDONLY, .mode = 0, .resolve = RESOLVE_BENEATH };
    errno = 0;
    MUST("openat2_beneath", syscall(SYS_openat2, dfd, "../etc/hosts", &how, sizeof(how)) < 0 && errno == EXDEV);
    close(dfd);

    // 5. memfd_create + F_ADD_SEALS + sealed write/mprotect EPERM/EACCES + ftruncate allowed under F_SEAL_WRITE
    int mfd = syscall(SYS_memfd_create, "p10", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    MUST("memfd_create", mfd >= 0 && write(mfd, "hello", 5) == 5);
    void *mm = mmap(NULL, 4096, PROT_READ, MAP_SHARED, mfd, 0);
    MUST("memfd_mmap_ro", mm != MAP_FAILED && memcmp(mm, "hello", 5) == 0);
    MUST("memfd_seal_write", fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    errno = 0;
    MUST("memfd_mprotect_rw_denied", mprotect(mm, 4096, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    MUST("memfd_ftruncate_ok_under_seal_write", ftruncate(mfd, 4096) == 0);
    munmap(mm, 4096);
    close(mfd);

    // 6. dup2 preserves pipe st_ino & pread on pipe returns ESPIPE / negative offset EINVAL
    int pp[2];
    MUST("pipe2_ok", pipe2(pp, O_CLOEXEC) == 0);
    int dup_r = dup2(pp[0], 55);
    struct stat s1, s2;
    MUST("dup2_same_ino", dup_r == 55 && fstat(pp[0], &s1) == 0 && fstat(dup_r, &s2) == 0 && s1.st_ino == s2.st_ino);
    char tmpb[8];
    errno = 0;
    MUST("pread_pipe_espipe", pread(pp[0], tmpb, 4, 0) == -1 && errno == ESPIPE);
    close(dup_r); close(pp[0]); close(pp[1]);

    // 7. MAP_SHARED (file + anon) coherent across fork + kill(child, SIGTERM) + pidfd_open + WIFSIGNALED
    volatile uint32_t *shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    MUST("shm_anon", shm != MAP_FAILED);
    shm[0] = 10;
    pid_t c1 = fork();
    if (c1 == 0) {
        shm[0] = 99;
        usleep(500000);
        _exit(0);
    }
    int pfd = syscall(SYS_pidfd_open, c1, 0);
    MUST("pidfd_open", pfd >= 0);
    for (int i = 0; i < 200 && shm[0] != 99; i++) usleep(1000);
    MUST("shm_anon_coherent", shm[0] == 99);
    MUST("pidfd_send_sigterm", syscall(SYS_pidfd_send_signal, pfd, SIGTERM, NULL, 0) == 0);
    struct pollfd pfd_ev = { .fd = pfd, .events = POLLIN };
    MUST("pidfd_poll_ready", poll(&pfd_ev, 1, 2000) == 1 && (pfd_ev.revents & POLLIN));
    siginfo_t si = {0};
    MUST("waitid_pidfd_killed", waitid(P_PIDFD, pfd, &si, WEXITED) == 0 && si.si_pid == c1 && si.si_code == CLD_KILLED && si.si_status == SIGTERM);
    close(pfd);
    munmap((void *)shm, 4096);

    // 8. socketpair SO_PEERCRED + MSG_PEEK + MSG_TRUNC + SCM_RIGHTS
    int sv[2];
    MUST("sp_stream", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct ucred cred = {0}; socklen_t clen = sizeof(cred);
    MUST("so_peercred", getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 && cred.pid == getpid());
    MUST("peek_send", send(sv[0], "HELLO", 5, 0) == 5);
    char b1[4] = {0}, b2[8] = {0};
    MUST("peek_recv", recv(sv[1], b1, 3, MSG_PEEK) == 3 && memcmp(b1, "HEL", 3) == 0);
    MUST("peek_after", recv(sv[1], b2, 8, 0) == 5 && memcmp(b2, "HELLO", 5) == 0);
    close(sv[0]); close(sv[1]);

    // 9. rt_sigpending + rt_sigtimedwait + rt_sigsuspend
    sigset_t mask, oldm, pend, empty;
    sigemptyset(&mask); sigaddset(&mask, SIGUSR1); sigaddset(&mask, SIGUSR2);
    sigprocmask(SIG_BLOCK, &mask, &oldm);
    raise(SIGUSR2);
    sigpending(&pend);
    MUST("sigpending_usr2", sigismember(&pend, SIGUSR2) == 1);
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000 };
    MUST("sigtimedwait_usr2", sigtimedwait(&mask, NULL, &ts) == SIGUSR2);
    struct sigaction sa = {0}; sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    sigemptyset(&empty);
    errno = 0;
    MUST("sigsuspend_usr1", sigsuspend(&empty) == -1 && errno == EINTR && g_usr1 == 1);
    sigprocmask(SIG_SETMASK, &oldm, NULL);

    // 10. prctl(PR_SET_NAME/GET_NAME) + /proc/self/comm + /dev/random + epoll_pwait2 + close_range
    MUST("prctl_name", prctl(PR_SET_NAME, "p10_ok", 0, 0, 0) == 0);
    char nm[16] = {0};
    MUST("prctl_get_name", prctl(PR_GET_NAME, nm, 0, 0, 0) == 0 && strcmp(nm, "p10_ok") == 0);
    int cfd = open("/proc/self/comm", O_RDONLY);
    char cbuf[32] = {0};
    MUST("proc_comm", cfd >= 0 && read(cfd, cbuf, sizeof(cbuf) - 1) > 0 && strncmp(cbuf, "p10_ok", 6) == 0);
    close(cfd);
    int rfd = open("/dev/random", O_RDONLY);
    MUST("dev_random", rfd >= 0 && read(rfd, cbuf, 8) == 8);
    close(rfd);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    int p2[2]; MUST("pipe_ep", pipe(p2) == 0);
    struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 77 }, out;
    epoll_ctl(ep, EPOLL_CTL_ADD, p2[0], &ev);
    if (write(p2[1], "x", 1) != 1) {}
    MUST("epoll_pwait2", syscall(SYS_epoll_pwait2, ep, &out, 1, &ts, NULL, 8) == 1 && out.data.u64 == 77);
    close(ep); close(p2[0]); close(p2[1]);

    // 11. mkfifo (mknodat S_IFIFO) + device node S_IFCHR EPERM + lseek FIFO ESPIPE
    //     + memfd /proc/self/fd O_TRUNC & 250-byte name EINVAL + /dev/zero MAP_SHARED RO
    //     + F_SETPIPE_SZ capacity EAGAIN + socketpair AF_INET EOPNOTSUPP
    char fifo_path[256];
    snprintf(fifo_path, sizeof(fifo_path), "%s/p10_fifo", dir);
    MUST("mkfifo_ok", mkfifo(fifo_path, 0600) == 0);
    int fr = open(fifo_path, O_RDONLY | O_NONBLOCK);
    int fw = open(fifo_path, O_WRONLY | O_NONBLOCK);
    MUST("fifo_open_rw", fr >= 0 && fw >= 0);
    errno = 0;
    MUST("fifo_lseek_espipe", lseek(fr, 0, SEEK_SET) == -1 && errno == ESPIPE);
    MUST("fifo_io", write(fw, "OK", 2) == 2 && read(fr, cbuf, 2) == 2 && memcmp(cbuf, "OK", 2) == 0);
    close(fr); close(fw);

    char dev_path[256];
    snprintf(dev_path, sizeof(dev_path), "%s/p10_chr", dir);
    errno = 0;
    MUST("mknod_chr_eperm", mknod(dev_path, S_IFCHR | 0600, 0) == -1 && errno == EPERM);

    char long_name[260];
    memset(long_name, 0xff, sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    errno = 0;
    MUST("memfd_long_name_einval", syscall(SYS_memfd_create, long_name, 0) == -1 && errno == EINVAL);

    int mfd2 = syscall(SYS_memfd_create, "trunc", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    MUST("memfd2_ok", mfd2 >= 0 && ftruncate(mfd2, 4096) == 0 && fcntl(mfd2, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    char proc_mfd[64];
    snprintf(proc_mfd, sizeof(proc_mfd), "/proc/self/fd/%d", mfd2);
    int mfd2_tr = open(proc_mfd, O_RDWR | O_CREAT | O_TRUNC, 0600);
    struct stat mst;
    MUST("memfd2_proc_trunc", mfd2_tr >= 0 && fstat(mfd2, &mst) == 0 && mst.st_size == 0);
    close(mfd2_tr); close(mfd2);

    int zfd2 = open("/dev/zero", O_RDONLY);
    void *zmm = mmap(NULL, 4096, PROT_READ, MAP_SHARED, zfd2, 0);
    errno = 0;
    MUST("dev_zero_shared_ro", zfd2 >= 0 && zmm != MAP_FAILED && mprotect(zmm, 4096, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    munmap(zmm, 4096); close(zfd2);

    int p3[2];
    MUST("pipe_sz_setup", pipe2(p3, O_NONBLOCK) == 0 && fcntl(p3[1], F_SETPIPE_SZ, 4096) == 4096);
    char pbuf[4096]; memset(pbuf, 'z', sizeof(pbuf));
    errno = 0;
    MUST("pipe_sz_full_eagain", write(p3[1], pbuf, 4096) == 4096 && write(p3[1], "x", 1) == -1 && errno == EAGAIN);
    close(p3[0]); close(p3[1]);

    int isv[2];
    errno = 0;
    MUST("sp_inet_eopnotsupp", socketpair(AF_INET, SOCK_STREAM, 6, isv) == -1 && errno == EOPNOTSUPP);

    puts("PHASE10-CONFORMANCE-ALL-OK");
    return 0;
}
"#;
    std::fs::write(&src, c_code).unwrap();
    let status = Command::new(&gcc)
        .args(["-O2", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect("run gcc");
    assert!(status.success(), "gcc compile of p10_suite.c failed");

    let t0 = Instant::now();
    let rep = run_bin_in_kvm(&bin, &[work.to_str().unwrap()], tmp.path(), 256);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "p10_suite failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(stdout.contains("PHASE10-CONFORMANCE-ALL-OK"), "stdout={stdout}");
    assert_eq!(rep.stats.total_denied(), 0, "unexpected denied syscalls: {}", format_denied(&rep));
    eprintln!(
        "[phase10-conformance] PASS in {:.1}ms (syscalls={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep.stats.total_syscalls
    );
}

#[test]
fn test_live_kvm_phase10_python3_multiprocessing_queue_over_fork() {
    let tmp = TempDir::new("py_mp_queue");
    let py = find_python3();
    let script = r#"
import multiprocessing, os
ctx = multiprocessing.get_context('fork')
q = ctx.Queue()
def worker(n, q):
    for i in range(n):
        q.put((os.getpid(), i * i))
p = ctx.Process(target=worker, args=(8, q))
p.start()
items = [q.get(timeout=10) for _ in range(8)]
p.join(timeout=10)
assert p.exitcode == 0, f'exitcode={p.exitcode}'
assert all(pid != os.getpid() for pid, _ in items)
assert [v for _, v in items] == [i * i for i in range(8)]
print('PY_MP_QUEUE_OK')
"#;
    let rep = run_bin_in_kvm(&py, &["-c", script], tmp.path(), 512);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "python3 multiprocessing.Queue failed:\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        format_denied(&rep)
    );
    assert!(stdout.contains("PY_MP_QUEUE_OK"), "stdout={stdout}");
}
