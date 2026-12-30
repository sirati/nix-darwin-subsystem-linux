#![forbid(unsafe_code)]

//! Phase 11 regression suite locking down:
//! 1. Mainstream Linux syscall conformance fixes from the full upstream LTP sweep:
//!    - `alarm()` + `setitimer(ITIMER_REAL)` -> `SIGALRM`
//!    - `waitid(..., WNOWAIT)` + `waitpid(0 / -pgid)` process-group filtering
//!    - Cross-process `MAP_SHARED | MAP_ANONYMOUS` futex (`FUTEX_WAIT`/`FUTEX_WAKE`) + signal `EINTR`
//!    - Cross-fork `fcntl(F_GETLK)` guest PID translation + `F_CREATED_QUERY`
//!    - `MADV_WIPEONFORK` / `MADV_KEEPONFORK` + `mremap` sub-range relocation
//!    - Cross-fork `eventfd` + `epoll_wait` round-robin fairness + 64 KiB pipe read after `epoll`
//!    - Full-pipe `select()` write-end timeout (`select04`) + `FIONREAD` on pipe write end
//!    - `mmap` `EINVAL`-before-`EACCES` (`mmap06`), `MAP_SHARED_VALIDATE`, `preadv` `O_WRONLY` `EBADF`,
//!      `fgetxattr` `O_PATH` `EBADF`, `F_ADD_SEALS` `O_RDONLY` `EPERM`, thread-shared `RLIMIT_SIGPENDING`
//!    - `CLOCK_BOOTTIME` + monotonic vDSO vs `SYS_clock_gettime` + vDSO 0-VMEXIT verification
//! 2. Unmodified Go runtime (`go build` + concurrent multi-goroutine execution under sandbox).
//! 3. Multi-process FUSE 7.48 live integration across two separate `HyperCageDaemon` guests.
//! 4. `--allow-vulkan-unsafe` portal block-vs-allow enforcement + host `AF_UNIX` `SCM_RIGHTS`
//!    FD passing + zero-copy `MAP_SHARED` coherent memory.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypercage::{run_elf_with_ratchet, FuseBroker, RunReport, SandboxConfig, WarmVmPool};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{MountSpec, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p11_{tag}_{}_{}",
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

fn find_go() -> Option<PathBuf> {
    let preferred = PathBuf::from("/nix/store/6pavbn9myjkx0djx70hm7q4rdrv7q2iw-go-1.27.3/bin/go");
    if preferred.is_file() {
        return Some(preferred);
    }
    find_in_path("go").or_else(|| find_nix_store_bin("-go-1.", "go"))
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

fn run_bin_in_kvm(
    bin_path: &Path,
    args: &[&str],
    cwd: &Path,
    ram_mb: u64,
    extra_env: &[(&str, &str)],
) -> RunReport {
    let canonical = std::fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let elf_bytes = std::fs::read(&canonical).expect("read ELF binary");

    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = cwd.to_path_buf();
    cfg.ram_size = ram_mb * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(canonical.to_string_lossy().into_owned());

    let mut envp = vec![
        format!(
            "PATH={}",
            std::env::var("PATH")
                .unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", cwd.display()),
        "LC_ALL=C".to_string(),
    ];
    let has_tmpdir = extra_env.iter().any(|&(k, _)| k == "TMPDIR");
    if !has_tmpdir {
        envp.push(format!("TMPDIR={}", cwd.display()));
    }
    for &(k, v) in extra_env {
        envp.push(format!("{k}={v}"));
    }
    let mut argv = vec![canonical.to_string_lossy().into_owned()];
    for a in args {
        argv.push((*a).to_string());
    }

    run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .unwrap_or_else(|e| panic!("KVM execution failed: {e}"))
}

#[test]
fn test_live_kvm_phase11_mainstream_conformance_suite() {
    let tmp = TempDir::new("syscalls");
    let gcc = find_gcc();
    let src = tmp.path().join("p11_suite.c");
    let bin = tmp.path().join("p11_suite");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif
#ifndef MADV_KEEPONFORK
#define MADV_KEEPONFORK 19
#endif
#ifndef MAP_SHARED_VALIDATE
#define MAP_SHARED_VALIDATE 0x03
#endif
#ifndef F_CREATED_QUERY
#define F_CREATED_QUERY 1028
#endif

static volatile sig_atomic_t g_alrm = 0;
static volatile sig_atomic_t g_usr1 = 0;
static void on_alrm(int s) { (void)s; g_alrm = 1; }
static void on_usr1(int s) { (void)s; g_usr1 = 1; }

#define MUST(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d, errno=%d)\n", msg, __LINE__, errno); return 1; } \
} while (0)

struct rlim_thread_arg {
    volatile int ready;
    volatile int done;
    pid_t tid;
};

static void *rlim_thread_fn(void *arg) {
    struct rlim_thread_arg *a = (struct rlim_thread_arg *)arg;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    struct rlimit rl = { 0, 0 };
    if (setrlimit(RLIMIT_SIGPENDING, &rl) != 0) _exit(99);
    a->tid = (pid_t)syscall(SYS_gettid);
    __sync_synchronize();
    a->ready = 1;
    while (!a->done) usleep(1000);
    return NULL;
}

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/tmp";

    // 1. setitimer(ITIMER_REAL) -> SIGALRM
    struct sigaction sa = {0};
    sa.sa_handler = on_alrm;
    MUST("sigaction_alrm", sigaction(SIGALRM, &sa, NULL) == 0);
    struct itimerval it = { .it_value = { 0, 30000 }, .it_interval = { 0, 0 } };
    MUST("setitimer_real", setitimer(ITIMER_REAL, &it, NULL) == 0);
    for (int i = 0; i < 100 && !g_alrm; i++) usleep(5000);
    MUST("sigalrm_delivered", g_alrm == 1);

    // 2. waitid(..., WNOWAIT) peeks without reaping, then waitpid reaps
    pid_t nw = fork();
    if (nw == 0) _exit(42);
    siginfo_t si = {0};
    MUST("waitid_nowait", waitid(P_PID, nw, &si, WEXITED | WNOWAIT) == 0 && si.si_pid == nw && si.si_status == 42);
    int wstatus = 0;
    MUST("waitpid_after_nowait", waitpid(nw, &wstatus, 0) == nw && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 42);

    // 3. Process-group waitpid(0, ...) and waitpid(-group, ...) after setpgid(0, 0)
    pid_t pgrp_child = fork();
    if (pgrp_child == 0) {
        pid_t g1 = getpgid(0);
        pid_t k1 = fork();
        if (k1 == 0) _exit(11);
        if (setpgid(0, 0) != 0) _exit(91);
        pid_t k2 = fork();
        if (k2 == 0) _exit(22);
        int st = 0;
        pid_t r2 = waitpid(0, &st, 0);
        if (r2 != k2 || !WIFEXITED(st) || WEXITSTATUS(st) != 22) _exit(92);
        pid_t r1 = waitpid(-g1, &st, 0);
        if (r1 != k1 || !WIFEXITED(st) || WEXITSTATUS(st) != 11) _exit(93);
        _exit(0);
    }
    MUST("waitpid_pgid_ok", waitpid(pgrp_child, &wstatus, 0) == pgrp_child && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    // 4. Cross-process shared futex wake + signal EINTR
    uint32_t *fut = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    MUST("fut_mmap", fut != MAP_FAILED);
    fut[0] = 0;
    fut[1] = 0;
    pid_t fc = fork();
    if (fc == 0) {
        fut[1] = 1;
        long r = syscall(SYS_futex, &fut[0], FUTEX_WAIT, 0, NULL, NULL, 0);
        _exit((r == 0 && fut[0] == 77) ? 0 : 1);
    }
    for (int i = 0; i < 200 && fut[1] == 0; i++) usleep(1000);
    usleep(10000);
    fut[0] = 77;
    long woken = syscall(SYS_futex, &fut[0], FUTEX_WAKE, 1, NULL, NULL, 0);
    MUST("shared_futex_wake", woken >= 0 && waitpid(fc, &wstatus, 0) == fc && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    // 4b. Signal interrupts cross-process shared futex_wait with EINTR
    fut[0] = 0;
    fut[1] = 0;
    pid_t fi = fork();
    if (fi == 0) {
        struct sigaction su = {0};
        su.sa_handler = on_usr1;
        sigaction(SIGUSR1, &su, NULL);
        fut[1] = 1;
        struct timespec ts = { 3, 0 };
        errno = 0;
        long r = syscall(SYS_futex, &fut[0], FUTEX_WAIT, 0, &ts, NULL, 0);
        _exit((r == -1 && errno == EINTR && g_usr1 == 1) ? 0 : 2);
    }
    for (int i = 0; i < 200 && fut[1] == 0; i++) usleep(1000);
    usleep(20000);
    MUST("kill_futex_child", kill(fi, SIGUSR1) == 0);
    MUST("futex_eintr_ok", waitpid(fi, &wstatus, 0) == fi && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    munmap(fut, 4096);

    // 5. Cross-fork fcntl(F_GETLK) translates host PID back to guest PID + F_CREATED_QUERY
    char lpath[256];
    snprintf(lpath, sizeof(lpath), "%s/lockfile", dir);
    int lfd = open(lpath, O_RDWR | O_CREAT | O_TRUNC, 0600);
    MUST("lockfile_open", lfd >= 0);
    MUST("f_created_query_new", fcntl(lfd, F_CREATED_QUERY) == 1);
    int lfd2 = open(lpath, O_RDWR | O_CREAT, 0600);
    MUST("f_created_query_existing", lfd2 >= 0 && fcntl(lfd2, F_CREATED_QUERY) == 0);
    close(lfd2);
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 16 };
    MUST("f_setlk", fcntl(lfd, F_SETLK, &fl) == 0);
    pid_t my_pid = getpid();
    pid_t lc = fork();
    if (lc == 0) {
        struct flock q = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 16 };
        if (fcntl(lfd, F_GETLK, &q) != 0) _exit(1);
        _exit((q.l_type == F_WRLCK && q.l_pid == my_pid) ? 0 : 2);
    }
    MUST("f_getlk_guest_pid", waitpid(lc, &wstatus, 0) == lc && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    close(lfd);

    // 6. MADV_WIPEONFORK / MADV_KEEPONFORK + mremap sub-range relocation
    char *wf = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST("wf_mmap", wf != MAP_FAILED);
    memset(wf, 0x5A, 8192);
    MUST("madv_wipe", madvise(wf, 4096, MADV_WIPEONFORK) == 0);
    pid_t wc = fork();
    if (wc == 0) {
        _exit((wf[0] == 0 && wf[4095] == 0 && wf[4096] == 0x5A) ? 0 : 1);
    }
    MUST("wipeonfork_child", waitpid(wc, &wstatus, 0) == wc && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    MUST("wipeonfork_parent_intact", wf[0] == 0x5A);
    MUST("madv_keep", madvise(wf, 4096, MADV_KEEPONFORK) == 0);
    char *sub_dst = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST("sub_dst", sub_dst != MAP_FAILED);
    void *moved = mremap(wf + 4096, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, sub_dst);
    MUST("mremap_subrange", moved == sub_dst && ((char *)moved)[0] == 0x5A);
    munmap(wf, 4096);
    munmap(sub_dst, 4096);

    // 7. Cross-fork eventfd wakeup
    int efd = eventfd(0, EFD_CLOEXEC);
    MUST("efd_create", efd >= 0);
    pid_t ec = fork();
    if (ec == 0) {
        uint64_t inc = 5;
        _exit(write(efd, &inc, 8) == 8 ? 0 : 1);
    }
    uint64_t val = 0;
    MUST("efd_cross_fork_read", read(efd, &val, 8) == 8 && val == 5);
    waitpid(ec, &wstatus, 0);
    close(efd);

    // 8. epoll_wait round-robin fairness + 64 KiB pipe read after epoll + full-pipe select() timeout
    int p_rr1[2], p_rr2[2];
    MUST("pipes_rr", pipe(p_rr1) == 0 && pipe(p_rr2) == 0);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev1 = { .events = EPOLLIN, .data.u64 = 1 };
    struct epoll_event ev2 = { .events = EPOLLIN, .data.u64 = 2 };
    MUST("ep_add", epoll_ctl(ep, EPOLL_CTL_ADD, p_rr1[0], &ev1) == 0 && epoll_ctl(ep, EPOLL_CTL_ADD, p_rr2[0], &ev2) == 0);
    MUST("rr_wr", write(p_rr1[1], "a", 1) == 1 && write(p_rr2[1], "b", 1) == 1);
    struct epoll_event out1, out2;
    MUST("rr_wait1", epoll_wait(ep, &out1, 1, 100) == 1);
    MUST("rr_wait2", epoll_wait(ep, &out2, 1, 100) == 1 && out1.data.u64 != out2.data.u64);
    close(ep); close(p_rr1[0]); close(p_rr1[1]); close(p_rr2[0]); close(p_rr2[1]);

    int p64[2];
    MUST("p64_pipe", pipe2(p64, O_NONBLOCK) == 0);
    char *big = malloc(65536);
    memset(big, 'Q', 65536);
    MUST("p64_write", write(p64[1], big, 65536) == 65536);
    int fion = 0;
    MUST("pipe_write_fionread", ioctl(p64[1], FIONREAD, &fion) == 0 && fion == 65536);
    int ep2 = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev64 = { .events = EPOLLIN, .data.u64 = 64 }, out64;
    epoll_ctl(ep2, EPOLL_CTL_ADD, p64[0], &ev64);
    MUST("ep64_wait", epoll_wait(ep2, &out64, 1, 100) == 1);
    MUST("p64_full_read", read(p64[0], big, 65536) == 65536);
    close(ep2);
    // Fill with 4-byte writes until EAGAIN and verify select() times out on write end
    int four = 0;
    while (write(p64[1], &four, 4) > 0) {}
    MUST("pipe_filled_eagain", errno == EAGAIN);
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(p64[1], &wfds);
    struct timeval tv = { 0, 5000 };
    MUST("select_full_pipe_timeout", select(p64[1] + 1, NULL, &wfds, NULL, &tv) == 0 && !FD_ISSET(p64[1], &wfds));
    free(big); close(p64[0]); close(p64[1]);

    // 9. mmap EINVAL before O_WRONLY EACCES + MAP_SHARED_VALIDATE + preadv O_WRONLY EBADF + fgetxattr O_PATH EBADF + F_ADD_SEALS O_RDONLY EPERM
    char wpath[256];
    snprintf(wpath, sizeof(wpath), "%s/wonly", dir);
    int wfd = open(wpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    MUST("wonly_open", wfd >= 0);
    errno = 0;
    MUST("mmap_len0_einval", mmap(NULL, 0, PROT_READ | PROT_WRITE, MAP_SHARED, wfd, 0) == MAP_FAILED && errno == EINVAL);
    errno = 0;
    MUST("mmap_notype_einval", mmap(NULL, 4096, PROT_READ | PROT_WRITE, 0, wfd, 0) == MAP_FAILED && errno == EINVAL);
    errno = 0;
    MUST("mmap_shared_validate_badflag", mmap(NULL, 4096, PROT_READ, MAP_SHARED_VALIDATE | 0x80000000u, wfd, 0) == MAP_FAILED && errno == EOPNOTSUPP);
    char pvbuf[8];
    struct iovec pviov = { pvbuf, sizeof(pvbuf) };
    errno = 0;
    MUST("preadv_wonly_ebadf", preadv(wfd, &pviov, 1, 0) == -1 && errno == EBADF);
    close(wfd);

    int opfd = open(wpath, O_PATH);
    MUST("opath_open", opfd >= 0);
    errno = 0;
    MUST("fgetxattr_opath_ebadf", syscall(SYS_fgetxattr, opfd, "user.x", pvbuf, sizeof(pvbuf)) == -1 && errno == EBADF);
    close(opfd);

    int mfd = syscall(SYS_memfd_create, "p11s", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    MUST("mfd_ok", mfd >= 0);
    char proc_mfd[64];
    snprintf(proc_mfd, sizeof(proc_mfd), "/proc/self/fd/%d", mfd);
    int mfd_ro = open(proc_mfd, O_RDONLY);
    errno = 0;
    MUST("mfd_ro_seal_eperm", mfd_ro >= 0 && fcntl(mfd_ro, F_ADD_SEALS, F_SEAL_SEAL) == -1 && errno == EPERM);
    close(mfd_ro); close(mfd);

    // 10. Process-wide RLIMIT_SIGPENDING shared across threads -> tgkill returns EAGAIN
    pid_t rl_child = fork();
    if (rl_child == 0) {
        struct rlim_thread_arg arg = { 0, 0, 0 };
        pthread_t th;
        if (pthread_create(&th, NULL, rlim_thread_fn, &arg) != 0) _exit(1);
        while (!arg.ready) usleep(1000);
        errno = 0;
        long r = syscall(SYS_tgkill, getpid(), arg.tid, SIGRTMIN);
        int saved = errno;
        arg.done = 1;
        pthread_join(th, NULL);
        _exit((r == -1 && saved == EAGAIN) ? 0 : 2);
    }
    MUST("tgkill_rlimit_shared", waitpid(rl_child, &wstatus, 0) == rl_child && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    // 11. CLOCK_BOOTTIME + non-decreasing mixed vDSO / SYS_clock_gettime + 50,000 vDSO calls (0 #VMEXITs!)
    struct timespec t_boot = {0}, t_prev = {0}, t_cur = {0};
    MUST("clock_boottime", clock_gettime(CLOCK_BOOTTIME, &t_boot) == 0 && (t_boot.tv_sec > 0 || t_boot.tv_nsec > 0));
    MUST("clock_mono_vdso", clock_gettime(CLOCK_MONOTONIC, &t_prev) == 0);
    for (int i = 0; i < 200; i++) {
        MUST("mono_sys", syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t_cur) == 0);
        int64_t diff = (t_cur.tv_sec - t_prev.tv_sec) * 1000000000LL + (t_cur.tv_nsec - t_prev.tv_nsec);
        MUST("mono_non_decreasing_sys", diff >= 0);
        t_prev = t_cur;
        MUST("mono_vdso", clock_gettime(CLOCK_MONOTONIC, &t_cur) == 0);
        diff = (t_cur.tv_sec - t_prev.tv_sec) * 1000000000LL + (t_cur.tv_nsec - t_prev.tv_nsec);
        MUST("mono_non_decreasing_vdso", diff >= 0);
        t_prev = t_cur;
    }
    for (int i = 0; i < 50000; i++) {
        clock_gettime(CLOCK_MONOTONIC, &t_cur);
    }

    puts("PHASE11-CONFORMANCE-ALL-OK");
    return 0;
}
"#;
    std::fs::write(&src, c_code).unwrap();
    let status = Command::new(&gcc)
        .args(["-O2", "-pthread", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .expect("run gcc");
    assert!(status.success(), "gcc compile of p11_suite.c failed");

    let t0 = Instant::now();
    let rep = run_bin_in_kvm(&bin, &[work.to_str().unwrap()], tmp.path(), 256, &[]);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "p11_suite failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(stdout.contains("PHASE11-CONFORMANCE-ALL-OK"), "stdout={stdout}");
    assert_eq!(
        rep.stats.total_denied(),
        0,
        "unexpected denied syscalls: {}",
        format_denied(&rep)
    );
    // 50,000 vDSO clock_gettime calls must execute in Ring 3 with 0 #VMEXITs!
    assert!(
        rep.stats.total_syscalls < 10_000,
        "expected vDSO to handle 50,000 clock_gettime calls without #VMEXIT, saw {} syscalls",
        rep.stats.total_syscalls
    );
    eprintln!(
        "[phase11-conformance] PASS in {:.1}ms (syscalls={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep.stats.total_syscalls
    );
}

#[test]
fn test_live_kvm_phase11_go_build_and_concurrent_sandbox() {
    let Some(go_bin) = find_go() else {
        eprintln!("[phase11-go] skipping: go binary not found");
        return;
    };
    let tmp = TempDir::new("go");
    let proj = tmp.path().join("proj");
    let gotmp = tmp.path().join("gotmp");
    let gocache = tmp.path().join("gocache");
    let gopath = tmp.path().join("gopath");
    let sbx_root = tmp.path().join("sbx");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&gotmp).unwrap();
    std::fs::create_dir_all(&gocache).unwrap();
    std::fs::create_dir_all(&gopath).unwrap();
    std::fs::create_dir_all(sbx_root.join("work")).unwrap();

    std::fs::write(proj.join("go.mod"), "module p11go\ngo 1.23\n").unwrap();
    std::fs::write(
        proj.join("main.go"),
        r#"package main
import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)
func main() {
	runtime.GOMAXPROCS(4)
	var sum atomic.Int64
	ch := make(chan int64, 32)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var local int64
			for i := 0; i < 2000; i++ {
				local += int64((id + 1) * i)
			}
			ch <- local
		}(g)
	}
	go func() { wg.Wait(); close(ch) }()
	for v := range ch {
		sum.Add(v)
	}
	time.Sleep(5 * time.Millisecond)
	runtime.GC()
	fmt.Printf("P11_GO_OK sum=%d\n", sum.Load())
}
"#,
    )
    .unwrap();

    let out_bin = sbx_root.join("work/goapp");
    let build_rep = run_bin_in_kvm(
        &go_bin,
        &["build", "-o", out_bin.to_str().unwrap(), "."],
        &proj,
        2048,
        &[
            ("TMPDIR", gotmp.to_str().unwrap()),
            ("GOCACHE", gocache.to_str().unwrap()),
            ("GOPATH", gopath.to_str().unwrap()),
            ("CGO_ENABLED", "0"),
        ],
    );
    assert_eq!(
        build_rep.exit_code,
        0,
        "go build failed:\nstdout={}\nstderr={}\ndenied={}",
        String::from_utf8_lossy(&build_rep.captured_stdout),
        String::from_utf8_lossy(&build_rep.captured_stderr),
        format_denied(&build_rep)
    );
    assert!(out_bin.is_file(), "go build did not produce binary");

    // Run compiled Go binary inside jailed sandbox with --drop-caps
    let elf_bytes = std::fs::read(&out_bin).unwrap();
    let mut cfg = SandboxConfig::new(sbx_root.clone());
    cfg.ram_size = 2048 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.drop_caps = true;
    cfg.apply_initial_host_landlock = true;
    cfg.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    cfg.exe_path = Some("/work/goapp".to_string());

    let run_rep = run_elf_with_ratchet(
        &elf_bytes,
        &["/work/goapp".to_string()],
        &["PATH=/bin:/usr/bin".to_string(), "HOME=/".to_string()],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("jailed Go execution failed");
    let stdout = String::from_utf8_lossy(&run_rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&run_rep.captured_stderr);
    assert_eq!(run_rep.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("P11_GO_OK sum=71964000"), "stdout={stdout}");
    assert_eq!(run_rep.stats.total_denied(), 0);
}

#[test]
fn test_live_kvm_phase11_multiprocess_fuse_7_48_over_hypercaged() {
    let tmp = TempDir::new("fuse_daemon");
    let gcc = find_gcc();
    let srv_src = tmp.path().join("fuse_srv.c");
    let cli_src = tmp.path().join("fuse_cli.c");
    let srv_bin = tmp.path().join("fuse_srv");
    let cli_bin = tmp.path().join("fuse_cli");
    let sock_path = tmp.path().join("hypercaged.sock");
    let root_dir = tmp.path().join("root");
    std::fs::create_dir_all(root_dir.join("mnt/p11fuse")).unwrap();

    // Minimal real Ring-3 FUSE 7.48 server binary (handles INIT, LOOKUP, GETATTR, OPEN, CREATE, READ, WRITE, RELEASE, DESTROY).
    let srv_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

struct fuse_in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid; uint16_t total_extlen, padding; };
struct fuse_out_header { uint32_t len; int32_t error; uint64_t unique; };
struct fuse_init_in { uint32_t major, minor, max_readahead, flags, flags2; uint32_t unused[11]; };
struct fuse_init_out {
    uint32_t major, minor, max_readahead, flags;
    uint16_t max_background, congestion_threshold;
    uint32_t max_write, time_gran;
    uint16_t max_pages, map_alignment;
    uint32_t flags2, max_stack_depth;
    uint16_t request_timeout;
    uint16_t unused[11];
};
struct fuse_attr {
    uint64_t ino, size, blocks, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, flags;
};
struct fuse_entry_out {
    uint64_t nodeid, generation, entry_valid, attr_valid;
    uint32_t entry_valid_nsec, attr_valid_nsec;
    struct fuse_attr attr;
};
struct fuse_attr_out { uint64_t attr_valid; uint32_t attr_valid_nsec, dummy; struct fuse_attr attr; };
struct fuse_open_out { uint64_t fh; uint32_t open_flags; int32_t backing_id; };
struct fuse_read_in { uint64_t fh, offset; uint32_t size, read_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_in { uint64_t fh, offset; uint32_t size, write_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_out { uint32_t size, padding; };
struct fuse_create_in { uint32_t flags, mode, umask, open_flags; };

enum {
    FUSE_LOOKUP = 1, FUSE_GETATTR = 3, FUSE_OPEN = 14, FUSE_READ = 15,
    FUSE_WRITE = 16, FUSE_RELEASE = 18, FUSE_INIT = 26, FUSE_CREATE = 35, FUSE_DESTROY = 38
};

static char g_rw_buf[4096];
static size_t g_rw_len = 0;
static int g_rw_exists = 0;
static const char g_ro_data[] = "HELLO_FROM_FUSE_7_48_SERVER\n";

static void reply(int fd, uint64_t unique, int32_t err, const void *body, size_t blen) {
    uint8_t buf[8192];
    struct fuse_out_header hdr = { (uint32_t)(sizeof(hdr) + blen), err, unique };
    memcpy(buf, &hdr, sizeof(hdr));
    if (blen) memcpy(buf + sizeof(hdr), body, blen);
    ssize_t w = write(fd, buf, sizeof(hdr) + blen);
    (void)w;
}

static struct fuse_attr make_attr(uint64_t ino, uint32_t mode, uint64_t size) {
    struct fuse_attr a;
    memset(&a, 0, sizeof(a));
    a.ino = ino; a.mode = mode; a.nlink = (mode & S_IFDIR) ? 2 : 1;
    a.size = size; a.blksize = 4096; a.blocks = (size + 511) / 512;
    return a;
}

int main(void) {
    int fd = open("/dev/fuse", O_RDWR);
    if (fd < 0) return 1;
    char opts[64];
    snprintf(opts, sizeof(opts), "fd=%d,rootmode=40755,user_id=1000,group_id=1000", fd);
    if (mount("p11fuse", "/mnt/p11fuse", "fuse", 0, opts) != 0) return 2;

    uint8_t req[8192];
    int served_rw_read = 0;
    for (;;) {
        ssize_t n = read(fd, req, sizeof(req));
        if (n < (ssize_t)sizeof(struct fuse_in_header)) break;
        struct fuse_in_header *in = (struct fuse_in_header *)req;
        uint8_t *payload = req + sizeof(*in);
        size_t plen = (size_t)n - sizeof(*in);

        if (in->opcode == FUSE_INIT) {
            struct fuse_init_out out;
            memset(&out, 0, sizeof(out));
            out.major = 7; out.minor = 48; out.max_readahead = 65536; out.max_write = 65536;
            reply(fd, in->unique, 0, &out, sizeof(out));
        } else if (in->opcode == FUSE_LOOKUP) {
            const char *name = (const char *)payload;
            if (strcmp(name, "hello.txt") == 0) {
                struct fuse_entry_out e; memset(&e, 0, sizeof(e));
                e.nodeid = 2; e.attr = make_attr(2, S_IFREG | 0444, sizeof(g_ro_data) - 1);
                reply(fd, in->unique, 0, &e, sizeof(e));
            } else if (g_rw_exists && strcmp(name, "note.txt") == 0) {
                struct fuse_entry_out e; memset(&e, 0, sizeof(e));
                e.nodeid = 3; e.attr = make_attr(3, S_IFREG | 0666, g_rw_len);
                reply(fd, in->unique, 0, &e, sizeof(e));
            } else {
                reply(fd, in->unique, -ENOENT, NULL, 0);
            }
        } else if (in->opcode == FUSE_GETATTR) {
            struct fuse_attr_out a; memset(&a, 0, sizeof(a));
            if (in->nodeid == 1) a.attr = make_attr(1, S_IFDIR | 0755, 0);
            else if (in->nodeid == 2) a.attr = make_attr(2, S_IFREG | 0444, sizeof(g_ro_data) - 1);
            else if (in->nodeid == 3 && g_rw_exists) a.attr = make_attr(3, S_IFREG | 0666, g_rw_len);
            else { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            reply(fd, in->unique, 0, &a, sizeof(a));
        } else if (in->opcode == FUSE_OPEN) {
            struct fuse_open_out o = { in->nodeid, 0, 0 };
            reply(fd, in->unique, 0, &o, sizeof(o));
        } else if (in->opcode == FUSE_CREATE) {
            g_rw_exists = 1; g_rw_len = 0;
            struct { struct fuse_entry_out e; struct fuse_open_out o; } co;
            memset(&co, 0, sizeof(co));
            co.e.nodeid = 3; co.e.attr = make_attr(3, S_IFREG | 0666, 0);
            co.o.fh = 3;
            reply(fd, in->unique, 0, &co, sizeof(co));
        } else if (in->opcode == FUSE_WRITE) {
            struct fuse_write_in *wi = (struct fuse_write_in *)payload;
            uint8_t *wdata = payload + sizeof(*wi);
            size_t copy_n = wi->size;
            if (wi->offset + copy_n > sizeof(g_rw_buf)) copy_n = sizeof(g_rw_buf) - wi->offset;
            memcpy(g_rw_buf + wi->offset, wdata, copy_n);
            if (wi->offset + copy_n > g_rw_len) g_rw_len = wi->offset + copy_n;
            struct fuse_write_out wo = { (uint32_t)copy_n, 0 };
            reply(fd, in->unique, 0, &wo, sizeof(wo));
        } else if (in->opcode == FUSE_READ) {
            struct fuse_read_in *ri = (struct fuse_read_in *)payload;
            const char *src = (in->nodeid == 2) ? g_ro_data : g_rw_buf;
            size_t slen = (in->nodeid == 2) ? (sizeof(g_ro_data) - 1) : g_rw_len;
            if (in->nodeid == 3 && ri->offset == 0) served_rw_read = 1;
            if (ri->offset >= slen) {
                reply(fd, in->unique, 0, NULL, 0);
            } else {
                size_t avail = slen - ri->offset;
                if (avail > ri->size) avail = ri->size;
                reply(fd, in->unique, 0, src + ri->offset, avail);
            }
        } else if (in->opcode == FUSE_RELEASE) {
            reply(fd, in->unique, 0, NULL, 0);
            if (served_rw_read && in->nodeid == 3) break;
        } else if (in->opcode == FUSE_DESTROY) {
            reply(fd, in->unique, 0, NULL, 0);
            break;
        } else {
            (void)plen;
            reply(fd, in->unique, -ENOSYS, NULL, 0);
        }
    }
    umount2("/mnt/p11fuse", 0);
    close(fd);
    puts("FUSE_SRV_OK");
    return 0;
}
"#;
    let cli_code = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char buf[128] = {0};
    int rfd = open("/mnt/p11fuse/hello.txt", O_RDONLY);
    if (rfd < 0) return 10;
    ssize_t n = read(rfd, buf, sizeof(buf) - 1);
    close(rfd);
    if (n <= 0 || strcmp(buf, "HELLO_FROM_FUSE_7_48_SERVER\n") != 0) return 11;

    int wfd = open("/mnt/p11fuse/note.txt", O_RDWR | O_CREAT | O_TRUNC, 0666);
    if (wfd < 0) return 12;
    const char *msg = "CROSS_PROCESS_FUSE_WRITE_OK";
    if (write(wfd, msg, strlen(msg)) != (ssize_t)strlen(msg)) return 13;
    close(wfd);

    memset(buf, 0, sizeof(buf));
    int vfd = open("/mnt/p11fuse/note.txt", O_RDONLY);
    if (vfd < 0) return 14;
    n = read(vfd, buf, sizeof(buf) - 1);
    close(vfd);
    if (n != (ssize_t)strlen(msg) || strcmp(buf, msg) != 0) return 15;

    puts("FUSE_CLI_OK");
    return 0;
}
"#;
    std::fs::write(&srv_src, srv_code).unwrap();
    std::fs::write(&cli_src, cli_code).unwrap();
    for (src, bin) in [(&srv_src, &srv_bin), (&cli_src, &cli_bin)] {
        let st = Command::new(&gcc)
            .args(["-O2", "-o"])
            .arg(bin)
            .arg(src)
            .status()
            .unwrap();
        assert!(st.success(), "gcc failed on {}", src.display());
    }

    let pool = Arc::new(WarmVmPool::new(2, 32 * 1024 * 1024).expect("start WarmVmPool"));
    let broker = Arc::new(FuseBroker::new());
    let srv_bytes = std::fs::read(&srv_bin).expect("read fuse_srv");
    let cli_bytes = std::fs::read(&cli_bin).expect("read fuse_cli");

    let make_cfg = |name: &str, broker_ref: &Arc<FuseBroker>| {
        let mut cfg = SandboxConfig::new(root_dir.clone());
        cfg.initial_cwd = PathBuf::from("/");
        cfg.root_writable = true;
        cfg.ro_binds = vec![MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        }];
        cfg.no_net = true;
        cfg.ram_size = 32 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.exe_path = Some(format!("/bin/{name}"));
        cfg.timeout = Some(Duration::from_secs(10));
        cfg.fuse_broker = Some(Arc::clone(broker_ref));
        cfg
    };

    let srv_cfg = make_cfg("fuse_srv", &broker);
    let pool_for_srv = Arc::clone(&pool);
    let srv_thread = std::thread::spawn(move || {
        let mut vm = pool_for_srv.acquire_lease(32 * 1024 * 1024)?;
        vm.as_mut().run_elf(
            &srv_bytes,
            &["/bin/fuse_srv".to_string()],
            &["PATH=/bin:/usr/bin".to_string()],
            &srv_cfg,
            NoopPrivilegeRatchet::default(),
        )
    });

    // Wait for FUSE server guest (VM #1) to mount `/mnt/p11fuse` and finish FUSE 7.48 INIT.
    let vfs = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some((v, _)) = broker.resolve_mount("/mnt/p11fuse") {
                break v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for FUSE mount");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let sess = vfs
        .wait_for_session(Duration::from_secs(5))
        .expect("FUSE 7.48 session INIT");
    assert_eq!((sess.major, sess.minor), (7, 48));

    // Run FUSE client guest (VM #2) against the explicitly shared FuseBroker on WarmVmPool.
    let cli_cfg = make_cfg("fuse_cli", &broker);
    let mut cli_vm = pool.acquire_lease(32 * 1024 * 1024).expect("acquire cli vm");
    let cli_resp = cli_vm
        .as_mut()
        .run_elf(
            &cli_bytes,
            &["/bin/fuse_cli".to_string()],
            &["PATH=/bin:/usr/bin".to_string()],
            &cli_cfg,
            NoopPrivilegeRatchet::default(),
        )
        .expect("FUSE client run");
    drop(cli_vm);
    assert_eq!(
        cli_resp.exit_code,
        0,
        "FUSE client failed (exit {}): stdout={} stderr={}",
        cli_resp.exit_code,
        String::from_utf8_lossy(&cli_resp.captured_stdout),
        String::from_utf8_lossy(&cli_resp.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&cli_resp.captured_stdout).contains("FUSE_CLI_OK"));

    let srv_resp = srv_thread
        .join()
        .expect("srv thread join")
        .expect("FUSE server run");
    assert_eq!(
        srv_resp.exit_code, 0,
        "FUSE server exit={}",
        srv_resp.exit_code
    );
    assert!(String::from_utf8_lossy(&srv_resp.captured_stdout).contains("FUSE_SRV_OK"));
    drop(pool);
    let _ = sock_path;
}

#[test]
fn test_live_kvm_phase11_vulkan_portal_gating_and_scm_rights_mmap() {
    let tmp = TempDir::new("vk_portal");
    let gcc = find_gcc();
    let src = tmp.path().join("vk_probe.c");
    let bin = tmp.path().join("vk_probe");
    let sbx_root = tmp.path().join("sbx");
    std::fs::create_dir_all(&sbx_root).unwrap();
    let sock_path = tmp.path().join("sv-gpu.sock");
    let shm_file = tmp.path().join("backing.bin");
    std::fs::write(&shm_file, vec![0xABu8; 4096]).unwrap();

    // Host mock Vulkan socket server: accepts 1 client, receives "HELLO", sends back "OK" + SCM_RIGHTS fd
    let listener = UnixListener::bind(&sock_path).expect("bind sv-gpu.sock");
    let backing_path = shm_file.clone();
    let srv_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let srv_ready_bg = Arc::clone(&srv_ready);
    let srv_handle = std::thread::spawn(move || {
        srv_ready_bg.store(true, std::sync::atomic::Ordering::Release);
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut req = [0u8; 8];
        if stream.read_exact(&mut req[..5]).is_err() {
            return;
        }
        // Send backing file FD over Unix socket using `hypercage_kvm::process::LinuxHostFileLockBackend`
        use hypercage_abi::HostFileLockBackend;
        use std::os::unix::io::AsRawFd;
        let bk = hypercage_kvm::process::LinuxHostFileLockBackend::new();
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();
        let _ = bk.unix_sendmsg_fds(stream.as_raw_fd(), b"FD", &[f.as_raw_fd()], 0);
        // Wait for client ack after writing into shared mmap
        let mut ack = [0u8; 4];
        let _ = stream.read_exact(&mut ack);
        let _ = stream.write_all(b"BYE");
    });
    while !srv_ready.load(std::sync::atomic::Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(1));
    }

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *sock_path = argv[2];

    if (strcmp(mode, "expect_blocked") == 0) {
        // Without --allow-vulkan-unsafe: connect to sv-gpu.sock AND open /dev/dri/renderD128
        // AND open /dev/shm/sv-test MUST all fail with EACCES!
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) return 10;
        struct sockaddr_un un = {0};
        un.sun_family = AF_UNIX;
        strncpy(un.sun_path, sock_path, sizeof(un.sun_path) - 1);
        errno = 0;
        if (connect(s, (struct sockaddr *)&un, sizeof(un)) == 0 || errno != EACCES) {
            fprintf(stderr, "expected EACCES on connect, got errno=%d\n", errno);
            return 11;
        }
        close(s);
        errno = 0;
        if (open("/dev/dri/renderD128", O_RDWR) >= 0 || errno != EACCES) return 12;
        errno = 0;
        if (open("/dev/shm/sv-ctrl-blocked", O_RDWR) >= 0 || errno != EACCES) return 13;
        puts("VULKAN_BLOCKED_OK");
        return 0;
    }

    // expect_allowed: connect, receive SCM_RIGHTS fd, MAP_SHARED mmap, verify + mutate!
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return 20;
    struct sockaddr_un un = {0};
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, sock_path, sizeof(un.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&un, sizeof(un)) != 0) {
        fprintf(stderr, "connect failed errno=%d\n", errno);
        return 21;
    }
    if (send(s, "HELLO", 5, 0) != 5) return 22;

    char data[8] = {0};
    char cbuf[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = { data, sizeof(data) };
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(s, &msg, 0);
    if (n != 2 || memcmp(data, "FD", 2) != 0) return 23;

    int rx_fd = -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            memcpy(&rx_fd, CMSG_DATA(cm), sizeof(int));
        }
    }
    if (rx_fd < 0) return 24;

    uint8_t *mm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rx_fd, 0);
    if (mm == MAP_FAILED) return 25;
    if (mm[0] != 0xAB || mm[4095] != 0xAB) return 26;
    mm[0] = 0x55;
    mm[1] = 0xAA;
    if (send(s, "DONE", 4, 0) != 4) return 27;
    char bye[4] = {0};
    if (recv(s, bye, 3, 0) != 3 || memcmp(bye, "BYE", 3) != 0) return 28;
    munmap(mm, 4096);
    close(rx_fd);
    close(s);
    puts("VULKAN_ALLOWED_SCM_MMAP_OK");
    return 0;
}
"#;
    std::fs::write(&src, c_code).unwrap();
    let st = Command::new(&gcc)
        .args(["-O2", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    assert!(st.success());
    let elf_bytes = std::fs::read(&bin).unwrap();

    // 1. Jailed WITHOUT --allow-vulkan-unsafe: MUST BE BLOCKED (-EACCES)
    let mut cfg_block = SandboxConfig::new(sbx_root.clone());
    cfg_block.ram_size = 64 * 1024 * 1024;
    cfg_block.stdio = StdioMode::Capture;
    cfg_block.allow_vulkan_unsafe = false;
    cfg_block.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    let rep_block = run_elf_with_ratchet(
        &elf_bytes,
        &[
            "/vk_probe".to_string(),
            "expect_blocked".to_string(),
            sock_path.to_string_lossy().into_owned(),
        ],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg_block,
        NoopPrivilegeRatchet::default(),
    )
    .expect("blocked run");
    assert_eq!(
        rep_block.exit_code,
        0,
        "blocked probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_block.captured_stdout),
        String::from_utf8_lossy(&rep_block.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&rep_block.captured_stdout).contains("VULKAN_BLOCKED_OK"));

    // 2. Jailed WITH --allow-vulkan-unsafe: MUST CONNECT, RECEIVE SCM_RIGHTS FD, AND ZERO-COPY MMAP!
    let mut cfg_allow = SandboxConfig::new(sbx_root);
    cfg_allow.ram_size = 64 * 1024 * 1024;
    cfg_allow.stdio = StdioMode::Capture;
    cfg_allow.allow_vulkan_unsafe = true;
    cfg_allow.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    let rep_allow = run_elf_with_ratchet(
        &elf_bytes,
        &[
            "/vk_probe".to_string(),
            "expect_allowed".to_string(),
            sock_path.to_string_lossy().into_owned(),
        ],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg_allow,
        NoopPrivilegeRatchet::default(),
    )
    .expect("allowed run");
    assert_eq!(
        rep_allow.exit_code,
        0,
        "allowed probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_allow.captured_stdout),
        String::from_utf8_lossy(&rep_allow.captured_stderr)
    );
    assert!(
        String::from_utf8_lossy(&rep_allow.captured_stdout).contains("VULKAN_ALLOWED_SCM_MMAP_OK")
    );
    srv_handle.join().unwrap();

    // Verify guest mutation through zero-copy MAP_SHARED persisted directly to host backing file!
    let final_bytes = std::fs::read(&shm_file).unwrap();
    assert_eq!(&final_bytes[0..2], &[0x55, 0xAA]);
}
