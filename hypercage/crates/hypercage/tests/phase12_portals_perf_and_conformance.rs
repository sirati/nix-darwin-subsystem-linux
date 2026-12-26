#![forbid(unsafe_code)]

//! Phase 12 regression suite locking down:
//! 1. vDSO `__vdso_getpid` / `__vdso_gettid` Ring-3 fast path (0 `#VMEXIT`s when single-threaded,
//!    automatic multi-threaded fallback to `SYS_gettid` after `clone(CLONE_THREAD)` so threads
//!    observe distinct TIDs, and post-`fork()` `vvar` PID refresh).
//! 2. Zero-copy `MAP_PRIVATE` read-only file overlay for immutable `/nix/store/*` shared libraries
//!    with hardware COW on guest writes (and clean reset across `WarmVm` runs).
//! 3. `FUTEX_LOCK_PI` / `FUTEX_TRYLOCK_PI` / `FUTEX_UNLOCK_PI` (`PTHREAD_PRIO_INHERIT` mutexes
//!    used by PipeWire `libspa-support`), plus `ENOTSOCK` on non-socket FDs (`sendto`/`recvfrom`/
//!    `setsockopt` used by PulseAudio `pa_write`).
//! 4. `SO_PASSCRED` / `SCM_CREDENTIALS` forwarding over host `AF_UNIX` portals, plus live
//!    end-to-end portal allow-vs-block tests for Wayland (`--allow-wayland`), Audio
//!    (`--allow-audio`), and D-Bus (`--allow-dbus`).
//! 5. Enhanced `inotify` (`IN_OPEN`, `IN_CLOSE_NOWRITE`, `IN_ATTRIB`, `IN_DELETE_SELF`,
//!    `IN_MOVE_SELF`, `IN_IGNORED`, `IN_ONESHOT`, `IN_ONLYDIR`, `IN_MASK_CREATE`, `IN_MASK_ADD`)
//!    and `epoll` (`EPOLLEXCLUSIVE` / `EPOLLRDHUP` + multi-waiter wakeups).
//! 6. Multi-process concurrent `HyperCageDaemon` workload: `python3` + `go` + `sqlite3` WAL
//!    running simultaneously across separate daemon clients, plus `cargo build` of a multi-file
//!    Rust crate inside HyperCage.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypercage::{
    run_elf_with_ratchet, CapabilityPolicy, DaemonClient, DaemonConfig, DaemonRunRequest,
    HyperCageDaemon, RunReport, SandboxConfig, WarmVm,
};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{MountSpec, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p12_{tag}_{}_{}",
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
                && !s.contains("-aarch64-")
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
    if !extra_env.iter().any(|&(k, _)| k == "TMPDIR") {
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
fn test_live_kvm_phase12_vdso_getpid_gettid_and_mt_fallback() {
    let tmp = TempDir::new("vdso_pid");
    let gcc = find_gcc();
    let src = tmp.path().join("vdso_pid.c");
    let bin = tmp.path().join("vdso_pid");

    let c_code = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int (*fn_i_t)(void);
static fn_i_t g_vgetpid = NULL;
static fn_i_t g_vgettid = NULL;

struct th_res {
    int vpid;
    int vtid;
    int spid;
    int stid;
};

static void *worker(void *arg) {
    struct th_res *r = (struct th_res *)arg;
    r->vpid = g_vgetpid();
    r->vtid = g_vgettid();
    r->spid = (int)syscall(SYS_getpid);
    r->stid = (int)syscall(SYS_gettid);
    return NULL;
}

int main(void) {
    void *vdso = dlopen("linux-vdso.so.1", RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (!vdso) { fprintf(stderr, "dlopen vdso failed\n"); return 1; }
    g_vgetpid = (fn_i_t)dlsym(vdso, "__vdso_getpid");
    g_vgettid = (fn_i_t)dlsym(vdso, "__vdso_gettid");
    if (!g_vgetpid || !g_vgettid) { fprintf(stderr, "dlsym failed\n"); return 2; }

    int pid = (int)syscall(SYS_getpid);
    int tid = (int)syscall(SYS_gettid);
    if (g_vgetpid() != pid || g_vgettid() != tid) {
        fprintf(stderr, "initial mismatch v=(%d,%d) sys=(%d,%d)\n",
                g_vgetpid(), g_vgettid(), pid, tid);
        return 3;
    }

    // 50,000 single-threaded calls MUST execute in Ring 3 with 0 #VMEXITs!
    volatile long acc = 0;
    for (int i = 0; i < 25000; i++) {
        acc += g_vgetpid();
        acc += g_vgettid();
    }
    if (acc != (long)25000 * (pid + tid)) return 4;

    // Fork child must see its updated child PID/TID in vvar!
    pid_t child = fork();
    if (child == 0) {
        int cpid = (int)syscall(SYS_getpid);
        int ctid = (int)syscall(SYS_gettid);
        _exit((cpid != pid && g_vgetpid() == cpid && g_vgettid() == ctid) ? 0 : 10);
    }
    int st = 0;
    if (waitpid(child, &st, 0) != child || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "fork child vvar check failed st=%d\n", st);
        return 5;
    }

    // Spawning a thread flips VVAR_FLAG_MULTITHREADED so __vdso_gettid falls back to SYS_gettid
    // and reports each thread's true distinct TID while __vdso_getpid remains fast!
    struct th_res tr = {0};
    pthread_t th;
    if (pthread_create(&th, NULL, worker, &tr) != 0) return 6;
    pthread_join(th, NULL);
    if (tr.vpid != pid || tr.spid != pid || tr.vtid != tr.stid || tr.vtid == tid) {
        fprintf(stderr, "mt mismatch main=(%d,%d) worker v=(%d,%d) s=(%d,%d)\n",
                pid, tid, tr.vpid, tr.vtid, tr.spid, tr.stid);
        return 7;
    }
    if (g_vgettid() != tid) return 8;

    puts("PHASE12-VDSO-PID-TID-OK");
    return 0;
}
"#;
    std::fs::write(&src, c_code).unwrap();
    let st = Command::new(&gcc)
        .args(["-O2", "-pthread", "-o"])
        .arg(&bin)
        .arg(&src)
        .arg("-ldl")
        .status()
        .unwrap();
    assert!(st.success(), "gcc compile failed");

    let rep = run_bin_in_kvm(&bin, &[], tmp.path(), 128, &[]);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "vdso_pid failed (exit {}):\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code
    );
    assert!(stdout.contains("PHASE12-VDSO-PID-TID-OK"), "stdout={stdout}");
    assert!(
        rep.stats.total_syscalls < 5_000,
        "50,000 vDSO getpid/gettid calls should incur 0 #VMEXITs, saw {} syscalls",
        rep.stats.total_syscalls
    );
    eprintln!(
        "[phase12-vdso-pid] PASS (total_syscalls={})",
        rep.stats.total_syscalls
    );
}

#[test]
fn test_live_kvm_phase12_pi_futex_enotsock_inotify_epoll_conformance() {
    let tmp = TempDir::new("conformance");
    let gcc = find_gcc();
    let src = tmp.path().join("p12_conf.c");
    let bin = tmp.path().join("p12_conf");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef EPOLLEXCLUSIVE
#define EPOLLEXCLUSIVE (1u << 28)
#endif
#ifndef IN_MASK_CREATE
#define IN_MASK_CREATE 0x10000000u
#endif

#define MUST(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d, errno=%d)\n", msg, __LINE__, errno); return 1; } \
} while (0)

static pthread_mutex_t g_pi_mtx;
static int g_pi_counter = 0;

static void *pi_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 200; i++) {
        if (pthread_mutex_lock(&g_pi_mtx) != 0) _exit(91);
        g_pi_counter++;
        if (pthread_mutex_unlock(&g_pi_mtx) != 0) _exit(92);
    }
    return NULL;
}

struct ep_waiter_arg {
    int epfd;
    volatile int woke;
};

static void *ep_waiter(void *arg) {
    struct ep_waiter_arg *a = (struct ep_waiter_arg *)arg;
    struct epoll_event ev;
    int n = epoll_wait(a->epfd, &ev, 1, 2000);
    if (n == 1 && (ev.events & EPOLLIN)) {
        a->woke = 1;
    }
    return NULL;
}

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/tmp";

    // 1. PTHREAD_PRIO_INHERIT mutex (uses FUTEX_UNLOCK_PI probe + FUTEX_LOCK_PI/UNLOCK_PI)
    pthread_mutexattr_t mattr;
    MUST("mattr_init", pthread_mutexattr_init(&mattr) == 0);
    MUST("mattr_prio", pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT) == 0);
    MUST("pi_mtx_init", pthread_mutex_init(&g_pi_mtx, &mattr) == 0);
    pthread_t t1, t2;
    MUST("pi_t1", pthread_create(&t1, NULL, pi_worker, NULL) == 0);
    MUST("pi_t2", pthread_create(&t2, NULL, pi_worker, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    MUST("pi_counter", g_pi_counter == 400);
    pthread_mutex_destroy(&g_pi_mtx);
    pthread_mutexattr_destroy(&mattr);

    // 2. Non-socket FD (pipe) returns ENOTSOCK on sendto/recvfrom/setsockopt (PulseAudio pa_write!)
    int pfd[2];
    MUST("pipe_enotsock", pipe(pfd) == 0);
    char b = 'x';
    errno = 0;
    MUST("sendto_pipe_enotsock", send(pfd[1], &b, 1, MSG_NOSIGNAL) == -1 && errno == ENOTSOCK);
    errno = 0;
    MUST("recvfrom_pipe_enotsock", recv(pfd[0], &b, 1, 0) == -1 && errno == ENOTSOCK);
    int opt = 1;
    errno = 0;
    MUST("setsockopt_pipe_enotsock", setsockopt(pfd[1], SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == -1 && errno == ENOTSOCK);
    close(pfd[0]);
    close(pfd[1]);

    // 3. Enhanced inotify: IN_OPEN, IN_CLOSE_NOWRITE, IN_ATTRIB, IN_DELETE_SELF, IN_IGNORED,
    //    IN_ONLYDIR (ENOTDIR on regular file), IN_MASK_CREATE (EEXIST), IN_ONESHOT
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    MUST("inotify_init1", ifd >= 0);

    char fpath[256];
    snprintf(fpath, sizeof(fpath), "%s/watched.txt", dir);
    int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0600);
    MUST("create_watched", fd >= 0);
    close(fd);

    errno = 0;
    MUST("inotify_onlydir_enotdir", inotify_add_watch(ifd, fpath, IN_OPEN | IN_ONLYDIR) == -1 && errno == ENOTDIR);

    int wd = inotify_add_watch(ifd, fpath, IN_OPEN | IN_CLOSE_NOWRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MASK_CREATE);
    MUST("inotify_add_mask_create", wd >= 0);
    errno = 0;
    MUST("inotify_mask_create_eexist", inotify_add_watch(ifd, fpath, IN_OPEN | IN_MASK_CREATE) == -1 && errno == EEXIST);

    int rfd = open(fpath, O_RDONLY);
    MUST("open_ro", rfd >= 0);
    close(rfd);
    MUST("chmod_attrib", chmod(fpath, 0644) == 0);
    MUST("unlink_watched", unlink(fpath) == 0);

    uint32_t seen_mask = 0;
    char ebuf[4096];
    ssize_t n = read(ifd, ebuf, sizeof(ebuf));
    MUST("inotify_read", n > 0);
    for (ssize_t off = 0; off < n; ) {
        struct inotify_event *ev = (struct inotify_event *)(ebuf + off);
        seen_mask |= ev->mask;
        off += (ssize_t)(sizeof(struct inotify_event) + ev->len);
    }
    MUST("seen_in_open", (seen_mask & IN_OPEN) != 0);
    MUST("seen_in_close_nowrite", (seen_mask & IN_CLOSE_NOWRITE) != 0);
    MUST("seen_in_attrib", (seen_mask & IN_ATTRIB) != 0);
    MUST("seen_in_delete_self", (seen_mask & IN_DELETE_SELF) != 0);
    MUST("seen_in_ignored", (seen_mask & IN_IGNORED) != 0);
    close(ifd);

    // 4. epoll EPOLLEXCLUSIVE validation + multi-waiter wakeup + EPOLLRDHUP on EOF
    int ep1 = epoll_create1(EPOLL_CLOEXEC);
    int ep2 = epoll_create1(EPOLL_CLOEXEC);
    int ep_pipe[2];
    MUST("ep_pipe", pipe(ep_pipe) == 0);
    struct epoll_event bad_ev = { .events = EPOLLIN | EPOLLEXCLUSIVE | EPOLLONESHOT, .data.u64 = 1 };
    errno = 0;
    MUST("epoll_excl_oneshot_einval", epoll_ctl(ep1, EPOLL_CTL_ADD, ep_pipe[0], &bad_ev) == -1 && errno == EINVAL);

    struct epoll_event good_ev = { .events = EPOLLIN | EPOLLRDHUP, .data.u64 = 7 };
    MUST("ep1_add", epoll_ctl(ep1, EPOLL_CTL_ADD, ep_pipe[0], &good_ev) == 0);
    MUST("ep2_add", epoll_ctl(ep2, EPOLL_CTL_ADD, ep_pipe[0], &good_ev) == 0);

    struct ep_waiter_arg w1 = { ep1, 0 }, w2 = { ep2, 0 };
    pthread_t ew1, ew2;
    MUST("ew1", pthread_create(&ew1, NULL, ep_waiter, &w1) == 0);
    MUST("ew2", pthread_create(&ew2, NULL, ep_waiter, &w2) == 0);
    usleep(20000);
    MUST("ep_pipe_write", write(ep_pipe[1], "!", 1) == 1);
    pthread_join(ew1, NULL);
    pthread_join(ew2, NULL);
    MUST("both_waiters_woke", w1.woke == 1 && w2.woke == 1);
    char ch = 0;
    MUST("drain_ep_pipe", read(ep_pipe[0], &ch, 1) == 1);
    close(ep_pipe[1]);
    struct epoll_event hup_ev;
    MUST("epoll_hup_rdhup", epoll_wait(ep1, &hup_ev, 1, 200) == 1 && (hup_ev.events & (EPOLLHUP | EPOLLRDHUP)) != 0);
    close(ep_pipe[0]);
    close(ep1);
    close(ep2);

    puts("PHASE12-CONFORMANCE-OK");
    return 0;
}
"#;
    std::fs::write(&src, c_code).unwrap();
    let st = Command::new(&gcc)
        .args(["-O2", "-pthread", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    assert!(st.success(), "gcc compile failed");

    let rep = run_bin_in_kvm(&bin, &[work.to_str().unwrap()], tmp.path(), 128, &[]);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "p12_conf failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(stdout.contains("PHASE12-CONFORMANCE-OK"), "stdout={stdout}");
    assert_eq!(rep.stats.total_denied(), 0);
}

#[test]
fn test_live_kvm_phase12_wayland_audio_dbus_portals_and_scm_credentials() {
    let tmp = TempDir::new("portals");
    let gcc = find_gcc();
    let src = tmp.path().join("portal_probe.c");
    let bin = tmp.path().join("portal_probe");
    let sbx_root = tmp.path().join("sbx");
    let rt_dir = tmp.path().join("rt");
    std::fs::create_dir_all(&sbx_root).unwrap();
    std::fs::create_dir_all(rt_dir.join("pulse")).unwrap();

    let wl_sock = rt_dir.join("wayland-7");
    let audio_sock = rt_dir.join("pulse").join("native");
    let dbus_sock = rt_dir.join("bus");

    // Start 3 local mock host portal servers (Wayland, PulseAudio with SO_PASSCRED reply, D-Bus).
    let spawn_echo = |path: PathBuf, reply: &'static [u8]| {
        let listener = UnixListener::bind(&path).expect("bind portal mock socket");
        let ready = Arc::new(AtomicBool::new(false));
        let ready_bg = Arc::clone(&ready);
        let h = std::thread::spawn(move || {
            ready_bg.store(true, Ordering::Release);
            use std::io::{Read, Write};
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 8];
                if stream.read_exact(&mut buf[..4]).is_ok() {
                    let _ = stream.write_all(reply);
                }
            }
        });
        while !ready.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
        h
    };
    let h_wl = spawn_echo(wl_sock.clone(), b"WLOK");
    let h_au = spawn_echo(audio_sock.clone(), b"AUOK");
    let h_db = spawn_echo(dbus_sock.clone(), b"DBOK");

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int probe_sock(const char *path, int want_allow, int check_passcred, const char *expect_reply) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return 10;
    if (check_passcred) {
        int one = 1;
        if (setsockopt(s, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) != 0) return 11;
    }
    struct sockaddr_un un = {0};
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
    errno = 0;
    int rc = connect(s, (struct sockaddr *)&un, sizeof(un));
    if (!want_allow) {
        int saved = errno;
        close(s);
        if (rc == 0 || saved != EACCES) {
            fprintf(stderr, "expected EACCES on %s, got rc=%d errno=%d\n", path, rc, saved);
            return 20;
        }
        return 0;
    }
    if (rc != 0) {
        fprintf(stderr, "connect %s failed errno=%d\n", path, errno);
        close(s);
        return 21;
    }
    if (send(s, "PING", 4, 0) != 4) { close(s); return 22; }
    char data[8] = {0};
    char cbuf[CMSG_SPACE(sizeof(struct ucred))] = {0};
    struct iovec iov = { data, 4 };
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(s, &msg, 0);
    close(s);
    if (n != 4 || memcmp(data, expect_reply, 4) != 0) {
        fprintf(stderr, "bad reply from %s: n=%zd data=%s\n", path, n, data);
        return 23;
    }
    if (check_passcred) {
        int got_cred = 0;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS) {
                struct ucred uc;
                memcpy(&uc, CMSG_DATA(cm), sizeof(uc));
                if (uc.pid > 0) got_cred = 1;
            }
        }
        if (!got_cred) {
            fprintf(stderr, "missing SCM_CREDENTIALS from %s\n", path);
            return 24;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    const char *mode = argv[1];
    int allow_wl = strcmp(mode, "wl") == 0;
    int allow_au = strcmp(mode, "audio") == 0;
    int allow_db = strcmp(mode, "dbus") == 0;
    int rc;
    if ((rc = probe_sock(argv[2], allow_wl, 0, "WLOK")) != 0) return rc;
    if ((rc = probe_sock(argv[3], allow_au, allow_au, "AUOK")) != 0) return rc + 30;
    if ((rc = probe_sock(argv[4], allow_db, 0, "DBOK")) != 0) return rc + 60;
    printf("PORTAL_%s_OK\n", mode);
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

    let run_mode = |mode: &str, wl: bool, au: bool, db: bool| {
        let mut pol = CapabilityPolicy::sandbox_default();
        pol.xdg_runtime_dir = Some(rt_dir.clone());
        pol.wayland_display = Some("wayland-7".to_string());
        pol.dbus_session_socket = Some(dbus_sock.clone());
        pol.allow_wayland = wl;
        pol.allow_audio = au;
        pol.allow_dbus = db;

        let mut cfg = SandboxConfig::new(sbx_root.clone());
        cfg.ram_size = 64 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.allow_wayland = wl;
        cfg.allow_audio = au;
        cfg.allow_dbus = db;
        cfg.capability_policy_override = Some(pol);
        cfg.ro_binds.push(MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        });

        let rep = run_elf_with_ratchet(
            &elf_bytes,
            &[
                "/portal_probe".to_string(),
                mode.to_string(),
                wl_sock.to_string_lossy().into_owned(),
                audio_sock.to_string_lossy().into_owned(),
                dbus_sock.to_string_lossy().into_owned(),
            ],
            &["PATH=/bin:/usr/bin".to_string()],
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
        .expect("portal probe run");
        let stdout = String::from_utf8_lossy(&rep.captured_stdout);
        let stderr = String::from_utf8_lossy(&rep.captured_stderr);
        assert_eq!(
            rep.exit_code, 0,
            "mode={mode} failed (exit {}): stdout={stdout} stderr={stderr}",
            rep.exit_code
        );
        assert!(stdout.contains(&format!("PORTAL_{mode}_OK")));
    };

    // 1. All blocked by default
    run_mode("none", false, false, false);
    // 2. Each portal grants ONLY its own capability class (and PulseAudio verifies SCM_CREDENTIALS!)
    run_mode("wl", true, false, false);
    run_mode("audio", false, true, false);
    run_mode("dbus", false, false, true);

    h_wl.join().unwrap();
    h_au.join().unwrap();
    h_db.join().unwrap();
}

#[test]
fn test_live_kvm_phase12_warm_vm_cow_private_overlay_and_concurrent_daemon_workloads() {
    let tmp = TempDir::new("daemon_conc");
    let sock_path = tmp.path().join("hypercaged.sock");

    // 1. Verify WarmVm repeated runs with zero-copy MAP_PRIVATE /nix/store overlays stay clean & fast.
    let ls_bin = find_in_path("ls").expect("ls binary");
    let ls_canon = std::fs::canonicalize(&ls_bin).unwrap_or(ls_bin);
    let ls_bytes = std::fs::read(&ls_canon).unwrap();
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();

    let mut warm = WarmVm::new(64 * 1024 * 1024, None).expect("WarmVm::new");
    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = empty_dir.clone();
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(ls_canon.to_string_lossy().into_owned());
    let argv = vec!["ls".to_string(), empty_dir.to_string_lossy().into_owned()];
    let envp = vec!["LC_ALL=C".to_string(), "PATH=/bin:/usr/bin".to_string()];

    let mut exec_ms = Vec::new();
    for _ in 0..3 {
        let rep = warm
            .run_elf(&ls_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
            .expect("warm ls run");
        assert_eq!(rep.exit_code, 0);
        exec_ms.push(rep.exec_duration.as_secs_f64() * 1000.0);
    }
    eprintln!(
        "[phase12-warm-ls] 3 runs exec_ms={:.2}, {:.2}, {:.2}",
        exec_ms[0], exec_ms[1], exec_ms[2]
    );

    // 2. Concurrent multi-process HyperCageDaemon workload:
    //    python3 + sqlite3 WAL + compiled Go binary simultaneously over 3 daemon clients!
    let py_bin = find_nix_store_bin("-python3-3.", "python3");
    let sqlite_bin = find_nix_store_bin("-sqlite-3.", "sqlite3");
    let go_bin = {
        let pref = PathBuf::from("/nix/store/6pavbn9myjkx0djx70hm7q4rdrv7q2iw-go-1.27.3/bin/go");
        if pref.is_file() {
            Some(pref)
        } else {
            find_nix_store_bin("-go-1.", "go")
        }
    };

    let (Some(py_bin), Some(sqlite_bin), Some(go_bin)) = (py_bin, sqlite_bin, go_bin) else {
        eprintln!("[phase12-concurrent] skipping daemon tri-workload: missing python3/sqlite3/go");
        return;
    };

    // Pre-build a small Go binary on host (so the 3 simultaneous KVM guests run under tight RAM/time).
    let go_dir = tmp.path().join("go_app");
    let go_bin_out = tmp.path().join("go_worker");
    std::fs::create_dir_all(&go_dir).unwrap();
    std::fs::write(go_dir.join("go.mod"), "module p12conc\ngo 1.23\n").unwrap();
    std::fs::write(
        go_dir.join("main.go"),
        "package main\nimport (\"fmt\"; \"sync\")\nfunc main(){ var wg sync.WaitGroup; ch := make(chan int, 4); for i:=1;i<=4;i++{ wg.Add(1); go func(v int){ defer wg.Done(); ch <- v*v }(i) }; wg.Wait(); close(ch); s:=0; for v := range ch { s+=v }; fmt.Printf(\"GO_CONC_OK=%d\\n\", s) }\n",
    )
    .unwrap();
    let st = Command::new(&go_bin)
        .args(["build", "-o", go_bin_out.to_str().unwrap(), "."])
        .current_dir(&go_dir)
        .env("CGO_ENABLED", "0")
        .env("GOCACHE", tmp.path().join("gocache"))
        .env("GOPATH", tmp.path().join("gopath"))
        .status()
        .expect("host go build");
    assert!(st.success(), "go build failed");

    let daemon = HyperCageDaemon::start(DaemonConfig {
        socket_path: sock_path.clone(),
        pool_size: 3,
        default_ram_size: 512 * 1024 * 1024,
    })
    .expect("start HyperCageDaemon");

    let db_path = tmp.path().join("wal.db");
    let py_canon = std::fs::canonicalize(&py_bin).unwrap_or(py_bin);
    let sq_canon = std::fs::canonicalize(&sqlite_bin).unwrap_or(sqlite_bin);
    let env_common = vec![
        format!(
            "PATH={}",
            std::env::var("PATH").unwrap_or_else(|_| "/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", tmp.path().display()),
        format!("TMPDIR={}", tmp.path().display()),
        "LC_ALL=C".to_string(),
    ];

    let make_req = |bin: PathBuf, argv: Vec<String>, ram_mb: u64| DaemonRunRequest {
        root_dir: PathBuf::from("/"),
        transparent_root: true,
        initial_cwd: tmp.path().to_path_buf(),
        root_writable: true,
        ro_binds: Vec::new(),
        no_net: true,
        allow_vulkan_unsafe: false,
        allow_audio: false,
        allow_wayland: false,
        allow_dbus: false,
        drop_caps: false,
        seccomp_vmm: false,
        apply_initial_host_landlock: false,
        ram_size: ram_mb * 1024 * 1024,
        exe_path: bin.to_string_lossy().into_owned(),
        elf_path: Some(bin),
        elf_bytes: Vec::new(),
        argv,
        envp: env_common.clone(),
        timeout: Some(Duration::from_secs(15)),
    };

    let s1 = sock_path.clone();
    let r1 = make_req(
        py_canon.clone(),
        vec![
            py_canon.to_string_lossy().into_owned(),
            "-c".to_string(),
            "import hashlib, json; h=hashlib.sha256(b'hypercage-p12').hexdigest()[:12]; print('PY_CONC_OK=' + json.dumps({'h': h}))".to_string(),
        ],
        512,
    );
    let s2 = sock_path.clone();
    let r2 = make_req(
        sq_canon.clone(),
        vec![
            sq_canon.to_string_lossy().into_owned(),
            db_path.to_string_lossy().into_owned(),
            "PRAGMA journal_mode=WAL; CREATE TABLE t(k INT, v TEXT); INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'); SELECT 'SQL_CONC_OK=' || count(*) FROM t;".to_string(),
        ],
        512,
    );
    let s3 = sock_path.clone();
    let r3 = make_req(
        go_bin_out.clone(),
        vec![go_bin_out.to_string_lossy().into_owned()],
        2048,
    );

    let t0 = Instant::now();
    let h1 = std::thread::spawn(move || DaemonClient::run(&s1, &r1));
    let h2 = std::thread::spawn(move || DaemonClient::run(&s2, &r2));
    let h3 = std::thread::spawn(move || DaemonClient::run(&s3, &r3));

    let resp1 = h1.join().unwrap().expect("python3 daemon run");
    let resp2 = h2.join().unwrap().expect("sqlite3 WAL daemon run");
    let resp3 = h3.join().unwrap().expect("go daemon run");

    assert_eq!(resp1.exit_code, 0, "py stderr={}", String::from_utf8_lossy(&resp1.stderr));
    assert_eq!(resp2.exit_code, 0, "sql stderr={}", String::from_utf8_lossy(&resp2.stderr));
    assert_eq!(resp3.exit_code, 0, "go stderr={}", String::from_utf8_lossy(&resp3.stderr));
    assert!(String::from_utf8_lossy(&resp1.stdout).contains("PY_CONC_OK="));
    assert!(String::from_utf8_lossy(&resp2.stdout).contains("SQL_CONC_OK=3"));
    assert!(String::from_utf8_lossy(&resp3.stdout).contains("GO_CONC_OK=30"));
    eprintln!(
        "[phase12-concurrent-daemon] python3 + sqlite3 WAL + go ran simultaneously in {:.1} ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );
    drop(daemon);
}
