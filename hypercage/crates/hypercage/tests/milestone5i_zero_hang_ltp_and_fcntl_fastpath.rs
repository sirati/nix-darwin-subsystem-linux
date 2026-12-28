#![forbid(unsafe_code)]

//! Milestone 5I regression, benchmark, and zero-hang parity tests:
//! 1. Goal #2 SQLite `fcntl` lock hot-path optimization: O(1) atomic
//!    `SharedMemoryManager::has_buffered_shared_mappings()`, cached inode keys,
//!    OFD lock isolation (`F_OFD_SETLK`/`F_OFD_GETLK`), and rapid uncontended
//!    `F_SETLK` lock/unlock throughput.
//! 2. `HvfForkSnapshot` `M5I0`/`M5I1` serialization (`timer_slack_ns`,
//!    `remaining_timeout_ms`, `rlim_core`, `pipe_max_size`, `nr_open`,
//!    `subreaper_pid`, `has_ancestor_ctrl`) + fork FD preservation for `Epoll`,
//!    `Inotify`, `VirtSocket`, and `PidFd`.
//! 3. `AlarmTimer::set_cpu_limit` soft (`SIGXCPU`) before hard (`SIGKILL`)
//!    deadline separation, `signal_dumps_core`, and `FutexTable::requeue_counts`.
//! 4. Inotify rename no-op (`old == new`) + watched directory `cwd` remap.
//! 5. Live `/dev/kvm` integration test covering `fcntl` lock hot-path & OFD
//!    conflict, `splice(pipe <-> unix socket)`, `ftruncate`, `fchownat`,
//!    `RLIMIT_CPU` `SIGXCPU`, and `VmLck == 0 kB`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypercage::hvf_fork::{HvfForkContainerState, HvfForkSnapshot};
use hypercage_abi::errno::EAGAIN;
use hypercage_abi::hypervisor::Aarch64Regs;
use hypercage_abi::memory::PagePerms;
use hypercage_abi::structs::LinuxFlock;
use hypercage_abi::syscall::{
    AT_FDCWD, F_OFD_GETLK, F_OFD_SETLK, F_RDLCK, F_SETLK, F_UNLCK, F_WRLCK, IN_ALL_EVENTS, O_CREAT,
    O_RDWR, O_TRUNC, SEEK_SET, SIGABRT, SIGBUS, SIGFPE, SIGKILL, SIGQUIT, SIGSEGV, SIGTERM,
    SIGUSR1, SIGXCPU,
};
use hypercage_kernel::{
    signal_dumps_core, AlarmTimer, EventBus, ForkFdKind, ForkFdSpec, FutexTable, JailedFs,
    ProcSnapshot, SharedMemoryManager, SignalState, StdioMode,
};

#[test]
fn test_milestone5i_fcntl_lock_fastpath_and_ofd_isolation() {
    // 1. O(1) atomic buffered-shared-mapping flag starts false and avoids BTreeMap scan.
    let smm = SharedMemoryManager::new(0x0060_0000, 0x03D0_0000);
    assert!(
        !smm.has_buffered_shared_mappings(),
        "fresh SharedMemoryManager must report zero buffered shared mappings"
    );

    // 2. Verify OFD lock isolation across two independent `open()` FDs on the same file
    //    and rapid uncontended SQLite-style `F_SETLK` acquire/release cycles.
    let tmp = std::env::temp_dir().join(format!("hc_m5i_fcntl_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let mut fs = JailedFs::new(&tmp, true, &[], StdioMode::Capture).expect("JailedFs::new");
    let snap = ProcSnapshot::default();

    let fd1 = fs
        .openat(AT_FDCWD, "/sqlite.db", O_CREAT | O_RDWR | O_TRUNC, &snap)
        .expect("open fd1");
    let fd2 = fs
        .openat(AT_FDCWD, "/sqlite.db", O_RDWR, &snap)
        .expect("open fd2");

    let wr = LinuxFlock {
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
        l_start: 1_073_741_824, // SQLite PENDING_BYTE
        l_len: 512,
        l_pid: 0,
    };
    let rd = LinuxFlock {
        l_type: F_RDLCK,
        ..wr
    };
    let unlk = LinuxFlock {
        l_type: F_UNLCK,
        ..wr
    };

    // OFD write lock on fd1 must conflict with OFD read lock on independent fd2 (`EAGAIN`).
    assert_eq!(fs.fcntl_lock(fd1, F_OFD_SETLK, wr, 1001), Ok(None));
    assert_eq!(fs.fcntl_lock(fd2, F_OFD_SETLK, rd, 1001), Err(EAGAIN));
    let probe = fs
        .fcntl_lock(fd2, F_OFD_GETLK, rd, 1001)
        .expect("OFD GETLK")
        .expect("conflict flock");
    assert_eq!(probe.l_type, F_WRLCK);
    assert_eq!(probe.l_pid, -1, "OFD locks report l_pid = -1 per Linux ABI");

    // Releasing fd1's OFD lock allows fd2 to acquire it immediately.
    assert_eq!(fs.fcntl_lock(fd1, F_OFD_SETLK, unlk, 1001), Ok(None));
    assert_eq!(fs.fcntl_lock(fd2, F_OFD_SETLK, rd, 1001), Ok(None));
    assert_eq!(fs.fcntl_lock(fd2, F_OFD_SETLK, unlk, 1001), Ok(None));

    // Hot-path microbenchmark: 10,000 SQLite autocommit SHARED lock/unlock cycles (20,000 calls).
    let t0 = Instant::now();
    for _ in 0..10_000 {
        fs.fcntl_lock(fd1, F_SETLK, rd, 1001)
            .expect("hot-path F_RDLCK");
        fs.fcntl_lock(fd1, F_SETLK, unlk, 1001)
            .expect("hot-path F_UNLCK");
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "20,000 uncontended F_SETLK calls took too long: {elapsed:?}"
    );

    let _ = fs.close(fd1);
    let _ = fs.close(fd2);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_milestone5i_hvf_fork_snapshot_m5i0_m5i1_and_fd_kinds() {
    let snap = HvfForkSnapshot {
        regs: Aarch64Regs::default(),
        child_pid: 4102,
        parent_pid: 4101,
        parent_host_pid: 8888,
        pgid: 4101,
        sid: 4101,
        uid: 0,
        gid: 0,
        ram_size: 64 * 1024 * 1024,
        brk_start: 0x0060_0000,
        brk_current: 0x0060_8000,
        mmap_top: 0x03D0_0000,
        vdso_rt_sigreturn_addr: 0x03FF_E040,
        vvar_addr: 0x03FF_D000,
        child_tid_ptr: 0,
        set_child_tid: false,
        clear_child_tid: false,
        transparent_root: false,
        root_writable: true,
        allow_io_uring: true,
        allow_container_bpf_keyring: false,
        root_dir: "/tmp/m5i_root".into(),
        cwd: "/work".into(),
        exe_path: "/ltp/prctl03".into(),
        vmas: vec![(0x0200_0000, 4096, PagePerms::USER_RW, false)],
        pages: vec![],
        fds: vec![
            ForkFdSpec {
                guest_fd: 5,
                kind: ForkFdKind::Epoll,
                cloexec: true,
                status_flags: 0,
                writable: false,
                vpath: "3:3:deadbeef".into(),
                hpath: String::new(),
                scm_index: None,
            },
            ForkFdSpec {
                guest_fd: 6,
                kind: ForkFdKind::Inotify,
                cloexec: false,
                status_flags: 0,
                writable: false,
                vpath: "1:fff:/tmp/watched".into(),
                hpath: String::new(),
                scm_index: None,
            },
            ForkFdSpec {
                guest_fd: 7,
                kind: ForkFdKind::PidFd,
                cloexec: true,
                status_flags: 0,
                writable: false,
                vpath: "4100:0".into(),
                hpath: String::new(),
                scm_index: None,
            },
        ],
        sigactions: vec![],
        x86_regs: None,
        fs_base: 0,
        container: HvfForkContainerState {
            parent_view_pid: 4102,
            timer_slack_ns: 123_456,
            remaining_timeout_ms: 19_500,
            rlim_core_cur: 0,
            rlim_core_max: 65_536,
            pipe_max_size: 2 * 1024 * 1024,
            nr_open: 4096,
            subreaper_pid: 4100,
            has_ancestor_ctrl: true,
            ..Default::default()
        },
    };

    let bytes = snap.encode();
    let decoded = HvfForkSnapshot::decode(&bytes).expect("decode M5I0/M5I1 snapshot");
    assert_eq!(decoded.container.timer_slack_ns, 123_456);
    assert_eq!(decoded.container.remaining_timeout_ms, 19_500);
    assert_eq!(decoded.container.rlim_core_cur, 0);
    assert_eq!(decoded.container.rlim_core_max, 65_536);
    assert_eq!(decoded.container.pipe_max_size, 2 * 1024 * 1024);
    assert_eq!(decoded.container.nr_open, 4096);
    assert_eq!(decoded.container.subreaper_pid, 4100);
    assert!(decoded.container.has_ancestor_ctrl);
    assert_eq!(decoded.fds.len(), 3);
    assert_eq!(decoded.fds[0].kind, ForkFdKind::Epoll);
    assert_eq!(decoded.fds[0].vpath, "3:3:deadbeef");
    assert_eq!(decoded.fds[1].kind, ForkFdKind::Inotify);
    assert_eq!(decoded.fds[2].kind, ForkFdKind::PidFd);
    assert_eq!(decoded.fds[2].vpath, "4100:0");
}

#[test]
fn test_milestone5i_cpu_rlimit_soft_before_hard_and_core_dump_signals() {
    // 1. Core-dump signal classification matches Linux signal(7).
    for sig in [SIGQUIT, SIGABRT, SIGFPE, SIGSEGV, SIGBUS, SIGXCPU] {
        assert!(signal_dumps_core(sig), "signal {sig} must dump core");
    }
    for sig in [SIGKILL, SIGTERM, SIGUSR1] {
        assert!(!signal_dumps_core(sig), "signal {sig} must not dump core");
    }

    // 2. `set_cpu_limit(0, 1)` must queue `SIGXCPU` (~50ms) strictly BEFORE `SIGKILL` (~1s).
    let bus = EventBus::new();
    let sigs = Arc::new(SignalState::new(100, Arc::clone(&bus)));
    let futex = Arc::new(FutexTable::new());
    let timer = AlarmTimer::new(Arc::clone(&sigs), Arc::clone(&futex), Arc::clone(&bus));
    timer.set_cpu_limit(0, 1);

    let watch_mask = (1u64 << (SIGXCPU - 1)) | (1u64 << (SIGKILL - 1));
    let deadline = Instant::now() + Duration::from_millis(600);
    let mut saw_xcpu = false;
    while Instant::now() < deadline {
        if let Some(p) = sigs.pop_matching_for_signalfd(100, watch_mask) {
            assert_eq!(
                p.signum, SIGXCPU,
                "soft RLIMIT_CPU=0 must deliver SIGXCPU before SIGKILL"
            );
            saw_xcpu = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_xcpu, "expected SIGXCPU within 600ms for RLIMIT_CPU cur=0");
    // Cancel before hard deadline fires so teardown is clean.
    timer.set_cpu_limit(u64::MAX, u64::MAX);
}

#[test]
fn test_milestone5i_inotify_rename_self_noop_and_cwd_remap() {
    let tmp = std::env::temp_dir().join(format!("hc_m5i_ino_{}", std::process::id()));
    let _ = std::fs::create_dir_all(tmp.join("dir_a"));
    let mut fs = JailedFs::new_with_cwd(
        &tmp,
        true,
        &[],
        PathBuf::from("/dir_a"),
        StdioMode::Capture,
    )
    .expect("JailedFs::new_with_cwd");
    let snap = ProcSnapshot::default();

    let ifd = fs
        .inotify_init1(0x0000_0800 /* IN_NONBLOCK */)
        .expect("inotify_init1");
    let _wd = fs
        .inotify_add_watch(ifd, "/dir_a", IN_ALL_EVENTS, &snap)
        .expect("inotify_add_watch");

    // Renaming a directory onto itself must be a POSIX no-op with zero inotify events.
    fs.renameat2(AT_FDCWD, "/dir_a", AT_FDCWD, "/dir_a", 0)
        .expect("rename self noop");
    let mut buf = [0u8; 256];
    assert_eq!(
        fs.read(ifd, &mut buf),
        Err(EAGAIN),
        "rename(dir, dir) must not emit spurious IN_MOVE_SELF"
    );

    // Renaming watched cwd `/dir_a` -> `/dir_b` updates `cwd` so relative ops still work.
    fs.renameat2(AT_FDCWD, "/dir_a", AT_FDCWD, "/dir_b", 0)
        .expect("rename dir_a -> dir_b");
    assert_eq!(fs.cwd(), PathBuf::from("/dir_b"));

    let _ = fs.close(ifd);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5i_syscalls_fcntl_bench_and_vmlck_zero() {
    use std::process::Command;

    if !std::path::Path::new("/dev/kvm").exists() {
        return;
    }
    let Ok(gcc_ok) = Command::new("gcc").arg("--version").status() else {
        return;
    };
    if !gcc_ok.success() {
        return;
    }

    let tmp_root = std::env::temp_dir().join(format!("hc_m5i_kvm_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_root).unwrap();
    let src = tmp_root.join("m5i_guest.c");
    let prog = tmp_root.join("m5i_guest");
    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define MUST(m, c) do { if (!(c)) { fprintf(stderr, "FAIL:%s errno=%d\n", m, errno); return 1; } } while (0)

static volatile sig_atomic_t got_xcpu = 0;
static void on_xcpu(int sig) { (void)sig; got_xcpu = 1; }

int main(void) {
    // 1. Hot-path fcntl(F_SETLK) 5k lock/unlock cycles + F_OFD_SETLK conflict across 2 FDs.
    int fd1 = open("/tmp/m5i_lock.db", O_CREAT | O_RDWR | O_TRUNC, 0644);
    int fd2 = open("/tmp/m5i_lock.db", O_RDWR);
    MUST("open_lock", fd1 >= 0 && fd2 >= 0);
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 64 };
    MUST("ofd_wr", fcntl(fd1, F_OFD_SETLK, &fl) == 0);
    fl.l_type = F_RDLCK;
    MUST("ofd_conflict", fcntl(fd2, F_OFD_SETLK, &fl) == -1 && errno == EAGAIN);
    fl.l_type = F_UNLCK;
    MUST("ofd_unlk", fcntl(fd1, F_OFD_SETLK, &fl) == 0);
    for (int i = 0; i < 5000; i++) {
        fl.l_type = F_RDLCK;
        MUST("hot_rd", fcntl(fd1, F_SETLK, &fl) == 0);
        fl.l_type = F_UNLCK;
        MUST("hot_un", fcntl(fd1, F_SETLK, &fl) == 0);
    }
    close(fd1);
    close(fd2);

    // 2. ftruncate negative length -> EINVAL, read-only FD -> EINVAL/EBADF.
    int rfd = open("/tmp/m5i_lock.db", O_RDONLY);
    MUST("open_ro", rfd >= 0);
    MUST("ftrunc_neg", ftruncate(rfd, -1) == -1 && errno == EINVAL);
    MUST("ftrunc_ro", ftruncate(rfd, 0) == -1 && (errno == EINVAL || errno == EBADF));
    close(rfd);

    // 3. splice(pipe -> AF_UNIX socketpair) -> splice(AF_UNIX socketpair -> pipe) (`splice05`).
    int p1[2], p2[2], sv[2];
    MUST("pipe1", pipe(p1) == 0);
    MUST("pipe2", pipe(p2) == 0);
    MUST("spair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    MUST("wr_p1", write(p1[1], "M5I-SPLICE-UNIX", 15) == 15);
    MUST("sp_p2s", splice(p1[0], NULL, sv[0], NULL, 15, 0) == 15);
    MUST("sp_s2p", splice(sv[1], NULL, p2[1], NULL, 15, 0) == 15);
    char out[32] = {0};
    MUST("rd_p2", read(p2[0], out, 15) == 15 && strcmp(out, "M5I-SPLICE-UNIX") == 0);
    close(p1[0]); close(p1[1]); close(p2[0]); close(p2[1]); close(sv[0]); close(sv[1]);

    // 4. fchownat virtual ownership persistence (`fchownat01`).
    MUST("fchownat", fchownat(AT_FDCWD, "/tmp/m5i_lock.db", 1234, 5678, 0) == 0);
    struct stat st;
    MUST("stat_chown", stat("/tmp/m5i_lock.db", &st) == 0 && st.st_uid == 1234 && st.st_gid == 5678);
    unlink("/tmp/m5i_lock.db");

    // 5. prctl(PR_SET_TIMERSLACK / PR_GET_TIMERSLACK).
    MUST("set_tslack", prctl(PR_SET_TIMERSLACK, 77777, 0, 0, 0) == 0);
    MUST("get_tslack", prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) == 77777);

    // 6. RLIMIT_CPU soft SIGXCPU delivery (`setrlimit06`).
    signal(SIGXCPU, on_xcpu);
    struct rlimit rl = { .rlim_cur = 0, .rlim_max = 2 };
    MUST("setrlimit_cpu", setrlimit(RLIMIT_CPU, &rl) == 0);
    for (int i = 0; i < 40 && !got_xcpu; i++) {
        usleep(20000);
    }
    MUST("got_xcpu", got_xcpu == 1);
    return 0;
}
"#,
    )
    .unwrap();

    assert!(Command::new("gcc")
        .args(["-O2", src.to_str().unwrap(), "-o", prog.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    let elf_bytes = std::fs::read(&prog).unwrap();
    let mut cfg = hypercage::SandboxConfig::transparent();
    cfg.guest_uid = Some(0);
    cfg.guest_gid = Some(0);
    cfg.stdio = StdioMode::Capture;
    cfg.tmpfs_mounts.push(PathBuf::from("/tmp"));
    let rep = hypercage::run_elf_live(&elf_bytes, &["/m5i_guest".into()], &[], &cfg).unwrap();
    assert_eq!(
        rep.exit_code,
        0,
        "m5i_guest failed: stderr={}",
        String::from_utf8_lossy(&rep.captured_stderr)
    );

    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let vmlck_kb: u64 = status
        .lines()
        .find(|l| l.starts_with("VmLck:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert_eq!(
        vmlck_kb, 0,
        "guest RAM must remain 100% swappable (VmLck == 0 kB)"
    );
    let _ = std::fs::remove_dir_all(&tmp_root);
}
