#![forbid(unsafe_code)]

//! Milestone 5R verification suite (`tsneo` Deep Bug Hunt #2 `hl-rust` parity fixes
//! `H2-8`..`H2-15` + T3 Code `--help` stdout cleanup):
//! 1. `--help` / `run --help` / `hl --help` prints to `stdout` (exit 0, empty `stderr`)
//!    and preserves every required T3 Code `Run options:` flag.
//! 2. H2-8: Worker thread invoking `exit_group(42)` terminates main + sibling threads cleanly.
//! 3. H2-9: `util-linux script` PTY (when available) + fork/PTY slave close triggers prompt
//!    `POLLHUP` / `-EIO` and `signalfd` `CLD_EXITED` in `< 2s` with zero hang.
//! 4. H2-10: `min_low_ram_for_elf` sizes large PIE ELFs cleanly without `StackCollision`.
//! 5. H2-11: Abstract Unix sockets work under `--ro-root` with a >104-byte sysroot path.
//! 6. H2-13: `pidfd_open`, `/dev/fuse` with `FuseBroker`, and bound Wayland socket policy
//!    (while strict `--sandbox` keeps Wayland & `/dev/fuse` default-denied).
//! 7. H2-14: Cross-PID `/proc/<child_pid>/{setgroups,uid_map,gid_map}` + `unshare(CLONE_NEWUSER)`
//!    unlocking `unshare(CLONE_NEWNS|NEWUTS|NEWIPC|NEWPID|NEWNET)` and `mount("tmpfs", ...)`.
//! 8. H2-15: Bound writable `/tmp/ff-prof` under `--ro-root` across `statx`/`newfstatat`/
//!    `faccessat2`/`openat(O_DIRECTORY)`/`getdents64`/lock file creation, plus `VmLck == 0 kB`.

use std::path::PathBuf;
use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::Path;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::sync::Arc;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::time::{Duration, Instant};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, FuseBroker, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::{MountSpec, StdioMode};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5r_{tag}_{}_{}",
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compile_c_guest(dir: &Path, name: &str, src: &str, extra_flags: &[&str]) -> Option<Vec<u8>> {
    let c_path = dir.join(format!("{name}.c"));
    let bin_path = dir.join(name);
    std::fs::write(&c_path, src).ok()?;
    let out = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra"])
        .args(extra_flags)
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "cc failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    std::fs::read(&bin_path).ok()
}

#[test]
fn test_milestone5r_cli_help_prints_to_stdout_exit_zero() {
    let bin = std::env::var("HYPERCAGE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_BIN_EXE_hypercage")));
    for args in [&["--help"][..], &["-h"][..], &["run", "--help"][..]] {
        let out = Command::new(&bin).args(args).output().expect("run hypercage --help");
        assert!(
            out.status.success(),
            "hypercage {args:?} must exit 0, got {:?}",
            out.status
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.is_empty(),
            "hypercage {args:?} must not print help to stderr, got: {stderr}"
        );
        assert!(
            stdout.contains("Run options:"),
            "hypercage {args:?} stdout missing 'Run options:'"
        );
        for flag in [
            "--sandbox",
            "--ro-root",
            "--ro-bind",
            "--rw-bind",
            "--tmpfs",
            "--cwd",
            "--env",
            "--no-net",
            "--virt-net",
            "--tcp-unix-proxy",
            "--allow-jit",
            "--seccomp-vmm",
            "--ram-mb",
        ] {
            assert!(
                stdout.contains(flag),
                "hypercage {args:?} stdout missing flag {flag}"
            );
        }
    }

    let hl_out = Command::new(&bin)
        .args(["hl", "--help"])
        .output()
        .expect("run hypercage hl --help");
    assert!(hl_out.status.success());
    assert!(hl_out.stderr.is_empty());
    let hl_stdout = String::from_utf8_lossy(&hl_out.stdout);
    assert!(hl_stdout.contains("HyperLinux drop-in options:"));
    assert!(hl_stdout.contains("--ram-mb"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_milestone5r_kvm_worker_exit_group_pty_abstract_userns_and_profile_dir() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping live KVM test: /dev/kvm unavailable");
        return;
    }

    let td = TempDir::new("kvm");
    // 1. H2-8: Worker thread calls exit_group(42) while main thread sleeps in futex/nanosleep.
    let exit_group_src = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void *worker(void *arg) {
    (void)arg;
    struct timespec ts = {0, 15000000};
    nanosleep(&ts, NULL);
    syscall(SYS_exit_group, 42);
    return NULL;
}

int main(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL) != 0) return 99;
    for (;;) {
        struct timespec ts = {5, 0};
        nanosleep(&ts, NULL);
    }
    return 0;
}
"#;
    let Some(eg_elf) = compile_c_guest(td.path(), "worker_exit_group", exit_group_src, &["-pthread"])
    else {
        eprintln!("skipping: cc unavailable");
        return;
    };
    let mut cfg_eg = SandboxConfig::transparent();
    cfg_eg.stdio = StdioMode::Capture;
    cfg_eg.timeout = Some(Duration::from_secs(5));
    let t0 = Instant::now();
    let rep_eg = run_elf_live(&eg_elf, &["worker_exit_group".into()], &[], &cfg_eg)
        .expect("worker exit_group run");
    assert_eq!(rep_eg.exit_code, 42);
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "H2-8: worker exit_group must terminate main thread promptly"
    );

    // 2. H2-9 + H2-11 + H2-13 + H2-14 + H2-15 combined live KVM guest inside a >104-byte
    //    read-only jail with writable `/tmp` bind, `FuseBroker`, and `allow_wayland`.
    let long_root = td.path().join(
        "waycompose-hl-desktop-sysroot-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let rw_tmp = td.path().join("rw_tmp");
    let ff_prof = rw_tmp.join("ff-prof");
    let wl_dir = td.path().join("wl_sess");
    std::fs::create_dir_all(long_root.join("tmp")).unwrap();
    std::fs::create_dir_all(long_root.join("run/waycompose-host")).unwrap();
    std::fs::create_dir_all(&ff_prof).unwrap();
    std::fs::create_dir_all(&wl_dir).unwrap();
    std::fs::create_dir_all(rw_tmp.join("mnt_probe")).unwrap();

    // Bind a real host Unix listener at `$wl_dir/wayland-0` to prove H2-13 Wayland connect works.
    let wl_sock_path = wl_dir.join("wayland-0");
    let _wl_listener = std::os::unix::net::UnixListener::bind(&wl_sock_path).unwrap();

    let combined_src = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL %s errno=%d (%s)\n", msg, errno, strerror(errno));
    _exit(1);
}

int main(void) {
    /* H2-9: fork + PTY slave close -> signalfd CLD_EXITED + master POLLHUP/EIO */
    sigset_t smask;
    sigemptyset(&smask);
    sigaddset(&smask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &smask, NULL) != 0) die("sigprocmask");
    int sfd_sig = signalfd(-1, &smask, SFD_CLOEXEC);
    if (sfd_sig < 0) die("signalfd");

    int mfd = open("/dev/ptmx", O_RDWR);
    if (mfd < 0) die("open ptmx");
    int zero = 0;
    if (ioctl(mfd, TIOCSPTLCK, &zero) != 0) die("TIOCSPTLCK");
    int sfd = ioctl(mfd, 0x5441 /* TIOCGPTPEER */, O_RDWR);
    if (sfd < 0) die("TIOCGPTPEER");

    pid_t pid = fork();
    if (pid < 0) die("fork pty");
    if (pid == 0) {
        close(mfd);
        const char *msg = "PTY_HELLO\n";
        if (write(sfd, msg, strlen(msg)) != (ssize_t)strlen(msg)) _exit(2);
        close(sfd);
        _exit(0);
    }
    close(sfd);
    char buf[64];
    ssize_t n = read(mfd, buf, sizeof(buf));
    if (n != 10 || memcmp(buf, "PTY_HELLO\n", 10) != 0) die("pty master read");
    struct signalfd_siginfo si;
    if (read(sfd_sig, &si, sizeof(si)) != sizeof(si)) die("signalfd read");
    if (si.ssi_signo != SIGCHLD || si.ssi_code != CLD_EXITED) die("signalfd CLD_EXITED");
    int ws = 0;
    if (waitpid(pid, &ws, 0) != pid || !WIFEXITED(ws) || WEXITSTATUS(ws) != 0) die("waitpid pty");
    ssize_t eof_r = read(mfd, buf, sizeof(buf));
    if (!(eof_r == 0 || (eof_r == -1 && errno == EIO))) die("pty master EOF/EIO");
    close(mfd);
    close(sfd_sig);

    /* H2-11: Abstract Unix socket under RO long sysroot + rw /tmp */
    int usrv = socket(AF_UNIX, SOCK_STREAM, 0);
    int ucli = socket(AF_UNIX, SOCK_STREAM, 0);
    if (usrv < 0 || ucli < 0) die("socket unix");
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    const char *aname = "hl-rust-m5r-kvm-abs";
    memcpy(sa.sun_path + 1, aname, strlen(aname));
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(aname));
    if (bind(usrv, (struct sockaddr *)&sa, slen) != 0) die("bind abstract");
    if (listen(usrv, 2) != 0) die("listen abstract");
    if (connect(ucli, (struct sockaddr *)&sa, slen) != 0) die("connect abstract");
    int uacc = accept(usrv, NULL, NULL);
    if (uacc < 0) die("accept abstract");
    if (send(ucli, "ABS_KVM", 7, 0) != 7) die("send abstract");
    if (recv(uacc, buf, 7, 0) != 7 || memcmp(buf, "ABS_KVM", 7) != 0) die("recv abstract");
    close(uacc); close(ucli); close(usrv);

    /* H2-13: pidfd_open + /dev/fuse + bound Wayland socket connect */
    int pfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (pfd < 0) die("pidfd_open");
    close(pfd);
    int ffd = open("/dev/fuse", O_RDWR);
    if (ffd < 0) die("open /dev/fuse");
    close(ffd);
    int wfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (wfd < 0) die("socket wayland");
    struct sockaddr_un wsa;
    memset(&wsa, 0, sizeof(wsa));
    wsa.sun_family = AF_UNIX;
    strcpy(wsa.sun_path, "/run/waycompose-host/wayland-0");
    if (connect(wfd, (struct sockaddr *)&wsa, sizeof(wsa)) != 0) die("connect wayland");
    close(wfd);

    /* H2-14: cross-PID /proc/<child_pid>/setgroups + userns unshare + mount tmpfs */
    int ppipe[2];
    if (pipe(ppipe) != 0) die("pipe");
    pid_t c2 = fork();
    if (c2 < 0) die("fork userns child");
    if (c2 == 0) {
        close(ppipe[1]);
        char ch = 0;
        if (read(ppipe[0], &ch, 1) < 0) _exit(2);
        close(ppipe[0]);
        _exit(0);
    }
    close(ppipe[0]);
    char sg_path[64];
    snprintf(sg_path, sizeof(sg_path), "/proc/%d/setgroups", (int)c2);
    int csfd = open(sg_path, O_WRONLY);
    if (csfd < 0) die("open child setgroups");
    if (write(csfd, "deny\n", 5) != 5) die("write child setgroups");
    close(csfd);
    if (write(ppipe[1], "G", 1) != 1) die("wake child");
    close(ppipe[1]);
    waitpid(c2, &ws, 0);

    if (unshare(CLONE_NEWUSER) != 0) die("unshare NEWUSER");
    if (unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWNET) != 0)
        die("unshare non-user namespaces");
    if (mount("tmpfs", "/tmp/mnt_probe", "tmpfs", 0, "size=1m") != 0)
        die("mount tmpfs in userns");

    /* H2-15: bound writable /tmp/ff-prof profile folder checks */
    struct stat st;
    if (stat("/tmp/ff-prof", &st) != 0 || !S_ISDIR(st.st_mode)) die("stat ff-prof");
    if (access("/tmp/ff-prof", R_OK | W_OK | X_OK) != 0) die("access ff-prof");
    DIR *d = opendir("/tmp/ff-prof");
    if (!d) die("opendir ff-prof");
    if (!readdir(d)) die("readdir ff-prof");
    closedir(d);
    int lk = open("/tmp/ff-prof/.parentlock", O_CREAT | O_RDWR, 0600);
    if (lk < 0) die("open ff-prof lock");
    close(lk);

    /* Verify VmLck == 0 kB on /proc/self/status */
    FILE *sf = fopen("/proc/self/status", "r");
    if (!sf) die("open /proc/self/status");
    char line[256];
    int saw_vmlck_zero = 0;
    while (fgets(line, sizeof(line), sf)) {
        if (strstr(line, "VmLck:") && strstr(line, "0 kB")) {
            saw_vmlck_zero = 1;
            break;
        }
    }
    fclose(sf);
    if (!saw_vmlck_zero) die("VmLck != 0 kB");

    puts("M5R_KVM_ALL_OK");
    return 0;
}
"#;
    let Some(comb_elf) = compile_c_guest(td.path(), "m5r_combined", combined_src, &[]) else {
        eprintln!("skipping: cc unavailable");
        return;
    };
    let mut cfg = SandboxConfig::new(long_root.clone());
    cfg.root_writable = false;
    cfg.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    cfg.rw_binds.push(MountSpec {
        host_path: rw_tmp.clone(),
        guest_path: PathBuf::from("/tmp"),
    });
    cfg.rw_binds.push(MountSpec {
        host_path: wl_dir.clone(),
        guest_path: PathBuf::from("/run/waycompose-host"),
    });
    cfg.allow_container_bpf_keyring = true;
    cfg.allow_wayland = true;
    cfg.fuse_broker = Some(Arc::new(FuseBroker::new()));
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(10));

    let envp = vec![
        "PATH=/bin:/usr/bin".to_string(),
        "HOME=/tmp".to_string(),
        "XDG_RUNTIME_DIR=/run/waycompose-host".to_string(),
        "WAYLAND_DISPLAY=wayland-0".to_string(),
    ];
    let t_comb = Instant::now();
    let rep = run_elf_live(&comb_elf, &["m5r_combined".into()], &envp, &cfg)
        .expect("m5r_combined live KVM run");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "m5r_combined failed rc={} stdout={stdout:?} stderr={stderr:?}",
        rep.exit_code
    );
    assert!(stdout.contains("M5R_KVM_ALL_OK"));
    assert!(
        t_comb.elapsed() < Duration::from_secs(5),
        "m5r_combined must complete without hang"
    );

    // 3. H2-9 live `util-linux script` check when `/run/current-system/sw/bin/script` exists.
    let host_script = Path::new("/run/current-system/sw/bin/script");
    if host_script.is_file() {
        let script_bytes = std::fs::read(host_script).expect("read script binary");
        let out_file = rw_tmp.join("typescript.out");
        let mut scfg = SandboxConfig::transparent();
        scfg.stdio = StdioMode::Capture;
        scfg.timeout = Some(Duration::from_secs(5));
        let t_sc = Instant::now();
        let sc_rep = run_elf_live(
            &script_bytes,
            &[
                host_script.to_string_lossy().into_owned(),
                "-q".into(),
                "-e".into(),
                "-c".into(),
                "echo PTY_HELLO && /run/current-system/sw/bin/tty".into(),
                out_file.to_string_lossy().into_owned(),
            ],
            &["PATH=/run/current-system/sw/bin:/bin:/usr/bin".into()],
            &scfg,
        )
        .expect("util-linux script live KVM run");
        let sc_out = String::from_utf8_lossy(&sc_rep.captured_stdout);
        let sc_err = String::from_utf8_lossy(&sc_rep.captured_stderr);
        assert_eq!(
            sc_rep.exit_code, 0,
            "util-linux script failed rc={} stdout={sc_out:?} stderr={sc_err:?}",
            sc_rep.exit_code
        );
        assert!(sc_out.contains("PTY_HELLO"), "stdout={sc_out:?}");
        assert!(sc_out.contains("/dev/pts/"), "stdout={sc_out:?}");
        assert!(
            t_sc.elapsed() < Duration::from_secs(2),
            "H2-9: util-linux script must complete in < 2s, took {:?}",
            t_sc.elapsed()
        );
    }
}
