#![forbid(unsafe_code)]

//! Phase 16 live `/dev/kvm` deep GUI/portal, heavy C++ compiler/runtime,
//! `io_uring` network/multishot/cancel/fixed-IO stress, multi-process
//! Python/SQLite/Git + HTTP firewall, and mainstream LTP conformance suite:
//!
//! 1. Multi-file C++17 build (`g++` + `make -j4` + `libcalc.so` shared library)
//!    with `std::thread`, `std::mutex`, `std::condition_variable`, and C++
//!    exceptions inside `--rootfs --sandbox --drop-caps --seccomp-vmm
//!    --landlock-root --ro-root --tmpfs /tmp --tmpfs /dev/shm`.
//! 2. Real Wayland GUI app (`wayland-info` + `weston-presentation-shm`) over
//!    capability portal (`--allow-wayland`) against headless `wc-compositor`
//!    inside full jailed `--sandbox --drop-caps --seccomp-vmm --landlock-root
//!    --ro-root --tmpfs /tmp --tmpfs /dev/shm`, verifying real PPM frame
//!    presentation, clean teardown, and zero escape (blocked D-Bus/audio/GPU
//!    portals & RO root writes).
//! 3. Multi-process Python3/SQLite3/Git stress + Python3 HTTP client/server
//!    over `--virt-net` with monotonic `FirewallPolicy` rules (allowed port
//!    passes, denied port returns `EPERM`) inside full jailed RO container.
//! 4. Live KVM `io_uring` Network Echo + Multishot / Timeout / Cancel /
//!    Registered-Buffer & Fixed-File stress (`IORING_OP_SOCKET`, `ACCEPT`,
//!    `CONNECT`, `SEND`, `RECV`, `READ_FIXED`, `WRITE_FIXED`, `POLL_ADD`
//!    `IORING_POLL_ADD_MULTI` + `IORING_POLL_UPDATE_*`, `TIMEOUT`
//!    `IORING_TIMEOUT_MULTISHOT`, `ASYNC_CANCEL` on pending `ACCEPT`/`RECV`,
//!    `IORING_REGISTER_BUFFERS`/`FILES` validation) across threads AND 2 VMs
//!    sharing `VirtNetContext`.
//! 5. Phase 16 Mainstream LTP Syscall Conformance Regressions (`AF_UNIX`
//!    bind/listen/accept/getsockname/shutdown/SO_PEERCRED cross-fork PID,
//!    `sendmmsg`/`recvmmsg`, `setsockopt`/`getsockopt` validation, `inotify`
//!    `IN_ACCESS`/`IN_ISDIR`/`nlink`/`fdinfo`, `mincore`/`mlock`/`MAP_LOCKED`/
//!    `msync(EBUSY)`, `execveat`, `sched_*`, `timer_*`, `futimesat`,
//!    `rt_sigqueueinfo`, child->parent `kill(ppid)`, `nice`/`getpriority`/
//!    `setpriority`, `RLIMIT_FSIZE`, `WCOREDUMP`, `SEEK_DATA`/`SEEK_HOLE`,
//!    `SIOCGIFINDEX`, `RLIMIT_NOFILE` 1024-pipe stress, `/proc/sys/kernel/*`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hypercage::hypercage_net::{FirewallPolicy, FirewallRule, PortRange, Protocol};
use hypercage::{
    run_elf_live, run_elf_with_ratchet, CapabilityPolicy, KernelHostGateway, RunReport,
    SandboxConfig, VirtNetContext,
};
use hypercage_abi::errno::EPERM;
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{MountSpec, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p16_{tag}_{}_{}",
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

fn compile_c(src_path: &Path, out_path: &Path, extra_args: &[&str]) {
    let gcc = find_gcc();
    let mut cmd = Command::new(&gcc);
    cmd.args(["-O2", "-Wall", "-Wextra", "-o"])
        .arg(out_path)
        .arg(src_path)
        .args(extra_args);
    let out = cmd.output().expect("invoke gcc");
    assert!(
        out.status.success(),
        "gcc failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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

fn spawn_self_test_child(test_name: &str, envs: &[(&str, &str)]) -> std::process::Child {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test_name, "--nocapture"]);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn().expect("spawn test child")
}

fn prepare_ro_rootfs(root: &Path) {
    for d in ["bin", "etc", "tmp", "dev/shm", "usr/bin"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("etc/hosts"), "127.0.0.1 localhost\n").unwrap();
    std::fs::write(
        root.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
    )
    .unwrap();
}

// ============================================================================
// 1. Multi-File C++17 Build (g++ + make -j4 + .so + std::thread + exceptions)
// ============================================================================

#[test]
fn test_live_kvm_phase16_cpp_multifile_shared_lib_build_in_jailed_ro_container() {
    const ROOT_ENV: &str = "HC_P16_CPP_ROOT";
    const PATH_ENV: &str = "HC_P16_CPP_PATH";

    if let (Ok(root_s), Ok(path_s)) = (std::env::var(ROOT_ENV), std::env::var(PATH_ENV)) {
        let bash = find_nix_store_bin("-bash-", "bash").expect("bash not found");
        let bash_bytes = std::fs::read(&bash).expect("read bash");
        let bash_str = bash.to_string_lossy().into_owned();

        let mut cfg = SandboxConfig::sandbox(PathBuf::from(root_s));
        cfg.root_writable = false;
        cfg.drop_caps = true;
        cfg.seccomp_vmm = true;
        cfg.apply_initial_host_landlock = true;
        cfg.tmpfs_mounts = vec![PathBuf::from("/tmp"), PathBuf::from("/dev/shm")];
        cfg.ro_binds = vec![
            MountSpec {
                host_path: PathBuf::from("/nix/store"),
                guest_path: PathBuf::from("/nix/store"),
            },
            MountSpec {
                host_path: PathBuf::from("/run/current-system/sw/bin"),
                guest_path: PathBuf::from("/run/current-system/sw/bin"),
            },
        ];
        cfg.ram_size = 384 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.timeout = Some(Duration::from_secs(45));
        cfg.exe_path = Some(bash_str.clone());

        let script = r#"
set -euo pipefail
if touch /etc/ro_probe 2>/dev/null; then echo "RO_ROOT_BREACH"; exit 11; fi
mkdir -p /tmp/cpp_proj
cd /tmp/cpp_proj

cat > calc.hpp << 'H'
#pragma once
#include <stdexcept>
#include <string>
struct NegError : public std::runtime_error {
    explicit NegError(int v) : std::runtime_error("neg_" + std::to_string(v)) {}
};
int compute_batch(int start, int count);
int check_positive(int v);
H

cat > calc.cpp << 'C'
#include "calc.hpp"
int compute_batch(int start, int count) {
    int s = 0;
    for (int i = 0; i < count; ++i) s += (start + i) * 2;
    return s;
}
int check_positive(int v) {
    if (v < 0) throw NegError(v);
    return v * 3;
}
C

cat > main.cpp << 'M'
#include "calc.hpp"
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

int main() {
    std::mutex mtx;
    std::condition_variable cv;
    int ready = 0;
    bool go = false;
    int total = 0;

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            {
                std::unique_lock<std::mutex> lk(mtx);
                ready++;
                if (ready == 4) { go = true; cv.notify_all(); }
                cv.wait(lk, [&]() { return go; });
            }
            int part = compute_batch(t * 25 + 1, 25);
            std::lock_guard<std::mutex> lk(mtx);
            total += part;
        });
    }
    for (auto &th : threads) th.join();

    std::string caught = "none";
    try {
        (void)check_positive(-42);
    } catch (const NegError &e) {
        caught = e.what();
    }
    if (check_positive(7) != 21) return 2;
    std::cout << "CPP_SUM=" << total << " CAUGHT=" << caught << "\n";
    return (total == 10100 && caught == "neg_-42") ? 0 : 3;
}
M

cat > Makefile << 'MK'
CXX := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -pthread

all: app

libcalc.so: calc.cpp calc.hpp
	$(CXX) $(CXXFLAGS) -fPIC -shared -o $@ calc.cpp

app: main.cpp calc.hpp libcalc.so
	$(CXX) $(CXXFLAGS) -o $@ main.cpp -L. -lcalc -Wl,-rpath,'$$ORIGIN'
MK

make -j4
./app
echo "PHASE16_CPP_BUILD_OK"
"#;

        let rep = run_elf_live(
            &bash_bytes,
            &[bash_str, "-ec".to_string(), script.to_string()],
            &[
                format!("PATH={path_s}"),
                "HOME=/tmp".to_string(),
                "TMPDIR=/tmp".to_string(),
                "LC_ALL=C".to_string(),
            ],
            &cfg,
        )
        .expect("phase16 cpp live run failed");

        let stdout = String::from_utf8_lossy(&rep.captured_stdout);
        let stderr = String::from_utf8_lossy(&rep.captured_stderr);
        assert_eq!(
            rep.exit_code,
            0,
            "phase16 cpp build failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
            rep.exit_code,
            format_denied(&rep)
        );
        assert!(stdout.contains("CPP_SUM=10100 CAUGHT=neg_-42"), "stdout: {stdout}");
        assert!(stdout.contains("PHASE16_CPP_BUILD_OK"), "stdout: {stdout}");
        assert!(rep.ratchet.no_new_privs);
        assert!(rep.ratchet.landlock_domains_applied >= 1);
        assert!(rep.ratchet.seccomp_filters_applied >= 1);
        assert!(rep.ratchet.cap_drops_applied >= 1);
        return;
    }

    let tmp = TempDir::new("cpp_ro");
    prepare_ro_rootfs(tmp.path());

    let mut dirs: Vec<String> = Vec::new();
    let mut add = |substr: &str, bin: &str| {
        if let Some(p) = find_nix_store_bin(substr, bin) {
            if let Some(d) = p.parent() {
                let s = d.to_string_lossy().into_owned();
                if !dirs.contains(&s) {
                    dirs.push(s);
                }
            }
        }
    };
    add("-gcc-wrapper-", "g++");
    add("-gnumake-", "make");
    add("-binutils-wrapper-", "ld");
    add("-bash-", "bash");
    add("-coreutils-", "mkdir");
    dirs.push("/run/current-system/sw/bin".to_string());
    let path_str = dirs.join(":");

    let out = spawn_self_test_child(
        "test_live_kvm_phase16_cpp_multifile_shared_lib_build_in_jailed_ro_container",
        &[
            (ROOT_ENV, tmp.path().to_str().unwrap()),
            (PATH_ENV, &path_str),
        ],
    )
    .wait_with_output()
    .expect("wait cpp child");

    assert!(
        out.status.success(),
        "phase16 cpp child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ============================================================================
// 2. Real Wayland GUI App over --allow-wayland Portal inside Jailed Container
// ============================================================================

fn find_wc_compositor() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("WC_COMPOSITOR_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for anc in manifest_dir.ancestors() {
        let rel = anc.join("target/release/wc-compositor");
        if rel.is_file() {
            return Some(rel);
        }
        let dbg = anc.join("target/debug/wc-compositor");
        if dbg.is_file() {
            return Some(dbg);
        }
    }
    None
}

#[test]
fn test_live_kvm_phase16_wayland_gui_portal_in_jailed_ro_container() {
    const ROOT_ENV: &str = "HC_P16_WL_ROOT";
    const XDG_ENV: &str = "HC_P16_WL_XDG";
    const DISP_ENV: &str = "HC_P16_WL_DISP";
    const CLIENT_ENV: &str = "HC_P16_WL_CLIENT";
    const MODE_ENV: &str = "HC_P16_WL_MODE";

    if let (Ok(root_s), Ok(xdg_s), Ok(disp_s), Ok(client_s), Ok(mode_s)) = (
        std::env::var(ROOT_ENV),
        std::env::var(XDG_ENV),
        std::env::var(DISP_ENV),
        std::env::var(CLIENT_ENV),
        std::env::var(MODE_ENV),
    ) {
        let mut policy = CapabilityPolicy::sandbox_default();
        policy.allow_wayland = true;
        policy.allow_dbus = false;
        policy.allow_audio = false;
        policy.allow_vulkan_unsafe = false;
        policy.xdg_runtime_dir = Some(PathBuf::from(&xdg_s));
        policy.wayland_display = Some(disp_s.clone());
        policy.dbus_session_socket = Some(PathBuf::from(&xdg_s).join("bus"));

        let mut cfg = SandboxConfig::sandbox(PathBuf::from(&root_s));
        cfg.root_writable = false;
        cfg.drop_caps = true;
        cfg.seccomp_vmm = true;
        cfg.apply_initial_host_landlock = true;
        cfg.allow_wayland = true;
        cfg.capability_policy_override = Some(policy);
        cfg.tmpfs_mounts = vec![PathBuf::from("/tmp"), PathBuf::from("/dev/shm")];
        cfg.ro_binds = vec![
            MountSpec {
                host_path: PathBuf::from("/nix/store"),
                guest_path: PathBuf::from("/nix/store"),
            },
            MountSpec {
                host_path: PathBuf::from("/run/current-system/sw/bin"),
                guest_path: PathBuf::from("/run/current-system/sw/bin"),
            },
        ];
        cfg.ram_size = 256 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;

        let (elf_bytes, argv, envp) = if mode_s == "wayland_info" {
            cfg.timeout = Some(Duration::from_secs(15));
            cfg.exe_path = Some(client_s.clone());
            (
                std::fs::read(&client_s).expect("read wayland-info"),
                vec![client_s],
                vec![
                    format!("XDG_RUNTIME_DIR={xdg_s}"),
                    format!("WAYLAND_DISPLAY={disp_s}"),
                    "HOME=/tmp".to_string(),
                ],
            )
        } else if mode_s == "weston_shm" {
            // `weston-presentation-shm` runs an animation loop until timeout/SIGINT;
            // 2s is plenty to present dozens of SHM frames over `wl_shm` + `memfd` + `SCM_RIGHTS`.
            cfg.timeout = Some(Duration::from_secs(2));
            cfg.exe_path = Some(client_s.clone());
            (
                std::fs::read(&client_s).expect("read weston-presentation-shm"),
                vec![client_s],
                vec![
                    format!("XDG_RUNTIME_DIR={xdg_s}"),
                    format!("WAYLAND_DISPLAY={disp_s}"),
                    "HOME=/tmp".to_string(),
                ],
            )
        } else {
            // Escape probe: verify writes to RO root and unauthorized D-Bus/audio portals are blocked!
            cfg.timeout = Some(Duration::from_secs(10));
            cfg.exe_path = Some("/bin/escape_probe".to_string());
            (
                std::fs::read(&client_s).expect("read escape_probe"),
                vec!["/bin/escape_probe".to_string()],
                vec![
                    format!("XDG_RUNTIME_DIR={xdg_s}"),
                    format!("WAYLAND_DISPLAY={disp_s}"),
                ],
            )
        };

        let rep_res = run_elf_live(&elf_bytes, &argv, &envp, &cfg);
        if mode_s == "weston_shm" {
            // `weston-presentation-shm` animates continuously until cfg.timeout (2s) stops it.
            match rep_res {
                Ok(rep) => {
                    assert!(rep.ratchet.no_new_privs);
                    assert!(rep.ratchet.landlock_domains_applied >= 1);
                    assert!(rep.ratchet.seccomp_filters_applied >= 1);
                    assert!(rep.ratchet.cap_drops_applied >= 1);
                }
                Err(hypercage::SandboxError::TimedOut) => {}
                Err(e) => panic!("phase16 wayland weston_shm unexpected error: {e}"),
            }
            return;
        }
        let rep = rep_res
            .unwrap_or_else(|e| panic!("phase16 wayland {mode_s} live run failed: {e}"));
        let stdout = String::from_utf8_lossy(&rep.captured_stdout);
        let stderr = String::from_utf8_lossy(&rep.captured_stderr);
        assert!(rep.ratchet.no_new_privs);
        assert!(rep.ratchet.landlock_domains_applied >= 1);
        assert!(rep.ratchet.seccomp_filters_applied >= 1);
        assert!(rep.ratchet.cap_drops_applied >= 1);

        if mode_s == "wayland_info" {
            assert_eq!(
                rep.exit_code, 0,
                "wayland-info failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(stdout.contains("wl_compositor"), "missing wl_compositor:\n{stdout}");
            assert!(stdout.contains("wl_shm"), "missing wl_shm:\n{stdout}");
            assert!(stdout.contains("xdg_wm_base"), "missing xdg_wm_base:\n{stdout}");
        } else if mode_s == "escape_probe" {
            assert_eq!(
                rep.exit_code, 0,
                "escape_probe failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(stdout.contains("WAYLAND_ESCAPE_BLOCKED_OK"), "stdout: {stdout}");
        }
        return;
    }

    let Some(wc_comp) = find_wc_compositor() else {
        eprintln!("SKIP: wc-compositor not found in target/");
        return;
    };
    let Some(wl_info) = find_nix_store_bin("-wayland-utils-", "wayland-info") else {
        eprintln!("SKIP: wayland-info not found in /nix/store");
        return;
    };
    let Some(weston_shm) = find_nix_store_bin("-weston-", "weston-presentation-shm") else {
        eprintln!("SKIP: weston-presentation-shm not found in /nix/store");
        return;
    };

    let tmp = TempDir::new("wayland_portal");
    let rootfs = tmp.path().join("rootfs");
    prepare_ro_rootfs(&rootfs);
    let xdg_dir = tmp.path().join("xdg");
    let frames_dir = tmp.path().join("frames");
    std::fs::create_dir_all(&xdg_dir).unwrap();
    std::fs::create_dir_all(&frames_dir).unwrap();
    let sock_name = format!("wayland-p16-{}", std::process::id());
    let sock_path = xdg_dir.join(&sock_name);

    // Compile escape-probe binary (attempts RO root write + blocked D-Bus + audio portals)
    let probe_src = tmp.path().join("escape_probe.c");
    let probe_bin = tmp.path().join("escape_probe");
    std::fs::write(
        &probe_src,
        r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int try_connect_unix(const char *path) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -errno;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof(sa.sun_path) - 1);
    int rc = connect(s, (struct sockaddr *)&sa, sizeof(sa));
    int e = errno;
    close(s);
    return rc == 0 ? 0 : -e;
}

int main(void) {
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (!xdg) return 1;
    // 1) RO root write must fail with EROFS or EACCES
    int fd = open("/etc/p16_escape", O_CREAT | O_WRONLY, 0644);
    if (fd >= 0 || (errno != EROFS && errno != EACCES)) {
        fprintf(stderr, "RO write unexpected fd=%d errno=%d\n", fd, errno);
        return 2;
    }
    // 2) Unauthorized D-Bus portal must fail with EACCES
    char dbus_path[256];
    snprintf(dbus_path, sizeof(dbus_path), "%s/bus", xdg);
    int rc_dbus = try_connect_unix(dbus_path);
    if (rc_dbus != -EACCES) {
        fprintf(stderr, "dbus portal not blocked: %d\n", rc_dbus);
        return 3;
    }
    // 3) Unauthorized PipeWire audio portal must fail with EACCES
    char pw_path[256];
    snprintf(pw_path, sizeof(pw_path), "%s/pipewire-0", xdg);
    int rc_pw = try_connect_unix(pw_path);
    if (rc_pw != -EACCES) {
        fprintf(stderr, "audio portal not blocked: %d\n", rc_pw);
        return 4;
    }
    // 4) Authorized Wayland portal must connect!
    char wl_path[256];
    snprintf(wl_path, sizeof(wl_path), "%s/%s", xdg, getenv("WAYLAND_DISPLAY"));
    int rc_wl = try_connect_unix(wl_path);
    if (rc_wl != 0) {
        fprintf(stderr, "authorized wayland portal failed: %d\n", rc_wl);
        return 5;
    }
    printf("WAYLAND_ESCAPE_BLOCKED_OK\n");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&probe_src, &probe_bin, &[]);

    // Launch headless wc-compositor on host
    let mut comp = Command::new(&wc_comp)
        .env("XDG_RUNTIME_DIR", &xdg_dir)
        .args([
            "--socket",
            &sock_name,
            "--output",
            "320x240",
            "--dump-frames",
            frames_dir.to_str().unwrap(),
            "--expect-presents",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn wc-compositor");

    // Wait up to 3s for compositor socket to appear
    let deadline = Instant::now() + Duration::from_secs(3);
    while !sock_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(sock_path.exists(), "wc-compositor did not create socket");

    let run_mode = |mode: &str, client: &Path| {
        spawn_self_test_child(
            "test_live_kvm_phase16_wayland_gui_portal_in_jailed_ro_container",
            &[
                (ROOT_ENV, rootfs.to_str().unwrap()),
                (XDG_ENV, xdg_dir.to_str().unwrap()),
                (DISP_ENV, &sock_name),
                (CLIENT_ENV, client.to_str().unwrap()),
                (MODE_ENV, mode),
            ],
        )
        .wait_with_output()
        .expect("wait wayland child")
    };

    let out_info = run_mode("wayland_info", &wl_info);
    let out_shm = run_mode("weston_shm", &weston_shm);
    let out_esc = run_mode("escape_probe", &probe_bin);

    // Gracefully tear down headless compositor
    let _ = comp.kill();
    let _ = comp.wait();

    assert!(
        out_info.status.success(),
        "wayland-info child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_info.stdout),
        String::from_utf8_lossy(&out_info.stderr)
    );
    assert!(
        out_shm.status.success(),
        "weston-presentation-shm child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_shm.stdout),
        String::from_utf8_lossy(&out_shm.stderr)
    );
    assert!(
        out_esc.status.success(),
        "escape_probe child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_esc.stdout),
        String::from_utf8_lossy(&out_esc.stderr)
    );

    // Verify at least 1 real PPM frame was presented by the jailed Wayland GUI client!
    let mut ppm_files: Vec<PathBuf> = std::fs::read_dir(&frames_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ppm"))
        .collect();
    ppm_files.sort();
    assert!(
        !ppm_files.is_empty(),
        "expected >= 1 presented PPM frame in {}",
        frames_dir.display()
    );
    let first_frame = std::fs::read(&ppm_files[0]).unwrap();
    assert!(
        first_frame.starts_with(b"P6\n") && first_frame.len() > 1024,
        "first frame {} is not a valid non-empty P6 PPM (len={})",
        ppm_files[0].display(),
        first_frame.len()
    );
}

// ============================================================================
// 3. Multi-Process Python3/SQLite3/Git + HTTP over --virt-net with Firewall
// ============================================================================

#[test]
fn test_live_kvm_phase16_python_sqlite_git_http_with_virt_net_firewall() {
    const ROOT_ENV: &str = "HC_P16_PYGIT_ROOT";
    const PATH_ENV: &str = "HC_P16_PYGIT_PATH";

    if let (Ok(root_s), Ok(path_s)) = (std::env::var(ROOT_ENV), std::env::var(PATH_ENV)) {
        let bash = find_nix_store_bin("-bash-", "bash").expect("bash not found");
        let bash_bytes = std::fs::read(&bash).expect("read bash");
        let bash_str = bash.to_string_lossy().into_owned();

        // Isolated virtual network with monotonic firewall tightening:
        // Port 18160 allowed inside virtual loopback; port 18161 rejected with EPERM.
        let virt_net = VirtNetContext::with_policy(
            hypercage::hypercage_net::INITIAL_NET_NS_ID,
            "p16-fw",
            FirewallPolicy::isolated_container(),
            KernelHostGateway::default(),
        );
        let mut strict = FirewallPolicy::isolated_container();
        strict.add_rule(
            FirewallRule::reject("deny-18161", EPERM)
                .with_protocol(Protocol::Tcp)
                .with_dst_ports(PortRange::single(18161)),
        );
        virt_net.tighten_policy(strict);

        let mut cfg = SandboxConfig::sandbox(PathBuf::from(root_s));
        cfg.root_writable = false;
        cfg.drop_caps = true;
        cfg.seccomp_vmm = true;
        cfg.apply_initial_host_landlock = true;
        cfg.virt_net = Some(virt_net);
        cfg.tmpfs_mounts = vec![PathBuf::from("/tmp"), PathBuf::from("/dev/shm")];
        cfg.ro_binds = vec![
            MountSpec {
                host_path: PathBuf::from("/nix/store"),
                guest_path: PathBuf::from("/nix/store"),
            },
            MountSpec {
                host_path: PathBuf::from("/run/current-system/sw/bin"),
                guest_path: PathBuf::from("/run/current-system/sw/bin"),
            },
        ];
        cfg.ram_size = 256 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.timeout = Some(Duration::from_secs(30));
        cfg.exe_path = Some(bash_str.clone());

        let script = r#"
set -euo pipefail
if touch /etc/escape_attempt 2>/dev/null; then exit 11; fi

# Concurrent git repositories inside tmpfs
mkdir -p /tmp/git_work
for i in 1 2 3; do
  (
    d="/tmp/git_work/repo_$i"
    mkdir -p "$d"
    cd "$d"
    git init -q -b main
    git config user.email "p16@hypercage.local"
    git config user.name "Phase16"
    for j in 1 2 3 4; do
      printf 'repo=%s commit=%s\n' "$i" "$j" >> data.txt
      git add data.txt
      git commit -q -m "commit $i-$j"
    done
    test "$(git rev-list --count HEAD)" -eq 4
  ) &
done
wait
echo "GIT_CONCURRENT_OK"

python3 - << 'PYEOF'
import errno, http.server, json, multiprocessing, socket, sqlite3, threading, urllib.request

db_path = "/tmp/p16_stress.db"
conn = sqlite3.connect(db_path)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER)")
conn.executemany("INSERT INTO kv VALUES (?, ?)", [(f"k{i}", i * 7) for i in range(100)])
conn.commit()
conn.close()

ctx = multiprocessing.get_context("fork")
def worker(q, wid):
    c = sqlite3.connect(db_path, timeout=10.0)
    total = c.execute("SELECT SUM(v) FROM kv").fetchone()[0]
    c.close()
    q.put((wid, total))

q = ctx.Queue()
procs = [ctx.Process(target=worker, args=(q, i)) for i in range(4)]
for p in procs: p.start()
results = [q.get(timeout=10) for _ in range(4)]
for p in procs:
    p.join(timeout=10)
    assert p.exitcode == 0, f"worker failed {p.exitcode}"
expected = sum(i * 7 for i in range(100))
assert len(results) == 4 and all(t == expected for _, t in results), results

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        c = sqlite3.connect(db_path)
        cnt = c.execute("SELECT COUNT(*) FROM kv").fetchone()[0]
        c.close()
        body = json.dumps({"ok": True, "count": cnt, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass

# 1) Allowed virtual port 18160 serves HTTP + SQLite cleanly
srv = http.server.HTTPServer(("127.0.0.1", 18160), Handler)
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
for idx in range(5):
    with urllib.request.urlopen(f"http://127.0.0.1:18160/item/{idx}", timeout=5) as r:
        data = json.loads(r.read().decode())
        assert data["ok"] is True and data["count"] == 100 and data["path"] == f"/item/{idx}", data
srv.shutdown()
srv.server_close()

# 2) Firewall-rejected virtual port 18161 must return EPERM on connect!
denied_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
denied_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
denied_srv.bind(("127.0.0.1", 18161))
denied_srv.listen(4)
cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
blocked_err = None
try:
    cli.connect(("127.0.0.1", 18161))
except OSError as e:
    blocked_err = e.errno
finally:
    cli.close()
    denied_srv.close()
assert blocked_err == errno.EPERM, f"expected EPERM on port 18161, got {blocked_err}"

# 3) External host egress (1.1.1.1:80) must be denied with EPERM!
ext = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ext_err = None
try:
    ext.connect(("1.1.1.1", 80))
except OSError as e:
    ext_err = e.errno
finally:
    ext.close()
assert ext_err == errno.EPERM, f"expected EPERM on external egress, got {ext_err}"
print("PHASE16_PY_SQLITE_GIT_FW_OK")
PYEOF
"#;

        let rep = run_elf_live(
            &bash_bytes,
            &[bash_str, "-ec".to_string(), script.to_string()],
            &[
                format!("PATH={path_s}"),
                "HOME=/tmp".to_string(),
                "TMPDIR=/tmp".to_string(),
                "LC_ALL=C".to_string(),
            ],
            &cfg,
        )
        .expect("phase16 py/git/fw live run failed");

        let stdout = String::from_utf8_lossy(&rep.captured_stdout);
        let stderr = String::from_utf8_lossy(&rep.captured_stderr);
        assert_eq!(
            rep.exit_code,
            0,
            "phase16 py/git/fw failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
            rep.exit_code,
            format_denied(&rep)
        );
        assert!(stdout.contains("GIT_CONCURRENT_OK"), "stdout: {stdout}");
        assert!(stdout.contains("PHASE16_PY_SQLITE_GIT_FW_OK"), "stdout: {stdout}");
        assert!(rep.ratchet.no_new_privs);
        assert!(rep.ratchet.landlock_domains_applied >= 1);
        assert!(rep.ratchet.seccomp_filters_applied >= 1);
        assert!(rep.ratchet.cap_drops_applied >= 1);
        return;
    }

    let tmp = TempDir::new("pygit_fw");
    prepare_ro_rootfs(tmp.path());

    let mut dirs: Vec<String> = Vec::new();
    let mut add = |substr: &str, bin: &str| {
        if let Some(p) = find_nix_store_bin(substr, bin) {
            if let Some(d) = p.parent() {
                let s = d.to_string_lossy().into_owned();
                if !dirs.contains(&s) {
                    dirs.push(s);
                }
            }
        }
    };
    add("-python3-3.", "python3");
    add("-git-", "git");
    add("-sqlite-", "sqlite3");
    add("-bash-", "bash");
    add("-coreutils-", "mkdir");
    dirs.push("/run/current-system/sw/bin".to_string());
    let path_str = dirs.join(":");

    let out = spawn_self_test_child(
        "test_live_kvm_phase16_python_sqlite_git_http_with_virt_net_firewall",
        &[
            (ROOT_ENV, tmp.path().to_str().unwrap()),
            (PATH_ENV, &path_str),
        ],
    )
    .wait_with_output()
    .expect("wait pygit child");

    assert!(
        out.status.success(),
        "phase16 pygit child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ============================================================================
// 4. Live KVM io_uring Network Echo + Multishot / Timeout / Cancel / Fixed IO
//    (Multi-thread + 2-VM Shared VirtNetContext)
// ============================================================================

#[test]
fn test_live_kvm_phase16_io_uring_network_multishot_timeout_cancel_and_fixed_io() {
    let tmp = TempDir::new("uring_net");
    let src = tmp.path().join("uring_net.c");
    let bin = tmp.path().join("uring_net");

    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef IORING_TIMEOUT_MULTISHOT
#define IORING_TIMEOUT_MULTISHOT (1U << 6)
#endif
#ifndef IORING_POLL_ADD_MULTI
#define IORING_POLL_ADD_MULTI (1U << 0)
#endif
#ifndef IORING_POLL_UPDATE_EVENTS
#define IORING_POLL_UPDATE_EVENTS (1U << 1)
#endif
#ifndef IORING_POLL_UPDATE_USER_DATA
#define IORING_POLL_UPDATE_USER_DATA (1U << 2)
#endif
#ifndef IORING_CQE_F_MORE
#define IORING_CQE_F_MORE (1U << 1)
#endif

static void die(const char *m) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", m, errno, strerror(errno));
    exit(1);
}

static int u_setup(unsigned entries, struct io_uring_params *p) {
    return (int)syscall(__NR_io_uring_setup, entries, p);
}
static int u_enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags) {
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}
static int u_reg(int fd, unsigned opcode, void *arg, unsigned nr_args) {
    return (int)syscall(__NR_io_uring_register, fd, opcode, arg, nr_args);
}

struct ring {
    int fd;
    uint32_t *sq_head, *sq_tail, *sq_mask, *sq_array;
    struct io_uring_sqe *sqes;
    uint32_t *cq_head, *cq_tail, *cq_mask;
    struct io_uring_cqe *cqes;
};

static void ring_init(struct ring *r, unsigned entries) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    r->fd = u_setup(entries, &p);
    if (r->fd < 0) die("io_uring_setup");
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    uint8_t *sq = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQ_RING);
    uint8_t *cq = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || r->sqes == MAP_FAILED) die("mmap rings");
    r->sq_head = (uint32_t *)(sq + p.sq_off.head);
    r->sq_tail = (uint32_t *)(sq + p.sq_off.tail);
    r->sq_mask = (uint32_t *)(sq + p.sq_off.ring_mask);
    r->sq_array = (uint32_t *)(sq + p.sq_off.array);
    r->cq_head = (uint32_t *)(cq + p.cq_off.head);
    r->cq_tail = (uint32_t *)(cq + p.cq_off.tail);
    r->cq_mask = (uint32_t *)(cq + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
}

static struct io_uring_sqe *get_sqe(struct ring *r) {
    uint32_t t = *r->sq_tail;
    uint32_t idx = t & *r->sq_mask;
    r->sq_array[idx] = idx;
    struct io_uring_sqe *s = &r->sqes[idx];
    memset(s, 0, sizeof(*s));
    *r->sq_tail = t + 1;
    return s;
}

static int try_pop(struct ring *r, struct io_uring_cqe *out) {
    uint32_t h = *r->cq_head;
    if (h == *r->cq_tail) return 0;
    *out = r->cqes[h & *r->cq_mask];
    *r->cq_head = h + 1;
    return 1;
}

static struct io_uring_cqe wait_cqe(struct ring *r) {
    struct io_uring_cqe c;
    while (!try_pop(r, &c)) {
        if (u_enter(r->fd, 0, 1, IORING_ENTER_GETEVENTS) < 0) die("wait_cqe enter");
    }
    return c;
}

static void *echo_client_thread(void *arg) {
    uint16_t port = (uint16_t)(uintptr_t)arg;
    struct ring r;
    ring_init(&r, 32);

    // 1) IORING_OP_SOCKET
    struct io_uring_sqe *s = get_sqe(&r);
    s->opcode = IORING_OP_SOCKET;
    s->fd = AF_INET;
    s->off = SOCK_STREAM;
    s->len = 0;
    s->user_data = 1;
    if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("cli socket enter");
    struct io_uring_cqe c = wait_cqe(&r);
    if (c.res < 0) die("cli IORING_OP_SOCKET");
    int sock = c.res;

    // 2) IORING_OP_CONNECT (retry briefly until server binds/listens)
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int connected = 0;
    for (int attempt = 0; attempt < 100 && !connected; ++attempt) {
        s = get_sqe(&r);
        s->opcode = IORING_OP_CONNECT;
        s->fd = sock;
        s->addr = (uintptr_t)&sa;
        s->off = sizeof(sa);
        s->user_data = 2;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("cli connect enter");
        c = wait_cqe(&r);
        if (c.res == 0) connected = 1;
        else usleep(5000);
    }
    if (!connected) die("cli IORING_OP_CONNECT");

    // 3) Register fixed file + fixed buffers and run SEND/RECV + WRITE_FIXED/READ_FIXED echo!
    int files[1] = { sock };
    if (u_reg(r.fd, IORING_REGISTER_FILES, files, 1) != 0) die("cli reg files");
    char txbuf[64], rxbuf[64];
    memset(txbuf, 0, sizeof(txbuf));
    memset(rxbuf, 0, sizeof(rxbuf));
    struct iovec bufs[2] = {
        { .iov_base = txbuf, .iov_len = sizeof(txbuf) },
        { .iov_base = rxbuf, .iov_len = sizeof(rxbuf) },
    };
    if (u_reg(r.fd, IORING_REGISTER_BUFFERS, bufs, 2) != 0) die("cli reg bufs");

    for (int round = 0; round < 8; ++round) {
        int n = snprintf(txbuf, sizeof(txbuf), "PING_%02d_URING", round);
        s = get_sqe(&r);
        if ((round & 1) == 0) {
            s->opcode = IORING_OP_SEND;
            s->flags = IOSQE_FIXED_FILE;
            s->fd = 0;
            s->addr = (uintptr_t)txbuf;
            s->len = (uint32_t)n;
        } else {
            s->opcode = IORING_OP_WRITE_FIXED;
            s->flags = IOSQE_FIXED_FILE;
            s->fd = 0;
            s->addr = (uintptr_t)txbuf;
            s->len = (uint32_t)n;
            s->buf_index = 0;
        }
        s->user_data = 100 + round;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("cli send enter");
        c = wait_cqe(&r);
        if (c.res != n) die("cli send len mismatch");

        memset(rxbuf, 0, sizeof(rxbuf));
        s = get_sqe(&r);
        if ((round & 1) == 0) {
            s->opcode = IORING_OP_RECV;
            s->flags = IOSQE_FIXED_FILE;
            s->fd = 0;
            s->addr = (uintptr_t)rxbuf;
            s->len = (uint32_t)n;
        } else {
            s->opcode = IORING_OP_READ_FIXED;
            s->flags = IOSQE_FIXED_FILE;
            s->fd = 0;
            s->addr = (uintptr_t)rxbuf;
            s->len = (uint32_t)n;
            s->buf_index = 1;
        }
        s->user_data = 200 + round;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("cli recv enter");
        c = wait_cqe(&r);
        if (c.res != n || memcmp(txbuf, rxbuf, (size_t)n) != 0) die("cli echo mismatch");
    }

    close(sock);
    close(r.fd);
    return NULL;
}

static void run_single_vm_suite(void) {
    struct ring r;
    ring_init(&r, 32);

    // 1) REGISTER_BUFFERS / REGISTER_FILES strict validation
    if (u_reg(r.fd, IORING_REGISTER_BUFFERS, (void *)0x1000, 0) != -1 || errno != EINVAL)
        die("reg bufs nr=0 must fail EINVAL");
    if (u_reg(r.fd, IORING_REGISTER_BUFFERS, NULL, 1) != -1 || errno != EFAULT)
        die("reg bufs null must fail EFAULT");
    if (u_reg(r.fd, IORING_UNREGISTER_BUFFERS, NULL, 0) != -1 || errno != ENXIO)
        die("unreg empty bufs must fail ENXIO");
    if (u_reg(r.fd, IORING_UNREGISTER_FILES, NULL, 0) != -1 || errno != ENXIO)
        die("unreg empty files must fail ENXIO");

    char small_buf[32];
    struct iovec iv = { .iov_base = small_buf, .iov_len = sizeof(small_buf) };
    if (u_reg(r.fd, IORING_REGISTER_BUFFERS, &iv, 1) != 0) die("reg buf 1");
    if (u_reg(r.fd, IORING_REGISTER_BUFFERS, &iv, 1) != -1 || errno != EBUSY)
        die("double reg bufs must fail EBUSY");

    // Out-of-bounds WRITE_FIXED must fail with EFAULT
    int pfd[2];
    if (pipe(pfd) != 0) die("pipe");
    struct io_uring_sqe *s = get_sqe(&r);
    s->opcode = IORING_OP_WRITE_FIXED;
    s->fd = pfd[1];
    s->addr = (uintptr_t)(small_buf + 24);
    s->len = 32; // exceeds registered [0..32)
    s->buf_index = 0;
    s->user_data = 50;
    if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("oob write_fixed enter");
    struct io_uring_cqe c = wait_cqe(&r);
    if (c.res != -EFAULT) die("oob write_fixed must return -EFAULT");
    if (u_reg(r.fd, IORING_UNREGISTER_BUFFERS, NULL, 0) != 0) die("unreg bufs");

    // 2) Multishot POLL_ADD + POLL_UPDATE + cancel on pipe
    s = get_sqe(&r);
    s->opcode = IORING_OP_POLL_ADD;
    s->fd = pfd[0];
    s->len = IORING_POLL_ADD_MULTI;
    s->poll32_events = POLLIN;
    s->user_data = 300;
    if (u_enter(r.fd, 1, 0, 0) != 1) die("poll_add multi submit");

    char byte = 'A';
    if (write(pfd[1], &byte, 1) != 1) die("pipe write 1");
    c = wait_cqe(&r);
    if (c.user_data != 300 || (c.res & POLLIN) == 0 || (c.flags & IORING_CQE_F_MORE) == 0)
        die("poll_add multi 1st shot");
    // Drain byte so rising edge resets, then write again -> 2nd shot with MORE!
    if (read(pfd[0], &byte, 1) != 1) die("pipe read 1");
    usleep(12000);
    if (write(pfd[1], &byte, 1) != 1) die("pipe write 2");
    c = wait_cqe(&r);
    if (c.user_data != 300 || (c.res & POLLIN) == 0 || (c.flags & IORING_CQE_F_MORE) == 0)
        die("poll_add multi 2nd shot");
    if (read(pfd[0], &byte, 1) != 1) die("pipe read 2");

    // Update user_data 300 -> 301 via IORING_OP_POLL_REMOVE + UPDATE flags, then cancel 301
    s = get_sqe(&r);
    s->opcode = IORING_OP_POLL_REMOVE;
    s->addr = 300;
    s->off = 301;
    s->poll32_events = POLLIN;
    s->len = IORING_POLL_UPDATE_EVENTS | IORING_POLL_UPDATE_USER_DATA;
    s->user_data = 302;
    if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("poll_update enter");
    c = wait_cqe(&r);
    if (c.user_data != 302 || c.res != 0) die("poll_update res");

    s = get_sqe(&r);
    s->opcode = IORING_OP_POLL_REMOVE;
    s->addr = 301;
    s->user_data = 303;
    if (u_enter(r.fd, 1, 2, IORING_ENTER_GETEVENTS) != 1) die("poll_cancel enter");
    int got_rm = 0, got_canceled = 0;
    for (int i = 0; i < 2; ++i) {
        c = wait_cqe(&r);
        if (c.user_data == 303 && c.res == 0) got_rm = 1;
        if (c.user_data == 301 && c.res == -ECANCELED && (c.flags & IORING_CQE_F_MORE) == 0) got_canceled = 1;
    }
    if (!got_rm || !got_canceled) die("poll_cancel results");
    close(pfd[0]);
    close(pfd[1]);

    // 3) Multishot TIMEOUT (count = 2)
    struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 8000000 };
    s = get_sqe(&r);
    s->opcode = IORING_OP_TIMEOUT;
    s->addr = (uintptr_t)&ts;
    s->off = 2;
    s->timeout_flags = IORING_TIMEOUT_MULTISHOT;
    s->user_data = 400;
    if (u_enter(r.fd, 1, 2, IORING_ENTER_GETEVENTS) != 1) die("multishot timeout enter");
    struct io_uring_cqe t1 = wait_cqe(&r);
    struct io_uring_cqe t2 = wait_cqe(&r);
    if (t1.user_data != 400 || t1.res != -ETIME || (t1.flags & IORING_CQE_F_MORE) == 0)
        die("multishot timeout shot 1");
    if (t2.user_data != 400 || t2.res != -ETIME || (t2.flags & IORING_CQE_F_MORE) != 0)
        die("multishot timeout shot 2");

    // 4) Network Echo Pipeline (IORING_OP_SOCKET, ACCEPT, CONNECT, SEND, RECV, READ_FIXED, WRITE_FIXED)
    s = get_sqe(&r);
    s->opcode = IORING_OP_SOCKET;
    s->fd = AF_INET;
    s->off = SOCK_STREAM;
    s->user_data = 500;
    if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("srv socket enter");
    c = wait_cqe(&r);
    if (c.res < 0) die("srv IORING_OP_SOCKET");
    int lfd = c.res;

    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(19160);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) die("srv bind");
    if (listen(lfd, 8) != 0) die("srv listen");

    pthread_t th;
    if (pthread_create(&th, NULL, echo_client_thread, (void *)(uintptr_t)19160) != 0)
        die("pthread_create");

    s = get_sqe(&r);
    s->opcode = IORING_OP_ACCEPT;
    s->fd = lfd;
    s->user_data = 501;
    if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("srv accept enter");
    c = wait_cqe(&r);
    if (c.res < 0) die("srv IORING_OP_ACCEPT");
    int cfd = c.res;

    char buf[64];
    for (int round = 0; round < 8; ++round) {
        s = get_sqe(&r);
        s->opcode = IORING_OP_RECV;
        s->fd = cfd;
        s->addr = (uintptr_t)buf;
        s->len = sizeof(buf);
        s->user_data = 600 + round;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("srv recv enter");
        c = wait_cqe(&r);
        if (c.res <= 0) die("srv IORING_OP_RECV");
        int n = c.res;

        s = get_sqe(&r);
        s->opcode = IORING_OP_SEND;
        s->fd = cfd;
        s->addr = (uintptr_t)buf;
        s->len = (uint32_t)n;
        s->user_data = 700 + round;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("srv send enter");
        c = wait_cqe(&r);
        if (c.res != n) die("srv IORING_OP_SEND");
    }
    pthread_join(th, NULL);
    close(cfd);

    // 5) ASYNC_CANCEL on idle pending IORING_OP_ACCEPT must complete immediately with -ECANCELED!
    s = get_sqe(&r);
    s->opcode = IORING_OP_ACCEPT;
    s->fd = lfd;
    s->user_data = 800;
    if (u_enter(r.fd, 1, 0, 0) != 1) die("idle accept submit");

    s = get_sqe(&r);
    s->opcode = IORING_OP_ASYNC_CANCEL;
    s->addr = 800;
    s->user_data = 801;
    if (u_enter(r.fd, 1, 2, IORING_ENTER_GETEVENTS) != 1) die("cancel accept enter");
    int got_c_ok = 0, got_acc_ec = 0;
    for (int i = 0; i < 2; ++i) {
        c = wait_cqe(&r);
        if (c.user_data == 801 && c.res == 0) got_c_ok = 1;
        if (c.user_data == 800 && c.res == -ECANCELED) got_acc_ec = 1;
    }
    if (!got_c_ok || !got_acc_ec) die("async_cancel idle accept");

    close(lfd);
    close(r.fd);
    printf("PHASE16_URING_SINGLE_VM_OK\n");
}

static void run_2vm_role(const char *role, uint16_t port) {
    struct ring r;
    ring_init(&r, 32);
    struct io_uring_sqe *s = get_sqe(&r);
    s->opcode = IORING_OP_SOCKET;
    s->fd = AF_INET;
    s->off = SOCK_STREAM;
    s->user_data = 1;
    if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm socket");
    int fd = wait_cqe(&r).res;
    if (fd < 0) die("2vm socket res");

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (strcmp(role, "server") == 0) {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) die("2vm bind");
        if (listen(fd, 4) != 0) die("2vm listen");
        s = get_sqe(&r);
        s->opcode = IORING_OP_ACCEPT;
        s->fd = fd;
        s->user_data = 2;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm accept");
        int cfd = wait_cqe(&r).res;
        if (cfd < 0) die("2vm accept res");
        char buf[64];
        s = get_sqe(&r);
        s->opcode = IORING_OP_RECV;
        s->fd = cfd;
        s->addr = (uintptr_t)buf;
        s->len = sizeof(buf);
        s->user_data = 3;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm srv recv");
        int n = wait_cqe(&r).res;
        if (n <= 0) die("2vm srv recv res");
        s = get_sqe(&r);
        s->opcode = IORING_OP_SEND;
        s->fd = cfd;
        s->addr = (uintptr_t)buf;
        s->len = (uint32_t)n;
        s->user_data = 4;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm srv send");
        if (wait_cqe(&r).res != n) die("2vm srv send res");
        close(cfd);
        close(fd);
        close(r.fd);
        printf("PHASE16_URING_2VM_SRV_OK\n");
    } else {
        int connected = 0;
        for (int attempt = 0; attempt < 200 && !connected; ++attempt) {
            s = get_sqe(&r);
            s->opcode = IORING_OP_CONNECT;
            s->fd = fd;
            s->addr = (uintptr_t)&sa;
            s->off = sizeof(sa);
            s->user_data = 2;
            if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm connect");
            if (wait_cqe(&r).res == 0) connected = 1;
            else usleep(5000);
        }
        if (!connected) die("2vm connect timeout");
        const char *msg = "CROSS_VM_URING_ECHO_P16";
        size_t len = strlen(msg);
        s = get_sqe(&r);
        s->opcode = IORING_OP_SEND;
        s->fd = fd;
        s->addr = (uintptr_t)msg;
        s->len = (uint32_t)len;
        s->user_data = 3;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm cli send");
        if (wait_cqe(&r).res != (int)len) die("2vm cli send res");
        char rx[64];
        memset(rx, 0, sizeof(rx));
        s = get_sqe(&r);
        s->opcode = IORING_OP_RECV;
        s->fd = fd;
        s->addr = (uintptr_t)rx;
        s->len = (uint32_t)len;
        s->user_data = 4;
        if (u_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("2vm cli recv");
        if (wait_cqe(&r).res != (int)len || memcmp(rx, msg, len) != 0) die("2vm cli echo mismatch");
        close(fd);
        close(r.fd);
        printf("PHASE16_URING_2VM_CLI_OK\n");
    }
}

int main(int argc, char **argv) {
    if (argc == 3 && (strcmp(argv[1], "server") == 0 || strcmp(argv[1], "client") == 0)) {
        run_2vm_role(argv[1], (uint16_t)atoi(argv[2]));
        return 0;
    }
    run_single_vm_suite();
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &["-pthread"]);
    let elf_bytes = std::fs::read(&bin).unwrap();

    // Part A: single-VM multi-threaded io_uring network + multishot + timeout + cancel + fixed-IO
    let mut cfg = SandboxConfig::transparent();
    cfg.allow_io_uring = true;
    cfg.virt_net = Some(VirtNetContext::default_isolated());
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));
    cfg.exe_path = Some(bin.to_string_lossy().into_owned());

    let rep = run_elf_with_ratchet(
        &elf_bytes,
        &[bin.to_string_lossy().into_owned()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("phase16 single-vm uring run failed");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "phase16 single-vm uring failed:\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        format_denied(&rep)
    );
    assert!(stdout.contains("PHASE16_URING_SINGLE_VM_OK"), "stdout: {stdout}");

    // Part B: 2-VM shared VirtNetContext io_uring TCP echo!
    let shared_net = VirtNetContext::default_isolated();
    let srv_net = shared_net.clone();
    let cli_net = shared_net;
    let bin_s = bin.to_string_lossy().into_owned();
    let elf_srv = elf_bytes.clone();
    let bin_srv = bin_s.clone();

    let h_srv = std::thread::spawn(move || {
        let mut c = SandboxConfig::transparent();
        c.allow_io_uring = true;
        c.virt_net = Some(srv_net);
        c.ram_size = 96 * 1024 * 1024;
        c.stdio = StdioMode::Capture;
        c.timeout = Some(Duration::from_secs(15));
        c.exe_path = Some(bin_srv.clone());
        run_elf_with_ratchet(
            &elf_srv,
            &[bin_srv, "server".to_string(), "19161".to_string()],
            &[],
            &c,
            NoopPrivilegeRatchet::default(),
        )
        .expect("2vm uring server")
    });

    let h_cli = std::thread::spawn(move || {
        let mut c = SandboxConfig::transparent();
        c.allow_io_uring = true;
        c.virt_net = Some(cli_net);
        c.ram_size = 96 * 1024 * 1024;
        c.stdio = StdioMode::Capture;
        c.timeout = Some(Duration::from_secs(15));
        c.exe_path = Some(bin_s.clone());
        run_elf_with_ratchet(
            &elf_bytes,
            &[bin_s, "client".to_string(), "19161".to_string()],
            &[],
            &c,
            NoopPrivilegeRatchet::default(),
        )
        .expect("2vm uring client")
    });

    let rep_srv = h_srv.join().unwrap();
    let rep_cli = h_cli.join().unwrap();
    assert_eq!(
        rep_srv.exit_code,
        0,
        "2vm uring srv failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rep_srv.captured_stdout),
        String::from_utf8_lossy(&rep_srv.captured_stderr)
    );
    assert_eq!(
        rep_cli.exit_code,
        0,
        "2vm uring cli failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rep_cli.captured_stdout),
        String::from_utf8_lossy(&rep_cli.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&rep_srv.captured_stdout).contains("PHASE16_URING_2VM_SRV_OK"));
    assert!(String::from_utf8_lossy(&rep_cli.captured_stdout).contains("PHASE16_URING_2VM_CLI_OK"));
}

// ============================================================================
// 5. Phase 16 Mainstream LTP Syscall Conformance Regressions
// ============================================================================

#[test]
fn test_live_kvm_phase16_mainstream_ltp_conformance_regressions() {
    let tmp = TempDir::new("ltp_reg");
    let src = tmp.path().join("ltp_reg.c");
    let bin = tmp.path().join("ltp_reg");

    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void die(const char *m) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", m, errno, strerror(errno));
    exit(1);
}

static volatile sig_atomic_t got_usr1 = 0;
static volatile sig_atomic_t got_usr2_pid = 0;
static volatile int got_usr2_val = 0;

static void on_usr1(int s) { (void)s; got_usr1 = 1; }
static void on_usr2(int s, siginfo_t *si, void *uc) {
    (void)s; (void)uc;
    got_usr2_pid = si->si_pid;
    got_usr2_val = si->si_value.sival_int;
}

int main(int argc, char **argv) {
    if (argc < 2) die("missing workdir");
    const char *wd = argv[1];
    char p1[256], p2[256], sockp[256];

    // 1) /proc/sys/kernel/* and /proc/sys/fs/inotify/*
    char buf[128];
    int fd = open("/proc/sys/kernel/ostype", O_RDONLY);
    if (fd < 0) die("open ostype");
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0 || strncmp(buf, "Linux", 5) != 0) die("ostype content");

    fd = open("/proc/sys/fs/inotify/max_queued_events", O_RDONLY);
    if (fd < 0) die("open max_queued_events");
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0 || atoi(buf) != 16384) die("max_queued_events");

    // 2) mincore + mlock + MAP_LOCKED + msync(MS_INVALIDATE -> EBUSY) + MADV_DONTNEED
    long pgsz = sysconf(_SC_PAGESIZE);
    snprintf(p1, sizeof(p1), "%s/msync.dat", wd);
    fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, pgsz) != 0) die("msync file");
    void *locked_map = mmap(NULL, (size_t)pgsz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, fd, 0);
    if (locked_map == MAP_FAILED) die("mmap MAP_LOCKED");
    if (msync(locked_map, (size_t)pgsz, MS_INVALIDATE) != -1 || errno != EBUSY)
        die("msync(MS_INVALIDATE) on MAP_LOCKED must return EBUSY");
    if (munlock(locked_map, (size_t)pgsz) != 0) die("munlock");
    if (msync(locked_map, (size_t)pgsz, MS_INVALIDATE) != 0) die("msync after munlock");
    munmap(locked_map, (size_t)pgsz);
    close(fd);

    void *anon = mmap(NULL, (size_t)(pgsz * 2), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (anon == MAP_FAILED) die("mmap anon");
    ((char *)anon)[0] = 1;
    ((char *)anon)[pgsz] = 2;
    if (mlock(anon, (size_t)pgsz) != 0) die("mlock page 0");
    // Linux rejects MADV_DONTNEED over mlock()'d pages with EINVAL (madvise02).
    if (madvise(anon, (size_t)(pgsz * 2), MADV_DONTNEED) != -1 || errno != EINVAL)
        die("madvise dontneed over mlocked page must fail EINVAL");
    if (madvise((char *)anon + pgsz, (size_t)pgsz, MADV_DONTNEED) != 0)
        die("madvise dontneed unlocked page");
    unsigned char vec[2] = {0, 0};
    if (mincore(anon, (size_t)(pgsz * 2), vec) != 0) die("mincore");
    if ((vec[0] & 1) != 1 || (vec[1] & 1) != 0) die("mincore locked vs dontneed");
    munmap(anon, (size_t)(pgsz * 2));

    // 3) AF_UNIX bind/listen/accept/getsockname/shutdown + cross-fork SO_PEERCRED
    snprintf(sockp, sizeof(sockp), "%s/p16.sock", wd);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) die("unix srv");
    if (shutdown(srv, SHUT_RDWR) != -1 || errno != ENOTCONN) die("shutdown unconnected");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, sockp, sizeof(sun.sun_path) - 1);
    if (bind(srv, (struct sockaddr *)&sun, sizeof(sun)) != 0) die("unix bind");
    if (listen(srv, 4) != 0) die("unix listen");
    int acc_conn = 0;
    socklen_t alen = sizeof(acc_conn);
    if (getsockopt(srv, SOL_SOCKET, SO_ACCEPTCONN, &acc_conn, &alen) != 0 || acc_conn != 1)
        die("SO_ACCEPTCONN");
    pid_t uchild = fork();
    if (uchild < 0) die("fork unix");
    if (uchild == 0) {
        close(srv);
        int cli = socket(AF_UNIX, SOCK_STREAM, 0);
        if (cli < 0 || connect(cli, (struct sockaddr *)&sun, sizeof(sun)) != 0) _exit(11);
        char m = 'Z';
        if (write(cli, &m, 1) != 1) _exit(12);
        close(cli);
        _exit(0);
    }
    int cfd = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0) die("unix accept4");
    struct ucred uc;
    socklen_t uclen = sizeof(uc);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &uc, &uclen) != 0) die("SO_PEERCRED");
    if (uc.pid != uchild) {
        fprintf(stderr, "SO_PEERCRED pid=%d expected=%d\n", uc.pid, uchild);
        exit(1);
    }
    char ch = 0;
    if (read(cfd, &ch, 1) != 1 || ch != 'Z') die("unix read");
    close(cfd);
    close(srv);
    int st = 0;
    if (waitpid(uchild, &st, 0) != uchild || !WIFEXITED(st) || WEXITSTATUS(st) != 0) die("wait unix");

    // 4) setsockopt vs getsockopt validation + sendmmsg / recvmmsg
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) != 0) die("socketpair");
    int bad_opt = 1;
    if (setsockopt(sp[0], SOL_SOCKET, SO_REUSEADDR, &bad_opt, 1) != -1 || errno != EINVAL)
        die("setsockopt optlen=1 must be EINVAL");
    int tcp_s = socket(AF_INET, SOCK_STREAM, 0);
    if (tcp_s < 0) die("tcp socket");
    if (setsockopt(tcp_s, 9999, 1, &bad_opt, sizeof(bad_opt)) != -1 || errno != ENOPROTOOPT)
        die("setsockopt bad level must be ENOPROTOOPT");
    socklen_t gl = sizeof(bad_opt);
    if (getsockopt(tcp_s, 9999, 1, &bad_opt, &gl) != -1 || errno != EOPNOTSUPP)
        die("getsockopt bad level must be EOPNOTSUPP");
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    if (ioctl(tcp_s, SIOCGIFINDEX, &ifr) != 0 || ifr.ifr_ifindex <= 0) die("SIOCGIFINDEX lo");
    close(tcp_s);

    char m1[] = "AAA", m2[] = "BBBB";
    struct iovec iv1 = { m1, 3 }, iv2 = { m2, 4 };
    struct mmsghdr sm[2];
    memset(sm, 0, sizeof(sm));
    sm[0].msg_hdr.msg_iov = &iv1; sm[0].msg_hdr.msg_iovlen = 1;
    sm[1].msg_hdr.msg_iov = &iv2; sm[1].msg_hdr.msg_iovlen = 1;
    if (sendmmsg(sp[0], sm, 2, 0) != 2 || sm[0].msg_len != 3 || sm[1].msg_len != 4)
        die("sendmmsg");
    char r1[8] = {0}, r2[8] = {0};
    struct iovec riv1 = { r1, sizeof(r1) }, riv2 = { r2, sizeof(r2) };
    struct mmsghdr rm[2];
    memset(rm, 0, sizeof(rm));
    rm[0].msg_hdr.msg_iov = &riv1; rm[0].msg_hdr.msg_iovlen = 1;
    rm[1].msg_hdr.msg_iov = &riv2; rm[1].msg_hdr.msg_iovlen = 1;
    if (recvmmsg(sp[1], rm, 2, 0, NULL) != 2 || rm[0].msg_len != 3 || rm[1].msg_len != 4)
        die("recvmmsg");
    if (memcmp(r1, "AAA", 3) != 0 || memcmp(r2, "BBBB", 4) != 0) die("recvmmsg payload");
    close(sp[0]); close(sp[1]);

    // 5) inotify IN_ACCESS + fdinfo + hardlink nlink check
    int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ino < 0) die("inotify_init1");
    snprintf(p1, sizeof(p1), "%s/ino_f", wd);
    snprintf(p2, sizeof(p2), "%s/ino_link", wd);
    fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "hello", 5) != 5) die("ino file");
    if (link(p1, p2) != 0) die("ino link");
    int wfd = inotify_add_watch(ino, p1, IN_ACCESS | IN_ATTRIB | IN_DELETE_SELF);
    if (wfd < 0) die("inotify_add_watch");
    char fdi_path[64], fdi_buf[512];
    snprintf(fdi_path, sizeof(fdi_path), "/proc/self/fdinfo/%d", ino);
    int fdi = open(fdi_path, O_RDONLY);
    if (fdi < 0) die("open fdinfo");
    ssize_t fdn = read(fdi, fdi_buf, sizeof(fdi_buf) - 1);
    close(fdi);
    if (fdn <= 0) die("read fdinfo");
    fdi_buf[fdn] = 0;
    if (!strstr(fdi_buf, "inotify wd:")) die("fdinfo missing inotify wd:");
    lseek(fd, 0, SEEK_SET);
    if (read(fd, buf, 5) != 5) die("ino read");
    close(fd);
    char evbuf[256];
    ssize_t evn = read(ino, evbuf, sizeof(evbuf));
    if (evn < (ssize_t)sizeof(struct inotify_event)) die("ino IN_ACCESS missing");
    struct inotify_event *ev = (struct inotify_event *)evbuf;
    if ((ev->mask & IN_ACCESS) == 0) die("expected IN_ACCESS");
    // Unlinking 1st hard link must emit IN_ATTRIB only, NOT IN_DELETE_SELF
    if (unlink(p1) != 0) die("unlink p1");
    evn = read(ino, evbuf, sizeof(evbuf));
    if (evn < (ssize_t)sizeof(struct inotify_event)) die("ino unlink event");
    int saw_del_self = 0;
    for (ssize_t off = 0; off < evn; ) {
        struct inotify_event *e = (struct inotify_event *)(evbuf + off);
        if (e->mask & IN_DELETE_SELF) saw_del_self = 1;
        off += (ssize_t)(sizeof(struct inotify_event) + e->len);
    }
    if (saw_del_self) die("unexpected IN_DELETE_SELF on nlink>1");
    unlink(p2);
    close(ino);

    // 6) sched_setscheduler + nice/setpriority + timer_create/settime/gettime/delete + SEEK_DATA/HOLE + futimesat
    struct sched_param sparam = { .sched_priority = 0 };
    if (sched_setscheduler(1, 99, &sparam) != -1 || errno != EINVAL) die("sched_setscheduler invalid policy");
    if (setpriority(PRIO_PROCESS, 0, 5) != 0) die("setpriority");
    errno = 0;
    if (getpriority(PRIO_PROCESS, 0) != 5 || errno != 0) die("getpriority persist");

    timer_t tid = 0;
    if (syscall(__NR_timer_create, CLOCK_MONOTONIC, NULL, &tid) != 0) die("timer_create");
    struct itimerspec its = { .it_interval = {0, 0}, .it_value = {5, 0} };
    if (syscall(__NR_timer_settime, tid, 0, &its, NULL) != 0) die("timer_settime");
    struct itimerspec cur;
    memset(&cur, 0, sizeof(cur));
    if (syscall(__NR_timer_gettime, tid, &cur) != 0 || cur.it_value.tv_sec == 0) die("timer_gettime");
    if (syscall(__NR_timer_delete, tid) != 0) die("timer_delete");

    snprintf(p1, sizeof(p1), "%s/seek.dat", wd);
    fd = open(p1, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "0123456789", 10) != 10) die("seek file");
    if (lseek(fd, 0, SEEK_DATA) != 0 || lseek(fd, 0, SEEK_HOLE) != 10) die("SEEK_DATA/HOLE");
    struct timeval tvs[2] = { {1700000000, 0}, {1700000000, 0} };
    if (syscall(__NR_futimesat, AT_FDCWD, p1, tvs) != 0) die("futimesat");
    // execveat on regular file dirfd with relative path -> ENOTDIR
    char *eargv[] = { "x", NULL };
    char *eenvp[] = { NULL };
    if (syscall(__NR_execveat, fd, "sub", eargv, eenvp, 0) != -1 || errno != ENOTDIR)
        die("execveat non-dir dirfd must be ENOTDIR");
    close(fd);

    // 7) WCOREDUMP on SIGABRT child with RLIMIT_CORE > 0 + RLIMIT_FSIZE
    struct rlimit rl = { 1024 * 1024, 1024 * 1024 };
    setrlimit(RLIMIT_CORE, &rl);
    pid_t ab = fork();
    if (ab == 0) { abort(); }
    if (waitpid(ab, &st, 0) != ab || !WIFSIGNALED(st) || WTERMSIG(st) != SIGABRT || !WCOREDUMP(st))
        die("WCOREDUMP on SIGABRT");

    // 8) Child -> Parent kill(getppid(), SIGUSR1) + rt_sigqueueinfo(getppid(), SIGUSR2, &si) waking ppoll/epoll_pwait
    struct sigaction sa1, sa2;
    memset(&sa1, 0, sizeof(sa1));
    sa1.sa_handler = on_usr1;
    if (sigaction(SIGUSR1, &sa1, NULL) != 0) die("sigaction usr1");
    memset(&sa2, 0, sizeof(sa2));
    sa2.sa_sigaction = on_usr2;
    sa2.sa_flags = SA_SIGINFO;
    if (sigaction(SIGUSR2, &sa2, NULL) != 0) die("sigaction usr2");

    int ep = epoll_create1(EPOLL_CLOEXEC);
    pid_t sigch = fork();
    if (sigch < 0) die("fork sigch");
    if (sigch == 0) {
        usleep(20000);
        kill(getppid(), SIGUSR1);
        usleep(20000);
        siginfo_t si;
        memset(&si, 0, sizeof(si));
        si.si_signo = SIGUSR2;
        si.si_code = SI_QUEUE;
        si.si_pid = getpid();
        si.si_uid = getuid();
        si.si_value.sival_int = 777;
        syscall(__NR_rt_sigqueueinfo, getppid(), SIGUSR2, &si);
        _exit(0);
    }
    struct epoll_event eev;
    sigset_t empty;
    sigemptyset(&empty);
    int eprc = epoll_pwait(ep, &eev, 1, 2000, &empty);
    if (eprc != -1 || errno != EINTR || !got_usr1) die("epoll_pwait woken by child kill(ppid)");
    // Wait for queued SIGUSR2 with payload 777
    struct timespec pw_ts = { 2, 0 };
    (void)ppoll(NULL, 0, &pw_ts, &empty);
    if (got_usr2_pid != sigch || got_usr2_val != 777) die("rt_sigqueueinfo child->parent payload");
    waitpid(sigch, &st, 0);
    close(ep);

    // 9) Raise RLIMIT_NOFILE and open 1024 pipes (pipe15 regression)
    struct rlimit nof = { 2600, 4096 };
    if (setrlimit(RLIMIT_NOFILE, &nof) != 0) die("setrlimit RLIMIT_NOFILE");
    int pipes[1024][2];
    for (int i = 0; i < 1024; ++i) {
        if (pipe(pipes[i]) != 0) die("pipe 1024");
    }
    for (int i = 0; i < 1024; ++i) {
        close(pipes[i][0]);
        close(pipes[i][1]);
    }

    // 10) PR_SET_TIMERSLACK/PR_GET_TIMERSLACK, /proc/self/smaps + VmLck, personality(UNAME26)
    if (syscall(__NR_prctl, 29 /* PR_SET_TIMERSLACK */, 123456UL, 0, 0, 0) != 0) die("PR_SET_TIMERSLACK");
    if (syscall(__NR_prctl, 30 /* PR_GET_TIMERSLACK */, 0, 0, 0, 0) != 123456L) die("PR_GET_TIMERSLACK");
    int smf = open("/proc/self/smaps", O_RDONLY);
    if (smf < 0) die("open /proc/self/smaps");
    char smbuf[512];
    ssize_t smn = read(smf, smbuf, sizeof(smbuf) - 1);
    close(smf);
    if (smn <= 0) die("read /proc/self/smaps");
    smbuf[smn] = 0;
    if (!strstr(smbuf, "Locked:")) die("/proc/self/smaps missing Locked:");
    long old_pers = syscall(__NR_personality, 0x00020000UL);
    if (old_pers < 0) die("personality UNAME26");
    syscall(__NR_personality, (unsigned long)old_pers);

    printf("PHASE16_LTP_CONFORMANCE_OK\n");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &[]);
    let elf_bytes = std::fs::read(&bin).unwrap();

    let mut cfg = SandboxConfig::transparent();
    cfg.virt_net = Some(VirtNetContext::default_isolated());
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));
    cfg.exe_path = Some(bin.to_string_lossy().into_owned());

    let rep = run_elf_with_ratchet(
        &elf_bytes,
        &[
            bin.to_string_lossy().into_owned(),
            tmp.path().to_string_lossy().into_owned(),
        ],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("phase16 ltp regressions run failed");

    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "phase16 ltp regressions failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("PHASE16_LTP_CONFORMANCE_OK"),
        "missing marker:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
