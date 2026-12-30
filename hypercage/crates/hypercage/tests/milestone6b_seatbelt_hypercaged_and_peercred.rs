#![forbid(unsafe_code)]

//! Milestone 6B (Wave D1) regression & KVM E2E test suite:
//! - P0-2: Staged Darwin Seatbelt single-commit profile generation, path-scoped Unix sockets
//!   (zero unconditional Unix-socket allows in `self_fork_exe`), `HvfForkSnapshot` `SeatbeltPolicy`
//!   serialization round-trip, and unified `apply_staged_initial_confinement` on `run_elf_on_vcpu`.
//! - P0-3: Authenticated `hypercaged` (`0o700` UID-scoped socket dir, `0o600` socket mode,
//!   fail-closed `SO_PEERCRED`, client-opened `SCM_RIGHTS` ELF FD with server-side `elf_path`
//!   reads disabled, process-isolated `__daemon-worker` zygotes with live `TSYNC`
//!   `HostPrivilegeRatchet`, tainted worker non-recycling, per-request `FuseBroker` isolation,
//!   and `VmLck == 0 kB`).
//! - P2-2: Tier-1 `spawn_macho_sandboxed` validation and path-scoped `build_seatbelt_policy_for_sandbox`.
//! - P2-3: Fail-closed `ManagerClient::connect` `SO_PEERCRED` verification.

use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hypercage::hvf_fork::HvfForkContainerState;
use hypercage::{
    build_seatbelt_policy_for_sandbox, default_daemon_socket_path, parse_tcp_unix_proxy_spec,
    run_elf_on_vcpu, run_macho_host_passthrough, BackendVcpu, DaemonClient, DaemonConfig,
    DaemonRunRequest, HvfForkSnapshot, HyperCageDaemon, SandboxConfig, VmBackend, VmBackendKind,
};
use hypercage_abi::errno::{EINVAL, ENOEXEC, EPERM};
use hypercage_abi::hypervisor::{Aarch64Regs, Arch, HypervisorExit, VcpuRegs};
use hypercage_abi::structs::GuestRegs;
use hypercage_abi::ratchet::{
    FsPathRule, NoopPrivilegeRatchet, OuterSeccompTightening, PrivilegeRatchet,
};
use hypercage_abi::syscall::{LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_WRITE_FILE};
use hypercage_container::manager_ipc::verify_peer_uid;
use hypercage_container::ManagerClient;
use hypercage_host_security::seatbelt::spawn_macho_sandboxed;
use hypercage_host_security::{HostPrivilegeRatchet, SeatbeltPolicy};
use hypercage_kernel::{MountSpec, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hc_m6b_{tag}_{}_{seq}",
            std::process::id(),
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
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

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_gcc() -> PathBuf {
    for name in ["gcc", "cc", "clang"] {
        if let Some(p) = find_in_path(name) {
            return p;
        }
    }
    panic!("C compiler not found in PATH");
}

fn build_minimal_x86_exit_elf(exit_code: u8) -> Vec<u8> {
    let mut code = Vec::new();
    // mov eax, 231 (SYS_exit_group); mov edi, exit_code; syscall
    code.extend_from_slice(&[0xb8, 231, 0, 0, 0]);
    code.extend_from_slice(&[0xbf, exit_code, 0, 0, 0]);
    code.extend_from_slice(&[0x0f, 0x05]);

    let base_vaddr: u64 = 0x400000;
    let code_offset: u64 = 0x1000;
    let entry = base_vaddr + code_offset;

    let mut elf = vec![0u8; (code_offset as usize) + code.len()];
    // ELF64 header
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[6] = 1; // version
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD program header (RX)
    let ph = &mut elf[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    ph[8..16].copy_from_slice(&code_offset.to_le_bytes());
    ph[16..24].copy_from_slice(&entry.to_le_bytes());
    ph[24..32].copy_from_slice(&entry.to_le_bytes());
    ph[32..40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    ph[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[code_offset as usize..].copy_from_slice(&code);
    elf
}

fn read_vmlck_kb() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[test]
fn milestone6b_staged_seatbelt_single_commit_and_path_scoped_unix_sockets() {
    // Stage filesystem jail + path-scoped Unix sockets + VMM baseline + DenyFsWrites
    // inside `HostPrivilegeRatchet::new_staged()` without applying OS filters on Linux
    // (we inspect the desired SeatbeltPolicy and compiled SBPL directly).
    let mut pol = SeatbeltPolicy::vmm_baseline(false);
    pol.self_fork_exe = Some(PathBuf::from("/nix/store/demo/bin/hl-rust"));
    pol.allow_unix_socket_connect_path(PathBuf::from("/private/tmp/t3-proxy/api.sock"));
    pol.allow_unix_socket_connect_path(PathBuf::from("/private/tmp/hl-manager/container.sock"));
    pol.allow_unix_socket_bind_dir(PathBuf::from("/private/tmp/hc-vnet-bridge"));
    pol.allow_unix_socket_bind_dir(PathBuf::from("/private/tmp/hc-fuse-daemons"));
    pol.restrict_filesystem(&[
        FsPathRule {
            host_path: PathBuf::from("/sandbox/root"),
            allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        },
        FsPathRule {
            host_path: PathBuf::from("/nix/store"),
            allowed_access: LANDLOCK_ACCESS_FS_READ_FILE,
        },
    ]);
    pol.tighten(OuterSeccompTightening::DenyFsWrites);

    let ratchet = HostPrivilegeRatchet::from_seatbelt_policy(pol.clone());
    let exported = ratchet.export_seatbelt_policy();
    assert_eq!(exported, pol);

    let sbpl = ratchet
        .build_desired_seatbelt_profile()
        .expect("build combined SBPL")
        .as_sbpl()
        .to_string();

    // Must contain single combined policy with deny-default, path-scoped Unix sockets,
    // read-only fs rules, and ZERO global unix-socket allows!
    assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
    assert!(sbpl.contains("(deny network*)"));
    assert!(sbpl.contains("(deny file-write*)"));
    assert!(sbpl.contains("(allow file-read* (subpath \"/sandbox/root\"))"));
    assert!(sbpl.contains("(allow file-read* (subpath \"/nix/store\"))"));
    assert!(!sbpl.contains("allow file-read* file-write*"));
    assert!(sbpl.contains(
        "(allow network-outbound (remote unix-socket (path-literal \"/private/tmp/t3-proxy/api.sock\")))"
    ));
    assert!(sbpl.contains(
        "(allow network-outbound (remote unix-socket (path-literal \"/private/tmp/hl-manager/container.sock\")))"
    ));
    assert!(sbpl.contains(
        "(allow network-bind (local unix-socket (subpath \"/private/tmp/hc-vnet-bridge\")))"
    ));
    assert!(sbpl.contains(
        "(allow network-inbound (local unix-socket (subpath \"/private/tmp/hc-fuse-daemons\")))"
    ));
    assert!(
        !sbpl.contains("(allow network-outbound (remote unix-socket))\n"),
        "must not emit unconditional outbound unix-socket allow:\n{sbpl}"
    );
    assert!(
        !sbpl.contains("(allow network-inbound (local unix-socket))\n"),
        "must not emit unconditional inbound unix-socket allow:\n{sbpl}"
    );

    // Verify `HvfForkSnapshot` preserves `SeatbeltPolicy` across encode/decode!
    let snap = HvfForkSnapshot {
        regs: Aarch64Regs::default(),
        child_pid: 42,
        parent_pid: 1,
        parent_host_pid: 1000,
        pgid: 1,
        sid: 1,
        uid: 0,
        gid: 0,
        ram_size: 16 * 1024 * 1024,
        brk_start: 0x200000,
        brk_current: 0x200000,
        mmap_top: 0x800000,
        vdso_rt_sigreturn_addr: 0,
        vvar_addr: 0,
        child_tid_ptr: 0,
        set_child_tid: false,
        clear_child_tid: false,
        transparent_root: false,
        root_writable: false,
        allow_io_uring: false,
        allow_container_bpf_keyring: false,
        root_dir: "/sandbox/root".to_string(),
        cwd: "/".to_string(),
        exe_path: "/bin/test".to_string(),
        vmas: Vec::new(),
        pages: Vec::new(),
        fds: Vec::new(),
        sigactions: Vec::new(),
        x86_regs: None,
        fs_base: 0,
        container: HvfForkContainerState {
            ratchet_policy: Some(pol.clone()),
            ..HvfForkContainerState::default()
        },
    };
    let wire = snap.encode();
    let decoded = HvfForkSnapshot::decode(&wire).expect("decode HvfForkSnapshot");
    assert_eq!(decoded.container.ratchet_policy, Some(pol));
}

#[test]
fn milestone6b_macho_sandbox_builder_and_spawn_helper_validation() {
    let tmp = TempDir::new("macho");
    let proxy_sock = tmp.path().join("t3-proxy.sock");
    let mgr_sock = tmp.path().join("hl-mgr.sock");
    let target = tmp.path().join("host-tool");
    std::fs::write(&target, b"dummy").unwrap();

    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.root_writable = false;
    cfg.no_net = true;
    cfg.container_socket = Some(mgr_sock.clone());
    cfg.tcp_unix_proxies.push(
        parse_tcp_unix_proxy_spec(&format!("169.254.1.1:8080={}", proxy_sock.display()))
            .expect("parse proxy"),
    );

    let (pol, profile) =
        build_seatbelt_policy_for_sandbox(&cfg, &target).expect("build Mach-O Seatbelt policy");
    assert!(!pol.allow_unix_portals, "scoped proxies should not open broad unix portals");
    let sbpl = profile.as_sbpl();
    assert!(sbpl.contains(&format!(
        "(allow network-outbound (remote unix-socket (path-literal \"{}\")))",
        proxy_sock.display()
    )));
    assert!(sbpl.contains(&format!(
        "(allow network-outbound (remote unix-socket (path-literal \"{}\")))",
        mgr_sock.display()
    )));
    assert!(!sbpl.contains("(allow network-outbound (remote unix-socket))\n"));

    // Tier-1 `spawn_macho_sandboxed` rejects NUL bytes with EINVAL and returns ENOEXEC on Linux.
    let bad_argv = vec!["bad\0arg".to_string()];
    assert_eq!(
        spawn_macho_sandboxed(&profile, &target, &bad_argv, &[], Some(tmp.path())),
        Err(EINVAL)
    );
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(
            run_macho_host_passthrough(&cfg, &target, &["host-tool".into()], &[], true, Some(tmp.path())),
            Err(ENOEXEC)
        );
    }
}

#[test]
fn milestone6b_run_elf_on_vcpu_applies_staged_confinement() {
    let tmp = TempDir::new("vcpu_stage");
    let elf = build_minimal_x86_exit_elf(7);
    let vm = VmBackend::new(VmBackendKind::InMemory(Arch::X86_64), 16 * 1024 * 1024, None)
        .expect("InMemory x86_64 VM");
    let BackendVcpu::InMemory(mut vcpu) = vm.create_vcpu().expect("vcpu") else {
        unreachable!()
    };
    let mut exit_regs = GuestRegs::default();
    exit_regs.rax = 231; // SYS_exit_group on x86_64
    exit_regs.rdi = 7;
    vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::X86_64(exit_regs)));

    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.ram_size = 16 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.drop_caps = true;
    cfg.apply_initial_host_landlock = true;
    cfg.seccomp_vmm = true;
    cfg.no_net = true;

    let report = run_elf_on_vcpu(
        &mut vcpu,
        Arch::X86_64,
        &elf,
        &["/exit7".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run_elf_on_vcpu");
    assert_eq!(report.exit_code, 7);
    assert!(report.ratchet.no_new_privs);
    assert_eq!(report.ratchet.cap_drops_applied, 1);
    assert_eq!(report.ratchet.landlock_domains_applied, 1);
    // Both `harden_vmm_baseline_with_portals` AND `DenyNetwork` ran via shared staged helper.
    assert!(
        report.ratchet.seccomp_filters_applied >= 2,
        "expected baseline + DenyNetwork staged filters, got {}",
        report.ratchet.seccomp_filters_applied
    );
}

#[test]
fn milestone6b_manager_client_connect_fails_closed() {
    let uid = hypercage_sys::host_euid_egid().0;
    assert_eq!(verify_peer_uid(uid, None).unwrap_err().raw_os_error(), Some(EPERM));
    assert_eq!(
        verify_peer_uid(uid, Some((1, uid.wrapping_add(1), 0)))
            .unwrap_err()
            .raw_os_error(),
        Some(EPERM)
    );
    assert!(verify_peer_uid(uid, Some((1, uid, 0))).is_ok());

    let tmp = TempDir::new("mgr_peercred");
    let sock = tmp.path().join("mgr.sock");
    let listener = UnixListener::bind(&sock).expect("bind mgr.sock");
    let server = thread::spawn(move || {
        let _a = listener.accept();
        let _b = listener.accept();
    });

    assert!(ManagerClient::connect(&sock, Some(uid)).is_ok());
    let err = ManagerClient::connect(&sock, Some(uid.wrapping_add(1)))
        .err()
        .expect("mismatched UID must fail closed");
    assert_eq!(err.raw_os_error(), Some(EPERM));
    server.join().unwrap();
}

#[test]
fn milestone6b_hypercaged_socket_perms_scm_rights_elf_fd_and_tsync_isolation() {
    // 1. Default socket path is UID-scoped, never directly under `/tmp/hypercaged.sock`.
    let def_sock = default_daemon_socket_path();
    assert_ne!(def_sock.parent(), Some(Path::new("/tmp")));
    assert_ne!(def_sock.parent(), Some(Path::new("/var/tmp")));

    // 2. Reject binding directly in world-writable `/tmp`.
    let bad_tmp_sock = PathBuf::from(format!("/tmp/hc_m6b_reject_{}.sock", std::process::id()));
    let rejected = HyperCageDaemon::start(DaemonConfig {
        socket_path: bad_tmp_sock.clone(),
        pool_size: 1,
        default_ram_size: 16 * 1024 * 1024,
    });
    assert!(rejected.is_err(), "daemon must refuse binding directly in /tmp");
    assert!(!bad_tmp_sock.exists());

    let tmp = TempDir::new("daemon_iso");
    let sock_dir = tmp.path().join("run");
    let sock_path = sock_dir.join("hypercaged.sock");

    let daemon = HyperCageDaemon::start(DaemonConfig {
        socket_path: sock_path.clone(),
        pool_size: 2,
        default_ram_size: 32 * 1024 * 1024,
    })
    .expect("start HyperCageDaemon");

    // 3. Verify 0o700 socket dir and 0o600 socket file owned by host euid.
    let host_uid = hypercage_sys::host_euid_egid().0;
    let dir_meta = std::fs::symlink_metadata(&sock_dir).expect("sock dir meta");
    assert_eq!(dir_meta.uid(), host_uid);
    assert_eq!(dir_meta.mode() & 0o777, 0o700);
    let sock_meta = std::fs::symlink_metadata(&sock_path).expect("sock file meta");
    assert_eq!(sock_meta.uid(), host_uid);
    assert_eq!(sock_meta.mode() & 0o777, 0o600);

    // 4. Send a raw wire request with `elf_path` set, empty `elf_bytes`, and NO SCM_RIGHTS FD:
    //    `hypercaged` must REJECT it without opening `req.elf_path` on the server!
    {
        let mut raw = UnixStream::connect(&sock_path).expect("connect raw");
        let mut payload = Vec::new();
        let push_str = |dst: &mut Vec<u8>, s: &str| {
            dst.extend_from_slice(&(s.len() as u32).to_le_bytes());
            dst.extend_from_slice(s.as_bytes());
        };
        payload.extend_from_slice(&0u32.to_le_bytes()); // flags
        payload.extend_from_slice(&(32u64 * 1024 * 1024).to_le_bytes()); // ram_size
        push_str(&mut payload, "/"); // root_dir
        push_str(&mut payload, "/"); // initial_cwd
        push_str(&mut payload, "/etc/passwd"); // exe_path
        push_str(&mut payload, "/etc/passwd"); // elf_path (no SCM_RIGHTS FD!)
        payload.extend_from_slice(&0u32.to_le_bytes()); // ro_binds
        payload.extend_from_slice(&0u32.to_le_bytes()); // argv
        payload.extend_from_slice(&0u32.to_le_bytes()); // envp
        payload.extend_from_slice(&0u32.to_le_bytes()); // elf_bytes (empty)

        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.extend_from_slice(b"HCD1");
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        raw.write_all(&frame).unwrap();
        raw.flush().unwrap();

        let mut rhdr = [0u8; 8];
        raw.read_exact(&mut rhdr).expect("read reject header");
        assert_eq!(&rhdr[0..4], b"HCD1");
        let rlen = u32::from_le_bytes(rhdr[4..8].try_into().unwrap()) as usize;
        let mut rbody = vec![0u8; rlen];
        raw.read_exact(&mut rbody).expect("read reject body");
        assert_eq!(rbody[0], 1, "expected error status for path-only request");
        let msg = String::from_utf8_lossy(&rbody[5..]);
        assert!(
            msg.contains("SCM_RIGHTS") || msg.contains("elf_path"),
            "unexpected rejection message: {msg}"
        );
    }

    // 5. Build a C guest that dynamically drops host privileges via `prctl(PR_SET_NO_NEW_PRIVS)`
    //    + `landlock_restrict_self` (WITHOUT `--seccomp-vmm` or `--landlock-root` on the request!)
    //    and verifies live host co-permission dropping inside the `__daemon-worker` process!
    let gcc = find_gcc();
    let allowed_dir = tmp.path().join("allowed");
    let secret_dir = tmp.path().join("secret");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::write(allowed_dir.join("ok.txt"), b"ALLOWED_OK").unwrap();
    std::fs::write(secret_dir.join("top.txt"), b"SECRET_DATA").unwrap();

    let drop_src = tmp.path().join("dyn_drop.c");
    let drop_bin = tmp.path().join("dyn_drop");
    std::fs::write(
        &drop_src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

struct ll_ruleset_attr { uint64_t handled_access_fs; };
struct ll_path_beneath_attr { uint64_t allowed_access; int32_t parent_fd; } __attribute__((packed));

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 3;
    struct ll_ruleset_attr attr = { (1ULL << 2) | (1ULL << 3) };
    int rfd = (int)syscall(444, &attr, sizeof(attr), 0);
    if (rfd < 0) return 4;
    int pfd = open(argv[1], O_PATH | O_CLOEXEC);
    if (pfd < 0) return 5;
    struct ll_path_beneath_attr rule = { (1ULL << 2) | (1ULL << 3), pfd };
    if (syscall(445, rfd, 1, &rule, 0) != 0) return 6;
    close(pfd);
    if (syscall(446, rfd, 0) != 0) return 7;
    close(rfd);
    // Reading inside allowed_dir succeeds; reading inside secret_dir must fail with EACCES!
    int ok = open(argv[2], O_RDONLY);
    if (ok >= 0) { close(ok); return 8; }
    if (errno != EACCES) return 9;
    puts("DYN_DROP_HOST_ENFORCED");
    return 0;
}
"#,
    )
    .unwrap();
    let st = Command::new(&gcc)
        .args(["-O2", "-o"])
        .arg(&drop_bin)
        .arg(&drop_src)
        .status()
        .expect("compile dyn_drop");
    assert!(st.success(), "gcc failed compiling dyn_drop");

    let reader_src = tmp.path().join("read_secret.c");
    let reader_bin = tmp.path().join("read_secret");
    std::fs::write(
        &reader_src,
        r#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return 3;
    char buf[32] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 4;
    printf("%s", buf);
    return 0;
}
"#,
    )
    .unwrap();
    let st2 = Command::new(&gcc)
        .args(["-O2", "-o"])
        .arg(&reader_bin)
        .arg(&reader_src)
        .status()
        .expect("compile read_secret");
    assert!(st2.success(), "gcc failed compiling read_secret");

    // Request A: passes `elf_path` (transferred via SCM_RIGHTS FD by DaemonClient!),
    // with `seccomp_vmm = false` and `apply_initial_host_landlock = false`, yet guest
    // dynamically drops privileges and taints its worker!
    let drop_req = DaemonRunRequest {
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
        ram_size: 32 * 1024 * 1024,
        exe_path: drop_bin.to_string_lossy().into_owned(),
        elf_path: Some(drop_bin.clone()),
        elf_bytes: Vec::new(),
        argv: vec![
            drop_bin.to_string_lossy().into_owned(),
            allowed_dir.to_string_lossy().into_owned(),
            secret_dir.join("top.txt").to_string_lossy().into_owned(),
        ],
        envp: vec!["LC_ALL=C".to_string()],
        timeout: Some(Duration::from_secs(10)),
    };
    let resp_a = DaemonClient::run(&sock_path, &drop_req).expect("dyn_drop daemon run");
    assert_eq!(
        resp_a.exit_code,
        0,
        "dyn_drop failed: stdout={} stderr={}",
        String::from_utf8_lossy(&resp_a.stdout),
        String::from_utf8_lossy(&resp_a.stderr)
    );
    assert!(String::from_utf8_lossy(&resp_a.stdout).contains("DYN_DROP_HOST_ENFORCED"));

    // Request B (run 4 times across both pool slots!): must NEVER land in a tainted
    // Landlock-restricted worker from Request A; every run must read `secret/top.txt` cleanly!
    let read_req = DaemonRunRequest {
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
        ram_size: 32 * 1024 * 1024,
        exe_path: reader_bin.to_string_lossy().into_owned(),
        elf_path: Some(reader_bin.clone()),
        elf_bytes: Vec::new(),
        argv: vec![
            reader_bin.to_string_lossy().into_owned(),
            secret_dir.join("top.txt").to_string_lossy().into_owned(),
        ],
        envp: vec!["LC_ALL=C".to_string()],
        timeout: Some(Duration::from_secs(10)),
    };
    for idx in 0..4 {
        let resp_b = DaemonClient::run(&sock_path, &read_req).expect("read_secret daemon run");
        assert_eq!(
            resp_b.exit_code,
            0,
            "run #{idx} landed in tainted worker: stderr={}",
            String::from_utf8_lossy(&resp_b.stderr)
        );
        assert_eq!(resp_b.stdout, b"SECRET_DATA");
    }

    // Wait briefly for pool replenishment after tainted worker replacement.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if daemon.pool_in_flight() == 0 && daemon.pool_available() == 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(daemon.pool_in_flight(), 0);
    assert_eq!(daemon.pool_available(), 2);
    assert_eq!(read_vmlck_kb(), 0, "VmLck must remain 0 kB");

    drop(daemon);
}
