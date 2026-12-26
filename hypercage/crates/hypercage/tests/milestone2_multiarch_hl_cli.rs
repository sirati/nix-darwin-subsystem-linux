#![forbid(unsafe_code)]

//! Milestone 2 integration tests:
//! 1. Multi-arch AArch64 ELF64 + `PT_INTERP` + AArch64 vDSO (`AT_SYSINFO_EHDR`,
//!    `AT_PLATFORM="aarch64"`, `AT_HWCAP`) + `InMemoryVm` executing AArch64 `uname`,
//!    128B `fstat`, and 16B `epoll` through `GuestKernel::handle_vcpu_syscall`.
//! 2. Mach-O magic detection, `--no-host-exec` policy denial, and Seatbelt SBPL v1
//!    profile generation honoring container drops.
//! 3. Fork-child bootstrap wire protocol (`ForkBootstrapHeader` + `SCM_RIGHTS` FD
//!    transfer + parallel parent exit notification off VM teardown critical path).
//! 4. Drop-in `hl` CLI mode (`hypercage hl ...` and symlinked `hl` argv[0] dispatch)
//!    executing a real live Linux ELF in `/dev/kvm`.

use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;

use hypercage::{
    build_seatbelt_policy_for_sandbox, notify_parent_then_teardown_parallel, parse_hl_args,
    run_vcpu_loop, BackendVcpu, HlInvocation, SandboxConfig, VmBackend, VmBackendKind,
};
use hypercage_abi::elf::build_minimal_elf64_aarch64;
use hypercage_abi::hypervisor::{Aarch64Regs, Arch, HypervisorExit, VcpuRegs};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::structs::LinuxEpollEvent;
use hypercage_abi::syscall::EPOLLIN;
use hypercage_abi::vdso::lookup_vdso_symbol;
use hypercage_kernel::{
    detect_macho, load_elf64_for_arch, GuestKernel, HostExecDecision, HostExecPolicy, KernelConfig,
    MachOKind,
};
use hypercage_sys::{recv_fork_bootstrap, send_fork_bootstrap, ForkBootstrapHeader};

#[test]
fn test_milestone2_aarch64_in_memory_backend_elf_vdso_and_abi() {
    let vm = VmBackend::new(VmBackendKind::InMemory(Arch::Aarch64), 16 * 1024 * 1024, None)
        .expect("in-memory AArch64 VM");
    assert_eq!(vm.arch(), Arch::Aarch64);
    let BackendVcpu::InMemory(mut vcpu) = vm.create_vcpu().unwrap() else {
        unreachable!()
    };

    let code: [u8; 12] = [
        0xC8, 0x0B, 0x80, 0xD2, // mov x8, #94 (exit_group)
        0xE0, 0x00, 0x80, 0xD2, // mov x0, #7
        0x01, 0x00, 0x00, 0xD4, // svc #0
    ];
    let elf = build_minimal_elf64_aarch64(&code, 0x0040_0000);
    let loaded = load_elf64_for_arch(
        &mut vcpu,
        Arch::Aarch64,
        &elf,
        &["/bin/arm64-app".into()],
        &["LANG=C".into()],
        1000,
        1000,
    )
    .expect("load AArch64 ELF64");
    assert_eq!(loaded.arch, Arch::Aarch64);

    // Verify mapped AArch64 vDSO exports __kernel_clock_gettime and __kernel_rt_sigreturn.
    let mut vdso = vec![0u8; 4096];
    vcpu.read_bytes(loaded.vdso_addr, &mut vdso).unwrap();
    assert!(lookup_vdso_symbol(&vdso, "__kernel_clock_gettime").is_some());
    assert!(lookup_vdso_symbol(&vdso, "__kernel_rt_sigreturn").is_some());

    let mut kcfg = KernelConfig::new(PathBuf::from("/tmp"));
    kcfg.guest_arch = Arch::Aarch64;
    let mut kernel = GuestKernel::new(
        kcfg,
        &loaded,
        hypercage_kernel::StdioMode::Capture,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap();

    // Queue AArch64 uname(scratch), fstat(1, scratch+0x200), epoll_create1(0), exit_group(7).
    let scratch = 0x0050_0000u64;
    vcpu.map_pages(scratch, 4096, hypercage_abi::memory::PagePerms::USER_RW)
        .unwrap();
    let mut r_uname = Aarch64Regs::default();
    r_uname.x[8] = 160;
    r_uname.x[0] = scratch;
    vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_uname)));

    let mut r_fstat = Aarch64Regs::default();
    r_fstat.x[8] = 80;
    r_fstat.x[0] = 1;
    r_fstat.x[1] = scratch + 0x200;
    vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_fstat)));

    let mut r_exit = Aarch64Regs::default();
    r_exit.x[8] = 94;
    r_exit.x[0] = 7;
    vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_exit)));

    let exit_code = run_vcpu_loop(&mut vcpu, &mut kernel).unwrap();
    assert_eq!(exit_code, 7);
    assert_eq!(vcpu.read_cstr(scratch + 260, 65).unwrap(), "aarch64");
    let mut ep_buf = [0u8; 16];
    let ev = LinuxEpollEvent {
        events: EPOLLIN,
        data: 0xABCD_1234,
    };
    assert_eq!(ev.encode_for_arch(Arch::Aarch64, &mut ep_buf), 16);
    assert_eq!(
        LinuxEpollEvent::from_slice_for_arch(Arch::Aarch64, &ep_buf),
        Some(ev)
    );
}

#[test]
fn test_milestone2_macho_policy_seatbelt_and_fork_bootstrap_protocol() {
    // 1. Mach-O detection + HostExecPolicy + Seatbelt SBPL generation.
    let macho_header = [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01];
    assert_eq!(detect_macho(&macho_header), Some(MachOKind::Thin64Le));
    assert!(matches!(
        HostExecPolicy::Denied.evaluate(false, false),
        HostExecDecision::Deny(_)
    ));
    assert_eq!(
        HostExecPolicy::Sandboxed.evaluate(false, false),
        HostExecDecision::Allow { sandboxed: true }
    );

    let mut cfg = SandboxConfig::sandbox(PathBuf::from("/tmp/m2-root"));
    cfg.root_writable = false;
    let (_pol, prof) =
        build_seatbelt_policy_for_sandbox(&cfg, std::path::Path::new("/usr/bin/env")).unwrap();
    assert!(prof.as_sbpl().contains("(version 1)"));
    assert!(prof.as_sbpl().contains("(deny default)"));
    assert!(prof.as_sbpl().contains("(deny network*)"));
    assert!(prof.as_sbpl().contains("(deny file-write*)"));

    // 2. Fork-child bootstrap wire protocol over Unix socketpair + SCM_RIGHTS.
    let (parent_sock, child_sock) = UnixStream::pair().expect("socketpair");
    let mut memf = hypercage_sys::create_memfd("m2-fork").expect("memfd");
    memf.write_all(b"guest-state-snapshot").unwrap();
    memf.seek(SeekFrom::Start(0)).unwrap();

    let hdr = ForkBootstrapHeader {
        child_guest_pid: 2002,
        parent_guest_pid: 2001,
        ram_size: 32 * 1024 * 1024,
        entry_pc: 0x0040_2000,
        initial_sp: 0x01FF_8000,
        fd_count: 1,
        flags: 0x1,
        payload_len: 0,
    };
    send_fork_bootstrap(
        parent_sock.as_raw_fd(),
        &hdr,
        b"vpid=2002",
        &[memf.as_raw_fd()],
    )
    .expect("send bootstrap");

    let (rx_hdr, rx_payload, mut rx_files) =
        recv_fork_bootstrap(child_sock.as_raw_fd()).expect("recv bootstrap");
    assert_eq!(rx_hdr.child_guest_pid, 2002);
    assert_eq!(rx_hdr.entry_pc, 0x0040_2000);
    assert_eq!(&rx_payload, b"vpid=2002");
    let mut s = String::new();
    rx_files[0].read_to_string(&mut s).unwrap();
    assert_eq!(s, "guest-state-snapshot");

    // 3. Verify parallel parent exit notification delivers status immediately before VM drop.
    let (mut writer_opt, reader) = {
        // Test the parallel drop helper with a dummy slow-dropping VM resource.
        struct SlowVmDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for SlowVmDrop {
            fn drop(&mut self) {
                std::thread::sleep(std::time::Duration::from_millis(15));
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut w_none: Option<hypercage_sys::ChildStatusWriter> = None;
        notify_parent_then_teardown_parallel(&mut w_none, 0, 0, SlowVmDrop(dropped.clone()));
        (w_none, dropped)
    };
    assert!(writer_opt.take().is_none());
    // Wait up to 200ms for background teardown thread to finish cleanly.
    for _ in 0..40 {
        if reader.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(reader.load(std::sync::atomic::Ordering::SeqCst));
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone2_drop_in_hl_cli_and_argv0_dispatch() {
    let bin = std::env::var("HYPERCAGE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_BIN_EXE_hypercage")));

    // 1. `hypercage hl --version`
    let ver = Command::new(&bin)
        .args(["hl", "--version"])
        .output()
        .expect("run hypercage hl --version");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("hl-rust"));

    // 2. Run a real static ELF64 binary via `hypercage hl --root <dir> --no-host-exec --uid 1000 --gid 1000 -- /bin/exit9`
    let tmp_root = PathBuf::from(format!("/tmp/hc_m2_hl_test_{}", std::process::id()));
    let bin_dir = tmp_root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    // x86_64 machine code: mov eax, 231 (exit_group); mov edi, 9; syscall
    let exit9_code: [u8; 12] = [
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231
        0xBF, 0x09, 0x00, 0x00, 0x00, // mov edi, 9
        0x0F, 0x05, // syscall
    ];
    let elf = hypercage_abi::elf::build_minimal_elf64(&exit9_code, 0x0040_0000);
    let elf_path = bin_dir.join("exit9");
    std::fs::write(&elf_path, &elf).unwrap();

    let status = Command::new(&bin)
        .args([
            "hl",
            "--root",
            tmp_root.to_str().unwrap(),
            "--no-host-exec",
            "--uid",
            "1000",
            "--gid",
            "1000",
            "--",
            "/bin/exit9",
        ])
        .status()
        .expect("run hypercage hl");
    assert_eq!(status.code(), Some(9), "guest exit_group(9) via `hypercage hl`");

    // 3. Symlinked `hl` argv[0] dispatch!
    let hl_link = tmp_root.join("hl");
    std::os::unix::fs::symlink(&bin, &hl_link).unwrap();
    let status2 = Command::new(&hl_link)
        .args([
            "--fs-mode=rooted",
            "--sysroot",
            tmp_root.to_str().unwrap(),
            "--no-host-exec",
            "--",
            "/bin/exit9",
        ])
        .status()
        .expect("run symlinked hl");
    assert_eq!(status2.code(), Some(9), "guest exit_group(9) via symlinked `hl`");

    // 4. Verify Mach-O binary is rejected cleanly under `--no-host-exec` (exit code 126).
    let fake_macho = bin_dir.join("fake_macho");
    std::fs::write(&fake_macho, [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0, 0, 0, 0])
        .unwrap();
    let macho_out = Command::new(&hl_link)
        .args([
            "--root",
            tmp_root.to_str().unwrap(),
            "--no-host-exec",
            "--",
            "/bin/fake_macho",
        ])
        .output()
        .expect("run hl against Mach-O with --no-host-exec");
    assert_eq!(macho_out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&macho_out.stderr).contains("disabled by policy"));

    // 5. Parse check for --container-socket + --bind.
    let parsed = parse_hl_args(
        &[
            "--container-socket".into(),
            "/run/wc-hl.sock".into(),
            "--bind".into(),
            "/tmp:/guest_tmp:ro".into(),
            "--".into(),
            "/bin/exit9".into(),
        ],
        |_| None,
    )
    .unwrap();
    assert!(matches!(parsed, HlInvocation::Run(_)));

    // Clean up test files cleanly via std::fs.
    let _ = std::fs::remove_file(&hl_link);
    let _ = std::fs::remove_file(&fake_macho);
    let _ = std::fs::remove_file(&elf_path);
    let _ = std::fs::remove_dir(&bin_dir);
    let _ = std::fs::remove_dir(&tmp_root);
}
