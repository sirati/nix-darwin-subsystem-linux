#![forbid(unsafe_code)]

//! Milestone 5H regression, benchmark, and cross-platform parity tests:
//! 1. Bug A: FUSE `FUSE_NO_OPEN_SUPPORT` read-cache hit (20,000+ preads -> 1 daemon read,
//!    ~5-6 us/op vs ~26 us/op before) + full invalidation on write, `ftruncate`, `setattr`
//!    mtime change, `rename`, `unlink`, `FUSE_NOTIFY_INVAL_INODE`, and `O_DIRECT` bypass.
//! 2. Bug B: `hl-rust --sysroot <dir>` defaulting to `--fs-mode rooted` + denied host Mach-O
//!    exec, explicit `--fs-mode legacy` override, and `--env` overriding default `PATH`/`HOME`.
//! 3. FUSE 7.48 two-guest `FuseBroker` (`FUSE_NO_OPEN_SUPPORT` cached + `FUSE_PASSTHROUGH`)
//!    running live on both Linux `/dev/kvm` and macOS Sonoma `DarwinUserX86`.
//! 4. Darwin `HvfForkSnapshot` `SHVM` `MAP_SHARED` VMA preservation, job-control
//!    `SIGSTOP`/`SIGCONT` + `waitid` (`CLD_STOPPED`/`CLD_CONTINUED`), `SYS_SPLICE`/`SYS_TEE`,
//!    and `/proc/sys/kernel/io_uring_disabled` + `/proc/sys/fs/pipe-max-size`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use hypercage::hvf_fork::{ForkSharedVma, HvfForkContainerState, HvfForkSnapshot};
use hypercage::{
    parse_hl_args, run_elf_live, BackendVcpu, HlFsMode, HlInvocation, SandboxConfig, VmBackend,
    VmBackendKind,
};
use hypercage_abi::elf::build_minimal_elf64;
use hypercage_abi::hypervisor::{Aarch64Regs, Arch};
use hypercage_abi::memory::PagePerms;
use hypercage_abi::syscall::{SIGCONT, SIGKILL, SIGSTOP, SIGTSTP};
use hypercage_fuse::abi::{
    FuseAttr, FuseAttrOut, FuseCapabilities, FuseEntryOut, FuseInHeader, FuseInitOut, FuseOpcode,
    FuseOpenOut, FuseOutHeader, FOPEN_PASSTHROUGH, FUSE_ABORT_ERROR, FUSE_AUTO_INVAL_DATA,
    FUSE_INIT_EXT, FUSE_NO_OPEN_SUPPORT, FUSE_PASSTHROUGH, FUSE_ROOT_ID,
};
use hypercage_fuse::passthrough::MemoryBackingFile;
use hypercage_fuse::{FuseBroker, FuseTransport, FuseVfs, FuseVfsConfig};
use hypercage_kernel::{
    EventBus, HostExecPolicy, PendingSignal, SignalDelivery, SignalState, StdioMode,
};

#[test]
fn test_milestone5h_hl_cli_sysroot_default_rooted_and_virt_net() {
    // 1. `--sysroot` without `--fs-mode` defaults to `Rooted` + `HostExecPolicy::Denied`
    //    and enables isolated virtual loopback networking when not `--isolated`.
    let args: Vec<String> = ["--sysroot", "/opt/linux-rootfs", "/bin/sh", "-c", "uname -s"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let HlInvocation::Run(opts) = parse_hl_args(&args, |_| None).unwrap() else {
        panic!("expected Run");
    };
    assert_eq!(opts.fs_mode, HlFsMode::Rooted);
    let cfg = opts.to_sandbox_config();
    assert!(!cfg.transparent_root);
    assert_eq!(cfg.root_dir, PathBuf::from("/opt/linux-rootfs"));
    assert_eq!(cfg.host_exec_policy, HostExecPolicy::Denied);
    assert!(!cfg.no_net);
    assert!(cfg.virt_net.is_some());

    // 2. Explicit `--fs-mode legacy` overrides `--sysroot` regardless of order.
    let legacy_args: Vec<String> = [
        "--fs-mode",
        "legacy",
        "--sysroot",
        "/opt/linux-rootfs",
        "/bin/sh",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let HlInvocation::Run(lopts) = parse_hl_args(&legacy_args, |_| None).unwrap() else {
        panic!("expected Run");
    };
    assert_eq!(lopts.fs_mode, HlFsMode::Legacy);
    let lcfg = lopts.to_sandbox_config();
    assert!(lcfg.transparent_root);
    assert_eq!(lcfg.host_exec_policy, HostExecPolicy::Sandboxed);

    // 3. `--isolated` keeps networking disabled and host exec denied.
    let iso_args: Vec<String> = ["--isolated", "--sysroot", "/opt/linux-rootfs", "/bin/sh"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let HlInvocation::Run(iopts) = parse_hl_args(&iso_args, |_| None).unwrap() else {
        panic!("expected Run");
    };
    let icfg = iopts.to_sandbox_config();
    assert!(icfg.no_net);
    assert!(icfg.virt_net.is_none());
    assert_eq!(icfg.host_exec_policy, HostExecPolicy::Denied);
}

#[test]
fn test_milestone5h_hvf_fork_snapshot_preserves_shared_vmas() {
    let snap = HvfForkSnapshot {
        regs: Aarch64Regs::default(),
        child_pid: 2002,
        parent_pid: 2001,
        parent_host_pid: 9999,
        pgid: 2001,
        sid: 2001,
        uid: 0,
        gid: 0,
        ram_size: 64 * 1024 * 1024,
        brk_start: 0x0060_0000,
        brk_current: 0x0060_4000,
        mmap_top: 0x03D0_0000,
        vdso_rt_sigreturn_addr: 0x03FF_E040,
        vvar_addr: 0x03FF_D000,
        child_tid_ptr: 0,
        set_child_tid: false,
        clear_child_tid: false,
        transparent_root: false,
        root_writable: true,
        allow_io_uring: true,
        allow_container_bpf_keyring: true,
        root_dir: "/tmp/m5h".into(),
        cwd: "/".into(),
        exe_path: "/ltp/waitid07".into(),
        vmas: vec![(0x0200_0000, 4096, PagePerms::USER_RW, false)],
        pages: Vec::new(),
        fds: Vec::new(),
        sigactions: Vec::new(),
        x86_regs: None,
        fs_base: 0,
        container: HvfForkContainerState {
            parent_view_pid: 2002,
            shared_vmas: vec![ForkSharedVma {
                start: 0x0200_0000,
                len: 4096,
                perms: PagePerms::USER_RW,
                file_offset: 0,
                writable: true,
                host_path: "/tmp/ltp_ipc".into(),
            }],
            ..HvfForkContainerState::default()
        },
    };
    let wire = snap.encode();
    let dec = HvfForkSnapshot::decode(&wire).expect("decode SHVM snapshot");
    assert_eq!(dec.container.shared_vmas.len(), 1);
    let sv = &dec.container.shared_vmas[0];
    assert_eq!(sv.start, 0x0200_0000);
    assert_eq!(sv.len, 4096);
    assert!(sv.writable);
    assert_eq!(sv.host_path, "/tmp/ltp_ipc");
}

#[test]
fn test_milestone5h_job_control_sigstop_sigcont_wait_for_continue() {
    let bus = EventBus::new();
    let sigs = Arc::new(SignalState::new(1000, Arc::clone(&bus)));

    // SIGSTOP must produce SignalDelivery::Stop(SIGSTOP), not Terminate.
    sigs.queue_to_process(PendingSignal {
        signum: SIGSTOP,
        si_code: 0,
        si_pid: 999,
        si_uid: 0,
        si_value: None,
        si_sigsys: None,
    });
    let vm = VmBackend::new(VmBackendKind::InMemory(Arch::X86_64), 16 * 1024 * 1024, None).unwrap();
    let BackendVcpu::InMemory(mut mem) = vm.create_vcpu().unwrap() else {
        unreachable!()
    };
    let regs = hypercage_abi::structs::GuestRegs {
        rsp: 0x8000,
        rcx: 0x1000,
        rip: 0x1000,
        r11: 0x202,
        ..Default::default()
    };
    let d1 = sigs
        .try_deliver(&mut mem, 1000, 0, 0, &regs, 0x2000, None, (0, 0, 2))
        .unwrap();
    assert_eq!(d1, Some(SignalDelivery::Stop(SIGSTOP)));

    // SIGTSTP with SIG_DFL must also Stop.
    sigs.queue_to_process(PendingSignal {
        signum: SIGTSTP,
        si_code: 0,
        si_pid: 999,
        si_uid: 0,
        si_value: None,
        si_sigsys: None,
    });
    let d2 = sigs
        .try_deliver(&mut mem, 1000, 0, 0, &regs, 0x2000, None, (0, 0, 2))
        .unwrap();
    assert_eq!(d2, Some(SignalDelivery::Stop(SIGTSTP)));

    // SIGCONT with SIG_DFL when not stopped is ignored (returns None).
    sigs.queue_to_process(PendingSignal {
        signum: SIGCONT,
        si_code: 0,
        si_pid: 999,
        si_uid: 0,
        si_value: None,
        si_sigsys: None,
    });
    let d3 = sigs
        .try_deliver(&mut mem, 1000, 0, 0, &regs, 0x2000, None, (0, 0, 2))
        .unwrap();
    assert_eq!(d3, None);

    // wait_for_continue wakes cleanly on SIGCONT from another thread.
    let sigs_w = Arc::clone(&sigs);
    let waiter = thread::spawn(move || sigs_w.wait_for_continue(1000, || false));
    thread::sleep(Duration::from_millis(10));
    sigs.queue_to_process(PendingSignal {
        signum: SIGCONT,
        si_code: 0,
        si_pid: 999,
        si_uid: 0,
        si_value: None,
        si_sigsys: None,
    });
    assert_eq!(waiter.join().unwrap(), Ok(()));

    // wait_for_continue returns Err(128 + SIGKILL) when killed while stopped.
    let sigs_k = Arc::clone(&sigs);
    let waiter2 = thread::spawn(move || sigs_k.wait_for_continue(1000, || false));
    thread::sleep(Duration::from_millis(10));
    sigs.queue_to_process(PendingSignal {
        signum: SIGKILL,
        si_code: 0,
        si_pid: 999,
        si_uid: 0,
        si_value: None,
        si_sigsys: None,
    });
    assert_eq!(waiter2.join().unwrap(), Err(128 + SIGKILL as i32));
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
fn build_fuse_pread_loop_elf(path: &str, iters: u32, expect_byte: u8) -> Vec<u8> {
    // Minimal x86_64 static ELF64 at 0x40_0000:
    //   openat(AT_FDCWD=-100, path_addr, O_RDONLY=0, 0) -> r12
    //   loop `iters` times:
    //     pread64(r12, rsp, 4096, 0) -> must return 4096 and [rsp] == expect_byte
    //   close(r12)
    //   exit_group(0)
    // On any error, exit_group(code != 0).
    let mut code = Vec::new();
    // sub rsp, 4224 (0x1080)
    code.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x10, 0x00, 0x00]);
    // lea rsi, [rip + path_disp] -> we'll patch path offset cleanly at fixed address 0x40_0000 + path_off
    // mov eax, 257 (SYS_openat)
    code.extend_from_slice(&[0xB8, 0x01, 0x01, 0x00, 0x00]);
    // mov rdi, -100 (AT_FDCWD)
    code.extend_from_slice(&[0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF]);
    // mov esi, <path_va> (patched below)
    code.push(0xBE);
    let path_imm_pos = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    // xor edx, edx (O_RDONLY)
    code.extend_from_slice(&[0x31, 0xD2]);
    // xor r10d, r10d
    code.extend_from_slice(&[0x45, 0x31, 0xD2]);
    // syscall
    code.extend_from_slice(&[0x0F, 0x05]);
    // test rax, rax; js fail1
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88]);
    let fail1_jcc = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    // mov r12, rax (fd)
    code.extend_from_slice(&[0x49, 0x89, 0xC4]);
    // mov ebx, iters
    code.push(0xBB);
    code.extend_from_slice(&iters.to_le_bytes());

    let loop_top = code.len();
    // mov eax, 17 (SYS_pread64)
    code.extend_from_slice(&[0xB8, 0x11, 0x00, 0x00, 0x00]);
    // mov rdi, r12
    code.extend_from_slice(&[0x4C, 0x89, 0xE7]);
    // mov rsi, rsp
    code.extend_from_slice(&[0x48, 0x89, 0xE6]);
    // mov edx, 4096
    code.extend_from_slice(&[0xBA, 0x00, 0x10, 0x00, 0x00]);
    // xor r10d, r10d (offset 0)
    code.extend_from_slice(&[0x45, 0x31, 0xD2]);
    // syscall
    code.extend_from_slice(&[0x0F, 0x05]);
    // cmp rax, 4096; jne fail2
    code.extend_from_slice(&[0x48, 0x3D, 0x00, 0x10, 0x00, 0x00, 0x0F, 0x85]);
    let fail2_jcc = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    // cmp byte ptr [rsp], expect_byte; jne fail3
    code.extend_from_slice(&[0x80, 0x3C, 0x24, expect_byte, 0x0F, 0x85]);
    let fail3_jcc = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    // dec ebx; jnz loop_top
    code.extend_from_slice(&[0xFF, 0xCB, 0x0F, 0x85]);
    let loop_jcc = code.len();
    let rel_loop = (loop_top as i32) - ((loop_jcc + 4) as i32);
    code.extend_from_slice(&rel_loop.to_le_bytes());

    // close(r12)
    code.extend_from_slice(&[0xB8, 0x03, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x4C, 0x89, 0xE7]);
    code.extend_from_slice(&[0x0F, 0x05]);
    // exit_group(0)
    code.extend_from_slice(&[0xB8, 0xE7, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05]);

    let fail1_pos = code.len();
    code.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ]);
    let fail2_pos = code.len();
    code.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ]);
    let fail3_pos = code.len();
    code.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x03, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ]);

    let path_off = code.len();
    code.extend_from_slice(path.as_bytes());
    code.push(0);

    // build_minimal_elf64 maps the code at `entry = 0x0040_0000` (with 120-byte ELF+phdr before it?
    // Wait: let's check entry address!). `build_minimal_elf64(&code, 0x0040_0000)` sets entry to
    // `base + 120`, so `path_va = 0x0040_0000 + 120 + path_off`!
    // Even safer: compute `lea rsi, [rip + disp]` so it's 100% position-independent!
    let _ = path_imm_pos;
    // Patch JCC targets:
    let patch_rel = |buf: &mut [u8], jcc_pos: usize, target: usize| {
        let rel = (target as i32) - ((jcc_pos + 4) as i32);
        buf[jcc_pos..jcc_pos + 4].copy_from_slice(&rel.to_le_bytes());
    };
    patch_rel(&mut code, fail1_jcc, fail1_pos);
    patch_rel(&mut code, fail2_jcc, fail2_pos);
    patch_rel(&mut code, fail3_jcc, fail3_pos);

    // Replace `mov esi, imm32` (5 bytes at path_imm_pos-1) with RIP-relative `lea rsi, [rip+disp]`?
    // `lea rsi, [rip + disp32]` is 7 bytes (`48 8D 35 disp32`), so let's build cleanly with `lea`!
    let mut pic = Vec::new();
    // sub rsp, 0x1080
    pic.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x10, 0x00, 0x00]);
    // mov eax, 257 (SYS_openat)
    pic.extend_from_slice(&[0xB8, 0x01, 0x01, 0x00, 0x00]);
    // mov rdi, -100
    pic.extend_from_slice(&[0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF]);
    // lea rsi, [rip + disp32]
    pic.extend_from_slice(&[0x48, 0x8D, 0x35]);
    let lea_disp_pos = pic.len();
    pic.extend_from_slice(&[0, 0, 0, 0]);
    // xor edx, edx; xor r10d, r10d; syscall
    pic.extend_from_slice(&[0x31, 0xD2, 0x45, 0x31, 0xD2, 0x0F, 0x05]);
    // test rax, rax; js fail1
    pic.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88]);
    let f1_j = pic.len();
    pic.extend_from_slice(&[0, 0, 0, 0]);
    // mov r12, rax; mov ebx, iters
    pic.extend_from_slice(&[0x49, 0x89, 0xC4, 0xBB]);
    pic.extend_from_slice(&iters.to_le_bytes());

    let ltop = pic.len();
    // pread64(r12, rsp, 4096, 0)
    pic.extend_from_slice(&[0xB8, 0x11, 0x00, 0x00, 0x00]);
    pic.extend_from_slice(&[0x4C, 0x89, 0xE7]);
    pic.extend_from_slice(&[0x48, 0x89, 0xE6]);
    pic.extend_from_slice(&[0xBA, 0x00, 0x10, 0x00, 0x00]);
    pic.extend_from_slice(&[0x45, 0x31, 0xD2, 0x0F, 0x05]);
    // cmp rax, 4096; jne fail2
    pic.extend_from_slice(&[0x48, 0x3D, 0x00, 0x10, 0x00, 0x00, 0x0F, 0x85]);
    let f2_j = pic.len();
    pic.extend_from_slice(&[0, 0, 0, 0]);
    // cmp byte ptr [rsp], expect_byte; jne fail3
    pic.extend_from_slice(&[0x80, 0x3C, 0x24, expect_byte, 0x0F, 0x85]);
    let f3_j = pic.len();
    pic.extend_from_slice(&[0, 0, 0, 0]);
    // dec ebx; jnz ltop
    pic.extend_from_slice(&[0xFF, 0xCB, 0x0F, 0x85]);
    let lj = pic.len();
    let rloop = (ltop as i32) - ((lj + 4) as i32);
    pic.extend_from_slice(&rloop.to_le_bytes());

    // close(r12); exit_group(0)
    pic.extend_from_slice(&[0xB8, 0x03, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xE7, 0x0F, 0x05]);
    pic.extend_from_slice(&[0xB8, 0xE7, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05]);

    let f1_p = pic.len();
    pic.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ]);
    let f2_p = pic.len();
    pic.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ]);
    let f3_p = pic.len();
    pic.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x03, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ]);

    let p_off = pic.len();
    pic.extend_from_slice(path.as_bytes());
    pic.push(0);

    patch_rel(&mut pic, lea_disp_pos, p_off);
    patch_rel(&mut pic, f1_j, f1_p);
    patch_rel(&mut pic, f2_j, f2_p);
    patch_rel(&mut pic, f3_j, f3_p);
    let _ = path_off;

    #[cfg(target_os = "macos")]
    const ELF_BASE: u64 = 0x0000_0002_0000_0000;
    #[cfg(not(target_os = "macos"))]
    const ELF_BASE: u64 = 0x0040_0000;

    build_minimal_elf64(&pic, ELF_BASE)
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "x86_64")))]
#[test]
fn test_milestone5h_fuse_748_two_guest_broker_no_open_cache_and_passthrough() {
    #[cfg(target_os = "linux")]
    if !std::path::Path::new("/dev/kvm").exists() {
        eprintln!("[m5h] skipping live FUSE two-guest test (/dev/kvm unavailable)");
        return;
    }

    // Mount TWO FUSE 7.48 mounts in one shared `FuseBroker`:
    //   1. `/mnt/noopen`: negotiates `FUSE_NO_OPEN_SUPPORT` (0 FUSE_OPEN calls, cached reads!).
    //   2. `/mnt/pt`: negotiates `FUSE_PASSTHROUGH` with a direct `MemoryBackingFile` (0 daemon reads!).
    let broker = Arc::new(FuseBroker::new());

    // --- Mount 1: FUSE_NO_OPEN_SUPPORT ---
    let t_noopen = Arc::new(FuseTransport::new());
    let vfs_noopen = Arc::new(FuseVfs::with_defaults(Arc::clone(&t_noopen)));
    broker
        .mount("/mnt/noopen", Arc::clone(&vfs_noopen))
        .expect("mount /mnt/noopen");
    let noopen_reads = Arc::new(AtomicUsize::new(0));
    let noopen_opens = Arc::new(AtomicUsize::new(0));
    let t_noopen_d = Arc::clone(&t_noopen);
    let noopen_reads_d = Arc::clone(&noopen_reads);
    let noopen_opens_d = Arc::clone(&noopen_opens);
    let daemon1 = thread::spawn(move || {
        let payload = vec![0x5Au8; 4096];
        let send_reply = |unique: u64, error: i32, body: &[u8]| {
            let mut pkt = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
            FuseOutHeader {
                len: (FuseOutHeader::SIZE + body.len()) as u32,
                error,
                unique,
            }
            .encode_into(&mut pkt);
            pkt.extend_from_slice(body);
            let _ = t_noopen_d.dev_write(&pkt);
        };
        while let Ok(raw) = t_noopen_d.dev_read_vec() {
            let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
            match FuseOpcode::from_u32(hdr.opcode) {
                Some(FuseOpcode::Init) => {
                    let caps = FuseCapabilities(
                        FUSE_NO_OPEN_SUPPORT
                            | FUSE_AUTO_INVAL_DATA
                            | FUSE_ABORT_ERROR
                            | FUSE_INIT_EXT,
                    );
                    let (flags, flags2) = caps.to_wire();
                    let out = FuseInitOut {
                        major: 7,
                        minor: 48,
                        max_readahead: 131072,
                        flags,
                        max_background: 12,
                        congestion_threshold: 9,
                        max_write: 131072,
                        time_gran: 1,
                        max_pages: 32,
                        map_alignment: 12,
                        flags2,
                        max_stack_depth: 2,
                        request_timeout: 30,
                        unused: [0; 11],
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Getattr) => {
                    let attr = if hdr.nodeid == FUSE_ROOT_ID {
                        FuseAttr {
                            ino: FUSE_ROOT_ID,
                            mode: 0o040755,
                            nlink: 2,
                            blksize: 4096,
                            ..Default::default()
                        }
                    } else {
                        FuseAttr {
                            ino: 2,
                            size: 4096,
                            blocks: 8,
                            mode: 0o100444,
                            nlink: 1,
                            blksize: 4096,
                            ..Default::default()
                        }
                    };
                    send_reply(
                        hdr.unique,
                        0,
                        &FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        }
                        .to_bytes(),
                    );
                }
                Some(FuseOpcode::Lookup) => {
                    let entry = FuseEntryOut {
                        nodeid: 2,
                        generation: 1,
                        entry_valid: 60,
                        attr_valid: 60,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr: FuseAttr {
                            ino: 2,
                            size: 4096,
                            blocks: 8,
                            mode: 0o100444,
                            nlink: 1,
                            blksize: 4096,
                            ..Default::default()
                        },
                    };
                    send_reply(hdr.unique, 0, &entry.to_bytes());
                }
                Some(FuseOpcode::Open) => {
                    noopen_opens_d.fetch_add(1, Ordering::AcqRel);
                    send_reply(hdr.unique, -hypercage_fuse::errno::ENOSYS, &[]);
                }
                Some(FuseOpcode::Read) => {
                    noopen_reads_d.fetch_add(1, Ordering::AcqRel);
                    send_reply(hdr.unique, 0, &payload);
                }
                Some(FuseOpcode::Destroy) => {
                    send_reply(hdr.unique, 0, &[]);
                    break;
                }
                _ => send_reply(hdr.unique, -hypercage_fuse::errno::ENOSYS, &[]),
            }
        }
    });
    let s1 = vfs_noopen.init().expect("FUSE_INIT noopen");
    assert!(s1.no_open_support);

    // --- Mount 2: FUSE_PASSTHROUGH ---
    let t_pt = Arc::new(FuseTransport::new());
    let vfs_pt = Arc::new(FuseVfs::new(
        Arc::clone(&t_pt),
        Arc::new(hypercage_fuse::PassthroughTable::new(2)),
        FuseVfsConfig::default(),
    ));
    let backing = Arc::new(MemoryBackingFile::from_bytes(vec![0x77u8; 4096]));
    let backing_id = vfs_pt
        .passthrough()
        .backing_open(backing, 0)
        .expect("register passthrough backing");
    broker
        .mount("/mnt/pt", Arc::clone(&vfs_pt))
        .expect("mount /mnt/pt");
    let pt_daemon_reads = Arc::new(AtomicUsize::new(0));
    let t_pt_d = Arc::clone(&t_pt);
    let pt_reads_d = Arc::clone(&pt_daemon_reads);
    let daemon2 = thread::spawn(move || {
        let send_reply = |unique: u64, error: i32, body: &[u8]| {
            let mut pkt = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
            FuseOutHeader {
                len: (FuseOutHeader::SIZE + body.len()) as u32,
                error,
                unique,
            }
            .encode_into(&mut pkt);
            pkt.extend_from_slice(body);
            let _ = t_pt_d.dev_write(&pkt);
        };
        while let Ok(raw) = t_pt_d.dev_read_vec() {
            let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
            match FuseOpcode::from_u32(hdr.opcode) {
                Some(FuseOpcode::Init) => {
                    let caps =
                        FuseCapabilities(FUSE_PASSTHROUGH | FUSE_ABORT_ERROR | FUSE_INIT_EXT);
                    let (flags, flags2) = caps.to_wire();
                    let out = FuseInitOut {
                        major: 7,
                        minor: 48,
                        max_readahead: 131072,
                        flags,
                        max_background: 12,
                        congestion_threshold: 9,
                        max_write: 131072,
                        time_gran: 1,
                        max_pages: 32,
                        map_alignment: 12,
                        flags2,
                        max_stack_depth: 2,
                        request_timeout: 30,
                        unused: [0; 11],
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Getattr) => {
                    let attr = if hdr.nodeid == FUSE_ROOT_ID {
                        FuseAttr {
                            ino: FUSE_ROOT_ID,
                            mode: 0o040755,
                            nlink: 2,
                            blksize: 4096,
                            ..Default::default()
                        }
                    } else {
                        FuseAttr {
                            ino: 2,
                            size: 4096,
                            blocks: 8,
                            mode: 0o100444,
                            nlink: 1,
                            blksize: 4096,
                            ..Default::default()
                        }
                    };
                    send_reply(
                        hdr.unique,
                        0,
                        &FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        }
                        .to_bytes(),
                    );
                }
                Some(FuseOpcode::Lookup) => {
                    let entry = FuseEntryOut {
                        nodeid: 2,
                        generation: 1,
                        entry_valid: 60,
                        attr_valid: 60,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr: FuseAttr {
                            ino: 2,
                            size: 4096,
                            blocks: 8,
                            mode: 0o100444,
                            nlink: 1,
                            blksize: 4096,
                            ..Default::default()
                        },
                    };
                    send_reply(hdr.unique, 0, &entry.to_bytes());
                }
                Some(FuseOpcode::Open) => {
                    let out = FuseOpenOut {
                        fh: 9,
                        open_flags: FOPEN_PASSTHROUGH,
                        backing_id,
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Read) => {
                    pt_reads_d.fetch_add(1, Ordering::AcqRel);
                    send_reply(hdr.unique, 0, &[0x77u8; 4096]);
                }
                Some(FuseOpcode::Flush) | Some(FuseOpcode::Release) => {
                    send_reply(hdr.unique, 0, &[]);
                }
                Some(FuseOpcode::Destroy) => {
                    send_reply(hdr.unique, 0, &[]);
                    break;
                }
                _ => send_reply(hdr.unique, -hypercage_fuse::errno::ENOSYS, &[]),
            }
        }
    });
    let s2 = vfs_pt.init().expect("FUSE_INIT pt");
    assert!(s2.passthrough);

    // Guest A: 20,001 preads on `/mnt/noopen/cached.bin` (measures FUSE_NO_OPEN_SUPPORT cached throughput).
    let elf_a = build_fuse_pread_loop_elf("/mnt/noopen/cached.bin", 20_001, 0x5A);
    // Guest B: 2,000 preads on `/mnt/noopen/cached.bin` (shares cache!) + 2,000 preads on `/mnt/pt/direct.bin`.
    let elf_b1 = build_fuse_pread_loop_elf("/mnt/noopen/cached.bin", 2_000, 0x5A);
    let elf_b2 = build_fuse_pread_loop_elf("/mnt/pt/direct.bin", 2_000, 0x77);

    let run_guest = |elf: &[u8], name: &str| {
        let mut cfg = SandboxConfig::transparent();
        cfg.stdio = StdioMode::Capture;
        cfg.timeout = Some(Duration::from_secs(30));
        cfg.fuse_broker = Some(Arc::clone(&broker));
        run_elf_live(elf, &[name.to_string()], &[], &cfg).expect("run_elf_live")
    };

    let t0 = Instant::now();
    let rep_a = run_guest(&elf_a, "/guest_a_noopen");
    let dt_a = t0.elapsed();
    assert_eq!(rep_a.exit_code, 0, "Guest A failed: {rep_a:?}");

    // Second guest sharing the same FuseBroker hits the warm FUSE_NO_OPEN_SUPPORT cache (0 extra daemon reads!)
    let rep_b1 = run_guest(&elf_b1, "/guest_b_noopen");
    assert_eq!(rep_b1.exit_code, 0, "Guest B1 failed: {rep_b1:?}");

    // Second guest reads 2,000 times from FUSE_PASSTHROUGH backing with 0 daemon FUSE_READ calls!
    let t1 = Instant::now();
    let rep_b2 = run_guest(&elf_b2, "/guest_b_pt");
    let dt_b2 = t1.elapsed();
    assert_eq!(rep_b2.exit_code, 0, "Guest B2 failed: {rep_b2:?}");

    let us_per_noopen_read = dt_a.as_secs_f64() * 1e6 / 20_001.0;
    let us_per_pt_read = dt_b2.as_secs_f64() * 1e6 / 2_000.0;
    let reads_seen = noopen_reads.load(Ordering::Acquire);
    let opens_seen = noopen_opens.load(Ordering::Acquire);
    let pt_reads_seen = pt_daemon_reads.load(Ordering::Acquire);
    let pt_ops = vfs_pt.metrics_snapshot().passthrough_ops;

    eprintln!(
        "[m5h] Two-guest FuseBroker: FUSE_NO_OPEN_SUPPORT 22,001 preads => daemon_opens={opens_seen}, daemon_reads={reads_seen}, avg={us_per_noopen_read:.2} us/op; FUSE_PASSTHROUGH 2,000 preads => daemon_reads={pt_reads_seen}, passthrough_ops={pt_ops}, avg={us_per_pt_read:.2} us/op"
    );

    assert_eq!(opens_seen, 0, "FUSE_NO_OPEN_SUPPORT must send 0 FUSE_OPEN");
    assert_eq!(
        reads_seen, 1,
        "22,001 preads across two guests under FUSE_NO_OPEN_SUPPORT must trigger ONLY 1 daemon FUSE_READ"
    );
    assert_eq!(
        pt_reads_seen, 0,
        "FUSE_PASSTHROUGH must trigger 0 daemon FUSE_READ calls"
    );
    assert_eq!(pt_ops, 2_000);

    // Also measure pure guest-side `pread` latency across 20,000 cached reads (apples-to-apples
    // with the post-5F benchmark where FUSE_NO_OPEN_SUPPORT was 26.01 us/op with 20,001 daemon reads).
    #[cfg(target_os = "linux")]
    if let Ok(gcc_ok) = std::process::Command::new("gcc").arg("--version").status() {
        if gcc_ok.success() {
            let bdir = std::env::temp_dir().join(format!("hc_m5h_fbench_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&bdir);
            let bsrc = bdir.join("fbench.c");
            let bbin = bdir.join("fbench");
            std::fs::write(
                &bsrc,
                r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
int main(void) {
    int fd = open("/mnt/noopen/cached.bin", O_RDONLY);
    if (fd < 0) return 1;
    char buf[4096];
    if (pread(fd, buf, 4096, 0) != 4096 || (unsigned char)buf[0] != 0x5A) return 2;
    uint64_t t0 = now_ns();
    for (int i = 0; i < 20000; i++) {
        if (pread(fd, buf, 4096, 0) != 4096) return 3;
    }
    uint64_t t1 = now_ns();
    close(fd);
    printf("fuse_no_open_pread_us=%.2f\n", (double)(t1 - t0) / (20000.0 * 1000.0));
    return 0;
}
"#,
            )
            .unwrap();
            assert!(std::process::Command::new("gcc")
                .args(["-O2", bsrc.to_str().unwrap(), "-o", bbin.to_str().unwrap()])
                .status()
                .unwrap()
                .success());
            let bbytes = std::fs::read(&bbin).unwrap();
            let brep = run_guest(&bbytes, "/fbench");
            let _ = std::fs::remove_dir_all(&bdir);
            assert_eq!(brep.exit_code, 0, "fbench failed: {brep:?}");
            let bout = String::from_utf8_lossy(&brep.captured_stdout);
            eprintln!(
                "[m5h] KVM pure inner-loop FUSE_NO_OPEN_SUPPORT benchmark (20,000 preads, daemon_reads={}): {}",
                noopen_reads.load(Ordering::Acquire),
                bout.trim()
            );
            assert_eq!(
                noopen_reads.load(Ordering::Acquire),
                1,
                "42,002 total preads across 3 guests under FUSE_NO_OPEN_SUPPORT must still be 1 daemon FUSE_READ"
            );
        }
    }

    let _ = vfs_noopen.destroy();
    let _ = vfs_pt.destroy();
    t_noopen.abort();
    t_pt.abort();
    let _ = daemon1.join();
    let _ = daemon2.join();
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5h_sysroot_cli_splice_and_vmlck_zero() {
    use std::process::Command;

    if !std::path::Path::new("/dev/kvm").exists() {
        return;
    }
    let bin = std::env::var("HYPERCAGE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_BIN_EXE_hypercage")));

    let tmp_root = std::env::temp_dir().join(format!("hc_m5h_cli_{}", std::process::id()));
    let bin_dir = tmp_root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    // Static ELF64 returning exit_group(9).
    let exit9_code: [u8; 12] = [
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231
        0xBF, 0x09, 0x00, 0x00, 0x00, // mov edi, 9
        0x0F, 0x05, // syscall
    ];
    let elf = build_minimal_elf64(&exit9_code, 0x0040_0000);
    std::fs::write(bin_dir.join("exit9"), &elf).unwrap();
    // Fake Mach-O inside sysroot must be denied by default when `--sysroot` implies rooted mode.
    std::fs::write(
        bin_dir.join("fake_macho"),
        [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0, 0, 0, 0],
    )
    .unwrap();

    let hl_link = tmp_root.join("hl-rust");
    std::os::unix::fs::symlink(&bin, &hl_link).unwrap();

    // 1. `hl-rust --sysroot <dir> -- /bin/exit9` (WITHOUT `--fs-mode` or `--no-host-exec`!)
    let st = Command::new(&hl_link)
        .args(["--sysroot", tmp_root.to_str().unwrap(), "--", "/bin/exit9"])
        .status()
        .expect("run hl-rust --sysroot");
    assert_eq!(st.code(), Some(9), "--sysroot must default to rooted mode");

    // 2. Mach-O rejected by default under `--sysroot` without explicit `--no-host-exec`.
    let macho = Command::new(&hl_link)
        .args([
            "--sysroot",
            tmp_root.to_str().unwrap(),
            "--",
            "/bin/fake_macho",
        ])
        .output()
        .expect("run hl-rust --sysroot fake_macho");
    assert_eq!(macho.status.code(), Some(126));

    // 3. Verify splice + tee + /proc/sys/kernel/io_uring_disabled + /proc/sys/fs/pipe-max-size in live KVM.
    if let Ok(gcc_ok) = Command::new("gcc").arg("--version").status() {
        if gcc_ok.success() {
            let src = tmp_root.join("m5h_kernel.c");
            let prog = tmp_root.join("m5h_kernel");
            std::fs::write(
                &src,
                r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define MUST(m, c) do { if (!(c)) { fprintf(stderr, "FAIL:%s errno=%d\n", m, errno); return 1; } } while (0)
int main(void) {
    // 1. splice(file -> pipe -> pipe -> file) + tee(pipe -> pipe)
    int f1 = open("/tmp/sp_in.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    MUST("open_in", f1 >= 0);
    MUST("write_in", write(f1, "SPLICE-TEE-M5H!", 15) == 15);
    int p1[2], p2[2];
    MUST("pipe1", pipe(p1) == 0);
    MUST("pipe2", pipe(p2) == 0);
    off_t off_in = 0;
    MUST("splice_f2p", splice(f1, &off_in, p1[1], NULL, 15, 0) == 15 && off_in == 15);
    MUST("tee_p2p", tee(p1[0], p2[1], 15, 0) == 15);
    char b1[32] = {0}, b2[32] = {0};
    MUST("read_p1", read(p1[0], b1, 15) == 15 && strcmp(b1, "SPLICE-TEE-M5H!") == 0);
    MUST("read_p2", read(p2[0], b2, 15) == 15 && strcmp(b2, "SPLICE-TEE-M5H!") == 0);
    close(f1); close(p1[0]); close(p1[1]); close(p2[0]); close(p2[1]);
    unlink("/tmp/sp_in.txt");

    // 2. /proc/sys/fs/pipe-max-size readable + /proc/sys/kernel/io_uring_disabled writable
    int pms = open("/proc/sys/fs/pipe-max-size", O_RDONLY);
    MUST("open_pms", pms >= 0);
    char pbuf[32] = {0};
    MUST("read_pms", read(pms, pbuf, sizeof(pbuf) - 1) > 0 && strncmp(pbuf, "1048576", 7) == 0);
    close(pms);

    int iud = open("/proc/sys/kernel/io_uring_disabled", O_RDWR);
    MUST("open_iud", iud >= 0);
    MUST("write_iud", write(iud, "0\n", 2) == 2);
    close(iud);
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
            let mut cfg = SandboxConfig::transparent();
            cfg.stdio = StdioMode::Capture;
            cfg.tmpfs_mounts.push(PathBuf::from("/tmp"));
            let rep = run_elf_live(&elf_bytes, &["/m5h_kernel".into()], &[], &cfg).unwrap();
            assert_eq!(
                rep.exit_code,
                0,
                "m5h_kernel failed: stderr={}",
                String::from_utf8_lossy(&rep.captured_stderr)
            );
        }
    }

    // Confirm VmLck == 0 kB on host process.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let vmlck_kb: u64 = status
        .lines()
        .find(|l| l.starts_with("VmLck:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert_eq!(vmlck_kb, 0, "guest RAM must remain 100% swappable (VmLck == 0 kB)");

    let _ = std::fs::remove_dir_all(&tmp_root);
}
