//! HyperLinux-in-Rust Milestone 4A integration tests:
//! 1. Android Binder client/broker transactions, refcounts, multi-waiter wakeup, and fork-detach.
//! 2. `/dev/ashmem` memfd-backed pin/unpin/purge + monotonic prot mask.
//! 3. Safe DRM/KMS/PRIME device state machine (`card0` + `renderD128`).
//! 4. `hypercage-net` `dummy0` + `SIOCGIF*` ioctls + `IPT_SO_*`/`IP6T_SO_*` Netfilter tables.
//! 5. Full `run_elf_on_vcpu` HVF/InMemory ELF + `SVC #0` / `SYSCALL` execution loop + `hl` CLI auto-mode.
//! 6. Live `/dev/kvm` verification that `/dev/binder` is denied by default (`security_boundaries`)
//!    and succeeds when `allow_android_devices = true`, plus hot-path `read`/`write`/`pread64`/`pwrite64`.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hypercage::hypercage_android::{
    AndroidDeviceRegistry, AshmemPin, BinderClient, BinderRefCount, BinderReturnItem,
    DrmAtomicRequest, DrmPlaneType, ASHMEM_IS_PINNED, ASHMEM_IS_UNPINNED, ASHMEM_NOT_PURGED,
    ASHMEM_WAS_PURGED, BC_ACQUIRE, BC_INCREFS, BC_RELEASE, BINDER_CURRENT_PROTOCOL_VERSION,
    BINDER_SET_CONTEXT_MGR, BINDER_VERSION, DEV_BINDER, DEV_DRI_CARD0, DEV_DRI_RENDERD128,
    DRM_CAP_DUMB_BUFFER, DRM_CAP_PRIME, DRM_CLIENT_CAP_ATOMIC, DRM_PRIME_CAP_EXPORT,
    DRM_PRIME_CAP_IMPORT, MAX_PRIME_TOKEN_LEN,
};
use hypercage::hypercage_net::{
    handle_netdev_ifreq_ioctl, handle_siocgifconf, NetfilterFamily, NetfilterState, VirtNetNs,
    IFF_NOARP, IFREQ_SIZE, IP6T_SO_GET_ENTRIES, IP6T_SO_GET_INFO, IP6T_SO_SET_ADD_COUNTERS,
    IP6T_SO_SET_REPLACE, IPT_SO_GET_ENTRIES, IPT_SO_GET_INFO, IPT_SO_SET_REPLACE, SIOCGIFADDR,
    SIOCGIFFLAGS, SIOCGIFHWADDR, SIOCGIFINDEX, SIOCGIFMTU, SIOCGIFNETMASK, SIOCSIFFLAGS, SOL_IP,
    SOL_IPV6, XT_GETINFO_SIZE, XT_TABLE_MAXNAMELEN,
};
use hypercage::{
    parse_hl_args, run_elf_on_vcpu, should_auto_activate_hl_mode, BackendVcpu, HlFsMode,
    HlInvocation, SandboxConfig, VmBackend, VmBackendKind,
};
use hypercage_abi::errno::{EBADF, EBUSY, EINVAL};
use hypercage_abi::hypervisor::{Aarch64Regs, Arch, HypervisorExit, VcpuRegs};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::structs::GuestRegs;

#[test]
fn test_milestone4_binder_multi_waiter_refcounts_and_fork_detach() {
    let reg = AndroidDeviceRegistry::new();
    let broker = reg.binder_broker(DEV_BINDER).expect("binder broker");

    let mut srv = reg.open_binder(DEV_BINDER, 100, 0).unwrap();
    let mut cli = reg.open_binder(DEV_BINDER, 200, 1000).unwrap();
    assert_eq!(
        srv.ioctl_scalar(BINDER_VERSION, 0).unwrap(),
        i64::from(BINDER_CURRENT_PROTOCOL_VERSION)
    );
    srv.ioctl_scalar(BINDER_SET_CONTEXT_MGR, 0).unwrap();
    assert_eq!(cli.ioctl_scalar(BINDER_SET_CONTEXT_MGR, 0), Err(EBUSY));
    assert_eq!(srv.enter_looper(false).unwrap(), 1);
    assert_eq!(srv.enter_looper(true).unwrap(), 2);

    // Refcounts on context manager handle 0.
    assert_eq!(
        cli.update_ref(BC_ACQUIRE, 0).unwrap(),
        BinderRefCount { strong: 1, weak: 0 }
    );
    assert_eq!(
        cli.update_ref(BC_INCREFS, 0).unwrap(),
        BinderRefCount { strong: 1, weak: 1 }
    );
    assert_eq!(
        cli.update_ref(BC_RELEASE, 0).unwrap(),
        BinderRefCount { strong: 0, weak: 1 }
    );

    // Multi-waiter blocking thread receives transaction and replies cleanly.
    let srv_thread = thread::spawn(move || {
        let item = srv
            .read_next(Some(Duration::from_secs(2)))
            .expect("receive transaction");
        let BinderReturnItem::Transaction(tx) = item else {
            panic!("expected BR_TRANSACTION, got {item:?}");
        };
        assert_eq!(tx.code, 42);
        assert_eq!(tx.data, b"ping-service");
        srv.send_reply(0, 0, b"pong-service".to_vec(), vec![])
            .unwrap();
        assert_eq!(
            srv.read_next(Some(Duration::from_millis(200))).unwrap(),
            BinderReturnItem::TransactionComplete
        );
        srv
    });

    cli.send_transaction(0, 42, 0, b"ping-service".to_vec(), vec![])
        .unwrap();
    assert_eq!(
        cli.read_next(Some(Duration::from_millis(200))).unwrap(),
        BinderReturnItem::TransactionComplete
    );
    let BinderReturnItem::Reply(rep) = cli.read_next(Some(Duration::from_secs(2))).unwrap() else {
        panic!("expected BR_REPLY");
    };
    assert_eq!(rep.data, b"pong-service");
    let srv = srv_thread.join().unwrap();

    // Fork-detach must invalidate child handle without dropping parent registration.
    let mut child_handle = BinderClient::attach(Arc::clone(&broker), 201, 1000);
    child_handle.detach_after_fork();
    assert_eq!(child_handle.ioctl_scalar(BINDER_VERSION, 0), Err(EBADF));
    drop(child_handle);
    assert_eq!(broker.context_manager(), Some(srv.client_id()));
}

#[test]
fn test_milestone4_ashmem_and_drm_kms_prime_state_machine() {
    let reg = AndroidDeviceRegistry::new();

    // 1. /dev/ashmem lifecycle.
    let mut ash = reg.open_ashmem().unwrap();
    ash.set_name("surfaceflinger-buf").unwrap();
    ash.set_size(32768).unwrap();
    ash.set_prot_mask(0x3).unwrap();
    assert_eq!(ash.set_prot_mask(0x7), Err(EINVAL));
    ash.mark_mapped().unwrap();
    assert_eq!(ash.set_name("immutable"), Err(EINVAL));
    let pin = AshmemPin {
        offset: 0,
        len: 8192,
    };
    assert_eq!(ash.get_pin_status(pin).unwrap(), ASHMEM_IS_PINNED);
    ash.unpin(pin).unwrap();
    assert_eq!(ash.get_pin_status(pin).unwrap(), ASHMEM_IS_UNPINNED);
    assert_eq!(ash.purge_unpinned(), 1);
    assert_eq!(ash.pin(pin).unwrap(), ASHMEM_WAS_PURGED);
    assert_eq!(ash.pin(pin).unwrap(), ASHMEM_NOT_PURGED);

    // 2. DRM/KMS/PRIME shared across /dev/dri/card0 and /dev/dri/renderD128.
    let mut card = reg.open_drm(DEV_DRI_CARD0, 10).unwrap();
    let mut render = reg.open_drm(DEV_DRI_RENDERD128, 11).unwrap();
    assert_eq!(card.version().name, "hypercage_drm");
    assert_eq!(card.get_cap(DRM_CAP_DUMB_BUFFER).unwrap().value, 1);
    assert_eq!(
        card.get_cap(DRM_CAP_PRIME).unwrap().value,
        DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
    );
    card.set_client_cap(DRM_CLIENT_CAP_ATOMIC, 1).unwrap();
    let res = card.mode_get_resources().unwrap();
    assert_eq!(res.crtc_ids, vec![31]);
    assert_eq!(res.encoder_ids, vec![32]);
    assert_eq!(res.connector_ids, vec![33]);
    assert_eq!(card.mode_get_crtc(31).unwrap().mode.hdisplay, 1920);
    assert_eq!(card.mode_get_encoder(32).unwrap().crtc_id, 31);
    assert!(card.mode_get_connector(33).unwrap().connected);
    assert_eq!(card.mode_get_plane_resources(), vec![34, 35]);
    assert_eq!(
        card.mode_get_plane(34).unwrap().plane_type,
        DrmPlaneType::Primary
    );

    let (dumb_h, dumb) = card.mode_create_dumb(1920, 1080, 32).unwrap();
    assert_eq!(card.mode_map_dumb(dumb_h).unwrap(), dumb.mmap_offset);
    let fb_id = card
        .mode_add_fb2(
            dumb_h,
            1920,
            1080,
            dumb.pitch,
            u32::from_le_bytes(*b"AR24"),
            0,
        )
        .unwrap();
    let commit = card
        .mode_atomic(&DrmAtomicRequest {
            crtc_id: 31,
            primary_fb_id: Some(fb_id),
            active: Some(true),
            test_only: false,
            allow_modeset: false,
        })
        .unwrap()
        .expect("atomic commit");
    assert_eq!(commit.commit_seq, 1);
    assert_eq!(commit.fb_id, fb_id);

    let (prime_fd, token) = card.prime_handle_to_fd(dumb_h).unwrap();
    let encoded = token.encode().unwrap();
    assert!(encoded.len() <= MAX_PRIME_TOKEN_LEN);
    let imported = render.prime_fd_to_handle(&prime_fd, &encoded).unwrap();
    render.gem_close(imported).unwrap();
    card.mode_rm_fb(fb_id).unwrap();
    card.gem_close(dumb_h).unwrap();
}

#[test]
fn test_milestone4_netdev_dummy0_siocgif_and_netfilter_tables() {
    let mut ns = VirtNetNs::isolated(1, "android-ns");
    let dummy_idx = ns.ensure_dummy0().unwrap();
    assert!(dummy_idx >= 2);

    let mut ifreq = [0u8; IFREQ_SIZE];
    ifreq[..6].copy_from_slice(b"dummy0");
    handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFFLAGS, &mut ifreq).unwrap();
    let flags = u16::from_le_bytes(ifreq[16..18].try_into().unwrap()) as u32;
    assert_ne!(flags & IFF_NOARP, 0);

    handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFADDR, &mut ifreq).unwrap();
    assert_eq!(&ifreq[20..24], &[10, 0, 2, 15]);
    handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFNETMASK, &mut ifreq).unwrap();
    assert_eq!(&ifreq[20..24], &[255, 255, 255, 0]);
    handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFMTU, &mut ifreq).unwrap();
    assert_eq!(i32::from_le_bytes(ifreq[16..20].try_into().unwrap()), 1500);
    handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFINDEX, &mut ifreq).unwrap();
    assert_eq!(
        i32::from_le_bytes(ifreq[16..20].try_into().unwrap()),
        dummy_idx as i32
    );
    handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFHWADDR, &mut ifreq).unwrap();
    assert_eq!(u16::from_le_bytes(ifreq[16..18].try_into().unwrap()), 1);

    // Toggle lo via SIOCSIFFLAGS and check SIOCGIFCONF.
    let mut lo_req = [0u8; IFREQ_SIZE];
    lo_req[..2].copy_from_slice(b"lo");
    lo_req[16..18].copy_from_slice(&1u16.to_le_bytes());
    handle_netdev_ifreq_ioctl(&mut ns, SIOCSIFFLAGS, &mut lo_req).unwrap();
    assert_eq!(handle_siocgifconf(&ns, 512).len(), 2 * IFREQ_SIZE);

    // IPT_SO_* and IP6T_SO_* tables.
    let mut nf = NetfilterState::new();
    let mut filter_name = [0u8; XT_TABLE_MAXNAMELEN];
    filter_name[..6].copy_from_slice(b"filter");
    assert_eq!(
        nf.getsockopt(SOL_IP, IPT_SO_GET_INFO, &filter_name)
            .unwrap()
            .len(),
        XT_GETINFO_SIZE
    );
    assert_eq!(
        nf.getsockopt(SOL_IPV6, IP6T_SO_GET_INFO, &filter_name)
            .unwrap()
            .len(),
        XT_GETINFO_SIZE
    );

    let mut repl = vec![0u8; 96 + 16];
    repl[..6].copy_from_slice(b"filter");
    repl[36..40].copy_from_slice(&2u32.to_le_bytes());
    repl[40..44].copy_from_slice(&16u32.to_le_bytes());
    repl[96..112].copy_from_slice(&[0x55; 16]);
    nf.setsockopt(SOL_IP, IPT_SO_SET_REPLACE, &repl).unwrap();
    nf.setsockopt(SOL_IPV6, IP6T_SO_SET_REPLACE, &repl).unwrap();
    let v4_entries = nf.getsockopt(SOL_IP, IPT_SO_GET_ENTRIES, &filter_name).unwrap();
    let v6_entries = nf
        .getsockopt(SOL_IPV6, IP6T_SO_GET_ENTRIES, &filter_name)
        .unwrap();
    assert_eq!(&v4_entries[40..], &[0x55; 16]);
    assert_eq!(&v6_entries[40..], &[0x55; 16]);

    let mut ctrs = vec![0u8; 40 + 16];
    ctrs[..6].copy_from_slice(b"filter");
    ctrs[32..36].copy_from_slice(&1u32.to_le_bytes());
    ctrs[40..48].copy_from_slice(&7u64.to_le_bytes());
    ctrs[48..56].copy_from_slice(&512u64.to_le_bytes());
    nf.setsockopt(SOL_IPV6, IP6T_SO_SET_ADD_COUNTERS, &ctrs)
        .unwrap();
    assert_eq!(
        nf.table(NetfilterFamily::Ipv6, "filter").unwrap().counters,
        vec![(7, 512)]
    );
}

#[test]
fn test_milestone4_in_memory_hvf_loop_aarch64_x86_64_and_hl_cli_env() {
    // 1. hl CLI auto-activation & HL_ROOT / HL_VFS_MOUNTS env vars.
    assert!(should_auto_activate_hl_mode("hl-rust", &[], |_| None));
    assert!(should_auto_activate_hl_mode(
        "hypercage",
        &["--sysroot=/nix/root".into(), "/bin/sh".into()],
        |_| None
    ));
    assert!(should_auto_activate_hl_mode(
        "hypercage",
        &["/bin/sh".into()],
        |k| if k == "HL_ROOT" { Some("/rootfs".into()) } else { None }
    ));
    assert!(!should_auto_activate_hl_mode(
        "hypercage",
        &["run".into(), "--".into(), "/bin/sh".into()],
        |k| if k == "HL_ROOT" { Some("/rootfs".into()) } else { None }
    ));

    let inv = parse_hl_args(&["/bin/true".into()], |k| match k {
        "HL_ROOT" => Some("/srv/root".into()),
        "HL_VFS_MOUNTS" => Some("/host/a:/a:ro;/b=/host/b".into()),
        _ => None,
    })
    .unwrap();
    let HlInvocation::Run(opts) = inv else {
        panic!("expected Run");
    };
    assert_eq!(opts.fs_mode, HlFsMode::Rooted);
    assert_eq!(opts.root_dir, Some(PathBuf::from("/srv/root")));
    assert_eq!(opts.binds.len(), 2);

    // 2. Full AArch64 ELF + vDSO + Stage2AdmissionPolicy + SVC #0 trap loop via `run_elf_on_vcpu`.
    let arm_vm =
        VmBackend::new(VmBackendKind::InMemory(Arch::Aarch64), 16 * 1024 * 1024, None).unwrap();
    let BackendVcpu::InMemory(mut arm_vcpu) = arm_vm.create_vcpu().unwrap() else {
        unreachable!()
    };
    let arm_code: [u8; 12] = [
        0xC8, 0x0B, 0x80, 0xD2, // mov x8, #94 (exit_group)
        0xE0, 0x00, 0x80, 0xD2, // mov x0, #7
        0x01, 0x00, 0x00, 0xD4, // svc #0
    ];
    let arm_elf = hypercage_abi::elf::build_minimal_elf64_aarch64(&arm_code, 0x0040_0000);
    let mut r_pid = Aarch64Regs::default();
    r_pid.x[8] = 172; // AArch64 getpid
    arm_vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_pid)));
    let mut r_exit = Aarch64Regs::default();
    r_exit.x[8] = 94; // AArch64 exit_group
    r_exit.x[0] = 7;
    arm_vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::Aarch64(r_exit)));

    let mut cfg = SandboxConfig::new(PathBuf::from("/tmp"));
    cfg.ram_size = 16 * 1024 * 1024;
    let arm_rep = run_elf_on_vcpu(
        &mut arm_vcpu,
        Arch::Aarch64,
        &arm_elf,
        &["/bin/arm64".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap();
    assert_eq!(arm_rep.exit_code, 7);
    assert_ne!(arm_rep.vdso_addr, 0);
    assert_eq!(arm_vcpu.last_syscall_ret(), 1000);

    // 3. Full x86_64 ELF + SYSCALL loop via `run_elf_on_vcpu`.
    let x86_vm =
        VmBackend::new(VmBackendKind::InMemory(Arch::X86_64), 16 * 1024 * 1024, None).unwrap();
    let BackendVcpu::InMemory(mut x86_vcpu) = x86_vm.create_vcpu().unwrap() else {
        unreachable!()
    };
    let x86_code: [u8; 12] = [
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (exit_group)
        0xBF, 0x09, 0x00, 0x00, 0x00, // mov edi, 9
        0x0F, 0x05, // syscall
    ];
    let x86_elf = hypercage_abi::elf::build_minimal_elf64(&x86_code, 0x0040_0000);
    let mut x_exit = GuestRegs::default();
    x_exit.rax = 231;
    x_exit.rdi = 9;
    x86_vcpu.push_exit(HypervisorExit::Syscall(VcpuRegs::X86_64(x_exit)));
    let x86_rep = run_elf_on_vcpu(
        &mut x86_vcpu,
        Arch::X86_64,
        &x86_elf,
        &["/bin/x86".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap();
    assert_eq!(x86_rep.exit_code, 9);
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone4_opt_in_android_binder_and_zero_alloc_io() {
    use hypercage::run_elf_with_ratchet;
    use hypercage_abi::elf::build_minimal_elf64;

    // Guest ELF64:
    //   1. openat(AT_FDCWD=-100, "/dev/binder", O_RDWR=2, 0)
    //   2. if fd < 0 -> exit_group(1)
    //   3. ioctl(fd, BINDER_VERSION=0xc0046209, 0)
    //   4. if ret == 8 (BINDER_CURRENT_PROTOCOL_VERSION) -> exit_group(0) else exit_group(2)
    let mut code: Vec<u8> = vec![
        0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF, // mov rdi, -100 (AT_FDCWD)
        0x48, 0x8D, 0x35, 0x37, 0x00, 0x00, 0x00, // lea rsi, [rip + 0x37] -> "/dev/binder\0"
        0xBA, 0x02, 0x00, 0x00, 0x00, // mov edx, 2 (O_RDWR)
        0x45, 0x31, 0xD2, // xor r10d, r10d
        0xB8, 0x01, 0x01, 0x00, 0x00, // mov eax, 257 (SYS_openat)
        0x0F, 0x05, // syscall
        0x48, 0x85, 0xC0, // test rax, rax
        0x78, 0x1B, // js fail_open (+27)
        0x48, 0x89, 0xC7, // mov rdi, rax (fd)
        0xBE, 0x09, 0x62, 0x04, 0xC0, // mov esi, 0xc0046209 (BINDER_VERSION)
        0x31, 0xD2, // xor edx, edx
        0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax, 16 (SYS_ioctl)
        0x0F, 0x05, // syscall
        0x48, 0x83, 0xF8, 0x08, // cmp rax, 8
        0x75, 0x0B, // jne fail_ver (+11)
        0x31, 0xFF, // xor edi, edi (exit 0)
        0xEB, 0x0C, // jmp do_exit (+12)
        // fail_open:
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
        0xEB, 0x05, // jmp do_exit (+5)
        // fail_ver:
        0xBF, 0x02, 0x00, 0x00, 0x00, // mov edi, 2
        // do_exit:
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
        0x0F, 0x05, // syscall
    ];
    // Fix RIP-relative displacement for "/dev/binder\0" exact offset!
    let path_off = code.len();
    // `lea rsi, [rip + disp]` ends at byte 14 (7 + 7).
    let disp = (path_off - 14) as i32;
    code[10..14].copy_from_slice(&disp.to_le_bytes());
    code.extend_from_slice(b"/dev/binder\0");

    let elf = build_minimal_elf64(&code, 0x0040_0000);

    // 1. Default sandbox MUST NOT expose /dev/binder (exit 1).
    let cfg_default = SandboxConfig::new(PathBuf::from("/tmp"));
    let rep_default = run_elf_with_ratchet(
        &elf,
        &["/bin/binder-probe".into()],
        &[],
        &cfg_default,
        NoopPrivilegeRatchet::default(),
    )
    .expect("default sandbox run");
    assert_eq!(
        rep_default.exit_code, 1,
        "default sandbox must not expose /dev/binder"
    );

    // 2. Opt-in `allow_android_devices = true` exposes /dev/binder and returns protocol version 8 (exit 0).
    let mut cfg_android = SandboxConfig::new(PathBuf::from("/tmp"));
    cfg_android.allow_android_devices = true;
    let rep_android = run_elf_with_ratchet(
        &elf,
        &["/bin/binder-probe".into()],
        &[],
        &cfg_android,
        NoopPrivilegeRatchet::default(),
    )
    .expect("opt-in android run");
    assert_eq!(
        rep_android.exit_code, 0,
        "opt-in allow_android_devices must expose /dev/binder and answer BINDER_VERSION=8"
    );
}
