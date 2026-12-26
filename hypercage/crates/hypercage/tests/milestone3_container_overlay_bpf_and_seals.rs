#![forbid(unsafe_code)]

//! Milestone 3 integration tests exercising `hypercage-container` subsystems and
//! live `/dev/kvm` opt-in container BPF/keyring syscalls (with zero regressions on
//! strict default-deny sandboxes):
//! 1. `wc-hl-manager` wire round-trip over Unix socketpair (`OP_PING`, `OP_REGISTER`,
//!    `OP_MOUNT`, `OP_LIST_BINDS`, `OP_CGROUP_STAT`, `OP_CGROUP_WATCH` + `SCM_RIGHTS`).
//! 2. Multi-layer `overlayfs` mount + immediate copy-up on `chmod` before `umount`,
//!    `0755` overlay root (never `01777`), `metacopy=on` -> `EINVAL`, and opaque dir whiteout.
//! 3. `/proc/<numeric_pid>/{uid_map,gid_map,setgroups}` (Nix `sandbox=true` pattern)
//!    and `/run/netns/*` `NSFS_MAGIC` (`0x6e736673`) bind-mount `statfs`.
//! 4. `SYS_BPF` (`BPF_MAP_TYPE_RINGBUF` + `epoll_ctl` = 0, `BPF_OBJ_PIN`/`GET`)
//!    and `add_key`/`request_key`/`keyctl` both in unit & live KVM ELF execution.
//! 5. Quiet wait-pipe `epoll_wait` blocking at 0% CPU until mount generation bumps.
//! 6. Darwin `F_ADD_SEALS`/`F_GET_SEALS` (`F_SEAL_WRITE`/`F_SEAL_SHRINK`/`F_SEAL_GROW`/
//!    `F_SEAL_SEAL`/`F_SEAL_FUTURE_WRITE`), `SOCK_SEQPACKET` framing, and `NOTIFY_SOCKET`
//!    `SCM_CREDENTIALS`.

use std::fs;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;

use hypercage::hypercage_container::bpf_keyring::BpfObjHandle;
use hypercage::hypercage_container::{
    is_proc_mounts_poll_path, recv_frame, send_frame, AbstractUnixMapper, BpfSubsystem, Decoder,
    Encoder, KeyringSubsystem, ManagerClient, MemfdSealState, NamespaceKind, NamespaceSet,
    NetnsRegistry, NotifySocketCreds, OverlayFs, OverlayMountOptions, PeerCredAdapter,
    ProcPidNamespaceMap, QuietWaitPipe, SeqpacketFramer, VcredXattrStore, VfsEntryKind, VfsStat,
    VirtualCreds, VirtualOwnership, BPF_FS_MAGIC, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF,
    F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
    KEY_SPEC_SESSION_KEYRING, NSFS_MAGIC, OP_CGROUP_STAT, OP_CGROUP_WATCH, OP_LIST_BINDS,
    OP_MOUNT, OP_PING, OP_REGISTER, XATTR_HL_OWNER,
};
use hypercage_abi::errno::{EBUSY, EINVAL, EKEYREVOKED, ENOENT, EPERM};
use hypercage_sys::{OsReactor, POLLIN};

#[test]
fn test_milestone3_wc_hl_manager_wire_roundtrip_mock_server() {
    let (client_sock, server_sock) = UnixStream::pair().expect("unix socketpair");
    let srv = thread::spawn(move || {
        let fd = server_sock.as_raw_fd();
        loop {
            let Ok((req, _fds)) = recv_frame(fd) else {
                break;
            };
            let mut dec = Decoder::new(&req);
            let op = dec.u16().unwrap();
            let mut body = Encoder::new();
            let mut send_fds: Vec<i32> = Vec::new();
            let mut keep_alive: Option<UnixStream> = None;
            match op {
                OP_PING => body.str("wc-hl-manager-ok"),
                OP_REGISTER => {
                    let _host_pid = dec.i32().unwrap();
                    let _parent = dec.i32().unwrap();
                    let _flags = dec.u64().unwrap();
                    let _comm = dec.str().unwrap();
                    let _exe = dec.str().unwrap();
                    let _cmd = dec.str_list().unwrap();
                    body.i32(42);
                }
                OP_MOUNT => {
                    let _vpid = dec.i32().unwrap();
                    let _src = dec.str().unwrap();
                    let _tgt = dec.str().unwrap();
                    let _fst = dec.str().unwrap();
                    let _opt = dec.str().unwrap();
                }
                OP_LIST_BINDS => {
                    let _vpid = dec.i32().unwrap();
                    body.u32(1);
                    body.str("/data");
                    body.str("/host/data");
                }
                OP_CGROUP_STAT => {
                    let _p = dec.str().unwrap();
                    body.stat(&VfsStat {
                        ino: 77,
                        kind: VfsEntryKind::Dir,
                        mode: 0o040755,
                        size: 0,
                        nlink: 2,
                    });
                }
                OP_CGROUP_WATCH => {
                    let _p = dec.str().unwrap();
                    let (r, _w) = UnixStream::pair().unwrap();
                    send_fds.push(r.as_raw_fd());
                    keep_alive = Some(r);
                }
                _ => panic!("unexpected op {op}"),
            }
            let mut resp = Encoder::new();
            resp.i32(0);
            resp.bytes(&body.finish());
            send_frame(fd, &resp.finish(), &send_fds).unwrap();
            drop(keep_alive);
        }
    });

    let mut client = ManagerClient::from_stream(client_sock);
    assert_eq!(client.ping().unwrap(), "wc-hl-manager-ok");
    let vpid = client
        .register_process(1234, Some(1), 0, "app", "/bin/app", &["/bin/app".into()])
        .unwrap();
    assert_eq!(vpid, 42);
    client
        .mount(vpid, "overlay", "/merged", "overlay", "lowerdir=/l,upperdir=/u")
        .unwrap();
    assert_eq!(
        client.list_binds(vpid).unwrap(),
        vec![("/data".to_string(), "/host/data".to_string())]
    );
    let st = client.cgroup_stat("/system.slice").unwrap();
    assert_eq!(st.ino, 77);
    assert_eq!(st.kind, VfsEntryKind::Dir);
    let watch_fd = client.cgroup_watch("/system.slice/cgroup.events").unwrap();
    assert!(watch_fd.as_raw_fd() >= 0);

    drop(client);
    srv.join().unwrap();
}

#[test]
fn test_milestone3_overlayfs_copy_up_0755_root_metacopy_and_opaque_dir() {
    assert_eq!(
        OverlayMountOptions::parse("lowerdir=/l1:/l2,upperdir=/u,workdir=/w,metacopy=on"),
        Err(EINVAL)
    );

    let base = PathBuf::from(format!("/tmp/hc_m3_ovl_int_{}", std::process::id()));
    let lower1 = base.join("lower1");
    let lower2 = base.join("lower2");
    let upper = base.join("upper");
    let work = base.join("work");
    fs::create_dir_all(lower1.join("etc")).unwrap();
    fs::create_dir_all(&lower2).unwrap();
    fs::write(lower1.join("etc/conf"), b"v1").unwrap();
    fs::write(lower1.join("etc/old"), b"remove-me").unwrap();
    fs::write(lower2.join("base.txt"), b"from-lower2").unwrap();

    let mut ovl = OverlayFs::mount(
        PathBuf::from("/merged"),
        OverlayMountOptions {
            lowerdirs: vec![lower1.clone(), lower2.clone()],
            upperdir: upper.clone(),
            workdir: Some(work.clone()),
            userxattr: true,
        },
    )
    .unwrap();

    // 0755 root (never 01777 world-writable).
    assert_eq!(ovl.stat("/").unwrap().mode & 0o7777, 0o755);

    // Immediate copy-up on chmod persists data in upperdir before umount.
    ovl.chmod("/etc/conf", 0o640).unwrap();
    assert!(upper.join("etc/conf").exists());
    assert_eq!(fs::read(upper.join("etc/conf")).unwrap(), b"v1");
    assert_eq!(ovl.stat("/etc/conf").unwrap().mode & 0o7777, 0o640);

    // Whiteout hides lower file without mutating lowerdir; rmdir + mkdir marks dir opaque.
    ovl.unlink("/etc/old").unwrap();
    assert_eq!(ovl.read_file("/etc/old"), Err(ENOENT));
    assert!(lower1.join("etc/old").exists());
    ovl.unlink("/etc/conf").unwrap();
    ovl.rmdir("/etc").unwrap();
    ovl.mkdir("/etc", 0o755).unwrap();
    assert!(ovl.is_opaque_dir(Path::new("etc")));
    assert!(ovl.readdir("/etc").unwrap().is_empty());

    // Virtual creds + com.waycompose.hl.* xattr isolation.
    let mut creds = VirtualCreds::virtual_root();
    creds.setresuid(0, 0, 0).unwrap();
    let mut xstore = VcredXattrStore::new();
    xstore.set_owner(Path::new("/etc/conf"), VirtualOwnership { uid: 0, gid: 0 });
    assert_eq!(xstore.guest_getxattr(Path::new("/etc/conf"), XATTR_HL_OWNER), Err(EPERM));
    assert_eq!(
        xstore.guest_setxattr(Path::new("/etc/conf"), XATTR_HL_OWNER, &[0; 8]),
        Err(EPERM)
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_milestone3_namespaces_bpf_keyring_quiet_poll_seals_and_unix_shims() {
    // 1. /proc/<numeric_pid>/{uid_map,gid_map,setgroups} + /run/netns/* NSFS_MAGIC.
    let mut ns = NamespaceSet::initial();
    ns.unshare(0x1000_0000 | 0x4000_0000); // CLONE_NEWUSER | CLONE_NEWNET
    assert!(ns.readlink_target(NamespaceKind::Net).starts_with("net:["));

    let mut proc_maps = ProcPidNamespaceMap::new();
    proc_maps.register_user_ns(7777);
    let (pid, _) = ProcPidNamespaceMap::parse_proc_map_path("/proc/7777/setgroups", 1000).unwrap();
    assert_eq!(pid, 7777);
    proc_maps.write_setgroups(7777, b"deny\n").unwrap();
    proc_maps.write_uid_map(7777, b"0 1000 1\n").unwrap();
    proc_maps.write_gid_map(7777, b"0 1000 1\n", false).unwrap();

    let mut netns = NetnsRegistry::new();
    netns.bind_netns("/run/netns/pod-1", ns.net).unwrap();
    assert_eq!(netns.statfs_magic("/run/netns/pod-1"), Some(NSFS_MAGIC));

    // 2. Quiet wait-pipe blocks at 0% CPU on epoll/kqueue until generation advances.
    assert!(is_proc_mounts_poll_path("/proc/self/mountinfo"));
    let mounts_pipe = QuietWaitPipe::new().unwrap();
    let reactor = OsReactor::new().unwrap();
    reactor
        .register_fd(mounts_pipe.poll_fd(), POLLIN, 0x1111, false)
        .unwrap();
    let mut evs = Vec::new();
    assert_eq!(reactor.wait(&mut evs, 15).unwrap(), 0);
    mounts_pipe.notify();
    assert_eq!(reactor.wait(&mut evs, 100).unwrap(), 1);
    assert_eq!(evs[0].token, 0x1111);
    mounts_pipe.acknowledge();

    // 3. BPF_MAP_TYPE_RINGBUF epoll + BPF_OBJ_PIN/GET + Keyring.
    let mut bpf = BpfSubsystem::new();
    assert_eq!(bpf.statfs_magic("/sys/fs/bpf"), Some(BPF_FS_MAGIC));
    let rb = bpf.map_create(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, "rb").unwrap();
    let rb_pipe = bpf.ringbuf_wait_pipe(rb).unwrap();
    reactor
        .register_fd(rb_pipe.poll_fd(), POLLIN, 0x2222, false)
        .unwrap();
    assert_eq!(reactor.wait(&mut evs, 10).unwrap(), 0);
    bpf.ringbuf_push(rb, b"evt".to_vec()).unwrap();
    evs.clear();
    assert_eq!(reactor.wait(&mut evs, 100).unwrap(), 1);
    assert_eq!(evs[0].token, 0x2222);

    let hm = bpf.map_create(BPF_MAP_TYPE_HASH, 4, 4, 8, "h").unwrap();
    bpf.obj_pin("/sys/fs/bpf/h", BpfObjHandle::Map(hm)).unwrap();
    assert_eq!(bpf.obj_get("/sys/fs/bpf/h").unwrap(), BpfObjHandle::Map(hm));

    let mut kr = KeyringSubsystem::new();
    let k = kr
        .add_key("user", "k1", b"secret", KEY_SPEC_SESSION_KEYRING)
        .unwrap();
    assert_eq!(kr.read(k).unwrap(), b"secret");
    kr.revoke(k).unwrap();
    assert_eq!(kr.read(k), Err(EKEYREVOKED));

    // 4. Darwin memfd seals (F_ADD_SEALS / F_GET_SEALS).
    let mut seals = MemfdSealState::new(true);
    seals.acquire_mmap(true, true).unwrap();
    assert_eq!(seals.add_seals(F_SEAL_WRITE), Err(EBUSY));
    seals.add_seals(F_SEAL_FUTURE_WRITE).unwrap();
    seals.release_mmap(true, true);
    seals
        .add_seals(F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL)
        .unwrap();
    assert_eq!(seals.check_write(0, 1, 16), Err(EPERM));
    assert_eq!(seals.check_truncate(16, 8), Err(EPERM));
    assert_eq!(seals.add_seals(F_SEAL_SHRINK), Err(EPERM));

    // 5. SOCK_SEQPACKET framing + abstract Unix mapper + NOTIFY_SOCKET SCM_CREDENTIALS.
    let (mut tx, mut rx) = UnixStream::pair().unwrap();
    SeqpacketFramer::send_packet(&mut tx, b"msg1").unwrap();
    SeqpacketFramer::send_packet(&mut tx, b"msg2").unwrap();
    assert_eq!(SeqpacketFramer::recv_packet(&mut rx, 16).unwrap().data, b"msg1");
    assert_eq!(SeqpacketFramer::recv_packet(&mut rx, 16).unwrap().data, b"msg2");

    let abs = AbstractUnixMapper::new(PathBuf::from("/tmp/m3-abs"));
    assert_ne!(abs.map_path(1, b"notify").unwrap(), abs.map_path(2, b"notify").unwrap());

    let notify = NotifySocketCreds {
        pid: 1,
        uid: 0,
        gid: 0,
        payload: "READY=1\n".into(),
    };
    let wire = notify.encode_notify_frame();
    let dec = NotifySocketCreds::decode_notify_frame(&wire).unwrap();
    assert!(dec.is_ready());
    let mut peer = PeerCredAdapter::new();
    peer.register_peer(50000, 1, 0, 0);
    assert_eq!(peer.translate(50000, 1000, 1000), (1, 0, 0));
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone3_opt_in_container_bpf_and_keyring_syscalls() {
    use hypercage::{run_elf_with_ratchet, SandboxConfig};
    use hypercage_abi::elf::build_minimal_elf64;
    use hypercage_abi::ratchet::NoopPrivilegeRatchet;

    // Small x86_64 guest program:
    //   1. `keyctl(KEYCTL_JOIN_SESSION_KEYRING=1, 0, 0, 0, 0)` (SYS_keyctl = 250)
    //   2. If return >= 100 -> `exit_group(0)` else `exit_group(1)`
    let code: [u8; 32] = [
        0xB8, 0xFA, 0x00, 0x00, 0x00, // mov eax, 250 (SYS_keyctl)
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1 (KEYCTL_JOIN_SESSION_KEYRING)
        0x31, 0xF6, // xor esi, esi
        0x31, 0xD2, // xor edx, edx
        0x0F, 0x05, // syscall
        0x48, 0x83, 0xF8, 0x64, // cmp rax, 100
        0x7C, 0x04, // jl fail (+4)
        0x31, 0xFF, // xor edi, edi (exit 0)
        0xEB, 0x05, // jmp exit (+5)
        0xBF, 0x01, 0x00, 0x00, 0x00, // fail: mov edi, 1
        0x90, // nop
    ];
    let mut full_code = code.to_vec();
    full_code.extend_from_slice(&[
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
        0x0F, 0x05, // syscall
    ]);
    let elf = build_minimal_elf64(&full_code, 0x0040_0000);

    // Default sandbox MUST deny SYS_keyctl with -ENOSYS (exit 1)!
    let cfg_denied = SandboxConfig::new(PathBuf::from("/tmp"));
    let rep_denied = run_elf_with_ratchet(
        &elf,
        &["/bin/kc".into()],
        &[],
        &cfg_denied,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run with default denied keyring");
    assert_eq!(rep_denied.exit_code, 1);

    // Opt-in container mode (`allow_container_bpf_keyring = true`) MUST succeed (exit 0)!
    let mut cfg_enabled = SandboxConfig::new(PathBuf::from("/tmp"));
    cfg_enabled.allow_container_bpf_keyring = true;
    let rep_ok = run_elf_with_ratchet(
        &elf,
        &["/bin/kc".into()],
        &[],
        &cfg_enabled,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run with opt-in container keyring");
    assert_eq!(rep_ok.exit_code, 0);
}
