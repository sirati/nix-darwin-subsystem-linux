#![forbid(unsafe_code)]

//! Milestone 6E (PO Track D Wave D4 + Wave 96.4 RC #13) regression & KVM E2E test suite:
//! 1. Concurrent 8-thread `StdBackingFile::read_at`/`write_at` on cloned `File` (zero OFD offset drift).
//! 2. Decentralized multi-process `DaemonSocket` + `RemoteFuseClient` + `FuseDaemonSocketListener`
//!    opening > 1,500 concurrent passthrough files with direct daemon-to-client `SCM_RIGHTS` FD
//!    handoff, zero central broker backing FDs, and immediate `-ENOTCONN` on daemon exit.
//! 3. Wave 96.4 RC #13 regression test: root-owned sysroot (`root_owner_uid == Some(0)`),
//!    host `euid != 0`, `--isolated` unprivileged guest `uid=1000` creating, reading/writing,
//!    and `MAP_SHARED`-mapping files in `/dev/shm` with mode `0o1777` virtualized while the
//!    host backing directory stays strictly `0o700`.
//! 4. `HvfForkSnapshot` round-trip serialization test for `fuse_daemon_mounts` + `SeatbeltPolicy`
//!    allowlisting of `fuse_daemon_socket_dir` and `daemon_socket_mounts`.

use std::fs::{OpenOptions, Permissions};
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use hypercage::hvf_fork::{ForkFuseDaemonMount, HvfForkContainerState, HvfForkSnapshot};
use hypercage::{
    attach_remote_fuse_mount, build_seatbelt_policy_for_sandbox, create_private_fuse_socket_dir,
    FuseBroker, FuseDaemonSocketListener, FuseMountEndpoint, SandboxConfig,
};
use hypercage_abi::errno::{EACCES, ENOENT, EPERM};
use hypercage_abi::hypervisor::Aarch64Regs;
use hypercage_abi::syscall::{
    AT_FDCWD, AT_REMOVEDIR, O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR, O_TRUNC, R_OK, W_OK, X_OK,
};
use hypercage_fuse::abi::{
    FuseAttr, FuseAttrOut, FuseEntryOut, FuseInHeader, FuseInitOut, FuseOpcode, FuseOpenOut,
    FuseOutHeader, FOPEN_PASSTHROUGH, FUSE_INIT_EXT, FUSE_KERNEL_MINOR_VERSION,
    FUSE_KERNEL_VERSION, FUSE_PASSTHROUGH, FUSE_PASSTHROUGH_V2, FUSE_ROOT_ID,
};
use hypercage_fuse::passthrough::{
    BackingFile, PassthroughTable, StdBackingFile, MAX_BACKING_IDS, MAX_PROCESS_SCALED_BACKING_IDS,
    SEEK_CUR, SEEK_END, SEEK_SET,
};
use hypercage_fuse::{errno as fuse_errno, FuseCapabilities, FuseError, FuseTransport, FuseVfs};
use hypercage_host_security::SeatbeltPolicy;
use hypercage_kernel::virtfs::UserNsState;
use hypercage_kernel::{FuseCharDevice, JailedFs, ProcSnapshot, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hc_m6e_{tag}_{}_{seq}",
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

fn make_fuse_reply(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + body.len()) as u32,
        error,
        unique,
    }
    .encode_into(&mut out);
    out.extend_from_slice(body);
    out
}

#[test]
fn milestone6e_std_backing_file_8_thread_zero_offset_drift() {
    let tmp = TempDir::new("std_backing_8t");
    let path = tmp.path().join("striped.bin");

    const THREADS: usize = 8;
    const STRIPE: usize = 4096;
    std::fs::write(&path, vec![0u8; THREADS * STRIPE]).unwrap();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut sibling = file.try_clone().unwrap();
    sibling.seek(SeekFrom::Start(333)).unwrap();

    let backing = Arc::new(StdBackingFile::new(file));
    let mut joins = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let b = Arc::clone(&backing);
        joins.push(thread::spawn(move || {
            let marker = 0x40u8.wrapping_add(tid as u8);
            let write_buf = vec![marker; STRIPE];
            let off = (tid * STRIPE) as u64;
            for _ in 0..64 {
                assert_eq!(b.write_at(off, &write_buf).unwrap(), STRIPE);
                let mut read_buf = vec![0u8; STRIPE];
                assert_eq!(b.read_at(off, &mut read_buf).unwrap(), STRIPE);
                assert!(read_buf.iter().all(|&byte| byte == marker));
            }
        }));
    }
    for j in joins {
        j.join().unwrap();
    }

    assert_eq!(
        sibling.stream_position().unwrap(),
        333,
        "FileExt::read_at/write_at must never disturb shared OFD offset"
    );
    assert_eq!(backing.lseek(0, SEEK_SET).unwrap(), 0);
    assert_eq!(
        backing.lseek(0, SEEK_END).unwrap(),
        (THREADS * STRIPE) as u64
    );
    assert_eq!(
        backing.lseek(0, SEEK_CUR),
        Err(FuseError::Errno(fuse_errno::EINVAL))
    );
}

#[test]
fn milestone6e_passthrough_table_process_scaled_and_rlimit_budget() {
    assert_eq!(
        PassthroughTable::new_process_scaled(0).max_backing_ids(),
        MAX_BACKING_IDS
    );
    assert_eq!(
        PassthroughTable::new_process_scaled(4096).max_backing_ids(),
        4096
    );
    assert_eq!(
        PassthroughTable::new_process_scaled(usize::MAX).max_backing_ids(),
        MAX_PROCESS_SCALED_BACKING_IDS
    );
    assert_eq!(
        PassthroughTable::scale_budget_from_nofile(512),
        MAX_BACKING_IDS
    );
    assert_eq!(PassthroughTable::scale_budget_from_nofile(8192), 3968);

    let dev = FuseCharDevice::new_session_with_nofile(16_384);
    assert_eq!(dev.passthrough().max_backing_ids(), 8064);
}

#[test]
fn milestone6e_daemon_socket_1536_passthrough_files_zero_broker_fds_and_enotconn() {
    // Raise host RLIMIT_NOFILE so opening > 1500 concurrent client passthrough FDs succeeds.
    let effective_nofile = hypercage_sys::raise_nofile_limit(65_536);
    assert!(
        effective_nofile >= 4096,
        "expected raised RLIMIT_NOFILE >= 4096, got {effective_nofile}"
    );

    let tmp = TempDir::new("daemon_sock_1536");
    let backing_path = tmp.path().join("payload.bin");
    std::fs::write(&backing_path, b"HYPERCAGE_M6E_DIRECT_SCM_RIGHTS_PASSTHROUGH").unwrap();

    // Daemon VMM owns its own process-scaled PassthroughTable + FuseTransport locally.
    let transport = Arc::new(FuseTransport::new());
    let daemon_passthrough = Arc::new(PassthroughTable::new_process_scaled(4096));
    let backing_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&backing_path)
        .unwrap();
    let backing_id = daemon_passthrough
        .backing_open(Arc::new(StdBackingFile::new(backing_file)), 0)
        .unwrap();
    let daemon_vfs = Arc::new(FuseVfs::new(
        Arc::clone(&transport),
        Arc::clone(&daemon_passthrough),
        hypercage_fuse::FuseVfsConfig::default(),
    ));

    // Bind per-mount AF_UNIX DaemonSocket inside a 0o700 UID-verified directory.
    let sock_dir = create_private_fuse_socket_dir().expect("create 0o700 fuse socket dir");
    let dir_meta = std::fs::symlink_metadata(&sock_dir).unwrap();
    assert_eq!(dir_meta.mode() & 0o777, 0o700);
    let listener = FuseDaemonSocketListener::bind(
        &sock_dir,
        "/mnt/decentralized",
        Arc::clone(&transport),
        Arc::clone(&daemon_passthrough),
        &daemon_vfs,
    )
    .expect("bind FuseDaemonSocketListener");
    let sock_meta = std::fs::symlink_metadata(listener.socket_path()).unwrap();
    assert_eq!(sock_meta.mode() & 0o777, 0o600);

    // Spawn mock FUSE daemon serving FUSE_INIT + LOOKUP + GETATTR + OPEN(FOPEN_PASSTHROUGH) + RELEASE.
    let t_daemon = Arc::clone(&transport);
    let next_fh = Arc::new(AtomicU64::new(1));
    let next_fh_bg = Arc::clone(&next_fh);
    let daemon_thread = thread::spawn(move || {
        while let Ok(pkt) = t_daemon.dev_read_vec() {
            let hdr = FuseInHeader::decode(&pkt[..FuseInHeader::SIZE]).unwrap();
            let body = &pkt[FuseInHeader::SIZE..];
            let reply = match FuseOpcode::from_u32(hdr.opcode) {
                Some(FuseOpcode::Init) => {
                    let caps = FuseCapabilities(
                        FUSE_INIT_EXT | FUSE_PASSTHROUGH | FUSE_PASSTHROUGH_V2,
                    );
                    let (flags, flags2) = caps.to_wire();
                    let out = FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: FUSE_KERNEL_MINOR_VERSION,
                        max_readahead: 128 * 1024,
                        flags,
                        max_background: 16,
                        congestion_threshold: 12,
                        max_write: 128 * 1024,
                        time_gran: 1,
                        max_pages: 32,
                        map_alignment: 0,
                        flags2,
                        max_stack_depth: 2,
                        request_timeout: 0,
                        unused: [0; 11],
                    };
                    make_fuse_reply(hdr.unique, 0, &out.to_bytes())
                }
                Some(FuseOpcode::Getattr) => {
                    let attr = if hdr.nodeid == FUSE_ROOT_ID {
                        FuseAttr {
                            ino: FUSE_ROOT_ID,
                            size: 4096,
                            mode: 0o040755,
                            nlink: 2,
                            ..Default::default()
                        }
                    } else {
                        FuseAttr {
                            ino: hdr.nodeid,
                            size: 43,
                            mode: 0o100644,
                            nlink: 1,
                            ..Default::default()
                        }
                    };
                    let out = FuseAttrOut {
                        attr_valid: 60,
                        attr_valid_nsec: 0,
                        dummy: 0,
                        attr,
                    };
                    make_fuse_reply(hdr.unique, 0, &out.to_bytes())
                }
                Some(FuseOpcode::Lookup) => {
                    let name = std::str::from_utf8(body)
                        .unwrap_or("")
                        .trim_end_matches('\0');
                    if name == "data.bin" {
                        let out = FuseEntryOut {
                            nodeid: 42,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: FuseAttr {
                                ino: 42,
                                size: 43,
                                mode: 0o100644,
                                nlink: 1,
                                ..Default::default()
                            },
                        };
                        make_fuse_reply(hdr.unique, 0, &out.to_bytes())
                    } else {
                        make_fuse_reply(hdr.unique, -fuse_errno::ENOENT, &[])
                    }
                }
                Some(FuseOpcode::Open) => {
                    let fh = next_fh_bg.fetch_add(1, Ordering::Relaxed);
                    let out = FuseOpenOut {
                        fh,
                        open_flags: FOPEN_PASSTHROUGH,
                        backing_id,
                    };
                    make_fuse_reply(hdr.unique, 0, &out.to_bytes())
                }
                Some(FuseOpcode::Release) => make_fuse_reply(hdr.unique, 0, &[]),
                _ => make_fuse_reply(hdr.unique, -fuse_errno::ENOSYS, &[]),
            };
            if t_daemon.dev_write(&reply).is_err() {
                break;
            }
        }
    });

    // Client VMM attaches strictly via `DaemonSocket` + `RemoteFuseClient` (no shared FuseTransport!).
    let client_broker = FuseBroker::new();
    let client_vfs = attach_remote_fuse_mount(
        &client_broker,
        "/mnt/decentralized",
        listener.socket_path().to_path_buf(),
        0,
    )
    .expect("attach_remote_fuse_mount");
    assert!(client_vfs.is_remote());
    assert!(matches!(
        client_broker.mount_table().get_endpoint("/mnt/decentralized"),
        Some(FuseMountEndpoint::DaemonSocket { .. })
    ));

    let session = client_vfs
        .wait_for_session(std::time::Duration::from_secs(5))
        .expect("remote FUSE_INIT");
    assert!(session.passthrough);

    let (resolved_vfs, entry) = client_broker
        .lookup_path("/mnt/decentralized/data.bin")
        .expect("lookup via DaemonSocket");
    assert!(Arc::ptr_eq(&resolved_vfs, &client_vfs));
    assert_eq!(entry.nodeid, 42);

    // Open > 1,500 concurrent passthrough files directly over DaemonSocket SCM_RIGHTS!
    const CONCURRENT_OPEN: usize = 1536;
    let mut handles = Vec::with_capacity(CONCURRENT_OPEN);
    for _ in 0..CONCURRENT_OPEN {
        let h = client_vfs.open(42, 0).expect("open passthrough via DaemonSocket");
        assert!(h.is_passthrough());
        assert!(h.has_local_backing());
        handles.push(h);
    }

    // Zero backing FDs stored in any central broker / client PassthroughTable!
    assert_eq!(
        client_vfs.passthrough().active_count(),
        0,
        "client/central broker PassthroughTable must hold ZERO backing FDs"
    );
    assert_eq!(
        daemon_passthrough.active_count(),
        1,
        "daemon holds only its single local backing entry"
    );

    // Verify zero-roundtrip direct passthrough reads across all 1,536 concurrent handles!
    let daemon_reqs_before_reads = transport.metrics_snapshot().total_daemon_requests;
    for idx in [0usize, 1, 512, 1024, 1500, CONCURRENT_OPEN - 1] {
        let bytes = client_vfs
            .read(&handles[idx], 0, 64)
            .expect("direct passthrough read");
        assert_eq!(bytes, b"HYPERCAGE_M6E_DIRECT_SCM_RIGHTS_PASSTHROUGH");
    }
    assert_eq!(
        transport.metrics_snapshot().total_daemon_requests,
        daemon_reqs_before_reads,
        "passthrough reads must incur ZERO daemon round-trips"
    );

    // Release all 1,536 handles cleanly.
    for h in handles {
        client_vfs.release(h).expect("release handle");
    }

    // Simulate daemon exit: stop listener and abort transport; client must immediately get -ENOTCONN!
    listener.stop();
    transport.abort();
    daemon_thread.join().unwrap();

    let err = client_vfs
        .open(42, 0)
        .expect_err("open after daemon exit must fail immediately");
    assert_eq!(err, FuseError::Aborted);
    assert_eq!(err.to_wire_error(), -fuse_errno::ENOTCONN);

    // P2-3: Cached dentries and attributes must ALSO fail immediately with -ENOTCONN after abort!
    let lookup_err = client_vfs
        .lookup(FUSE_ROOT_ID, "file.txt")
        .expect_err("cached lookup after daemon exit must fail immediately");
    assert_eq!(lookup_err, FuseError::Aborted);
    assert_eq!(lookup_err.to_wire_error(), -fuse_errno::ENOTCONN);

    let getattr_err = client_vfs
        .getattr(42, None)
        .expect_err("cached getattr after daemon exit must fail immediately");
    assert_eq!(getattr_err, FuseError::Aborted);
    assert_eq!(getattr_err.to_wire_error(), -fuse_errno::ENOTCONN);

    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn milestone6e_rc13_dev_shm_01777_and_host_euid_dac_with_root_owned_sysroot() {
    let (host_euid, host_egid) = hypercage_sys::host_euid_egid();

    // Pick a real root-owned (or != host_euid) read-only directory on the host as sysroot,
    // mirroring macOS `--sysroot /nix/store/... --isolated` where `root_owner_uid = Some(0)`
    // while `host_euid != 0`.
    let root_owned_sysroot = ["/nix/store", "/usr", "/etc", "/bin"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| {
            p.is_dir()
                && std::fs::metadata(p)
                    .map(|m| m.uid() == 0 && m.uid() != host_euid)
                    .unwrap_or(false)
        });

    let _fallback_tmp;
    let sysroot = if let Some(p) = root_owned_sysroot {
        p
    } else {
        _fallback_tmp = TempDir::new("rc13_fallback_root");
        let p = _fallback_tmp.path().join("ro_sysroot");
        std::fs::create_dir_all(p.join("dev/shm")).unwrap();
        p
    };

    let mut fs = JailedFs::new(&sysroot, false, &[], StdioMode::Capture).expect("JailedFs::new");
    let (_, shm_host_dir, shm_writable) = fs.resolve(AT_FDCWD, "/dev/shm").expect("resolve /dev/shm");
    assert!(shm_writable, "/dev/shm must be auto-backed writable");

    // Host backing directory MUST remain strictly 0o700 owned by host_euid on disk.
    let host_meta = std::fs::symlink_metadata(&shm_host_dir).unwrap();
    assert!(!host_meta.file_type().is_symlink());
    assert!(host_meta.file_type().is_dir());
    assert_eq!(host_meta.uid(), host_euid);
    assert_eq!(host_meta.mode() & 0o777, 0o700);

    // Configure unprivileged `--isolated` guest UID/GID 1000 with zero capabilities and guest DAC on.
    let user_ns = Arc::new(Mutex::new(UserNsState::new(1000, 1000)));
    fs.set_user_ns(Arc::clone(&user_ns));
    let groups = Arc::new(Mutex::new(vec![1000u32]));
    fs.set_guest_cred_sources(1000, 1000, groups, 0);

    let snap_u1000 = ProcSnapshot {
        uid: 1000,
        gid: 1000,
        euid: 1000,
        egid: 1000,
        groups: vec![1000],
        cap_effective: 0,
        ..ProcSnapshot::default()
    };

    // 1. Guest stat("/dev/shm") sees 0:0 mode 0o1777 (sticky world-writable).
    let st_shm = fs
        .stat_path_ex(AT_FDCWD, "/dev/shm", false, &snap_u1000)
        .expect("stat /dev/shm");
    assert_eq!(st_shm.st_uid, 0);
    assert_eq!(st_shm.st_gid, 0);
    assert_eq!(
        st_shm.st_mode & 0o7777,
        0o1777,
        "/dev/shm guest mode must be virtualized as 0o1777"
    );

    // 2. Guest uid=1000 passes access("/dev/shm", R_OK | W_OK | X_OK).
    fs.access_ex(
        AT_FDCWD,
        "/dev/shm",
        R_OK | W_OK | X_OK,
        false,
        &snap_u1000,
    )
    .expect("uid=1000 access(/dev/shm, RWX)");

    // 3. Guest uid=1000 creates, writes, reads, fstats, fchmods, and unlinks a file in /dev/shm.
    let fd = fs
        .openat_with_mode(
            AT_FDCWD,
            "/dev/shm/rc13_probe",
            O_CREAT | O_RDWR,
            0o600,
            0o022,
            &snap_u1000,
        )
        .expect("uid=1000 open(/dev/shm/rc13_probe, O_CREAT|O_RDWR) must not EACCES");
    assert_eq!(fs.write(fd, b"rc13-ok", 0).unwrap(), 7);
    let st_file = fs.fstat(fd).unwrap();
    assert_eq!(st_file.st_uid, 1000);
    assert_eq!(st_file.st_gid, 1000);
    assert_eq!(st_file.st_mode & 0o777, 0o600);
    fs.fchmod(fd, 0o640).expect("owner uid=1000 fchmod");
    fs.close(fd).unwrap();

    // 4. Cross-process file in /dev/shm (host_euid-owned, mode 0o600, NOT in virt_owners)
    //    must remap host_euid -> initial_owner_uid (1000) so uid=1000 can open it!
    let sibling_host_file = shm_host_dir.join("sibling_proc_file");
    std::fs::write(&sibling_host_file, b"from-sibling").unwrap();
    std::fs::set_permissions(&sibling_host_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        std::fs::metadata(&sibling_host_file).unwrap().uid(),
        host_euid
    );
    assert_eq!(
        std::fs::metadata(&sibling_host_file).unwrap().gid(),
        host_egid
    );
    let st_sib = fs
        .stat_path_ex(AT_FDCWD, "/dev/shm/sibling_proc_file", false, &snap_u1000)
        .expect("stat sibling_proc_file");
    assert_eq!(st_sib.st_uid, 1000);
    assert_eq!(st_sib.st_gid, 1000);
    let sib_fd = fs
        .openat_with_mode(
            AT_FDCWD,
            "/dev/shm/sibling_proc_file",
            O_RDWR,
            0,
            0,
            &snap_u1000,
        )
        .expect("uid=1000 open host-euid-owned sibling file in /dev/shm");
    let mut rbuf = [0u8; 16];
    let n = fs.read(sib_fd, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], b"from-sibling");
    fs.close(sib_fd).unwrap();

    // 5. Sticky-bit & chmod ownership checks on /dev/shm:
    //    - uid=1000 cannot chmod /dev/shm (owned by 0:0) -> EPERM.
    assert_eq!(
        fs.fchmodat(AT_FDCWD, "/dev/shm", 0o700, 0),
        Err(EPERM),
        "unprivileged uid=1000 must not chmod root-owned /dev/shm"
    );

    //    - Different unprivileged uid=2000 cannot unlink uid=1000's file in sticky /dev/shm -> EPERM,
    //      and cannot read uid=1000's 0o600 file -> EACCES.
    {
        let mut g = user_ns.lock().unwrap();
        g.ruid = 2000;
        g.euid = 2000;
        g.fsuid = 2000;
        g.rgid = 2000;
        g.egid = 2000;
        g.fsgid = 2000;
    }
    let snap_u2000 = ProcSnapshot {
        uid: 2000,
        gid: 2000,
        euid: 2000,
        egid: 2000,
        groups: vec![2000],
        cap_effective: 0,
        ..ProcSnapshot::default()
    };
    assert_eq!(
        fs.openat_with_mode(
            AT_FDCWD,
            "/dev/shm/sibling_proc_file",
            O_RDWR,
            0,
            0,
            &snap_u2000,
        ),
        Err(EACCES)
    );
    assert_eq!(
        fs.unlinkat(AT_FDCWD, "/dev/shm/rc13_probe", 0),
        Err(EPERM),
        "sticky /dev/shm must block uid=2000 from unlinking uid=1000 file"
    );

    //    - Guest uid=0 CAN create files in /dev/shm and chmod /dev/shm, while keeping host dir 0o700!
    {
        let mut g = user_ns.lock().unwrap();
        g.ruid = 0;
        g.euid = 0;
        g.fsuid = 0;
        g.rgid = 0;
        g.egid = 0;
        g.fsgid = 0;
    }
    fs.sync_cap_effective(u64::MAX);
    let snap_root = ProcSnapshot {
        uid: 0,
        gid: 0,
        euid: 0,
        egid: 0,
        groups: vec![0],
        cap_effective: u64::MAX,
        ..ProcSnapshot::default()
    };
    let rfd = fs
        .openat_with_mode(
            AT_FDCWD,
            "/dev/shm/root_file",
            O_CREAT | O_RDWR,
            0o600,
            0o022,
            &snap_root,
        )
        .expect("uid=0 open in /dev/shm");
    fs.close(rfd).unwrap();
    fs.fchmodat(AT_FDCWD, "/dev/shm", 0o1755, 0)
        .expect("uid=0 chmod /dev/shm");
    let st_after = fs
        .stat_path_ex(AT_FDCWD, "/dev/shm", false, &snap_root)
        .unwrap();
    assert_eq!(st_after.st_mode & 0o7777, 0o1755);
    assert_eq!(
        std::fs::symlink_metadata(&shm_host_dir).unwrap().mode() & 0o777,
        0o700,
        "host /dev/shm backing dir must stay strictly 0o700 on disk even after guest chmod"
    );
}

#[test]
fn milestone6e_hvf_fork_snapshot_fuse_daemon_mounts_and_seatbelt_allowlist() {
    let mut sb_pol = SeatbeltPolicy::vmm_baseline(false);
    sb_pol.allow_unix_socket_bind_dir(PathBuf::from("/tmp/.hc-fd-1234-1-abcdef01"));
    sb_pol.allow_unix_socket_connect_path(PathBuf::from(
        "/tmp/.hc-fd-1234-1-abcdef01/m-1-deadbeef.sock",
    ));

    let mounts = vec![
        ForkFuseDaemonMount {
            mountpoint: "/mnt/app".to_string(),
            socket_path: "/tmp/.hc-fd-1234-1-abcdef01/m-1-deadbeef.sock".to_string(),
            flags: 0x01,
        },
        ForkFuseDaemonMount {
            mountpoint: "/mnt/data".to_string(),
            socket_path: "/tmp/.hc-fd-1234-1-abcdef01/m-2-cafebabe.sock".to_string(),
            flags: 0x02,
        },
    ];

    // Round-trip WITH both `ratchet_policy` (`M6B0`) and `fuse_daemon_mounts` (`M6E0`).
    let snap = HvfForkSnapshot {
        regs: Aarch64Regs::default(),
        child_pid: 42,
        parent_pid: 1,
        parent_host_pid: 999,
        pgid: 1,
        sid: 1,
        uid: 1000,
        gid: 1000,
        ram_size: 64 * 1024 * 1024,
        brk_start: 0x4000_0000,
        brk_current: 0x4001_0000,
        mmap_top: 0x7000_0000,
        vdso_rt_sigreturn_addr: 0,
        vvar_addr: 0,
        child_tid_ptr: 0,
        set_child_tid: false,
        clear_child_tid: false,
        transparent_root: false,
        root_writable: false,
        allow_io_uring: true,
        allow_container_bpf_keyring: true,
        root_dir: "/".to_string(),
        cwd: "/".to_string(),
        exe_path: "/bin/app".to_string(),
        vmas: Vec::new(),
        pages: Vec::new(),
        fds: Vec::new(),
        sigactions: Vec::new(),
        x86_regs: None,
        fs_base: 0,
        container: HvfForkContainerState {
            has_fuse_broker: true,
            ratchet_policy: Some(sb_pol.clone()),
            fuse_daemon_socket_dir: "/tmp/.hc-fd-1234-1-abcdef01".to_string(),
            fuse_daemon_mounts: mounts.clone(),
            ..HvfForkContainerState::default()
        },
    };
    let wire = snap.encode();
    let dec = HvfForkSnapshot::decode(&wire).expect("decode M6B0+M6E0 snapshot");
    assert!(dec.container.has_fuse_broker);
    assert_eq!(dec.container.ratchet_policy, Some(sb_pol));
    assert_eq!(
        dec.container.fuse_daemon_socket_dir,
        "/tmp/.hc-fd-1234-1-abcdef01"
    );
    assert_eq!(dec.container.fuse_daemon_mounts, mounts);

    // Round-trip WITHOUT `ratchet_policy` (`None`) still preserves `fuse_daemon_mounts`.
    let mut snap2 = snap;
    snap2.container.ratchet_policy = None;
    let dec2 = HvfForkSnapshot::decode(&snap2.encode()).expect("decode M6E0-only snapshot");
    assert_eq!(dec2.container.ratchet_policy, None);
    assert_eq!(dec2.container.fuse_daemon_mounts, mounts);

    // Verify `build_seatbelt_policy_for_sandbox` allowlists `fuse_broker` daemon socket dir + paths.
    let sock_dir = create_private_fuse_socket_dir().expect("create private fuse dir");
    let sock_path = sock_dir.join("m-1-12345678.sock");
    let broker = Arc::new(FuseBroker::new());
    broker.set_daemon_socket_dir(sock_dir.clone());
    broker.register_daemon_socket_export("/mnt/fuse", sock_path.clone(), 0);

    let mut cfg = SandboxConfig::sandbox(PathBuf::from("/"));
    cfg.fuse_broker = Some(broker);
    let (pol, profile) =
        build_seatbelt_policy_for_sandbox(&cfg, Path::new("/usr/bin/true")).expect("seatbelt");
    let canon_dir = std::fs::canonicalize(&sock_dir).unwrap_or(sock_dir.clone());
    assert!(
        pol.unix_socket_bind_dirs.contains(&canon_dir),
        "SeatbeltPolicy must allowlist fuse daemon socket bind dir"
    );
    assert!(
        pol.unix_socket_connect_paths
            .iter()
            .any(|p| p.ends_with("m-1-12345678.sock")),
        "SeatbeltPolicy must allowlist fuse daemon socket connect path"
    );
    assert!(profile.as_sbpl().contains("m-1-12345678.sock"));

    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn milestone6e_kvm_isolated_uid1000_dev_shm_create_rw_and_map_shared() {
    use hypercage::{run_elf_live, SandboxConfig};
    use hypercage_kernel::MountSpec;
    use std::process::Command;
    use std::time::Duration;

    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping KVM RC #13 E2E test: /dev/kvm unavailable");
        return;
    }

    let gcc = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .flat_map(|d| ["gcc", "cc", "clang"].into_iter().map(move |n| d.join(n)))
        .find(|cand| cand.is_file())
        .expect("C compiler in PATH");

    let tmp = TempDir::new("kvm_rc13");
    let rootfs = tmp.path().join("ro_rootfs");
    std::fs::create_dir_all(rootfs.join("bin")).unwrap();
    std::fs::create_dir_all(rootfs.join("dev/shm")).unwrap();
    std::fs::create_dir_all(rootfs.join("lib")).unwrap();
    std::fs::create_dir_all(rootfs.join("lib64")).unwrap();
    std::fs::create_dir_all(rootfs.join("usr")).unwrap();

    let src_path = tmp.path().join("rc13_guest.c");
    let bin_path = rootfs.join("bin/rc13_guest");
    let c_src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    struct stat st;
    if (stat("/dev/shm", &st) != 0) { perror("stat /dev/shm"); return 2; }
    if ((st.st_mode & 07777) != 01777) {
        fprintf(stderr, "unexpected /dev/shm mode: %o\n", st.st_mode & 07777);
        return 3;
    }
    if (st.st_uid != 0 || st.st_gid != 0) {
        fprintf(stderr, "unexpected /dev/shm owner: %u:%u\n", st.st_uid, st.st_gid);
        return 4;
    }
    if (access("/dev/shm", R_OK | W_OK | X_OK) != 0) {
        perror("access /dev/shm");
        return 5;
    }
    int fd = open("/dev/shm/m6e_kvm_shm", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) { perror("open /dev/shm/m6e_kvm_shm"); return 6; }
    if (ftruncate(fd, 4096) != 0) { perror("ftruncate"); return 7; }
    char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) { perror("mmap MAP_SHARED"); return 8; }
    const char *msg = "M6E_RC13_SHM_MAP_SHARED_OK";
    memcpy(p, msg, strlen(msg));
    if (msync(p, 4096, MS_SYNC) != 0) { perror("msync"); return 9; }

    char buf[64] = {0};
    ssize_t n = pread(fd, buf, strlen(msg), 0);
    if (n != (ssize_t)strlen(msg) || memcmp(buf, msg, strlen(msg)) != 0) {
        fprintf(stderr, "pread mismatch: n=%zd buf=%s\n", n, buf);
        return 10;
    }
    munmap(p, 4096);
    close(fd);
    if (unlink("/dev/shm/m6e_kvm_shm") != 0) { perror("unlink"); return 11; }
    puts("M6E_KVM_RC13_OK");
    return 0;
}
"#;
    std::fs::write(&src_path, c_src).unwrap();
    let st = Command::new(&gcc)
        .args(["-O2", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("compile rc13_guest");
    assert!(st.success(), "gcc failed");

    let mut cfg = SandboxConfig::sandbox(rootfs.clone());
    cfg.root_writable = false;
    cfg.stdio = StdioMode::Capture;
    cfg.guest_uid = Some(1000);
    cfg.guest_gid = Some(1000);
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.timeout = Some(Duration::from_secs(15));
    cfg.drop_caps = false;
    cfg.apply_initial_host_landlock = false;
    cfg.seccomp_vmm = false;
    for dir in ["/lib", "/lib64", "/usr", "/nix"] {
        let p = PathBuf::from(dir);
        if p.exists() {
            cfg.ro_binds.push(MountSpec {
                host_path: p.clone(),
                guest_path: p,
            });
        }
    }

    let elf = std::fs::read(&bin_path).unwrap();
    let report =
        run_elf_live(&elf, &["/bin/rc13_guest".to_string()], &[], &cfg).expect("run_elf_live");
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&report.captured_stdout),
        String::from_utf8_lossy(&report.captured_stderr)
    );
    assert_eq!(report.exit_code, 0, "guest failed: {out}");
    assert!(out.contains("M6E_KVM_RC13_OK"), "unexpected output: {out}");

    let status_txt = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let vmlck_kb: u64 = status_txt
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmLck:")
                .and_then(|r| r.split_whitespace().next())
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(0);
    assert_eq!(vmlck_kb, 0, "VmLck must remain 0 kB");
}

#[test]
fn milestone6e_p1_1_jailed_fs_getdents64_on_unlinked_directory_returns_enoent() {
    let tmp = TempDir::new("p1_1_deaddir");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(root.join("victim")).unwrap();

    let mut fs = JailedFs::new(&root, true, &[], StdioMode::Capture).expect("JailedFs::new");
    let snap = ProcSnapshot::default();
    let dir_fd = fs
        .openat(AT_FDCWD, "/victim", O_RDONLY | O_DIRECTORY, &snap)
        .expect("open /victim");
    fs.unlinkat(AT_FDCWD, "/victim", AT_REMOVEDIR)
        .expect("rmdir /victim");

    // Linux IS_DEADDIR semantics (LTP getdents02): getdents64 on an unlinked dir FD must return ENOENT.
    assert_eq!(
        fs.getdents64(dir_fd, 4096),
        Err(ENOENT),
        "getdents64 on unlinked directory FD must return ENOENT, not synthetic . / .."
    );
    let _ = fs.close(dir_fd);
}

#[test]
fn milestone6e_p1_2_linux_ro_sysroot_with_root_writable_auto_backs_dev_shm() {
    let tmp = TempDir::new("p1_2_ro_sysroot_rw_flag");
    let ro_root = tmp.path().join("ro_sysroot");
    std::fs::create_dir_all(ro_root.join("dev/shm")).unwrap();
    // Make dev/shm and root read-only (0o555), simulating a read-only or /nix/store sysroot
    // passed to `hypercage hl --sysroot <ro-dir> --isolated` (where SandboxConfig::sandbox()
    // sets root_writable = true).
    std::fs::set_permissions(ro_root.join("dev/shm"), Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&ro_root, Permissions::from_mode(0o555)).unwrap();

    let mut fs = JailedFs::new(&ro_root, true, &[], StdioMode::Capture).expect("JailedFs::new");
    let (_, shm_host_dir, shm_writable) =
        fs.resolve(AT_FDCWD, "/dev/shm").expect("resolve /dev/shm");
    assert!(
        shm_writable,
        "read-only sysroot with root_writable=true must auto-back writable /dev/shm"
    );
    assert_ne!(
        shm_host_dir,
        ro_root.join("dev/shm"),
        "/dev/shm must be backed by ephemeral dir, not read-only sysroot/dev/shm"
    );
    let host_meta = std::fs::symlink_metadata(&shm_host_dir).expect("stat host shm dir");
    assert_eq!(host_meta.mode() & 0o7777, 0o700);

    // Guest uid=1000 must see 0o1777 root-owned /dev/shm and be able to create/unlink files.
    let user_ns = Arc::new(Mutex::new(UserNsState::new(1000, 1000)));
    fs.set_user_ns(Arc::clone(&user_ns));
    let groups = Arc::new(Mutex::new(vec![1000u32]));
    fs.set_guest_cred_sources(1000, 1000, groups, 0);
    let snap_u1000 = ProcSnapshot {
        uid: 1000,
        gid: 1000,
        euid: 1000,
        egid: 1000,
        groups: vec![1000],
        cap_effective: 0,
        ..ProcSnapshot::default()
    };
    let st = fs
        .stat_path_ex(AT_FDCWD, "/dev/shm", false, &snap_u1000)
        .expect("stat /dev/shm");
    assert_eq!(st.st_mode & 0o7777, 0o1777);
    assert_eq!(st.st_uid, 0);
    let fd = fs
        .openat_with_mode(
            AT_FDCWD,
            "/dev/shm/p1_2_probe",
            O_CREAT | O_RDWR | O_TRUNC,
            0o600,
            0o022,
            &snap_u1000,
        )
        .expect("uid=1000 open in auto-backed /dev/shm");
    let _ = fs.close(fd);
    fs.unlinkat(AT_FDCWD, "/dev/shm/p1_2_probe", 0)
        .expect("unlink /dev/shm/p1_2_probe");

    // Restore permissions so TempDir Drop cleans up cleanly.
    let _ = std::fs::set_permissions(&ro_root, Permissions::from_mode(0o755));
    let _ = std::fs::set_permissions(ro_root.join("dev/shm"), Permissions::from_mode(0o755));

    // Also verify a writable container rootfs that already has a writable dev/shm keeps it!
    let rw_root = tmp.path().join("rw_sysroot");
    std::fs::create_dir_all(rw_root.join("dev/shm")).unwrap();
    let rw_fs = JailedFs::new(&rw_root, true, &[], StdioMode::Capture).expect("rw JailedFs::new");
    let (_, rw_shm_host, rw_shm_writable) = rw_fs
        .resolve(AT_FDCWD, "/dev/shm")
        .expect("resolve rw /dev/shm");
    assert!(rw_shm_writable);
    assert_eq!(
        rw_shm_host,
        std::fs::canonicalize(rw_root.join("dev/shm")).unwrap(),
        "existing writable container /dev/shm must be preserved"
    );
}
