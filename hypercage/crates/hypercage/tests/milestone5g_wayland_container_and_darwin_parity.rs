#![forbid(unsafe_code)]

//! Milestone 5G regression & live integration tests covering:
//! 1. Wayland SHM `memfd` + `SCM_RIGHTS` + live `MAP_SHARED` pixel coherence
//!    (and `DarwinUserX86Vcpu` direct host `MAP_SHARED` overlay + `sys_sendmsg` flush).
//! 2. Podman / Nix sandbox container primitives (`unshare(CLONE_NEWUSER|CLONE_NEWNS|
//!    CLONE_NEWPID|CLONE_NEWNET)`, `/proc/self/{setgroups,uid_map,gid_map}`,
//!    `mount(MS_BIND)`, `mount("tmpfs")`, `pivot_root`, `umount2(MNT_DETACH)`,
//!    `chroot`, `PR_SET_CHILD_SUBREAPER`, `setrlimit`/`prlimit64`, `capset`, and
//!    cross-process Darwin `HvfForkSnapshot` container state).
//! 3. Cross-process `eventfd` (`EFD_SEMAPHORE`) across Darwin `fork()` (`eventfd05` /
//!    `eventfd2_03`), `/proc/self/{stat,task/<tid>/stat}` `'S'` state for futex waiters
//!    (`futex_wait03` / `futex_wake02`), `CAP_SYS_RESOURCE` hard-limit raise (`setrlimit01`),
//!    and monotonic `SeatbeltPolicy` self-fork enforcement.

use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypercage::hvf_fork::{HvfForkContainerState, HvfForkSnapshot};
use hypercage_abi::hypervisor::Aarch64Regs;
use hypercage_abi::memory::PagePerms;
use hypercage_abi::ratchet::{FsPathRule, OuterSeccompTightening};
use hypercage_abi::syscall::{
    FUTEX_BITSET_MATCH_ANY, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_WRITE_FILE,
};
use hypercage_host_security::SeatbeltPolicy;
use hypercage_kernel::vfs::JailedFs;
use hypercage_kernel::{
    EventBus, ForkBindMount, ForkFdKind, ForkTmpfsEntry, ForkTmpfsMount, FutexTable, IdMapExtent,
    ProcSnapshot, SetgroupsState, SignalState, StdioMode, UserNsState,
};
use hypercage_sys::{recv_fork_bootstrap, send_fork_bootstrap, ForkBootstrapHeader};

#[test]
fn test_milestone5g_hvf_fork_snapshot_roundtrip_preserves_container_namespaces_and_mounts() {
    let mut uns = UserNsState::new(1000, 1000);
    uns.enter_user_ns();
    uns.setgroups = SetgroupsState::Deny;
    uns.uid_map = Some(vec![IdMapExtent {
        inside_id: 0,
        outside_id: 1000,
        length: 1,
    }]);
    uns.gid_map = Some(vec![IdMapExtent {
        inside_id: 0,
        outside_id: 1000,
        length: 1,
    }]);
    uns.ruid = 0;
    uns.euid = 0;
    uns.suid = 0;
    uns.fsuid = 0;
    uns.rgid = 0;
    uns.egid = 0;
    uns.sgid = 0;
    uns.fsgid = 0;

    let snap = HvfForkSnapshot {
        regs: Aarch64Regs::default(),
        child_pid: 1,
        parent_pid: 0,
        parent_host_pid: 5555,
        pgid: 1,
        sid: 1,
        uid: 0,
        gid: 0,
        ram_size: 64 * 1024 * 1024,
        brk_start: 0x0060_0000,
        brk_current: 0x0061_0000,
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
        root_dir: "/tmp/croot".into(),
        cwd: "/".into(),
        exe_path: "/bin/container_podman_test".into(),
        vmas: vec![(0x0040_0000, 4096, PagePerms::USER_RX, false)],
        pages: Vec::new(),
        fds: Vec::new(),
        sigactions: Vec::new(),
        x86_regs: None,
        fs_base: 0,
        container: HvfForkContainerState {
            parent_view_pid: 4321,
            in_user_ns: true,
            user_ns: uns,
            cap_effective: 0x0020_0000,
            cap_permitted: 0x0020_0000,
            cap_inheritable: 0,
            cap_bounding: 0x0000_01ff_ffff_ffff,
            guest_no_new_privs: true,
            dumpable: 0,
            umask: 0o077,
            bind_mounts: vec![ForkBindMount {
                host_path: "/tmp/csrc".into(),
                guest_path: "/bind_mnt".into(),
                writable: true,
                is_old_root: false,
            }],
            tmpfs_mounts: vec![ForkTmpfsMount {
                mount_point: "/tmp_mnt".into(),
                writable: true,
                entries: vec![
                    ForkTmpfsEntry {
                        path: "/".into(),
                        kind: 0,
                        mode: 0o1777,
                        data: Vec::new(),
                        symlink_target: String::new(),
                    },
                    ForkTmpfsEntry {
                        path: "/ephem.txt".into(),
                        kind: 1,
                        mode: 0o644,
                        data: b"TMPFS_OK\n".to_vec(),
                        symlink_target: String::new(),
                    },
                ],
            }],
            shared_vmas: Vec::new(),
            ..HvfForkContainerState::default()
        },
    };

    let wire = snap.encode();
    let dec = HvfForkSnapshot::decode(&wire).expect("decode CONT snapshot");
    assert_eq!(dec.child_pid, 1);
    assert_eq!(dec.parent_pid, 0);
    assert_eq!(dec.root_dir, "/tmp/croot");
    assert_eq!(dec.container.parent_view_pid, 4321);
    assert!(dec.container.in_user_ns);
    assert!(dec.container.user_ns.active);
    assert_eq!(dec.container.user_ns.setgroups, SetgroupsState::Deny);
    assert_eq!(dec.container.user_ns.uid_map.as_ref().unwrap().len(), 1);
    assert_eq!(dec.container.cap_effective, 0x0020_0000);
    assert!(dec.container.guest_no_new_privs);
    assert_eq!(dec.container.dumpable, 0);
    assert_eq!(dec.container.umask, 0o077);
    assert_eq!(dec.container.bind_mounts.len(), 1);
    assert_eq!(dec.container.bind_mounts[0].guest_path, "/bind_mnt");
    assert_eq!(dec.container.tmpfs_mounts.len(), 1);
    assert_eq!(dec.container.tmpfs_mounts[0].entries.len(), 2);
    assert_eq!(dec.container.tmpfs_mounts[0].entries[1].data, b"TMPFS_OK\n");
}

#[test]
fn test_milestone5g_eventfd_fork_export_import_cross_process_semaphore() {
    let mut parent_fs = JailedFs::new(Path::new("/tmp"), true, &[], StdioMode::Capture)
        .expect("parent JailedFs");
    // EFD_SEMAPHORE = 1
    let efd1 = parent_fs.eventfd2(0, 1).expect("eventfd1");
    let efd2 = parent_fs.eventfd2(0, 1).expect("eventfd2");
    assert_eq!(parent_fs.write(efd1, &1u64.to_le_bytes(), 0).unwrap(), 8);

    let (specs, raw_fds) = parent_fs.export_fork_fd_specs();
    assert!(
        specs
            .iter()
            .any(|s| s.guest_fd == efd1 && s.kind == ForkFdKind::EventFd),
        "EventFd must be exported in fork FD specs"
    );
    let (boot_p, boot_c) = UnixStream::pair().expect("scm pair");
    let hdr = ForkBootstrapHeader {
        child_guest_pid: 5001,
        parent_guest_pid: 5000,
        ram_size: 64 * 1024 * 1024,
        entry_pc: 0x401000,
        initial_sp: 0x7fff0000,
        fd_count: raw_fds.len() as u32,
        flags: 0,
        payload_len: 0,
    };
    send_fork_bootstrap(boot_p.as_raw_fd(), &hdr, &[], &raw_fds).expect("send fork FDs");
    let (_, _, received_files) = recv_fork_bootstrap(boot_c.as_raw_fd()).expect("recv fork FDs");

    let mut child_fs =
        JailedFs::new(Path::new("/tmp"), true, &[], StdioMode::Capture).expect("child JailedFs");
    child_fs.import_fork_fd_specs(&specs, received_files);

    // Child reads the pre-fork value 1 from efd1.
    let mut buf = [0u8; 8];
    assert_eq!(
        child_fs
            .read_interruptible(efd1, 1, &mut buf, || false)
            .unwrap(),
        8
    );
    assert_eq!(u64::from_le_bytes(buf), 1);

    // Regression for LTP `eventfd2_03`: posting 1 then 5 on efd2 from child MUST NOT
    // drain/steal the first 1 out of the shared socketpair!
    assert_eq!(child_fs.write(efd2, &1u64.to_le_bytes(), 0).unwrap(), 8);
    assert_eq!(child_fs.write(efd2, &5u64.to_le_bytes(), 0).unwrap(), 8);

    for _ in 0..6 {
        assert_eq!(
            parent_fs
                .read_interruptible(efd2, 1, &mut buf, || false)
                .unwrap(),
            8
        );
        assert_eq!(u64::from_le_bytes(buf), 1);
    }
}

#[test]
fn test_milestone5g_proc_stat_reports_sleeping_for_futex_waiters() {
    let bus = EventBus::new();
    let signals = Arc::new(SignalState::new(1000, Arc::clone(&bus)));
    let futex = Arc::new(FutexTable::new());
    let futex_t = Arc::clone(&futex);
    let sigs_t = Arc::clone(&signals);

    let handle = std::thread::spawn(move || {
        futex_t.wait(
            || Ok(0),
            0x2000_1000,
            0,
            FUTEX_BITSET_MATCH_ANY,
            Some(Duration::from_secs(2)),
            &sigs_t,
            1001,
            0,
        )
    });

    let dl = Instant::now() + Duration::from_secs(1);
    while !futex.sleeping_tids().contains(&1001) && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        futex.sleeping_tids().contains(&1001),
        "sleeping_tids must report TID 1001 while blocked in futex_wait"
    );

    let mut snap = ProcSnapshot::default();
    snap.pid = 1000;
    snap.live_tids = vec![1000, 1001];
    snap.sleeping_tids = futex.sleeping_tids();
    let vstate = hypercage_kernel::VirtualFsState::default();
    let target = hypercage_kernel::virtfs::lookup_virtual_path(
        Path::new("/proc/self/task/1001/stat"),
        &snap,
        &vstate,
    )
    .expect("/proc/self/task/1001/stat");
    let hypercage_kernel::virtfs::VirtualTarget::ReadOnlyFile(bytes) = target else {
        panic!("expected ReadOnlyFile for /proc/self/task/1001/stat");
    };
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains(") S "),
        "expected sleeping state 'S' in /proc/self/task/1001/stat, got: {text}"
    );

    assert_eq!(futex.wake(0x2000_1000, 1, FUTEX_BITSET_MATCH_ANY), 1);
    assert_eq!(handle.join().unwrap(), 0);
    assert!(!futex.sleeping_tids().contains(&1001));
}

#[test]
fn test_milestone5g_seatbelt_self_fork_exe_monotonic_ratchet() {
    let mut pol = SeatbeltPolicy::vmm_baseline(false);
    pol.self_fork_exe = Some(PathBuf::from("/usr/local/bin/hypercage"));
    pol.restrict_filesystem(&[FsPathRule {
        host_path: PathBuf::from("/tmp/croot"),
        allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
    }]);
    let prof = pol.build_profile().expect("build self-fork seatbelt");
    assert!(prof.as_sbpl().contains("(allow process-fork)"));
    assert!(prof
        .as_sbpl()
        .contains("(allow process-exec* (literal \"/usr/local/bin/hypercage\"))"));
    assert!(prof
        .as_sbpl()
        .contains("(allow file-read* file-write* (subpath \"/tmp/croot\"))"));

    // Tightening DenyExec or StrictComputeOnly monotonically clears `self_fork_exe`.
    pol.tighten(OuterSeccompTightening::DenyExec);
    assert!(pol.self_fork_exe.is_none());
    let prof2 = pol.build_profile().expect("build post-DenyExec seatbelt");
    assert!(prof2.as_sbpl().contains("(deny process-exec*)"));
    assert!(!prof2.as_sbpl().contains("(allow process-fork)"));
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5g_wayland_shm_memfd_scm_rights_and_live_mutation() {
    use hypercage::{run_elf_live, SandboxConfig};
    use hypercage_sys::unix_recvmsg_ancillary;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("hc_m5g_wl_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let sock_path = tmp.join("wayland-m5g");
    let _ = std::fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path).expect("bind mock wayland socket");
    let srv_handle = std::thread::spawn(move || -> Result<(u32, u32), String> {
        let (mut conn, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let mut buf = [0u8; 64];
        let (n, _trunc, mut files, _cred) =
            unix_recvmsg_ancillary(conn.as_raw_fd(), &mut buf, 0)
                .map_err(|e| format!("recvmsg: errno {e}"))?;
        if n == 0 || files.is_empty() {
            return Err(format!("missing payload/fd: n={n} fds={}", files.len()));
        }
        let mut memfd = files.remove(0);
        // Verify commit #1 pixels written to MAP_SHARED memfd BEFORE sendmsg.
        let mut hdr1 = [0u8; 4];
        std::io::Seek::seek(&mut memfd, std::io::SeekFrom::Start(0))
            .map_err(|e| format!("seek1: {e}"))?;
        memfd.read_exact(&mut hdr1).map_err(|e| format!("read1: {e}"))?;
        let px1 = u32::from_le_bytes(hdr1);
        // Reply wl_callback.done(1)
        conn.write_all(&1u32.to_le_bytes())
            .map_err(|e| format!("reply1: {e}"))?;

        // Wait for commit #2 notification after client mutates MAP_SHARED memfd in-place.
        let mut msg2 = [0u8; 4];
        conn.read_exact(&mut msg2)
            .map_err(|e| format!("read commit2: {e}"))?;
        let mut hdr2 = [0u8; 4];
        std::io::Seek::seek(&mut memfd, std::io::SeekFrom::Start(0))
            .map_err(|e| format!("seek2: {e}"))?;
        memfd.read_exact(&mut hdr2).map_err(|e| format!("read2: {e}"))?;
        let px2 = u32::from_le_bytes(hdr2);
        conn.write_all(&2u32.to_le_bytes())
            .map_err(|e| format!("reply2: {e}"))?;
        Ok((px1, px2))
    });

    let src = tmp.join("wl_shm_m5g.c");
    let bin = tmp.join("wl_shm_m5g");
    let c_code = format!(
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#define MUST(m, c) do {{ if (!(c)) {{ fprintf(stderr, "FAIL:%s line=%d errno=%d\n", m, __LINE__, errno); return 1; }} }} while (0)

int main(void) {{
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    MUST("socket", s >= 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, "{}", sizeof(sun.sun_path) - 1);
    MUST("connect", connect(s, (struct sockaddr *)&sun, sizeof(sun)) == 0);

    int mfd = (int)syscall(SYS_memfd_create, "wl-shm-kvm", 1);
    MUST("memfd", mfd >= 0);
    MUST("ftruncate", ftruncate(mfd, 16384) == 0);
    uint32_t *px = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    MUST("mmap", px != MAP_FAILED);
    px[0] = 0xCAFEBABEu;

    uint32_t tag1 = 1;
    struct iovec iov = {{ .iov_base = &tag1, .iov_len = sizeof(tag1) }};
    union {{ char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; }} u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &mfd, sizeof(int));
    MUST("sendmsg_scm_rights", sendmsg(s, &msg, 0) == (ssize_t)sizeof(tag1));

    uint32_t ack1 = 0;
    MUST("recv_ack1", read(s, &ack1, sizeof(ack1)) == 4 && ack1 == 1);

    // Mutate MAP_SHARED memfd in-place and send commit #2 notification (no SCM_RIGHTS).
    px[0] = 0x1337BEEFu;
    uint32_t tag2 = 2;
    MUST("send_commit2", write(s, &tag2, sizeof(tag2)) == 4);
    uint32_t ack2 = 0;
    MUST("recv_ack2", read(s, &ack2, sizeof(ack2)) == 4 && ack2 == 2);

    munmap(px, 16384);
    close(mfd);
    close(s);
    printf("M5G-KVM-WAYLAND-SHM-OK\n");
    return 0;
}}
"#,
        sock_path.display()
    );
    std::fs::write(&src, c_code).expect("write wl_shm_m5g.c");
    assert!(Command::new("gcc")
        .args(["-O2", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .status()
        .expect("gcc")
        .success());
    let elf = std::fs::read(&bin).expect("read elf");
    let mut cfg = SandboxConfig::transparent();
    cfg.stdio = StdioMode::Capture;
    cfg.no_net = false;
    let report = run_elf_live(&elf, &["/wl_shm_m5g".to_string()], &[], &cfg).expect("run_elf_live");
    let srv_res = srv_handle.join().expect("server thread");
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_dir(&tmp);

    assert_eq!(
        report.exit_code,
        0,
        "wl_shm_m5g failed: stdout=[{}] stderr=[{}]",
        String::from_utf8_lossy(&report.captured_stdout),
        String::from_utf8_lossy(&report.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&report.captured_stdout).contains("M5G-KVM-WAYLAND-SHM-OK"));
    let (px1, px2) = srv_res.expect("mock wayland server verified pixels");
    assert_eq!(px1, 0xCAFE_BABE);
    assert_eq!(px2, 0x1337_BEEF);
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5g_podman_nix_container_subreaper_and_rlimit() {
    use hypercage::{run_elf_live, SandboxConfig};
    use std::process::Command;

    const CHILD_ENV: &str = "HYPERCAGE_M5G_CTR_TMPDIR";
    if let Ok(tmp_str) = std::env::var(CHILD_ENV) {
        let tmp = PathBuf::from(tmp_str);
        let src = tmp.join("ctr_m5g.c");
        let bin = tmp.join("ctr_m5g");
        let c_code = format!(
            r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define MUST(m, c) do {{ if (!(c)) {{ fprintf(stderr, "FAIL:%s line=%d errno=%d\n", m, __LINE__, errno); return 1; }} }} while (0)

static int wfile(const char *p, const char *s) {{
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}}

int main(void) {{
    uid_t uid = getuid();
    gid_t gid = getgid();
    MUST("unshare", unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET) == 0);
    MUST("setgroups", wfile("/proc/self/setgroups", "deny\n") == 0);
    char line[64];
    snprintf(line, sizeof(line), "0 %u 1\n", (unsigned)uid);
    MUST("uid_map", wfile("/proc/self/uid_map", line) == 0);
    snprintf(line, sizeof(line), "0 %u 1\n", (unsigned)gid);
    MUST("gid_map", wfile("/proc/self/gid_map", line) == 0);
    MUST("uid0", getuid() == 0 && getgid() == 0);

    // PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER
    MUST("set_subreaper", prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0);
    int sr = 0;
    MUST("get_subreaper", prctl(PR_GET_CHILD_SUBREAPER, &sr, 0, 0, 0) == 0 && sr == 1);

    // CAP_SYS_RESOURCE raise + lower rlimit
    struct rlimit rl;
    MUST("getrlimit", getrlimit(RLIMIT_NOFILE, &rl) == 0);
    struct rlimit lo = {{ 256, 256 }};
    MUST("setrlimit_lo", setrlimit(RLIMIT_NOFILE, &lo) == 0);
    MUST("setrlimit_restore", setrlimit(RLIMIT_NOFILE, &rl) == 0);

    // Bind mount + tmpfs + pivot_root + nested PID 1 child + chroot
    char croot[256], csrc[256], pbuf[320];
    snprintf(croot, sizeof(croot), "%s/croot", "{}");
    snprintf(csrc, sizeof(csrc), "%s/csrc", "{}");
    mkdir(croot, 0755);
    mkdir(csrc, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/oldroot", croot); mkdir(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/bind_mnt", croot); mkdir(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/tmp_mnt", croot); mkdir(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/subjail", croot); mkdir(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/hello.txt", csrc);
    int fd = open(pbuf, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    MUST("hello", fd >= 0 && write(fd, "BIND_OK\n", 8) == 8);
    close(fd);
    snprintf(pbuf, sizeof(pbuf), "%s/subjail/jail.txt", croot);
    fd = open(pbuf, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    MUST("jail", fd >= 0 && write(fd, "JAIL_OK\n", 8) == 8);
    close(fd);

    MUST("bind_self", mount(croot, croot, NULL, MS_BIND | MS_REC, NULL) == 0);
    snprintf(pbuf, sizeof(pbuf), "%s/bind_mnt", croot);
    MUST("bind_src", mount(csrc, pbuf, NULL, MS_BIND, NULL) == 0);
    snprintf(pbuf, sizeof(pbuf), "%s/tmp_mnt", croot);
    MUST("tmpfs", mount("tmpfs", pbuf, "tmpfs", 0, "size=4m") == 0);

    MUST("chdir", chdir(croot) == 0);
    MUST("pivot_root", syscall(SYS_pivot_root, ".", "oldroot") == 0);
    MUST("chdir_root", chdir("/") == 0);
    MUST("umount_old", umount2("/oldroot", MNT_DETACH) == 0);

    pid_t pid = fork();
    MUST("fork", pid >= 0);
    if (pid == 0) {{
        if (getpid() != 1) _exit(10);
        int sr_c = 1;
        if (prctl(PR_GET_CHILD_SUBREAPER, &sr_c, 0, 0, 0) != 0 || sr_c != 0) _exit(11);
        if (chroot("/subjail") != 0 || chdir("/") != 0) _exit(12);
        int jf = open("/jail.txt", O_RDONLY);
        char jb[16] = {{0}};
        if (jf < 0 || read(jf, jb, 8) != 8 || strncmp(jb, "JAIL_OK\n", 8) != 0) _exit(13);
        close(jf);
        _exit(0);
    }}
    int st = 0;
    MUST("waitpid", waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("M5G-KVM-CONTAINER-SUBREAPER-RLIMIT-OK\n");
    return 0;
}}
"#,
            tmp.display(),
            tmp.display()
        );
        std::fs::write(&src, c_code).expect("write ctr_m5g.c");
        assert!(Command::new("gcc")
            .args(["-O2", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
            .status()
            .expect("gcc")
            .success());
        let elf = std::fs::read(&bin).expect("read elf");
        let mut cfg = SandboxConfig::transparent();
        cfg.stdio = StdioMode::Capture;
        cfg.guest_uid = Some(0);
        cfg.guest_gid = Some(0);
        let report = run_elf_live(&elf, &["/ctr_m5g".to_string()], &[], &cfg).expect("run_elf_live");
        assert_eq!(
            report.exit_code,
            0,
            "ctr_m5g failed: stdout=[{}] stderr=[{}]",
            String::from_utf8_lossy(&report.captured_stdout),
            String::from_utf8_lossy(&report.captured_stderr)
        );
        assert!(String::from_utf8_lossy(&report.captured_stdout)
            .contains("M5G-KVM-CONTAINER-SUBREAPER-RLIMIT-OK"));
        assert!(
            report.ratchet.landlock_domains_applied >= 1,
            "pivot_root + umount2(/oldroot) must irrevocably apply outer host Landlock"
        );
        return;
    }

    // Isolate in a child test process because `pivot_root` + `umount2("/oldroot", MNT_DETACH)`
    // irrevocably applies outer host Landlock to the VMM thread/process via `HostPrivilegeRatchet`,
    // which would otherwise confine subsequent tests running in the same `--test-threads=1` binary.
    let tmp = std::env::temp_dir().join(format!("hc_m5g_ctr_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let exe = std::env::current_exe().expect("current test binary");
    let output = Command::new(exe)
        .env(CHILD_ENV, &tmp)
        .args([
            "--exact",
            "test_live_kvm_milestone5g_podman_nix_container_subreaper_and_rlimit",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated milestone5g container subprocess");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        output.status.success(),
        "isolated milestone5g container child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
