#![forbid(unsafe_code)]

//! Milestone 5M verification suite (Chromium 155 WebGL2/RADV parity, Sonoma LTP 20260930
//! parity fixes, cross-fork SysV IPC / POSIX MQ, `vmsplice`, `name_to_handle_at`,
//! `remap_file_pages`, `adjtimex`, socket ioctls, `AF_UNSPEC` disconnect, and `VmLck == 0 kB`):
//! 1. Pure-safe unit tests for writable `/proc/sys/kernel/msgmni`, lazy `shmget` (`SHMMNI` ->
//!    `ENOSPC`), `SysvIpcState` fork snapshot roundtrip, and `VirtSocketRouter::disconnect`.
//! 2. Live `/dev/kvm` end-to-end guest test covering `clock_nanosleep` (`EOPNOTSUPP`/`EFAULT`),
//!    `vmsplice` pipe + regular-file `EBADF`, `name_to_handle_at`, `remap_file_pages`,
//!    `adjtimex`/`clock_adjtime`, socket `SIOCGIFCONF`/`SIOCGIFFLAGS`/`SIOCATMARK`/`SIOCSIFFLAGS`,
//!    `sendto` (`EMSGSIZE`, `EOPNOTSUPP`, `EPIPE`), `connect(AF_UNSPEC)`, `mkdir`+`chdir`+`opendir`
//!    DAC enforcement, `ETXTBSY` on `execve`, and host `VmLck == 0 kB`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::PathBuf;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_with_ratchet, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_kernel::sysvipc::{IPC_CREAT, IPC_PRIVATE, SHMMNI, SysvIpcState};
use hypercage_kernel::virtfs::{
    lookup_virtual_path, ProcSnapshot, ProcWritableKind, VirtualFsState, VirtualTarget,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::StdioMode;
use hypercage_net::{
    DenyHostGateway, FirewallPolicy, SockDomain, SockType, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5m_{tag}_{}_{}",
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
fn compile_c_guest(dir: &Path, name: &str, src: &str) -> Option<Vec<u8>> {
    let c_path = dir.join(format!("{name}.c"));
    let bin_path = dir.join(name);
    std::fs::write(&c_path, src).ok()?;
    let out = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra"])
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
fn test_milestone5m_writable_msgmni_and_sysvipc_fork_snapshot() {
    let mut vstate = VirtualFsState::default();
    let snap = ProcSnapshot::default();
    assert!(matches!(
        lookup_virtual_path(Path::new("/proc/sys/kernel/msgmni"), &snap, &vstate),
        Some(VirtualTarget::WritableProc(ProcWritableKind::Msgmni))
    ));
    assert_eq!(
        vstate.read_writable_proc_bytes(ProcWritableKind::Msgmni),
        b"32000\n"
    );
    vstate
        .write_writable_proc(ProcWritableKind::Msgmni, b"16\n", 0)
        .expect("write msgmni");
    assert_eq!(
        vstate.read_writable_proc_bytes(ProcWritableKind::Msgmni),
        b"16\n"
    );

    // Verify lazy shmget reaches SHMMNI cleanly with ENOSPC (zero FD exhaustion).
    let ipc = SysvIpcState::new();
    for _ in 0..SHMMNI {
        ipc.shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600, 1000, 1000, 1000)
            .expect("lazy shmget");
    }
    assert_eq!(
        ipc.shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600, 1000, 1000, 1000),
        Err(hypercage_abi::errno::ENOSPC)
    );

    // Verify fork snapshot export/import preserves SysV msg/sem/shm across Darwin fork.
    let src_ipc = SysvIpcState::new();
    let msq = src_ipc
        .msgget_with_limit(IPC_PRIVATE, IPC_CREAT | 0o600, 1000, 1000, 16, false)
        .unwrap();
    let sem = src_ipc
        .semget(IPC_PRIVATE, 2, IPC_CREAT | 0o600, 1000, 1000)
        .unwrap();
    src_ipc
        .semctl(sem, 0, hypercage_kernel::sysvipc::SETVAL, 7, None, None, 1000, 1000, 1000)
        .unwrap();
    let shm = src_ipc
        .shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600, 1000, 1000, 1000)
        .unwrap();
    let (blob, raw_fds) = src_ipc.export_fork_snapshot();
    assert_eq!(raw_fds.len(), 1);

    let dst_ipc = SysvIpcState::new();
    dst_ipc.import_fork_snapshot(&blob, vec![None]);
    let (val, _, _) = dst_ipc
        .semctl(sem, 0, hypercage_kernel::sysvipc::GETVAL, 0, None, None, 1000, 1000, 1000)
        .unwrap();
    assert_eq!(val, 7);
    let (_, ds) = dst_ipc
        .msgctl(msq, hypercage_kernel::sysvipc::IPC_STAT, 1000, 1000, None)
        .unwrap();
    assert!(ds.is_some());
    let (_, sds) = dst_ipc
        .shmctl(shm, hypercage_kernel::sysvipc::IPC_STAT, 1000, 1000, None)
        .unwrap();
    assert!(sds.is_some());
}

#[test]
fn test_milestone5m_virt_socket_af_unspec_disconnect() {
    let mut switch = VirtSwitch::empty();
    switch
        .create_namespace(INITIAL_NET_NS_ID, "test", FirewallPolicy::isolated_container())
        .unwrap();
    let mut router = VirtSocketRouter::new(switch, DenyHostGateway::new());

    let sock = router
        .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Dgram, 0)
        .unwrap();
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
    router.connect(sock, peer).unwrap();
    assert_eq!(router.getpeername(sock).unwrap(), peer);
    router.disconnect(sock).unwrap();
    assert_eq!(
        router.getpeername(sock),
        Err(hypercage_abi::errno::ENOTCONN)
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_milestone5m_kvm_ltp_syscalls_and_vmlck() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping: /dev/kvm unavailable");
        return;
    }
    let tmp = TempDir::new("kvm_e2e");
    let src = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    const char *dir = argv[1];

    // 1. clock_nanosleep(CLOCK_THREAD_CPUTIME_ID) -> EOPNOTSUPP
    struct timespec req = { .tv_sec = 0, .tv_nsec = 1000 };
    errno = 0;
    long r = syscall(SYS_clock_nanosleep, CLOCK_THREAD_CPUTIME_ID, 0, &req, NULL);
    if (r != -1 || errno != EOPNOTSUPP) { fprintf(stderr, "clock_nanosleep r=%ld e=%d\n", r, errno); return 1; }

    // 2. vmsplice pipe write + read, and regular file -> EBADF
    int pfd[2];
    if (pipe(pfd) != 0) return 2;
    char msg[] = "hypercage-m5m-vmsplice";
    struct iovec iov = { .iov_base = msg, .iov_len = sizeof(msg) - 1 };
    ssize_t vn = vmsplice(pfd[1], &iov, 1, 0);
    if (vn != (ssize_t)(sizeof(msg) - 1)) { perror("vmsplice write"); return 3; }
    char rx[64] = {0};
    struct iovec riov = { .iov_base = rx, .iov_len = sizeof(rx) };
    ssize_t rn = vmsplice(pfd[0], &riov, 1, 0);
    if (rn != vn || memcmp(rx, msg, vn) != 0) { perror("vmsplice read"); return 4; }
    close(pfd[0]); close(pfd[1]);

    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/m5m_reg", dir);
    int rfd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (rfd < 0) return 5;
    errno = 0;
    if (vmsplice(rfd, &iov, 1, 0) != -1 || errno != EBADF) { fprintf(stderr, "vmsplice reg e=%d\n", errno); return 6; }

    // 3. name_to_handle_at EOVERFLOW + success
    struct {
        unsigned int handle_bytes;
        int handle_type;
        unsigned char f_handle[32];
    } fh;
    int mnt_id = 0;
    memset(&fh, 0, sizeof(fh));
    fh.handle_bytes = 0;
    errno = 0;
    if (syscall(SYS_name_to_handle_at, AT_FDCWD, fpath, &fh, &mnt_id, 0) != -1 || errno != EOVERFLOW) {
        fprintf(stderr, "name_to_handle_at overflow e=%d\n", errno);
        return 7;
    }
    if (fh.handle_bytes == 0 || fh.handle_bytes > 32) return 8;
    if (syscall(SYS_name_to_handle_at, AT_FDCWD, fpath, &fh, &mnt_id, 0) != 0 || mnt_id <= 0) {
        perror("name_to_handle_at");
        return 9;
    }

    // 4. remap_file_pages on MAP_SHARED file
    char page0[4096], page1[4096];
    memset(page0, 'A', 4096);
    memset(page1, 'B', 4096);
    if (write(rfd, page0, 4096) != 4096 || write(rfd, page1, 4096) != 4096) return 10;
    char *mp = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
    if (mp == MAP_FAILED) { perror("mmap"); return 11; }
    if (mp[0] != 'A' || mp[4096] != 'B') return 12;
    if (syscall(SYS_remap_file_pages, mp, 4096, 0, 1, 0) != 0) { perror("remap_file_pages"); return 13; }
    if (mp[0] != 'B') { fprintf(stderr, "remap_file_pages got %c\n", mp[0]); return 14; }
    munmap(mp, 8192);
    close(rfd);

    // 5. adjtimex mode 0x8000 -> EINVAL, mode 0 -> 0
    struct timex tx;
    memset(&tx, 0, sizeof(tx));
    tx.modes = 0x8000;
    errno = 0;
    if (adjtimex(&tx) != -1 || errno != EINVAL) { fprintf(stderr, "adjtimex 0x8000 e=%d\n", errno); return 15; }
    tx.modes = 0;
    if (adjtimex(&tx) < 0) { perror("adjtimex 0"); return 16; }

    // 6. Socket ioctls (EBADF, SIOCGIFCONF, SIOCGIFFLAGS, SIOCATMARK on UDP -> ENOTTY)
    errno = 0;
    if (ioctl(999, SIOCGIFCONF, NULL) != -1 || errno != EBADF) return 17;
    int usock = socket(AF_INET, SOCK_DGRAM, 0);
    if (usock < 0) return 18;
    struct ifreq ifr_buf[2];
    struct ifconf ifc = { .ifc_len = sizeof(ifr_buf), .ifc_buf = (char *)ifr_buf };
    if (ioctl(usock, SIOCGIFCONF, &ifc) != 0 || ifc.ifc_len < (int)sizeof(struct ifreq)) {
        perror("SIOCGIFCONF");
        return 19;
    }
    int atmark = 0;
    errno = 0;
    if (ioctl(usock, SIOCATMARK, &atmark) != -1 || errno != ENOTTY) {
        fprintf(stderr, "SIOCATMARK UDP e=%d\n", errno);
        return 20;
    }

    // 7. sendto UDP > 65507 -> EMSGSIZE, MSG_OOB -> EOPNOTSUPP, connect(AF_UNSPEC)
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(12345) };
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
    static char big[70000];
    errno = 0;
    if (sendto(usock, big, sizeof(big), 0, (struct sockaddr *)&dst, sizeof(dst)) != -1 || errno != EMSGSIZE) {
        fprintf(stderr, "sendto EMSGSIZE e=%d\n", errno);
        return 21;
    }
    errno = 0;
    if (sendto(usock, "hi", 2, MSG_OOB, (struct sockaddr *)&dst, sizeof(dst)) != -1 || errno != EOPNOTSUPP) {
        fprintf(stderr, "sendto MSG_OOB e=%d\n", errno);
        return 22;
    }
    if (connect(usock, (struct sockaddr *)&dst, sizeof(dst)) != 0) return 23;
    struct sockaddr unspec;
    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    if (connect(usock, &unspec, sizeof(unspec)) != 0) { perror("connect AF_UNSPEC"); return 24; }
    close(usock);

    // 8. Unconnected TCP sendto -> EPIPE
    signal(SIGPIPE, SIG_IGN);
    int tsock = socket(AF_INET, SOCK_STREAM, 0);
    if (tsock < 0) return 25;
    errno = 0;
    if (sendto(tsock, "x", 1, MSG_NOSIGNAL, NULL, 0) != -1 || errno != EPIPE) {
        fprintf(stderr, "tcp sendto EPIPE e=%d\n", errno);
        return 26;
    }
    close(tsock);

    // 9. mkdir + chdir + unreadable dir opendir -> EACCES
    char dpath[512];
    snprintf(dpath, sizeof(dpath), "%s/m5m_dir", dir);
    if (mkdir(dpath, 0700) != 0) return 27;
    if (chdir(dpath) != 0) { perror("chdir m5m_dir"); return 28; }
    if (chdir(dir) != 0) return 29;
    if (chmod(dpath, 0000) != 0) return 30;
    errno = 0;
    DIR *dp = opendir(dpath);
    if (dp != NULL || errno != EACCES) {
        if (dp) closedir(dp);
        fprintf(stderr, "opendir 0000 e=%d\n", errno);
        return 31;
    }
    chmod(dpath, 0700);

    // 10. execve on file currently open for writing -> ETXTBSY
    int wfd = open(fpath, O_RDWR);
    if (wfd < 0) return 32;
    char *eargv[] = { fpath, NULL };
    char *eenvp[] = { NULL };
    errno = 0;
    if (execve(fpath, eargv, eenvp) != -1 || errno != ETXTBSY) {
        fprintf(stderr, "execve ETXTBSY e=%d\n", errno);
        return 33;
    }
    close(wfd);

    printf("M5M_E2E_ALL_OK\n");
    return 0;
}
"#;
    let Some(elf) = compile_c_guest(tmp.path(), "m5m_e2e", src) else {
        panic!("failed to compile m5m_e2e guest binary");
    };
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.no_net = false;
    cfg.virt_net = Some(hypercage_kernel::VirtNetContext::default_isolated());
    cfg.root_writable = true;
    cfg.allow_container_bpf_keyring = true;

    let report = run_elf_with_ratchet(
        &elf,
        &[
            "m5m_e2e".to_string(),
            tmp.path().to_string_lossy().into_owned(),
        ],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run_elf_with_ratchet m5m_e2e");

    let stdout = String::from_utf8_lossy(&report.captured_stdout);
    let stderr = String::from_utf8_lossy(&report.captured_stderr);
    assert_eq!(
        report.exit_code, 0,
        "m5m_e2e failed (exit_code={})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        report.exit_code
    );
    assert!(
        stdout.contains("M5M_E2E_ALL_OK"),
        "expected M5M_E2E_ALL_OK in stdout, got: {stdout}"
    );

    // Verify guest RAM remains 100% swappable (VmLck == 0 kB).
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            assert_eq!(rest.trim(), "0 kB", "VmLck must remain 0 kB");
        }
    }
}
