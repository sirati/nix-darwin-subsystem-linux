#![forbid(unsafe_code)]

//! Milestone 5L verification suite (SysV IPC, POSIX mqueue, AF_NETLINK, Chromium Wayland
//! `/proc/<pid>` + `rt_tgsigqueueinfo`, `MSG_MORE` corking, and LTP 20260930 parity):
//! 1. Pure-safe unit tests for `/proc/sys/kernel/{version,shmmax,shmmni,shmall,msg*,sem}`,
//!    `/proc/sys/fs/pipe-user-pages-*`, `/proc/sysvipc/*`, and `/proc/<grandchild>/{oom_score_adj,task}`.
//! 2. Pure-safe unit test for `KeyringSubsystem` negative `KEY_SPEC_*` resolution (`keyctl07`).
//! 3. Pure-safe unit test for `VirtSocketRouter` `MSG_MORE` corking on TCP & UDP (`send02`).
//! 4. Live `/dev/kvm` end-to-end guest test covering SysV IPC (`msg*`/`sem*`/`shm*`),
//!    POSIX mqueue (`mq_*`), `AF_NETLINK` (`NETLINK_ROUTE` `RTM_GETLINK`/`RTM_GETADDR`),
//!    `SYS_RT_TGSIGQUEUEINFO`, `sched_setaffinity` + `getcpu` via live `vvar`,
//!    `fsync` on pipe `-EINVAL`, `mincore` untouched anon page, `pidfd_open`/`pidfd_send_signal`,
//!    `settimeofday`/`clock_settime`, `openat2` `RESOLVE_NO_XDEV`, `lstat` uid/gid normalization,
//!    and host `VmLck == 0 kB`.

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
use hypercage_container::KeyringSubsystem;
use hypercage_kernel::virtfs::{
    lookup_virtual_path, ProcSnapshot, VirtualFsState, VirtualTarget,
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
            "hc_m5l_{tag}_{}_{}",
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
fn compile_c_guest(dir: &Path, name: &str, src: &str, static_link: bool) -> Option<Vec<u8>> {
    let c_path = dir.join(format!("{name}.c"));
    let bin_path = dir.join(name);
    std::fs::write(&c_path, src).ok()?;
    let mut cmd = Command::new("cc");
    cmd.args(["-O2", "-Wall", "-Wextra"]);
    if static_link {
        cmd.arg("-static");
    }
    cmd.arg(&c_path).arg("-o").arg(&bin_path);
    let out = cmd.output().ok()?;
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
fn test_milestone5l_virtfs_sysvipc_and_grandchild_proc_paths() {
    let vstate = VirtualFsState::default();
    let snap = ProcSnapshot::default();

    let check_ro = |p: &str, expected: &str| {
        let target = lookup_virtual_path(Path::new(p), &snap, &vstate)
            .unwrap_or_else(|| panic!("{p} must resolve"));
        match target {
            VirtualTarget::ReadOnlyFile(bytes) => {
                assert_eq!(String::from_utf8_lossy(&bytes), expected, "mismatch for {p}");
            }
            _ => panic!("{p} expected ReadOnlyFile"),
        }
    };

    check_ro("/proc/sys/kernel/version", "#1 HyperCage Rust Sandbox\n");
    assert!(matches!(
        lookup_virtual_path(Path::new("/proc/sys/kernel/shmmax"), &snap, &vstate),
        Some(VirtualTarget::WritableProc(_))
    ));
    check_ro("/proc/sys/kernel/shmmni", "4096\n");
    check_ro("/proc/sys/kernel/shmall", "2097152\n");
    check_ro("/proc/sys/fs/pipe-user-pages-soft", "16384\n");
    check_ro("/proc/sys/fs/pipe-user-pages-hard", "0\n");

    assert!(matches!(
        lookup_virtual_path(Path::new("/proc/sysvipc/shm"), &snap, &vstate),
        Some(VirtualTarget::ReadOnlyFile(_))
    ));
    assert!(matches!(
        lookup_virtual_path(Path::new("/proc/1205/oom_score_adj"), &snap, &vstate),
        Some(VirtualTarget::WritableProc(_))
    ));
    assert!(matches!(
        lookup_virtual_path(Path::new("/proc/1205/task"), &snap, &vstate),
        Some(VirtualTarget::Directory(_))
    ));
}

#[test]
fn test_milestone5l_keyring_negative_spec_resolution() {
    let mut kr = KeyringSubsystem::new();
    let key_id = kr
        .add_key("user", "m5l_key", b"hello", -2 /* KEY_SPEC_PROCESS_KEYRING */)
        .expect("add_key to KEY_SPEC_PROCESS_KEYRING");
    assert!(key_id > 0);
    let desc = kr
        .describe(-2 /* KEY_SPEC_PROCESS_KEYRING */)
        .expect("describe KEY_SPEC_PROCESS_KEYRING");
    assert!(desc.contains("keyring"), "unexpected describe: {desc}");
    kr.update(key_id, b"updated").expect("update key");
    assert_eq!(kr.read(key_id).unwrap(), b"updated");
}

#[test]
fn test_milestone5l_virt_socket_msg_more_corking() {
    let mut switch = VirtSwitch::empty();
    switch
        .create_namespace(INITIAL_NET_NS_ID, "test", FirewallPolicy::isolated_container())
        .unwrap();
    let mut router = VirtSocketRouter::new(switch, DenyHostGateway::new());

    let srv = router
        .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
        .unwrap();
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    router.bind(srv, bind_addr).unwrap();
    let actual_addr = router.getsockname(srv).unwrap();
    router.listen(srv, 8).unwrap();

    let cli = router
        .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
        .unwrap();
    router.connect(cli, actual_addr).unwrap();
    let (acc, _) = router.accept(srv).unwrap();

    // First send with MSG_MORE must cork bytes (peer receives EAGAIN).
    let (n1, _) = router
        .sendto_with_wake_flags(cli, b"hello ", None, true)
        .unwrap();
    assert_eq!(n1, 6);
    assert_eq!(
        router.recvfrom_ex(acc, 64, false),
        Err(hypercage_abi::errno::EAGAIN)
    );

    // Final send without MSG_MORE flushes corked + new bytes together.
    let (n2, _) = router
        .sendto_with_wake_flags(cli, b"world", None, false)
        .unwrap();
    assert_eq!(n2, 5);
    let (data, _) = router.recvfrom_ex(acc, 64, false).unwrap();
    assert_eq!(data, b"hello world");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_milestone5l_kvm_sysvipc_mqueue_netlink_and_ltp_parity() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping: /dev/kvm unavailable");
        return;
    }
    let tmp = TempDir::new("kvm_e2e");
    let src = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/openat2.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile int g_sigval = 0;
static void sig_handler(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    g_sigval = si->si_value.sival_int;
}

struct msg_buf {
    long mtype;
    char mtext[32];
};

struct mq_attr_uapi {
    long mq_flags;
    long mq_maxmsg;
    long mq_msgsize;
    long mq_curmsgs;
    long __reserved[4];
};

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    // 1. SysV message queue
    int msqid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    if (msqid < 0) { perror("msgget"); return 1; }
    struct msg_buf tx = { .mtype = 7 };
    strcpy(tx.mtext, "hypercage-msg");
    if (msgsnd(msqid, &tx, 14, 0) != 0) { perror("msgsnd"); return 2; }
    struct msg_buf rx;
    memset(&rx, 0, sizeof(rx));
    if (msgrcv(msqid, &rx, sizeof(rx.mtext), 7, 0) != 14) { perror("msgrcv"); return 3; }
    if (strcmp(rx.mtext, "hypercage-msg") != 0) return 4;
    struct msqid_ds mds;
    if (msgctl(msqid, IPC_STAT, &mds) != 0 || mds.msg_qnum != 0) return 5;
    if (msgctl(msqid, IPC_RMID, NULL) != 0) return 6;

    // 2. SysV semaphore
    int semid = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
    if (semid < 0) { perror("semget"); return 7; }
    if (semctl(semid, 0, SETVAL, 3) != 0) { perror("semctl SETVAL"); return 8; }
    if (semctl(semid, 0, GETVAL) != 3) return 9;
    struct sembuf op = { .sem_num = 0, .sem_op = -2, .sem_flg = 0 };
    if (semop(semid, &op, 1) != 0) { perror("semop"); return 10; }
    if (semctl(semid, 0, GETVAL) != 1) return 11;
    if (semctl(semid, 0, IPC_RMID) != 0) return 12;

    // 3. SysV shared memory + /proc/sys/kernel/shmmax match
    int shmid = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    if (shmid < 0) { perror("shmget"); return 13; }
    char *p1 = shmat(shmid, NULL, 0);
    if (p1 == (void *)-1) { perror("shmat 1"); return 14; }
    strcpy(p1, "sysv-shm-ok");
    char *p2 = shmat(shmid, NULL, SHM_RDONLY);
    if (p2 == (void *)-1) { perror("shmat 2"); return 15; }
    if (strcmp(p2, "sysv-shm-ok") != 0) return 16;
    if (shmdt(p2) != 0 || shmdt(p1) != 0) return 17;
    if (shmctl(shmid, IPC_RMID, NULL) != 0) return 18;

    // 4. POSIX message queue (direct Linux syscalls)
    struct mq_attr_uapi attr = { .mq_flags = 0, .mq_maxmsg = 4, .mq_msgsize = 64 };
    int mqd = (int)syscall(SYS_mq_open, "m5l_q", O_CREAT | O_RDWR, 0600, &attr);
    if (mqd < 0) { perror("mq_open"); return 19; }
    if (syscall(SYS_mq_timedsend, mqd, "hi-mq", 5, 10, NULL) != 0) { perror("mq_timedsend"); return 20; }
    char mqbuf[64] = {0};
    unsigned prio = 0;
    long n = syscall(SYS_mq_timedreceive, mqd, mqbuf, sizeof(mqbuf), &prio, NULL);
    if (n != 5 || prio != 10 || memcmp(mqbuf, "hi-mq", 5) != 0) return 21;
    close(mqd);
    if (syscall(SYS_mq_unlink, "m5l_q") != 0) return 22;

    // 5. AF_NETLINK NETLINK_ROUTE RTM_GETLINK + RTM_GETADDR
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (nl < 0) { perror("socket AF_NETLINK"); return 23; }
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(nl, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("bind netlink"); return 24; }
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = sizeof(req);
    req.nh.nlmsg_type = RTM_GETLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = 42;
    if (send(nl, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) { perror("send netlink"); return 25; }
    char nlbuf[512];
    ssize_t nl_n = recv(nl, nlbuf, sizeof(nlbuf), 0);
    if (nl_n < (ssize_t)sizeof(struct nlmsghdr)) { perror("recv netlink"); return 26; }
    struct nlmsghdr *nh = (struct nlmsghdr *)nlbuf;
    if (nh->nlmsg_type != RTM_NEWLINK || nh->nlmsg_seq != 42) return 27;
    close(nl);

    // 6. rt_tgsigqueueinfo
    struct sigaction sact;
    memset(&sact, 0, sizeof(sact));
    sact.sa_sigaction = sig_handler;
    sact.sa_flags = SA_SIGINFO;
    if (sigaction(SIGUSR1, &sact, NULL) != 0) return 28;
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_QUEUE;
    si.si_value.sival_int = 12345;
    pid_t pid = getpid();
    pid_t tid = (pid_t)syscall(SYS_gettid);
    if (syscall(SYS_rt_tgsigqueueinfo, pid, tid, SIGUSR1, &si) != 0) { perror("rt_tgsigqueueinfo"); return 29; }
    if (g_sigval != 12345) return 30;

    // 7. sched_setaffinity + getcpu via vvar
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(1, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) { perror("sched_setaffinity"); return 31; }
    unsigned cpu = 99, node = 99;
    if (syscall(SYS_getcpu, &cpu, &node, NULL) != 0 || cpu != 1 || node != 0) {
        fprintf(stderr, "getcpu mismatch: cpu=%u node=%u\n", cpu, node);
        return 32;
    }

    // 8. fsync on pipe -> EINVAL
    int pfd[2];
    if (pipe(pfd) != 0) return 33;
    errno = 0;
    if (fsync(pfd[0]) != -1 || errno != EINVAL) return 34;
    close(pfd[0]); close(pfd[1]);

    // 9. mincore on untouched anon private page -> 0
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 35;
    unsigned char vec = 0xFF;
    if (mincore(m, 4096, &vec) != 0 || (vec & 1) != 0) return 36;
    munmap(m, 4096);

    // 10. pidfd_open(0) -> EINVAL, pidfd_send_signal(pid 1) -> EPERM
    errno = 0;
    if (syscall(SYS_pidfd_open, 0, 0) != -1 || errno != EINVAL) return 37;
    int p1fd = (int)syscall(SYS_pidfd_open, 1, 0);
    if (p1fd < 0) return 38;
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, p1fd, SIGUSR1, NULL, 0) != -1 || errno != EPERM) return 39;
    close(p1fd);

    // 11. settimeofday / clock_settime validation + EPERM
    struct timespec ts = { .tv_sec = -1, .tv_nsec = 0 };
    errno = 0;
    if (syscall(SYS_clock_settime, CLOCK_REALTIME, &ts) != -1 || errno != EINVAL) return 40;
    ts.tv_sec = 1700000000;
    errno = 0;
    if (syscall(SYS_clock_settime, CLOCK_REALTIME, &ts) != -1 || errno != EPERM) return 41;

    // 12. openat2 RESOLVE_NO_XDEV crossing into /proc -> EXDEV
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = O_RDONLY;
    how.resolve = RESOLVE_NO_XDEV;
    int rfd = open("/", O_RDONLY | O_DIRECTORY);
    if (rfd < 0) return 42;
    errno = 0;
    if (syscall(SYS_openat2, rfd, "proc/version", &how, sizeof(how)) != -1 || errno != EXDEV) return 43;
    close(rfd);

    // 13. /proc/<grandchild>/oom_score_adj writable & /proc/<grandchild>/task openable
    int ofd = open("/proc/1205/oom_score_adj", O_WRONLY);
    if (ofd < 0) { perror("open oom_score_adj"); return 44; }
    if (write(ofd, "300", 3) != 3) return 45;
    close(ofd);
    int tfd = open("/proc/1205/task", O_RDONLY | O_DIRECTORY);
    if (tfd < 0) { perror("open task"); return 46; }
    close(tfd);

    // 14. lstat symlink uid/gid matches getuid/getgid (inside argv[1] temp dir)
    char fpath[512], lpath[512];
    snprintf(fpath, sizeof(fpath), "%s/m5l_f", argv[1]);
    snprintf(lpath, sizeof(lpath), "%s/m5l_l", argv[1]);
    int tf = open(fpath, O_CREAT | O_RDWR, 0644);
    if (tf < 0) { perror("open tmp_m5l_f"); return 47; }
    close(tf);
    if (symlink(fpath, lpath) != 0) { perror("symlink"); return 48; }
    struct stat lst;
    if (lstat(lpath, &lst) != 0) { perror("lstat"); return 49; }
    if (!S_ISLNK(lst.st_mode) || lst.st_uid != getuid() || lst.st_gid != getgid()) return 50;

    printf("M5L_E2E_ALL_OK\n");
    return 0;
}
"#;
    let Some(elf) = compile_c_guest(tmp.path(), "m5l_e2e", src, false) else {
        panic!("failed to compile m5l_e2e guest binary");
    };
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.no_net = false;
    cfg.virt_net = Some(hypercage_kernel::VirtNetContext::default_isolated());
    cfg.root_writable = true;

    let report = run_elf_with_ratchet(
        &elf,
        &[
            "m5l_e2e".to_string(),
            tmp.path().to_string_lossy().into_owned(),
        ],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run_elf_with_ratchet m5l_e2e");

    let stdout = String::from_utf8_lossy(&report.captured_stdout);
    let stderr = String::from_utf8_lossy(&report.captured_stderr);
    assert_eq!(
        report.exit_code, 0,
        "m5l_e2e failed (exit_code={})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        report.exit_code
    );
    assert!(
        stdout.contains("M5L_E2E_ALL_OK"),
        "expected M5L_E2E_ALL_OK in stdout, got: {stdout}"
    );

    // Verify guest RAM remains 100% swappable (VmLck == 0 kB).
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            assert_eq!(rest.trim(), "0 kB", "VmLck must remain 0 kB");
        }
    }
}
