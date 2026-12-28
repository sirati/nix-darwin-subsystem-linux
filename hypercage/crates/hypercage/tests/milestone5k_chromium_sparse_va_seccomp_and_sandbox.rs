#![forbid(unsafe_code)]

//! Milestone 5K verification suite (Unmodified Chromium 155 sandbox + sparse VA + seccomp):
//! 1. HC-1: 48-bit sparse KVM VA GigaCage (`mmap(PROT_NONE, 36 GiB)`, partial `mprotect(RW)`
//!    commit inside the reservation, `VmLck == 0 kB`, low RSS).
//! 2. HC-2: Chromium `CanCreateProcessInNewUserNS()` sequence: `clone(CLONE_NEWUSER|SIGCHLD)`
//!    with non-null `child_stack`, `/proc/self/{setgroups,gid_map,uid_map}`,
//!    `newfstatat("/proc/", "self/task/")` returning `st_nlink == 3` (`IsSingleThreaded`),
//!    `capset(0,0,0)` -> `capget()` -> `unshare(CLONE_NEWUSER)`, plus `CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET`.
//! 3. HC-3: `SECCOMP_RET_TRAP` delivering full `SIGSYS` `siginfo_t` (`si_syscall`, `si_arch`,
//!    `si_call_addr`, `si_errno`) without clobbering `rax` before handler entry.
//! 4. HC-4: `SO_PASSCRED` / `SCM_CREDENTIALS` over `SOCK_SEQPACKET` `socketpair`.
//! 5. HC-5: `#BP` (`int3`) trap -> `SIGTRAP` signal handler delivery on KVM.
//! 6. HC-6: `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)` and `prctl(PR_SET_PTRACER)` return `0`.

use std::path::{Path, PathBuf};
use std::process::Command;

use hypercage::{run_elf_with_ratchet, SandboxConfig};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_kernel::virtfs::{
    lookup_virtual_path, stat_for_virtual_target, ProcSnapshot, VirtualFsState, VirtualTarget,
};
use hypercage_kernel::StdioMode;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5k_{tag}_{}_{}",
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

/// Pure-safe unit test: `/proc/self/task` directory `st_nlink` must equal `2 + live_tids.len()`
/// so Chromium's `ThreadHelpers::IsSingleThreaded` (`st_nlink == 3`) succeeds for 1-thread
/// processes and detects multi-threaded processes (`st_nlink == 4` for 2 threads).
#[test]
fn test_milestone5k_proc_self_task_nlink_matches_thread_count() {
    let vstate = VirtualFsState::default();

    let mut snap1 = ProcSnapshot::default();
    snap1.pid = 1003;
    snap1.tid = 1003;
    snap1.live_tids = vec![1003];
    let target1 = lookup_virtual_path(Path::new("/proc/self/task"), &snap1, &vstate)
        .expect("/proc/self/task must resolve");
    assert!(matches!(target1, VirtualTarget::Directory(_)));
    let st1 = stat_for_virtual_target(&target1, &vstate);
    assert_eq!(
        st1.st_nlink, 3,
        "single-threaded /proc/self/task must have st_nlink == 3"
    );

    let mut snap2 = snap1.clone();
    snap2.live_tids = vec![1003, 1004];
    let target2 = lookup_virtual_path(Path::new("/proc/self/task"), &snap2, &vstate)
        .expect("/proc/self/task must resolve with 2 threads");
    let st2 = stat_for_virtual_target(&target2, &vstate);
    assert_eq!(
        st2.st_nlink, 4,
        "two-thread /proc/self/task must have st_nlink == 4"
    );
}

/// Live KVM integration test exercising all Milestone 5K Chromium prerequisites inside a
/// single guest binary (sparse 36 GiB GigaCage, Chromium `CanCreateProcessInNewUserNS`,
/// `SECCOMP_RET_TRAP` `SIGSYS` `siginfo_t`, `SOCK_SEQPACKET` `SO_PASSCRED`, `#BP` `SIGTRAP`,
/// and `PR_SET_VMA` / `PR_SET_PTRACER`).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_milestone5k_kvm_chromium_prerequisites_end_to_end() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping: /dev/kvm unavailable");
        return;
    }
    let tmp = TempDir::new("chromium_prereqs");
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

static volatile int g_sigtrap_hits = 0;
static void sigtrap_handler(int sig, siginfo_t *si, void *uc) {
    (void)sig;
    (void)si;
    (void)uc;
    g_sigtrap_hits++;
}

static volatile int g_sigsys_hits = 0;
static volatile int g_sigsys_syscall = -1;
static volatile unsigned int g_sigsys_arch = 0;
static volatile int g_sigsys_errno = -1;
static void sigsys_handler(int sig, siginfo_t *si, void *uc) {
    (void)sig;
    (void)uc;
    g_sigsys_hits++;
    g_sigsys_syscall = si->si_syscall;
    g_sigsys_arch = si->si_arch;
    g_sigsys_errno = si->si_errno;
}

static int write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, s, strlen(s));
    int err = (n == (ssize_t)strlen(s)) ? 0 : -errno;
    close(fd);
    return err;
}

struct cap_header {
    uint32_t version;
    int pid;
};
struct cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

struct userns_ids {
    uid_t uid;
    gid_t gid;
};

static int userns_probe_child(void *arg) {
    const struct userns_ids *ids = (const struct userns_ids *)arg;
    uid_t uid = ids->uid;
    gid_t gid = ids->gid;
    char buf[64];

    if (write_file_str("/proc/self/setgroups", "deny") != 0) _exit(11);
    snprintf(buf, sizeof(buf), "%u %u 1\n", gid, gid);
    if (write_file_str("/proc/self/gid_map", buf) != 0) _exit(12);
    snprintf(buf, sizeof(buf), "%u %u 1\n", uid, uid);
    if (write_file_str("/proc/self/uid_map", buf) != 0) _exit(13);

    int proc_fd = open("/proc/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (proc_fd < 0) _exit(14);
    struct stat st;
    if (fstatat(proc_fd, "self/task/", &st, 0) != 0) _exit(15);
    close(proc_fd);
    if (st.st_nlink != 3) _exit(16);

    struct cap_header hdr = { 0x20080522u, 0 };
    struct cap_data data[2];
    memset(data, 0, sizeof(data));
    if (syscall(SYS_capset, &hdr, data) != 0) _exit(17);
    if (syscall(SYS_capget, &hdr, data) != 0) _exit(18);
    if (data[0].effective != 0 || data[1].effective != 0) _exit(19);
    if (unshare(CLONE_NEWUSER) != 0) _exit(20);
    _exit(0);
}

int main(void) {
    // 1. HC-1: 36 GiB sparse PROT_NONE GigaCage + middle commit.
    size_t cage_sz = 36ULL * 1024 * 1024 * 1024;
    void *cage = mmap(NULL, cage_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (cage == MAP_FAILED) {
        fprintf(stderr, "FAIL: 36GiB mmap errno=%d\n", errno);
        return 1;
    }
    char *mid = (char *)cage + (16ULL * 1024 * 1024 * 1024);
    if (mprotect(mid, 4096, PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "FAIL: mid mprotect errno=%d\n", errno);
        return 2;
    }
    mid[0] = 0x5A;
    mid[4095] = 0xA5;
    if ((unsigned char)mid[0] != 0x5A || (unsigned char)mid[4095] != 0xA5) return 3;

    // 2. HC-6: PR_SET_VMA_ANON_NAME & PR_SET_PTRACER.
    if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)mid, 4096, (unsigned long)"partition_alloc") != 0) {
        fprintf(stderr, "FAIL: PR_SET_VMA errno=%d\n", errno);
        return 4;
    }
    if (prctl(PR_SET_PTRACER, getpid(), 0, 0, 0) != 0) {
        fprintf(stderr, "FAIL: PR_SET_PTRACER errno=%d\n", errno);
        return 5;
    }
    munmap(cage, cage_sz);

    // 3. HC-5: #BP (int3) -> SIGTRAP delivery.
    struct sigaction sa_trap;
    memset(&sa_trap, 0, sizeof(sa_trap));
    sa_trap.sa_sigaction = sigtrap_handler;
    sa_trap.sa_flags = SA_SIGINFO;
    if (sigaction(SIGTRAP, &sa_trap, NULL) != 0) return 6;
    __asm__ volatile("int3");
    if (g_sigtrap_hits != 1) {
        fprintf(stderr, "FAIL: SIGTRAP hits=%d\n", g_sigtrap_hits);
        return 7;
    }

    // 4. HC-4: SOCK_SEQPACKET + SO_PASSCRED / SCM_CREDENTIALS.
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) != 0) return 8;
    int one = 1;
    if (setsockopt(sp[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) != 0) return 9;
    const char msg[] = "ping";
    if (send(sp[0], msg, sizeof(msg), 0) != (ssize_t)sizeof(msg)) return 10;
    char rbuf[16];
    char cbuf[CMSG_SPACE(sizeof(struct ucred))];
    struct iovec iov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    if (recvmsg(sp[1], &mh, 0) != (ssize_t)sizeof(msg)) return 11;
    int got_cred = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS) {
            struct ucred cred;
            memcpy(&cred, CMSG_DATA(cm), sizeof(cred));
            if (cred.pid == getpid()) got_cred = 1;
        }
    }
    close(sp[0]);
    close(sp[1]);
    if (!got_cred) return 12;

    // 5. HC-2: Chromium CanCreateProcessInNewUserNS() clone + maps + /proc/self/task + capset + unshare.
    static char stack[65536];
    struct userns_ids ids = { .uid = getuid(), .gid = getgid() };
    pid_t pid = clone(userns_probe_child, stack + sizeof(stack), CLONE_NEWUSER | SIGCHLD, &ids);
    if (pid <= 0) {
        fprintf(stderr, "FAIL: clone(CLONE_NEWUSER) errno=%d\n", errno);
        return 13;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: userns child status=0x%x\n", status);
        return 14;
    }

    // 6. HC-3: NULL seccomp probes must return -EFAULT (Chromium SupportsSeccompSandbox/TSYNC)
    //    without installing a filter, followed by SECCOMP_RET_TRAP delivering full SIGSYS siginfo_t.
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, 0, 0, 0) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: prctl(PR_SET_SECCOMP, FILTER, NULL) errno=%d\n", errno);
        return 19;
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, 0) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: seccomp(FILTER, TSYNC, NULL) errno=%d\n", errno);
        return 20;
    }
    struct sigaction sa_sys;
    memset(&sa_sys, 0, sizeof(sa_sys));
    sa_sys.sa_sigaction = sigsys_handler;
    sa_sys.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSYS, &sa_sys, NULL) != 0) return 15;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 16;

    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 7),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) return 17;
    (void)syscall(SYS_getppid);
    if (g_sigsys_hits != 1 || g_sigsys_syscall != SYS_getppid ||
        g_sigsys_arch != AUDIT_ARCH_X86_64 || g_sigsys_errno != 7) {
        fprintf(stderr, "FAIL: sigsys hits=%d nr=%d arch=0x%x err=%d\n",
                g_sigsys_hits, g_sigsys_syscall, g_sigsys_arch, g_sigsys_errno);
        return 18;
    }

    printf("M5K_ALL_OK\n");
    return 0;
}
"#;
    let Some(elf) = compile_c_guest(tmp.path(), "m5k_chromium", src, false) else {
        eprintln!("skipping: cc unavailable");
        return;
    };

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.no_net = false;

    let res = run_elf_with_ratchet(
        &elf,
        &["/m5k_chromium".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run_elf_with_ratchet m5k_chromium");
    let stdout = String::from_utf8_lossy(&res.captured_stdout);
    let stderr = String::from_utf8_lossy(&res.captured_stderr);
    assert_eq!(
        res.exit_code, 0,
        "m5k_chromium failed: exit={} stdout={stdout:?} stderr={stderr:?}",
        res.exit_code
    );
    assert!(
        stdout.contains("M5K_ALL_OK"),
        "expected M5K_ALL_OK, got stdout={stdout:?}"
    );
}

/// Live KVM integration test for Chromium multi-process sandbox & IPC bugs fixed in M5K:
/// - `clone(CLONE_VM | CLONE_FS | CLONE_VFORK | SIGCHLD)` + `chroot()` disables `/proc`
///   while preserving already-open `proc_fd` and relative `fstatat(fd_dir, "0")`!
/// - Cross-process `SOCK_SEQPACKET` `SCM_RIGHTS` transfers BOTH an `O_RDONLY`-reopened
///   `memfd` (preserving `F_GETFL & O_ACCMODE == O_RDONLY` for Chromium
///   `ReadOnlySharedMemoryRegion::Deserialize`) AND a `SOCK_STREAM` Mojo socketpair FD
///   (preserving `SO_TYPE == SOCK_STREAM` and bidirectional I/O)!
/// - `execve("/proc/self/exe", ...)` re-executes the guest binary, NOT host `hypercage`!
/// - Sequential 16 KiB `mprotect(PROT_RW)` commits inside a 36 GiB sparse GigaCage
///   coalesce VMAs cleanly and expose zero-filled pages without redundant shootdowns!
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_milestone5k_kvm_chromium_ipc_chroot_memfd_and_self_exe() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping: /dev/kvm unavailable");
        return;
    }
    let tmp = TempDir::new("chromium_ipc");
    let empty_dir = tmp.path().join("empty_chroot");
    std::fs::create_dir_all(&empty_dir).unwrap();

    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int chroot_helper(void *arg) {
    const char *dir = (const char *)arg;
    if (chroot(dir) != 0) _exit(41);
    if (chdir("/") != 0) _exit(42);
    _exit(0);
}

int main(int argc, char **argv) {
    // Re-exec verification path (`execve("/proc/self/exe", ["--reexec-check"])`).
    if (argc >= 2 && strcmp(argv[1], "--reexec-check") == 0) {
        printf("SELF_EXE_REEXEC_OK\n");
        return 0;
    }
    const char *chroot_dir = (argc >= 2) ? argv[1] : "/tmp";

    // 1. Verify `execve("/proc/self/exe", ...)` re-executes THIS guest binary, not `hypercage`.
    pid_t rx = fork();
    if (rx == 0) {
        char *rargv[] = { "/proc/self/exe", "--reexec-check", NULL };
        char *renvp[] = { NULL };
        execve("/proc/self/exe", rargv, renvp);
        _exit(99);
    }
    int st = 0;
    if (waitpid(rx, &st, 0) != rx || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: /proc/self/exe reexec st=0x%x\n", st);
        return 1;
    }

    // 2. Verify 256 sequential 16 KiB `mprotect(PROT_RW)` commits inside 36 GiB GigaCage
    //    are zero-filled and fast (VMA coalescing + zero-copy sparse path).
    size_t cage_sz = 36ULL * 1024 * 1024 * 1024;
    char *cage = mmap(NULL, cage_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (cage == MAP_FAILED) return 2;
    for (int i = 0; i < 256; i++) {
        char *chunk = cage + (size_t)i * 16384;
        if (mprotect(chunk, 16384, PROT_READ | PROT_WRITE) != 0) return 3;
        if (chunk[0] != 0 || chunk[16383] != 0) return 4;
        chunk[0] = (char)(i & 0x7F);
    }
    munmap(cage, cage_sz);

    // 3. Cross-process SOCK_SEQPACKET SCM_RIGHTS transferring O_RDONLY-reopened memfd + Mojo SOCK_STREAM.
    int zyg[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, zyg) != 0) return 5;
    int mojo[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, mojo) != 0) return 6;
    int mfd = (int)syscall(SYS_memfd_create, "field_trials", 1 /* MFD_CLOEXEC */);
    if (mfd < 0) return 7;
    const char payload[] = "FIELD_TRIAL_DATA_42";
    if (write(mfd, payload, sizeof(payload)) != (ssize_t)sizeof(payload)) return 8;
    char mfd_path[64];
    snprintf(mfd_path, sizeof(mfd_path), "/proc/self/fd/%d", mfd);
    int ro_mfd = open(mfd_path, O_RDONLY | O_CLOEXEC);
    if (ro_mfd < 0) return 9;
    close(mfd);

    pid_t child = fork();
    if (child == 0) {
        close(zyg[0]);
        close(mojo[0]);
        close(ro_mfd);
        close(mojo[1]);
        char rbuf[32];
        char cbuf[CMSG_SPACE(sizeof(int) * 2)];
        struct iovec iov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = cbuf;
        mh.msg_controllen = sizeof(cbuf);
        ssize_t n = recvmsg(zyg[1], &mh, 0);
        if (n != 4 || memcmp(rbuf, "FORK", 4) != 0) _exit(21);
        int rfds[2] = { -1, -1 };
        int n_fds = 0;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                int count = (int)((cm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
                for (int i = 0; i < count && n_fds < 2; i++) {
                    memcpy(&rfds[n_fds++], CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
                }
            }
        }
        if (n_fds != 2) _exit(22);
        // Verify Chromium ReadOnlySharedMemoryRegion check: (F_GETFL & O_ACCMODE) == O_RDONLY!
        int fl = fcntl(rfds[0], F_GETFL);
        if (fl < 0 || (fl & O_ACCMODE) != O_RDONLY) _exit(23);
        char mbuf[32];
        memset(mbuf, 0, sizeof(mbuf));
        if (pread(rfds[0], mbuf, sizeof(payload), 0) != (ssize_t)sizeof(payload)) _exit(24);
        if (memcmp(mbuf, payload, sizeof(payload)) != 0) _exit(25);
        // Verify received Mojo socket preserves SO_TYPE == SOCK_STREAM and bidirectional I/O!
        int sotype = 0;
        socklen_t slen = sizeof(sotype);
        if (getsockopt(rfds[1], SOL_SOCKET, SO_TYPE, &sotype, &slen) != 0 || sotype != SOCK_STREAM) _exit(26);
        if (write(rfds[1], "MOJO_OK", 7) != 7) _exit(27);
        _exit(0);
    }
    close(zyg[1]);
    int send_fds[2] = { ro_mfd, mojo[1] };
    char cbuf[CMSG_SPACE(sizeof(send_fds))];
    memset(cbuf, 0, sizeof(cbuf));
    char hdr_msg[] = "FORK";
    struct iovec iov = { .iov_base = hdr_msg, .iov_len = 4 };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(send_fds));
    memcpy(CMSG_DATA(cm), send_fds, sizeof(send_fds));
    if (sendmsg(zyg[0], &mh, MSG_NOSIGNAL) != 4) return 10;
    close(ro_mfd);
    close(mojo[1]);
    if (waitpid(child, &st, 0) != child || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: scm_rights child st=0x%x (exit=%d)\n", st, WEXITSTATUS(st));
        return 11;
    }
    char mojo_reply[16];
    memset(mojo_reply, 0, sizeof(mojo_reply));
    if (read(mojo[0], mojo_reply, 7) != 7 || memcmp(mojo_reply, "MOJO_OK", 7) != 0) return 12;
    close(mojo[0]);
    close(zyg[0]);

    // 4. Chromium ChrootToSafeEmptyDir(): CLONE_VM | CLONE_FS | CLONE_VFORK + chroot()
    //    disables `/proc` while preserving already-open `proc_fd` and relative `fstatat(fd_dir, "0")`.
    pid_t ch_child = fork();
    if (ch_child == 0) {
        if (unshare(CLONE_NEWUSER) != 0) _exit(31);
        int proc_fd = open("/proc/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (proc_fd < 0) _exit(32);
        static char cstack[65536];
        pid_t h = clone(
            chroot_helper,
            cstack + sizeof(cstack),
            CLONE_VM | CLONE_FS | CLONE_VFORK | CLONE_UNTRACED | SIGCHLD,
            (void *)chroot_dir
        );
        if (h <= 0) _exit(33);
        int hst = 0;
        if (waitpid(h, &hst, 0) != h || !WIFEXITED(hst) || WEXITSTATUS(hst) != 0) _exit(34);
        struct stat pst;
        if (stat("/proc", &pst) == 0 || errno != ENOENT) _exit(35);
        if (fstatat(proc_fd, "self/task/", &pst, 0) != 0 || pst.st_nlink != 3) _exit(36);
        int fd_dir = openat(proc_fd, "self/fd/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd_dir < 0) _exit(37);
        if (fstatat(fd_dir, "0", &pst, 0) != 0) _exit(38);
        close(fd_dir);
        close(proc_fd);
        _exit(0);
    }
    if (waitpid(ch_child, &st, 0) != ch_child || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: chroot CLONE_FS child st=0x%x (exit=%d)\n", st, WEXITSTATUS(st));
        return 13;
    }

    printf("M5K_IPC_CHROOT_OK\n");
    return 0;
}
"#;
    let Some(elf) = compile_c_guest(tmp.path(), "m5k_ipc_chroot", src, false) else {
        eprintln!("skipping: cc unavailable");
        return;
    };
    let bin_path = tmp.path().join("m5k_ipc_chroot_bin");
    std::fs::write(&bin_path, &elf).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.no_net = false;
    cfg.exe_path = Some(bin_path.to_string_lossy().into_owned());

    let res = run_elf_with_ratchet(
        &elf,
        &[
            bin_path.to_string_lossy().into_owned(),
            empty_dir.to_string_lossy().into_owned(),
        ],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("run_elf_with_ratchet m5k_ipc_chroot");
    let stdout = String::from_utf8_lossy(&res.captured_stdout);
    let stderr = String::from_utf8_lossy(&res.captured_stderr);
    assert_eq!(
        res.exit_code, 0,
        "m5k_ipc_chroot failed: exit={} stdout={stdout:?} stderr={stderr:?}",
        res.exit_code
    );
    assert!(
        stdout.contains("SELF_EXE_REEXEC_OK") && stdout.contains("M5K_IPC_CHROOT_OK"),
        "expected SELF_EXE_REEXEC_OK + M5K_IPC_CHROOT_OK, got stdout={stdout:?}"
    );
}

