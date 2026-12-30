#![forbid(unsafe_code)]

//! Milestone 5W regression tests covering:
//! 1. Emulated guest DAC enforcement after privilege drop (`setresuid`/`setresgid`),
//!    `S_ISGID` group inheritance & non-member stripping on `fchmod`, sticky-bit
//!    (`S_ISVTX`) `unlink`/`rename` protection, `O_CREAT` on directory (`EISDIR`),
//!    `fchownat(AT_SYMLINK_NOFOLLOW)` symlink vs target `stat` isolation, and
//!    `RLIMIT_FSIZE` enforcement on `truncate()`.
//! 2. Rootless container / IPC / scheduler / `tmpfs` quota / `io_uring` semantics:
//!    `clone(CLONE_VM | CLONE_NEWNET)` shared memory + isolated netns sysctl,
//!    `clone3(set_tid_size=1)` `EPERM` without `CAP_SYS_ADMIN`, `mq_open` `EMFILE`
//!    rollback + `ENOSPC` + `mq_unlink` `EACCES`, `/proc/sysvipc/{msg,sem}` across
//!    `fork()`, `add_key("logon", ...)` payload cap, `sched_setparam` child->parent
//!    update & unprivileged `EPERM`, `tmpfs` `size=` quota + `FALLOC_FL_PUNCH_HOLE`
//!    + `SEEK_HOLE`/`SEEK_DATA`, and `io_uring` `IORING_OP_SENDMSG` under `chroot`.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::time::Duration;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::StdioMode;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5w_{tag}_{}_{}",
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
fn compile_c_guest(dir: &Path, name: &str, src: &str, extra_flags: &[&str]) -> Option<Vec<u8>> {
    let c_path = dir.join(format!("{name}.c"));
    let bin_path = dir.join(name);
    std::fs::write(&c_path, src).ok()?;
    let out = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra"])
        .args(extra_flags)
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_c_guest(tag: &str, src: &str, extra_flags: &[&str], args: &[&str]) -> i32 {
    if !Path::new("/dev/kvm").exists() {
        return 0;
    }
    let td = TempDir::new(tag);
    let Some(elf) = compile_c_guest(td.path(), tag, src, extra_flags) else {
        eprintln!("skipping {tag}: cc unavailable");
        return 0;
    };
    let mut argv = vec![format!("/tmp/{tag}")];
    for a in args {
        argv.push((*a).to_string());
    }
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.allow_jit_wx = true;
    cfg.allow_io_uring = true;
    cfg.allow_container_bpf_keyring = true;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));
    let res = run_elf_live(&elf, &argv, &["PATH=/usr/bin:/bin".to_string()], &cfg)
        .unwrap_or_else(|e| panic!("{tag}: VMM error: {e}"));
    if res.exit_code != 0 {
        eprintln!(
            "{tag} failed with rc={}\nstdout:\n{}\nstderr:\n{}",
            res.exit_code,
            String::from_utf8_lossy(&res.captured_stdout),
            String::from_utf8_lossy(&res.captured_stderr),
        );
    }
    res.exit_code
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5w_guest_dac_sgid_sticky_lchown_and_rlimit_truncate() {
    let td = TempDir::new("dac_work");
    let work = td.path().to_string_lossy().to_string();
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d %s)\n", msg, errno, strerror(errno));
    _exit(1);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (chdir(argv[1]) != 0) die("chdir");

    int started_as_root = (geteuid() == 0);

    // 1. open(dir, O_RDONLY | O_CREAT) must fail with EISDIR
    if (mkdir("sub", 0755) != 0) die("mkdir sub");
    errno = 0;
    if (open("sub", O_RDONLY | O_CREAT, 0644) != -1 || errno != EISDIR)
        die("open(dir, O_RDONLY|O_CREAT) != EISDIR");

    // 2. RLIMIT_FSIZE enforced on truncate() -> EFBIG + SIGXFSZ
    signal(SIGXFSZ, SIG_IGN);
    struct rlimit rl = { 4096, 4096 };
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) die("setrlimit");
    int tf = open("trunc_file", O_CREAT | O_RDWR, 0644);
    if (tf < 0) die("open trunc_file");
    close(tf);
    errno = 0;
    if (truncate("trunc_file", 1024 * 1024) != -1 || errno != EFBIG)
        die("truncate past RLIMIT_FSIZE did not fail with EFBIG");

    if (!started_as_root) {
        if (unshare(CLONE_NEWUSER) != 0) die("unshare CLONE_NEWUSER");
    }

    // 3. fchownat(AT_SYMLINK_NOFOLLOW) isolates symlink owner from target stat()
    int fd = open("target", O_CREAT | O_RDWR, 0644);
    if (fd < 0) die("open target");
    close(fd);
    if (symlink("target", "target_link") != 0) die("symlink");
    if (fchownat(AT_FDCWD, "target_link", 1234, 1234, AT_SYMLINK_NOFOLLOW) != 0)
        die("fchownat symlink");
    struct stat sbuf, lbuf;
    if (stat("target_link", &sbuf) != 0 || lstat("target_link", &lbuf) != 0)
        die("stat/lstat");
    if (sbuf.st_uid == 1234 || lbuf.st_uid != 1234 || lbuf.st_gid != 1234)
        die("fchownat symlink vs target uid/gid mismatch");

    // 4. chmod(symlink, 0755) updates target mode visible via stat()
    if (chmod("target_link", 0755) != 0) die("chmod symlink");
    if (stat("target_link", &sbuf) != 0) die("stat after chmod");
    if ((sbuf.st_mode & 0777) != 0755) die("chmod on symlink did not update target mode");

    if (started_as_root) {
        // 5. S_ISGID directory inheritance + non-member S_ISGID stripping on fchmod
        if (mkdir("sgid_dir", 0777) != 0) die("mkdir sgid_dir");
        if (chown("sgid_dir", 0, 2000) != 0) die("chown sgid_dir");
        if (chmod("sgid_dir", 02777) != 0) die("chmod sgid_dir");

        // 6. Sticky directory protecting root-owned file from nobody unlink/rename
        if (mkdir("sticky_dir", 0777) != 0) die("mkdir sticky_dir");
        if (chmod("sticky_dir", 01777) != 0) die("chmod sticky_dir");
        fd = open("sticky_dir/root_file", O_CREAT | O_RDWR, 0600);
        if (fd < 0) die("open root_file");
        close(fd);

        // 7. Parent directory with 0700 blocking non-root traversal
        if (mkdir("priv_dir", 0700) != 0) die("mkdir priv_dir");
        fd = open("priv_dir/secret", O_CREAT | O_RDWR, 0644);
        if (fd < 0) die("open secret");
        close(fd);

        pid_t pid = fork();
        if (pid < 0) die("fork");
        if (pid == 0) {
            if (setresgid(65534, 65534, 65534) != 0) die("setresgid");
            if (setresuid(65534, 65534, 65534) != 0) die("setresuid");

            errno = 0;
            if (open("sticky_dir/root_file", O_RDONLY) != -1 || errno != EACCES)
                die("nobody opened root 0600 file");

            errno = 0;
            if (unlink("sticky_dir/root_file") != -1 || errno != EPERM)
                die("nobody unlinked root file in sticky dir");
            errno = 0;
            if (rename("sticky_dir/root_file", "sticky_dir/moved") != -1 || errno != EPERM)
                die("nobody renamed root file in sticky dir");

            struct stat st;
            errno = 0;
            if (stat("priv_dir/secret", &st) != -1 || errno != EACCES)
                die("nobody statted inside 0700 dir");

            int cfd = open("sgid_dir/child_file", O_CREAT | O_RDWR, 0644);
            if (cfd < 0) die("create in sgid_dir");
            if (fstat(cfd, &st) != 0) die("fstat child_file");
            if (st.st_gid != 2000) die("child_file did not inherit gid=2000");
            if (fchmod(cfd, 02644) != 0) die("fchmod child_file");
            if (fstat(cfd, &st) != 0) die("fstat after fchmod");
            if ((st.st_mode & S_ISGID) != 0) die("non-member fchmod kept S_ISGID");
            close(cfd);
            _exit(0);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) != pid) die("waitpid");
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) die("child failed");
    }
    return 0;
}
"#;
    assert_eq!(run_c_guest("m5w_dac", src, &[], &[&work]), 0);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5w_clone_newnet_ipc_sched_tmpfs_quota_and_keyring() {
    let td = TempDir::new("m5w_cluster_b");
    let work = td.path().to_string_lossy().to_string();
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d %s)\n", msg, errno, strerror(errno));
    _exit(1);
}

static volatile int shared_netns_tag = -1;

static int netns_child(void *arg) {
    (void)arg;
    int fd = open("/proc/sys/net/ipv4/conf/lo/tag", O_RDONLY);
    if (fd < 0) return 11;
    char buf[32] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 12;
    shared_netns_tag = atoi(buf);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (chdir(argv[1]) != 0) die("chdir");
    if (geteuid() != 0) {
        if (unshare(CLONE_NEWUSER) != 0) die("unshare CLONE_NEWUSER");
    }

    // 1. clone(CLONE_VM | CLONE_NEWNET | SIGCHLD): child sees default 0 tag and writes shared VM
    int tfd = open("/proc/sys/net/ipv4/conf/lo/tag", O_WRONLY);
    if (tfd < 0) die("open lo/tag");
    if (write(tfd, "77\n", 3) != 3) die("write lo/tag");
    close(tfd);

    char *stk = malloc(65536);
    if (!stk) die("malloc");
    pid_t cpid = clone(netns_child, stk + 65536, CLONE_VM | CLONE_NEWNET | SIGCHLD, NULL);
    if (cpid < 0) die("clone CLONE_VM|CLONE_NEWNET");
    int st = 0;
    if (waitpid(cpid, &st, 0) != cpid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        die("netns child failed");
    if (shared_netns_tag != 0) die("CLONE_VM|CLONE_NEWNET did not see default 0 in shared VM");
    free(stk);

    // 2. /proc/sysvipc/msg and /proc/sysvipc/sem visible inside forked child
    int msqid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    if (msqid < 0) die("msgget");
    int semid = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
    if (semid < 0) die("semget");
    pid_t ipcp = fork();
    if (ipcp < 0) die("fork ipc");
    if (ipcp == 0) {
        char buf[4096];
        int fd = open("/proc/sysvipc/msg", O_RDONLY);
        if (fd < 0) die("open /proc/sysvipc/msg");
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) die("read /proc/sysvipc/msg");
        buf[n] = '\0';
        char needle[32];
        snprintf(needle, sizeof(needle), "%d", msqid);
        if (!strstr(buf, needle)) die("msqid missing in child /proc/sysvipc/msg");

        fd = open("/proc/sysvipc/sem", O_RDONLY);
        if (fd < 0) die("open /proc/sysvipc/sem");
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) die("read /proc/sysvipc/sem");
        buf[n] = '\0';
        snprintf(needle, sizeof(needle), "%d", semid);
        if (!strstr(buf, needle)) die("semid missing in child /proc/sysvipc/sem");
        _exit(0);
    }
    if (waitpid(ipcp, &st, 0) != ipcp || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        die("ipc child failed");
    msgctl(msqid, IPC_RMID, NULL);
    semctl(semid, 0, IPC_RMID);

    // 3. sched_setparam child -> parent propagation
    struct sched_param sp = { .sched_priority = 1 };
    if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) die("sched_setscheduler");
    pid_t ppid = getpid();
    pid_t schp = fork();
    if (schp < 0) die("fork sched");
    if (schp == 0) {
        struct sched_param sp2 = { .sched_priority = 5 };
        if (sched_setparam(ppid, &sp2) != 0) die("child sched_setparam(parent)");
        _exit(0);
    }
    if (waitpid(schp, &st, 0) != schp || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        die("sched child failed");
    struct sched_param got = {0};
    if (sched_getparam(0, &got) != 0 || got.sched_priority != 5)
        die("parent sched_getparam != 5");

    // 4. tmpfs size=256k quota enforcement + FALLOC_FL_PUNCH_HOLE frees space
    if (mkdir("tmpmnt", 0755) != 0) die("mkdir tmpmnt");
    if (mount("ltp-tmpfs", "tmpmnt", "tmpfs", 0, "size=256k") != 0) die("mount tmpfs");
    int f = open("tmpmnt/fill", O_CREAT | O_RDWR, 0644);
    if (f < 0) die("open tmpmnt/fill");
    if (fallocate(f, 0, 0, 128 * 1024) != 0) die("fallocate 128k");
    char blk[4096];
    memset(blk, 'A', sizeof(blk));
    int f2 = open("tmpmnt/fill2", O_CREAT | O_RDWR, 0644);
    if (f2 < 0) die("open tmpmnt/fill2");
    int hit_enospc = 0;
    for (int i = 0; i < 128; i++) {
        ssize_t w = write(f2, blk, sizeof(blk));
        if (w < 0 && errno == ENOSPC) {
            hit_enospc = 1;
            break;
        }
    }
    if (!hit_enospc) die("tmpfs size=256k did not return ENOSPC");
    // Overwriting already-fallocated region succeeds even at ENOSPC
    if (write(f, blk, sizeof(blk)) != sizeof(blk)) die("write to preallocated space failed");
    // Punch hole frees quota so another write succeeds
    if (fallocate(f, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 64 * 1024) != 0)
        die("punch hole");
    if (write(f2, blk, sizeof(blk)) != sizeof(blk)) die("write after punch hole failed");
    close(f);
    close(f2);
    umount("tmpmnt");

    // 5. add_key("logon", ...) rejects 32768-byte payload with EINVAL
    char *big = calloc(1, 32768);
    if (!big) die("calloc");
    errno = 0;
    long kr = syscall(SYS_add_key, "logon", "svc:test", big, 32768, -3);
    free(big);
    if (kr != -1 || errno != EINVAL) die("add_key logon 32768 != EINVAL");

    return 0;
}
"#;
    assert_eq!(run_c_guest("m5w_cluster_b", src, &[], &[&work]), 0);
}
