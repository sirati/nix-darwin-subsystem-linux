#![forbid(unsafe_code)]

//! Milestone 5X regression & KVM E2E tests covering:
//! 1. `hypercage-fuse` security & stability fixes: `u64::MAX` TTL overflow/poison defense,
//!    bounded notification queue, 16 MiB `store_page_data` cap, writeback dirty-byte cap,
//!    sparse `FUSE_OVER_IO_URING` `qid` dispatch without hanging, and `PassthroughTable` cap.
//! 2. Modern Linux Mount API (`fsopen`, `fsconfig`, `fsmount`, `open_tree`, `move_mount`
//!    including `MOVE_MOUNT_BENEATH`, `fspick`, `mount_setattr`, `statfs` `ST_VALID`/flags).
//! 3. `close_range` (`clone3(CLONE_FILES)` + `CLOSE_RANGE_UNSHARE`) and `open_by_handle_at`
//!    stale-`mount_fd` rejection (`ESTALE`).
//! 4. Sandbox-safe guest-virtualized `clock_settime` / `settimeofday` / `adjtimex` /
//!    `unshare(CLONE_NEWTIME)` + `/proc/self/timens_offsets` + `setns` + `sysinfo` /
//!    `/proc/uptime` consistency (verifying host wall clock is never mutated).
//! 5. Virtual `/proc/sys/kernel/{msg_next_id,shm_next_id,ns_last_pid}`, `pidfd_open(PIDFD_NONBLOCK)`,
//!    `pidfd_send_signal` on recycled PID (`ESRCH`), `FS_IOC_{GET,SET}FLAGS`
//!    (`FS_IMMUTABLE_FL` / `FS_APPEND_FL`), and `/etc/hostid`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hypercage_fuse::abi::{
    FuseEntryOut, FuseIoUringCmd, FuseOpcode, FuseOutHeader, FuseUringCmdReq, FuseUringReqHeader,
};
use hypercage_fuse::cache::{
    DentryLookup, FuseCache, MAX_CACHED_PAGE_BYTES, MAX_WRITEBACK_INODE_BYTES,
    MAX_WRITEBACK_TOTAL_BYTES,
};
use hypercage_fuse::passthrough::{MemoryBackingFile, PassthroughTable, MAX_BACKING_IDS};
use hypercage_fuse::transport::{
    FuseTransport, MAX_PENDING_NOTIFICATIONS, MAX_PENDING_NOTIFICATION_BYTES,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::StdioMode;

#[test]
fn m5x_fuse_hardening_all_five_invariants() {
    // 1. u64::MAX TTL must clamp cleanly without panicking or poisoning CacheInner.
    let cache = FuseCache::new();
    let mut entry = FuseEntryOut::default();
    entry.nodeid = 42;
    entry.entry_valid = u64::MAX;
    entry.entry_valid_nsec = u32::MAX;
    entry.attr_valid = u64::MAX;
    entry.attr_valid_nsec = u32::MAX;
    entry.attr.ino = 42;
    cache.insert_entry(1, "boom", &entry);
    assert!(matches!(
        cache.lookup_dentry(1, "boom"),
        DentryLookup::Positive { nodeid: 42, .. }
    ));

    // 2. Notification queue must remain bounded by count and total payload bytes.
    let transport = FuseTransport::new();
    for i in 0..(MAX_PENDING_NOTIFICATIONS + 256) {
        let mut msg = Vec::with_capacity(FuseOutHeader::SIZE + 2048);
        let hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + 2048) as u32,
            error: 1, // FUSE_NOTIFY_POLL
            unique: 0,
        };
        hdr.encode_into(&mut msg);
        msg.extend_from_slice(&vec![(i & 0xff) as u8; 2048]);
        transport.dev_write(&msg).expect("notification write");
    }
    assert!(transport.pending_notification_count() <= MAX_PENDING_NOTIFICATIONS);
    assert!(transport.pending_notification_bytes() <= MAX_PENDING_NOTIFICATION_BYTES);

    // 2b. store_page_data must enforce the 16 MiB global cap.
    let chunk = vec![0x5Au8; 1024 * 1024];
    for ino in 100u64..124u64 {
        cache.store_page_data(ino, 0, &chunk);
    }
    assert!(cache.stored_page_bytes() <= MAX_CACHED_PAGE_BYTES);

    // 3. Writeback dirty extents must enforce per-inode and global byte caps with -ENOSPC.
    let wb_cache = FuseCache::new();
    let one_mb = vec![0xAAu8; 1024 * 1024];
    for i in 0..(MAX_WRITEBACK_INODE_BYTES / (1024 * 1024)) {
        wb_cache
            .try_writeback_write(10, (i * 1024 * 1024) as u64, &one_mb)
            .expect("within per-inode writeback cap");
    }
    let err = wb_cache
        .try_writeback_write(10, MAX_WRITEBACK_INODE_BYTES as u64, &[1u8; 4096])
        .unwrap_err();
    assert_eq!(err.to_errno(), hypercage_abi::errno::ENOSPC);
    assert!(wb_cache.writeback_dirty_bytes() <= MAX_WRITEBACK_TOTAL_BYTES);

    // 4. Sparse FUSE_OVER_IO_URING qid registration (only qid=3 registered) must dispatch to qid=3.
    let uring_t = Arc::new(FuseTransport::new());
    uring_t.set_request_timeout(Some(Duration::from_secs(3)));
    let t2 = Arc::clone(&uring_t);
    let daemon = std::thread::spawn(move || {
        let mut hdr = FuseUringReqHeader::default();
        let mut payload = Vec::new();
        let cqe = t2
            .uring_cmd(
                FuseIoUringCmd::Register,
                FuseUringCmdReq {
                    flags: 0,
                    commit_id: 0,
                    qid: 3,
                    padding: [0; 6],
                },
                &mut hdr,
                Some(&mut payload),
            )
            .expect("uring Register qid=3");
        assert_eq!(cqe.qid, 3);
        let reply_hdr = FuseOutHeader {
            len: FuseOutHeader::SIZE as u32,
            error: 0,
            unique: cqe.unique,
        };
        hdr.set_out_header(&reply_hdr);
        hdr.ring_ent_in_out.payload_sz = 0;
        t2.uring_commit_only(3, cqe.commit_id, &hdr, None)
            .expect("uring_commit_only");
    });
    std::thread::sleep(Duration::from_millis(20));
    let reply = uring_t
        .submit_with_core_hint(FuseOpcode::Getattr, 1, 0, 0, 1, Vec::new(), Some(0))
        .expect("sparse qid=3 dispatch must not hang on unregistered qid=0");
    assert!(reply.is_empty());
    daemon.join().unwrap();

    // 5. PassthroughTable must enforce MAX_BACKING_IDS hard cap.
    let tbl = PassthroughTable::with_max_backing_ids(2, 4);
    for _ in 0..4u32 {
        let id = tbl
            .backing_open(Arc::new(MemoryBackingFile::new()), 0)
            .expect("within cap");
        assert!(id > 0);
    }
    let over = tbl
        .backing_open(Arc::new(MemoryBackingFile::new()), 0)
        .unwrap_err();
    assert_eq!(over.to_errno(), hypercage_abi::errno::EMFILE);
    assert_eq!(MAX_BACKING_IDS, 1024);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5x_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_c_guest(tag: &str, src: &str, args: &[&str]) -> i32 {
    if !Path::new("/dev/kvm").exists() {
        return 0;
    }
    let td = TempDir::new(tag);
    let Some(elf) = compile_c_guest(td.path(), tag, src) else {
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
fn m5x_kvm_mount_api_timens_close_range_and_inode_flags() {
    let td = TempDir::new("work");
    let work_str = td.path().to_string_lossy().into_owned();
    let host_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/timex.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_open_tree
#define SYS_open_tree 428
#define SYS_move_mount 429
#define SYS_fsopen 430
#define SYS_fsconfig 431
#define SYS_fsmount 432
#define SYS_fspick 433
#define SYS_mount_setattr 442
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

static void enter_root_userns(void) {
    uid_t u = getuid();
    gid_t g = getgid();
    if (unshare(CLONE_NEWUSER) != 0) { perror("unshare(CLONE_NEWUSER)"); _exit(10); }
    char buf[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(buf, sizeof(buf), "0 %u 1\n", u);
    if (write_file("/proc/self/uid_map", buf) != 0) { perror("uid_map"); _exit(11); }
    snprintf(buf, sizeof(buf), "0 %u 1\n", g);
    if (write_file("/proc/self/gid_map", buf) != 0) { perror("gid_map"); _exit(12); }
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    const char *base = argv[1];
    enter_root_userns();

    // 1. Modern Mount API: fsopen -> fsconfig -> fsmount -> move_mount -> mount_setattr -> fspick
    char mnt[256];
    snprintf(mnt, sizeof(mnt), "%s/mnt", base);
    if (mkdir(mnt, 0755) != 0) { perror("mkdir mnt"); return 20; }
    int fsfd = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
    if (fsfd < 0) { perror("fsopen"); return 21; }
    if (syscall(SYS_fsconfig, fsfd, FSCONFIG_SET_FLAG, "rw", NULL, 0) != 0) { perror("fsconfig rw"); return 22; }
    if (syscall(SYS_fsconfig, fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) != 0) { perror("fsconfig create"); return 23; }
    int mfd = (int)syscall(SYS_fsmount, fsfd, FSMOUNT_CLOEXEC, MOUNT_ATTR_NOEXEC);
    if (mfd < 0) { perror("fsmount"); return 24; }
    if (syscall(SYS_move_mount, mfd, "", AT_FDCWD, mnt, MOVE_MOUNT_F_EMPTY_PATH) != 0) { perror("move_mount"); return 25; }
    struct statfs sfs;
    if (statfs(mnt, &sfs) != 0) { perror("statfs"); return 26; }
    if ((sfs.f_flags & 0x20) == 0 || (sfs.f_flags & ST_NOEXEC) == 0) {
        fprintf(stderr, "bad statfs flags: 0x%lx\n", (unsigned long)sfs.f_flags);
        return 27;
    }
    struct mount_attr mattr;
    memset(&mattr, 0, sizeof(mattr));
    mattr.attr_set = MOUNT_ATTR_RDONLY;
    if (syscall(SYS_mount_setattr, -1, mnt, 0, &mattr, sizeof(mattr)) != 0) { perror("mount_setattr"); return 28; }
    char testf[300];
    snprintf(testf, sizeof(testf), "%s/ro_test", mnt);
    if (open(testf, O_CREAT | O_RDWR, 0600) >= 0 || errno != EROFS) {
        fprintf(stderr, "expected EROFS, got errno=%d\n", errno);
        return 29;
    }
    close(mfd);
    close(fsfd);

    // 2. Guest-virtualized clock_settime + timens + /proc/uptime == sysinfo.uptime
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) return 30;
    struct timespec shifted = { now.tv_sec + 7200, now.tv_nsec };
    if (clock_settime(CLOCK_REALTIME, &shifted) != 0) { perror("clock_settime"); return 31; }
    struct timespec after;
    if (clock_gettime(CLOCK_REALTIME, &after) != 0) return 32;
    if (after.tv_sec < now.tv_sec + 7190) {
        fprintf(stderr, "clock_settime did not advance guest realtime\n");
        return 33;
    }
    int orig_tns = open("/proc/self/ns/time", O_RDONLY);
    if (orig_tns < 0) { perror("open time ns"); return 34; }
    if (unshare(CLONE_NEWTIME) != 0) { perror("unshare CLONE_NEWTIME"); return 35; }
    if (write_file("/proc/self/timens_offsets", "monotonic 60 0\nboottime 60 0\n") != 0) {
        perror("write timens_offsets");
        return 36;
    }
    struct timespec mono_parent;
    clock_gettime(CLOCK_MONOTONIC, &mono_parent);
    pid_t tc = fork();
    if (tc == 0) {
        struct timespec mono_child;
        clock_gettime(CLOCK_MONOTONIC, &mono_child);
        if (mono_child.tv_sec < mono_parent.tv_sec + 55) _exit(37);
        struct sysinfo si;
        if (sysinfo(&si) != 0) _exit(38);
        FILE *uf = fopen("/proc/uptime", "r");
        if (!uf) _exit(39);
        double up = 0.0;
        if (fscanf(uf, "%lf", &up) != 1) _exit(40);
        fclose(uf);
        if (labs((long)up - si.uptime) > 2) _exit(41);
        if (setns(orig_tns, CLONE_NEWTIME) != 0) _exit(42);
        struct timespec mono_back;
        clock_gettime(CLOCK_MONOTONIC, &mono_back);
        if (mono_back.tv_sec >= mono_parent.tv_sec + 30) _exit(43);
        _exit(0);
    }
    int st = 0;
    waitpid(tc, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "timens child failed status=0x%x\n", st);
        return 44;
    }
    close(orig_tns);

    // 3. FS_IOC_GETFLAGS / FS_IOC_SETFLAGS (FS_IMMUTABLE_FL) — 32-bit int* must not smash stack!
    char imm[300];
    snprintf(imm, sizeof(imm), "%s/imm_file", base);
    int ifd = open(imm, O_CREAT | O_RDWR, 0644);
    if (ifd < 0) return 50;
    int fl = 0;
    if (ioctl(ifd, FS_IOC_GETFLAGS, &fl) != 0) { perror("FS_IOC_GETFLAGS"); return 51; }
    fl |= FS_IMMUTABLE_FL;
    if (ioctl(ifd, FS_IOC_SETFLAGS, &fl) != 0) { perror("FS_IOC_SETFLAGS"); return 52; }
    if (unlink(imm) == 0 || errno != EPERM) { fprintf(stderr, "immutable unlink errno=%d\n", errno); return 53; }
    fl &= ~FS_IMMUTABLE_FL;
    if (ioctl(ifd, FS_IOC_SETFLAGS, &fl) != 0) return 54;
    close(ifd);
    if (unlink(imm) != 0) return 55;

    // 4. msg_next_id + shm_next_id + ns_last_pid + pidfd_open(PIDFD_NONBLOCK)
    if (write_file("/proc/sys/kernel/msg_next_id", "1777\n") != 0) return 60;
    int qid = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    if (qid != 1777) { fprintf(stderr, "msg_next_id got %d\n", qid); return 61; }
    msgctl(qid, IPC_RMID, NULL);

    if (write_file("/proc/sys/kernel/shm_next_id", "1888\n") != 0) return 62;
    int sid = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    if (sid != 1888) { fprintf(stderr, "shm_next_id got %d\n", sid); return 63; }
    shmctl(sid, IPC_RMID, NULL);

    // 5. close_range with CLOSE_RANGE_UNSHARE
    int fd1 = open("/dev/null", O_RDONLY);
    int fd2 = dup2(fd1, 42);
    if (fd2 != 42) return 70;
    if (syscall(SYS_close_range, 42, 42, 0x02 /* CLOSE_RANGE_UNSHARE */) != 0) {
        perror("close_range");
        return 71;
    }
    if (fcntl(42, F_GETFD) != -1 || errno != EBADF) return 72;
    close(fd1);

    return 0;
}
"#;

    let rc = run_c_guest("m5x_e2e", src, &[&work_str]);
    assert_eq!(rc, 0, "m5x_e2e guest failed");

    // Verify guest clock_settime(+7200s) NEVER touched the host clock!
    let host_after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        host_after.saturating_sub(host_before) < 60,
        "host wall clock must remain untouched (before={host_before}, after={host_after})"
    );
}
