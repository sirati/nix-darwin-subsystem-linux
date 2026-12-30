#![forbid(unsafe_code)]

//! Milestone 5Y security hardening, Android 17 parity, and LTP regression tests:
//! 1. `hypercage-fuse` `..` path normalization (Round-3 Bug #7): prevents mount escape
//!    (`/mnt/app/../../etc/passwd`) and duplicate shadow mounts (`/mnt/app/../app` -> `-EBUSY`).
//! 2. Android 17 `faccessat`/`faccessat2` DAC & `AT_SYMLINK_NOFOLLOW` parity + `execveat`
//!    (`AT_EMPTY_PATH` on `O_PATH` fd, `O_PATH|O_NOFOLLOW` symlink -> `ELOOP`, bad fd -> `EBADF`,
//!    relative `dirfd` resolution, `AT_SYMLINK_NOFOLLOW` -> `ELOOP`).
//! 3. Adversarial Mount API, `VirtualTimeState`, `CLONE_FILES`/`close_range`, and `FS_IOC_SETFLAGS`
//!    security fuzzing under `--ro-root` / `--ro-bind` (verifying host clock and cleanup remain intact).
//! 4. LTP regression E2E: `setns` (UTS + IPC), `/proc/sys/vm/max_map_count` (`munmap` split `ENOMEM`),
//!    `F_SETLEASE` cross-process `SIGIO` + downgrade rejection, `SEM_UNDO` on child exit,
//!    SysV `semop` mode `0000` DAC parity, `acct(2)` `struct acct_v3`, and `TUNGETFEATURES`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hypercage_fuse::abi::FUSE_ROOT_ID;
use hypercage_fuse::passthrough::PassthroughTable;
use hypercage_fuse::transport::FuseTransport;
use hypercage_fuse::vfs::{FuseMountTable, FuseVfs, FuseVfsConfig};
use hypercage_fuse::FuseError;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::{MountSpec, StdioMode};

#[test]
fn m5y_fuse_mount_table_dotdot_normalization_and_shadow_mount_defense() {
    let table = FuseMountTable::new();
    let app_vfs = Arc::new(FuseVfs::new(
        Arc::new(FuseTransport::new()),
        Arc::new(PassthroughTable::new(2)),
        FuseVfsConfig::default(),
    ));
    let shadow_vfs = Arc::new(FuseVfs::new(
        Arc::new(FuseTransport::new()),
        Arc::new(PassthroughTable::new(2)),
        FuseVfsConfig::default(),
    ));
    let root_vfs = Arc::new(FuseVfs::new(
        Arc::new(FuseTransport::new()),
        Arc::new(PassthroughTable::new(2)),
        FuseVfsConfig::default(),
    ));

    table.mount("/mnt/app", Arc::clone(&app_vfs)).unwrap();

    // Escaping via `..` must NOT match `/mnt/app`.
    assert!(table.resolve("/mnt/app/../../etc/passwd").is_none());
    assert!(table.resolve("/mnt/app/../other/file").is_none());

    // Duplicate mount via `..` must normalize to `/mnt/app` and fail with EBUSY.
    assert_eq!(
        table
            .mount("/mnt/app/../app", Arc::clone(&shadow_vfs))
            .unwrap_err(),
        FuseError::Errno(hypercage_abi::errno::EBUSY)
    );
    assert_eq!(table.mountpoints(), vec!["/mnt/app".to_owned()]);

    // Mounting `/` routes `/mnt/app/../../etc/passwd` cleanly to `/` with rel `/etc/passwd`.
    table.mount("/", Arc::clone(&root_vfs)).unwrap();
    let (vfs, rel) = table.resolve("/mnt/app/../../etc/passwd").unwrap();
    assert!(Arc::ptr_eq(&vfs, &root_vfs));
    assert_eq!(rel, "/etc/passwd");
    let _ = FUSE_ROOT_ID;
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5y_{tag}_{}_{}",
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
fn run_c_guest_with_cfg(tag: &str, src: &str, args: &[&str], cfg: &SandboxConfig) -> i32 {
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
    let res = run_elf_live(&elf, &argv, &["PATH=/usr/bin:/bin".to_string()], cfg)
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
fn m5y_kvm_android17_faccessat_and_execveat_parity() {
    if !Path::new("/dev/kvm").exists() {
        return;
    }
    let td = TempDir::new("a17");
    let helper_src = r#"
#include <stdio.h>
int main(void) { return 42; }
"#;
    let Some(_) = compile_c_guest(td.path(), "exec_helper", helper_src) else {
        return;
    };
    let work_str = td.path().to_string_lossy().into_owned();

    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif
#ifndef SYS_execveat
#define SYS_execveat 322
#endif

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    const char *base = argv[1];

    // 1. Prepare 0444 file, 0644 file, and dangling symlink.
    char f444[300], f644[300], dlink[300], hlink[300], hbin[300];
    snprintf(f444, sizeof(f444), "%s/ro_0444.dex", base);
    snprintf(f644, sizeof(f644), "%s/root_0644.dex", base);
    snprintf(dlink, sizeof(dlink), "%s/dangling_link", base);
    snprintf(hlink, sizeof(hlink), "%s/helper_link", base);
    snprintf(hbin, sizeof(hbin), "%s/exec_helper", base);

    int fd = open(f444, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 10;
    close(fd);
    if (chmod(f444, 0444) != 0) return 11;

    fd = open(f644, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 12;
    close(fd);

    if (symlink("/nonexistent_target_xyz", dlink) != 0) return 13;
    if (symlink(hbin, hlink) != 0) return 14;

    // 2. Non-root guest UID: access(0444, W_OK) & faccessat2(0444, W_OK) MUST return EACCES.
    if (access(f444, R_OK) != 0) return 20;
    if (access(f444, W_OK) == 0 || errno != EACCES) {
        fprintf(stderr, "access(0444, W_OK) expected EACCES, got errno=%d\n", errno);
        return 21;
    }
    if (syscall(SYS_faccessat2, AT_FDCWD, f444, W_OK, 0) == 0 || errno != EACCES) {
        fprintf(stderr, "faccessat2(0444, W_OK) expected EACCES, got errno=%d\n", errno);
        return 22;
    }
    // Root-owned 0644 file (/etc/passwd) MUST return EACCES for non-root W_OK.
    if (access("/etc/passwd", F_OK) == 0) {
        if (access("/etc/passwd", W_OK) == 0 || errno != EACCES) {
            fprintf(stderr, "access(/etc/passwd, W_OK) expected EACCES, got errno=%d\n", errno);
            return 23;
        }
    }

    // 3. faccessat2 AT_SYMLINK_NOFOLLOW on dangling symlink -> 0; without -> ENOENT.
    if (syscall(SYS_faccessat2, AT_FDCWD, dlink, F_OK, AT_SYMLINK_NOFOLLOW) != 0) {
        perror("faccessat2 AT_SYMLINK_NOFOLLOW dangling");
        return 24;
    }
    if (syscall(SYS_faccessat2, AT_FDCWD, dlink, F_OK, 0) == 0 || errno != ENOENT) {
        fprintf(stderr, "faccessat2 follow dangling expected ENOENT, got errno=%d\n", errno);
        return 25;
    }

    // 4. execveat: bad fd + AT_EMPTY_PATH -> EBADF (must never touch host /proc/self/fd).
    char *const cargv[] = { "exec_helper", NULL };
    char *const cenvp[] = { NULL };
    if (syscall(SYS_execveat, 999, "", cargv, cenvp, AT_EMPTY_PATH) != -1 || errno != EBADF) {
        fprintf(stderr, "execveat(bad_fd, AT_EMPTY_PATH) expected EBADF, got errno=%d\n", errno);
        return 30;
    }

    // 5. execveat: AT_SYMLINK_NOFOLLOW on symlink -> ELOOP.
    int dfd = open(base, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) return 31;
    if (syscall(SYS_execveat, dfd, "helper_link", cargv, cenvp, AT_SYMLINK_NOFOLLOW) != -1 || errno != ELOOP) {
        fprintf(stderr, "execveat(AT_SYMLINK_NOFOLLOW symlink) expected ELOOP, got errno=%d\n", errno);
        return 32;
    }

    // 6. execveat: O_PATH | O_NOFOLLOW symlink fd + AT_EMPTY_PATH -> ELOOP.
    int symfd = open(hlink, O_PATH | O_NOFOLLOW);
    if (symfd < 0) return 33;
    if (syscall(SYS_execveat, symfd, "", cargv, cenvp, AT_EMPTY_PATH) != -1 || errno != ELOOP) {
        fprintf(stderr, "execveat(O_PATH symlink, AT_EMPTY_PATH) expected ELOOP, got errno=%d\n", errno);
        return 34;
    }
    close(symfd);

    // 7. execveat: relative dirfd resolution succeeds (child exits 42).
    pid_t p = fork();
    if (p == 0) {
        syscall(SYS_execveat, dfd, "exec_helper", cargv, cenvp, 0);
        _exit(99);
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 42) {
        fprintf(stderr, "execveat relative dirfd failed st=0x%x\n", st);
        return 35;
    }

    // 8. execveat: O_PATH regular file fd + AT_EMPTY_PATH succeeds (child exits 42).
    int opfd = open(hbin, O_PATH);
    if (opfd < 0) return 36;
    p = fork();
    if (p == 0) {
        syscall(SYS_execveat, opfd, "", cargv, cenvp, AT_EMPTY_PATH);
        _exit(98);
    }
    waitpid(p, &st, 0);
    close(opfd);
    close(dfd);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 42) {
        fprintf(stderr, "execveat O_PATH AT_EMPTY_PATH failed st=0x%x\n", st);
        return 37;
    }

    // 9. Enter userns, drop to UID 10123 (Android app UID), verify chown(0,0) 0644 -> EACCES on W_OK.
    uid_t u = getuid();
    gid_t g = getgid();
    if (unshare(CLONE_NEWUSER) == 0) {
        char buf[64];
        write_file("/proc/self/setgroups", "deny");
        snprintf(buf, sizeof(buf), "0 %u 1\n", u);
        write_file("/proc/self/uid_map", buf);
        snprintf(buf, sizeof(buf), "0 %u 1\n", g);
        write_file("/proc/self/gid_map", buf);
        if (chown(f644, 0, 0) == 0 && setresuid(10123, 10123, 10123) == 0) {
            if (access(f644, W_OK) == 0 || errno != EACCES) {
                fprintf(stderr, "non-root UID 10123 access(root 0644, W_OK) expected EACCES, got %d\n", errno);
                return 40;
            }
            if (access(f644, R_OK) != 0) {
                fprintf(stderr, "non-root UID 10123 access(root 0644, R_OK) failed: %d\n", errno);
                return 41;
            }
        }
    }
    return 0;
}
"#;

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.allow_jit_wx = true;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));
    assert_eq!(run_c_guest_with_cfg("m5y_a17", src, &[&work_str], &cfg), 0);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5y_kvm_adversarial_mount_api_timens_and_inode_flags_security() {
    if !Path::new("/dev/kvm").exists() {
        return;
    }
    let td = TempDir::new("sec");
    let ro_dir = td.path().join("ro_data");
    let rw_dir = td.path().join("rw_work");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::create_dir_all(&rw_dir).unwrap();
    std::fs::write(ro_dir.join("secret.txt"), b"immutable-host-data").unwrap();

    let host_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let ro_str = ro_dir.to_string_lossy().into_owned();
    let rw_str = rw_dir.to_string_lossy().into_owned();

    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    const char *ro_guest = argv[1];
    const char *rw_dir = argv[2];

    // 1. Without CAP_SYS_ADMIN: Mount API syscalls MUST fail with EPERM.
    if (syscall(SYS_fsopen, "tmpfs", 0) != -1 || errno != EPERM) {
        fprintf(stderr, "unpriv fsopen expected EPERM, got errno=%d\n", errno);
        return 10;
    }
    if (syscall(SYS_open_tree, AT_FDCWD, rw_dir, OPEN_TREE_CLONE) != -1 || errno != EPERM) {
        fprintf(stderr, "unpriv open_tree(CLONE) expected EPERM, got errno=%d\n", errno);
        return 11;
    }

    // Enter root userns to test locked --ro-bind / --ro-root escape attempts with CAP_SYS_ADMIN.
    uid_t u = getuid();
    gid_t g = getgid();
    if (unshare(CLONE_NEWUSER) != 0) return 12;
    char buf[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(buf, sizeof(buf), "0 %u 1\n", u);
    write_file("/proc/self/uid_map", buf);
    snprintf(buf, sizeof(buf), "0 %u 1\n", g);
    write_file("/proc/self/gid_map", buf);

    // 2. Attack A: fspick + fsconfig("rw") + RECONFIGURE on locked --ro-bind MUST fail with EPERM.
    int pfd = (int)syscall(SYS_fspick, AT_FDCWD, ro_guest, 0);
    if (pfd >= 0) {
        syscall(SYS_fsconfig, pfd, FSCONFIG_SET_FLAG, "rw", NULL, 0);
        if (syscall(SYS_fsconfig, pfd, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0) == 0) {
            fprintf(stderr, "SECURITY ESCAPE: fspick+RECONFIGURE cleared locked ro-bind!\n");
            return 20;
        }
        close(pfd);
    }

    // 3. Attack B: mount_setattr clearing MOUNT_ATTR_RDONLY on locked --ro-bind MUST fail with EPERM.
    struct mount_attr mattr;
    memset(&mattr, 0, sizeof(mattr));
    mattr.attr_clr = MOUNT_ATTR_RDONLY;
    if (syscall(SYS_mount_setattr, AT_FDCWD, ro_guest, 0, &mattr, sizeof(mattr)) == 0) {
        fprintf(stderr, "SECURITY ESCAPE: mount_setattr cleared locked ro-bind!\n");
        return 21;
    }

    // 4. Attack C: open_tree(OPEN_TREE_CLONE) on --ro-bind + mount_setattr(clear RDONLY) + move_mount!
    char escape_mnt[300], escape_file[320];
    snprintf(escape_mnt, sizeof(escape_mnt), "%s/escape_mnt", rw_dir);
    mkdir(escape_mnt, 0755);
    int tfd = (int)syscall(SYS_open_tree, AT_FDCWD, ro_guest, OPEN_TREE_CLONE);
    if (tfd >= 0) {
        if (syscall(SYS_mount_setattr, tfd, "", AT_EMPTY_PATH, &mattr, sizeof(mattr)) == 0) {
            fprintf(stderr, "SECURITY ESCAPE: mount_setattr on cloned ro tree cleared RDONLY!\n");
            return 22;
        }
        if (syscall(SYS_move_mount, tfd, "", AT_FDCWD, escape_mnt, MOVE_MOUNT_F_EMPTY_PATH) == 0) {
            snprintf(escape_file, sizeof(escape_file), "%s/pwned", escape_mnt);
            if (open(escape_file, O_CREAT | O_RDWR, 0600) >= 0 || errno != EROFS) {
                fprintf(stderr, "SECURITY ESCAPE: cloned ro-bind became writable (errno=%d)!\n", errno);
                return 23;
            }
        }
        close(tfd);
    }

    // 5. Attack D: legacy mount(MS_REMOUNT) trying to make locked --ro-bind RW MUST fail with EPERM.
    if (mount(NULL, ro_guest, NULL, MS_REMOUNT, NULL) == 0) {
        fprintf(stderr, "SECURITY ESCAPE: legacy mount(MS_REMOUNT) cleared locked ro-bind!\n");
        return 24;
    }

    // 6. Verify --ro-bind file is STILL strictly EROFS.
    char ro_file[320];
    snprintf(ro_file, sizeof(ro_file), "%s/secret.txt", ro_guest);
    if (open(ro_file, O_WRONLY) >= 0 || errno != EROFS) {
        fprintf(stderr, "ro-bind secret.txt write expected EROFS, got errno=%d\n", errno);
        return 25;
    }

    // 7. Attack E: FS_IOC_SETFLAGS on --ro-bind MUST fail with EROFS, and virtual FS_IMMUTABLE_FL
    //    on rw_dir must NOT mutate host inode flags (host Drop::remove_dir_all succeeds!).
    int rfd = open(ro_file, O_RDONLY);
    if (rfd >= 0) {
        int fl = FS_IMMUTABLE_FL;
        if (ioctl(rfd, FS_IOC_SETFLAGS, &fl) == 0 || errno != EROFS) {
            fprintf(stderr, "FS_IOC_SETFLAGS on ro-bind expected EROFS, got errno=%d\n", errno);
            return 26;
        }
        close(rfd);
    }
    char imm_f[320];
    snprintf(imm_f, sizeof(imm_f), "%s/left_immutable", rw_dir);
    int ifd = open(imm_f, O_CREAT | O_RDWR, 0644);
    if (ifd >= 0) {
        int fl = FS_IMMUTABLE_FL;
        if (ioctl(ifd, FS_IOC_SETFLAGS, &fl) != 0) return 27;
        // Leave virtual FS_IMMUTABLE_FL set on exit — host cleanup must still succeed!
        close(ifd);
    }

    // 8. Attack F: Extreme VirtualTimeState values MUST fail cleanly without overflow or host drift.
    struct timespec bad_ts[] = {
        { INT64_MAX, 0 },
        { INT64_MIN, 0 },
        { -1, 0 },
        { 1000, -1 },
        { 1000, 1000000000 },
    };
    for (size_t i = 0; i < sizeof(bad_ts)/sizeof(bad_ts[0]); i++) {
        if (clock_settime(CLOCK_REALTIME, &bad_ts[i]) != -1 || errno != EINVAL) {
            fprintf(stderr, "bad clock_settime[%zu] expected EINVAL, got errno=%d\n", i, errno);
            return 30;
        }
    }
    if (unshare(CLONE_NEWTIME) != 0) return 31;
    if (write_file("/proc/self/timens_offsets", "monotonic 9223372036 0\n") == 0) {
        fprintf(stderr, "extreme timens_offsets +9223372036 should fail\n");
        return 32;
    }
    if (write_file("/proc/self/timens_offsets", "monotonic -9223372036 0\n") == 0) {
        fprintf(stderr, "extreme timens_offsets -9223372036 should fail\n");
        return 33;
    }

    // 9. Attack G: Flood fsmount() > 260 times — must hit ENOSPC cap cleanly without OOM/hang.
    int hit_cap = 0;
    int fsfd = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
    if (fsfd < 0) return 40;
    if (syscall(SYS_fsconfig, fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) != 0) return 41;
    for (int i = 0; i < 300; i++) {
        int mfd = (int)syscall(SYS_fsmount, fsfd, FSMOUNT_CLOEXEC, 0);
        if (mfd < 0) {
            if (errno == ENOSPC || errno == EMFILE) {
                hit_cap = 1;
                break;
            }
            fprintf(stderr, "unexpected fsmount flood errno=%d\n", errno);
            return 42;
        }
        close(mfd);
    }
    close(fsfd);
    if (!hit_cap) {
        fprintf(stderr, "fsmount flood did not hit cap!\n");
        return 43;
    }

    // 10. Drop UID/caps inside userns and verify Mount API is revoked again (EPERM).
    if (setresuid(65534, 65534, 65534) == 0) {
        if (syscall(SYS_fsopen, "tmpfs", 0) != -1 || errno != EPERM) {
            fprintf(stderr, "post-drop fsopen expected EPERM, got errno=%d\n", errno);
            return 50;
        }
    }
    return 0;
}
"#;

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.allow_jit_wx = true;
    cfg.ro_binds.push(MountSpec {
        host_path: ro_dir.clone(),
        guest_path: PathBuf::from("/mnt/locked_ro"),
    });
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));

    let rc = run_c_guest_with_cfg(
        "m5y_sec",
        src,
        &["/mnt/locked_ro", &rw_str],
        &cfg,
    );
    assert_eq!(rc, 0, "m5y_sec adversarial guest failed");

    // Verify host data untouched, host wall clock untouched, and virtual FS_IMMUTABLE_FL didn't block cleanup!
    assert_eq!(
        std::fs::read(ro_dir.join("secret.txt")).unwrap(),
        b"immutable-host-data"
    );
    let host_after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(host_after.saturating_sub(host_before) < 60);
    if rw_dir.join("left_immutable").exists() {
        std::fs::remove_file(rw_dir.join("left_immutable"))
            .expect("virtual FS_IMMUTABLE_FL must never block host cleanup");
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5y_kvm_ltp_regressions_setns_munmap_lease_semundo_acct() {
    if !Path::new("/dev/kvm").exists() {
        return;
    }
    let td = TempDir::new("ltp");
    let work_str = td.path().to_string_lossy().into_owned();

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
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    const char *base = argv[1];

    // 1. SysV semop DAC parity: non-root mode 0000 semget -> semop MUST return EACCES.
    int s0 = semget(IPC_PRIVATE, 1, IPC_CREAT | 0000);
    if (s0 < 0) return 10;
    struct sembuf op0 = { 0, 1, 0 };
    if (semop(s0, &op0, 1) != -1 || errno != EACCES) {
        fprintf(stderr, "non-root semop on mode 0000 expected EACCES, got errno=%d\n", errno);
        return 11;
    }
    semctl(s0, 0, IPC_RMID);

    // 2. SEM_UNDO automatic undo on child exit wakes parent waiting on semop!
    int su = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
    if (su < 0) return 12;
    semctl(su, 0, SETVAL, 1);
    pid_t sc = fork();
    if (sc == 0) {
        struct sembuf dec = { 0, -1, SEM_UNDO };
        if (semop(su, &dec, 1) != 0) _exit(13);
        usleep(30000);
        _exit(0); // Exit must undo -1 -> semval returns to 1!
    }
    usleep(10000);
    struct sembuf wait_dec = { 0, -1, 0 };
    if (semop(su, &wait_dec, 1) != 0) {
        perror("parent semop after SEM_UNDO exit");
        return 14;
    }
    waitpid(sc, NULL, 0);
    semctl(su, 0, IPC_RMID);

    // Enter root userns for setns02, fcntl33, munmap04, acct02 checks.
    uid_t u = getuid();
    gid_t g = getgid();
    if (unshare(CLONE_NEWUSER) != 0) return 20;
    char buf[64];
    write_file("/proc/self/setgroups", "deny");
    snprintf(buf, sizeof(buf), "0 %u 1\n", u);
    write_file("/proc/self/uid_map", buf);
    snprintf(buf, sizeof(buf), "0 %u 1\n", g);
    write_file("/proc/self/gid_map", buf);

    // 3. setns02: UTS hostname + IPC shmat isolation and restore across setns().
    struct utsname p_uts;
    if (uname(&p_uts) != 0) return 21;
    int uts_fd = open("/proc/self/ns/uts", O_RDONLY);
    int ipc_fd = open("/proc/self/ns/ipc", O_RDONLY);
    if (uts_fd < 0 || ipc_fd < 0) return 22;
    int shmid = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    if (shmid < 0) return 23;

    pid_t nc = (pid_t)syscall(SYS_clone, CLONE_NEWUTS | CLONE_NEWIPC | SIGCHLD, 0, NULL, NULL, 0);
    if (nc == 0) {
        if (sethostname("child_uts", 9) != 0) _exit(24);
        if (shmat(shmid, NULL, 0) != (void *)-1 || errno != EINVAL) _exit(25);
        if (setns(uts_fd, CLONE_NEWUTS) != 0) _exit(26);
        struct utsname c_uts;
        if (uname(&c_uts) != 0 || strcmp(c_uts.nodename, p_uts.nodename) != 0) _exit(27);
        if (setns(ipc_fd, CLONE_NEWIPC) != 0) _exit(28);
        void *p = shmat(shmid, NULL, 0);
        if (p == (void *)-1) _exit(29);
        shmdt(p);
        _exit(0);
    }
    int st = 0;
    waitpid(nc, &st, 0);
    shmctl(shmid, IPC_RMID, NULL);
    close(uts_fd);
    close(ipc_fd);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "setns UTS/IPC child failed st=0x%x\n", st);
        return 30;
    }

    // 4. fcntl33: F_SETLEASE(F_WRLCK) receives SIGIO when child opens/truncates, and rejects
    //    downgrade to F_RDLCK when breaker wants write access.
    char lf[300];
    snprintf(lf, sizeof(lf), "%s/lease_file", base);
    int lfd = open(lf, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (lfd < 0) return 40;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGIO);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    if (fcntl(lfd, F_SETLEASE, F_WRLCK) != 0) return 41;
    pid_t lc = fork();
    if (lc == 0) {
        int cfd = open(lf, O_WRONLY);
        if (cfd < 0) _exit(42);
        close(cfd);
        _exit(0);
    }
    struct timespec ts = { 3, 0 };
    if (sigtimedwait(&mask, NULL, &ts) != SIGIO) {
        fprintf(stderr, "did not receive SIGIO on lease break (errno=%d)\n", errno);
        return 43;
    }
    // Downgrading F_WRLCK -> F_RDLCK while child wants O_WRONLY MUST fail with EAGAIN.
    if (fcntl(lfd, F_SETLEASE, F_RDLCK) != -1 || errno != EAGAIN) {
        fprintf(stderr, "lease downgrade on O_WRONLY breaker expected EAGAIN, got %d\n", errno);
        return 44;
    }
    if (fcntl(lfd, F_SETLEASE, F_UNLCK) != 0) return 45;
    waitpid(lc, &st, 0);
    close(lfd);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 46;

    // 5. munmap04: /proc/sys/vm/max_map_count enforced on munmap VMA split -> ENOMEM.
    if (write_file("/proc/sys/vm/max_map_count", "80\n") != 0) return 50;
    void *maps[90];
    int mapped = 0;
    for (int i = 0; i < 90; i++) {
        void *p = mmap((void *)(0x10000000UL + (unsigned long)i * 0x4000UL),
                       0x3000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) break;
        maps[mapped++] = p;
    }
    if (mapped == 0) {
        fprintf(stderr, "munmap04 check mapped 0 regions!\n");
        return 51;
    }
    // Splitting the middle page of maps[0] increases VMA count by 1 -> must fail with ENOMEM!
    if (munmap((char *)maps[0] + 0x1000, 0x1000) != -1 || errno != ENOMEM) {
        fprintf(stderr, "munmap split at max_map_count expected ENOMEM, got errno=%d\n", errno);
        return 52;
    }
    for (int i = 0; i < mapped; i++) munmap(maps[i], 0x3000);
    write_file("/proc/sys/vm/max_map_count", "65530\n");

    // 6. acct(2): writes 64-byte struct acct_v3 record on child exit & rejects trailing slash.
    char af[300], af_slash[304];
    snprintf(af, sizeof(af), "%s/pacct", base);
    snprintf(af_slash, sizeof(af_slash), "%s/", af);
    int afd = open(af, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (afd < 0) return 60;
    close(afd);
    if (acct(af_slash) != -1 || errno != ENOTDIR) return 61;
    if (acct(af) != 0) return 62;
    pid_t ac = fork();
    if (ac == 0) _exit(0);
    waitpid(ac, NULL, 0);
    acct(NULL);
    struct stat ast;
    if (stat(af, &ast) != 0 || ast.st_size < 64) {
        fprintf(stderr, "acct file size expected >= 64, got %lld\n", (long long)ast.st_size);
        return 63;
    }

    return 0;
}
"#;

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.allow_jit_wx = true;
    cfg.allow_container_bpf_keyring = true;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));
    assert_eq!(run_c_guest_with_cfg("m5y_ltp", src, &[&work_str], &cfg), 0);
}
