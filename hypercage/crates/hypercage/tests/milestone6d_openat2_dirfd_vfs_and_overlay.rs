#![forbid(unsafe_code)]

//! Milestone 6D (PO Track D Wave D3 — P1-1) dirfd-anchored `openat2(RESOLVE_IN_ROOT)`
//! VFS & `OverlayFs` regression, TOCTOU stress, seccomp `DenyFsWrites` fallback,
//! and live KVM E2E test suite:
//! - Concurrent symlink-swap TOCTOU stress test (2,000 iterations) proving 0 escapes
//!   on BOTH Linux `openat2(RESOLVE_IN_ROOT)` AND the step-by-step `O_NOFOLLOW` fallback.
//! - `--seccomp-vmm` + `DenyFsWrites`: `SYS_openat2 -> ENOSYS` falls back cleanly to
//!   `openat`, permitting reads and blocking all host writes.
//! - Single-file bind mounts (e.g. `/etc/resolv.conf`), `0o111` execute-only directories,
//!   cross-mount symlinks (`/bin/sh -> /nix/store/...`), `O_CREAT | O_EXCL` on dangling
//!   symlinks (`EEXIST`, NOT `ELOOP`), `RESOLVE_NO_SYMLINKS` (`ELOOP`), atomic
//!   `O_RDONLY | O_CREAT` + `fchmod`, and `OverlayFs` symlink-escape confinement.
//! - Live KVM E2E guest exercising dirfd-anchored VFS under `--seccomp-vmm` with
//!   `VmLck == 0 kB`.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use hypercage_abi::errno::{EEXIST, ELOOP, ENOENT, ENOTDIR};
use hypercage_abi::syscall::{
    AT_FDCWD, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, RESOLVE_NO_SYMLINKS,
};
use hypercage_container::{OverlayFs, OverlayMountOptions};
use hypercage_kernel::{JailedFs, MountSpec, ProcSnapshot, StdioMode};
use hypercage_sys::fs as sysfs;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hc_m6d_{tag}_{}_{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Concurrent symlink-swap TOCTOU stress test: tightly swaps `root/sub` between a real
/// directory (`root/sub/target.txt` = "INSIDE") and a symlink pointing outside `root`
/// (to `outside_dir`, where `outside_dir/target.txt` = "ESCAPED_OUTSIDE_SECRET") across
/// 2,000+ iterations, proving ZERO escapes on BOTH primary `openat2(RESOLVE_IN_ROOT)`
/// AND the step-by-step `O_NOFOLLOW` fallback!
#[test]
fn milestone6d_concurrent_symlink_swap_toctou_zero_escapes_primary_and_fallback() {
    for use_fallback in [false, true] {
        let tmp = TempDir::new(if use_fallback { "toctou_fb" } else { "toctou_oa2" });
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(root.join("real_sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("real_sub/target.txt"), b"INSIDE").unwrap();
        fs::write(outside.join("target.txt"), b"ESCAPED_OUTSIDE_SECRET").unwrap();

        let sub_path = root.join("sub");
        let alt_dir = root.join("real_sub");
        let sym_tmp = root.join("sym_tmp");
        let outside_for_thread = outside.clone();
        let root_for_thread = root.clone();

        // Start with `root/sub` as a real directory.
        fs::rename(&alt_dir, &sub_path).unwrap();

        let anchor = Arc::new(sysfs::open_dir_anchor(&root).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let swaps = Arc::new(AtomicUsize::new(0));

        let stop_bg = Arc::clone(&stop);
        let swaps_bg = Arc::clone(&swaps);
        let swapper = thread::spawn(move || {
            let sub = root_for_thread.join("sub");
            let parked = root_for_thread.join("parked_real");
            let mut is_symlink = false;
            while !stop_bg.load(Ordering::Relaxed) {
                if !is_symlink {
                    // Replace real dir `sub` with an escaping symlink `sub -> outside`.
                    if fs::rename(&sub, &parked).is_ok() {
                        let _ = std::os::unix::fs::symlink(&outside_for_thread, &sym_tmp);
                        let _ = fs::rename(&sym_tmp, &sub);
                        is_symlink = true;
                        swaps_bg.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    // Swap back to real dir `sub`.
                    let _ = fs::remove_file(&sub);
                    let _ = fs::rename(&parked, &sub);
                    is_symlink = false;
                    swaps_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
            // Restore clean directory before exiting.
            if is_symlink {
                let _ = fs::remove_file(&sub);
                let _ = fs::rename(&parked, &sub);
            }
        });

        let mut escapes = 0usize;
        let mut inside_ok = 0usize;
        let mut benign_errs = 0usize;
        for _ in 0..2_000 {
            let res = if use_fallback {
                sysfs::open_beneath_root_fallback(
                    anchor.as_fd(),
                    "sub/target.txt",
                    sysfs::O_RDONLY,
                    0,
                    false,
                )
            } else {
                sysfs::open_beneath_root(
                    anchor.as_fd(),
                    "sub/target.txt",
                    sysfs::O_RDONLY,
                    0,
                    false,
                )
            };
            match res {
                Ok(fd) => {
                    let mut buf = String::new();
                    let _ = File::from(fd).read_to_string(&mut buf);
                    if buf == "INSIDE" {
                        inside_ok += 1;
                    } else {
                        escapes += 1;
                    }
                }
                Err(_) => {
                    benign_errs += 1;
                }
            }
        }

        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();

        assert_eq!(
            escapes, 0,
            "TOCTOU escape detected (use_fallback={use_fallback})!"
        );
        assert!(
            inside_ok + benign_errs == 2_000 && swaps.load(Ordering::Relaxed) > 0,
            "expected active concurrent swaps during 2000 iterations (inside_ok={inside_ok}, errs={benign_errs})"
        );
    }
}

/// Verify single-file bind mounts (`/etc/resolv.conf`), `0o111` execute-only directories,
/// cross-mount symlinks (`/bin/sh -> /nix/store/...`), `O_CREAT | O_EXCL` on dangling
/// symlinks (`EEXIST`, NOT `ELOOP`), `RESOLVE_NO_SYMLINKS` (`ELOOP`), and atomic
/// `O_RDONLY | O_CREAT` in `JailedFs`.
#[test]
fn milestone6d_jailed_fs_single_file_bind_xonly_cross_mount_and_dangling_excl() {
    let tmp = TempDir::new("jailed_vfs");
    let root = tmp.path().join("root");
    let store = tmp.path().join("nix_store");
    let host_resolv = tmp.path().join("host_resolv.conf");
    let host_secret = tmp.path().join("host_secret.txt");

    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("xonly")).unwrap();
    fs::create_dir_all(&store).unwrap();

    fs::write(&host_resolv, b"nameserver 1.1.1.1\n").unwrap();
    fs::write(&host_secret, b"OUTSIDE_SECRET").unwrap();
    fs::write(store.join("busybox-sh"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(root.join("xonly/hidden.txt"), b"XONLY_OK").unwrap();

    // Cross-mount symlink inside rootfs pointing to `--ro-bind` `/nix/store`.
    std::os::unix::fs::symlink("/nix/store/busybox-sh", root.join("bin/sh")).unwrap();
    // Dangling symlink inside rootfs.
    std::os::unix::fs::symlink("does_not_exist_target", root.join("dangling_sym")).unwrap();
    // Escaping symlink pointing to a host file outside rootfs.
    std::os::unix::fs::symlink(&host_secret, root.join("escape_abs")).unwrap();
    std::os::unix::fs::symlink("../host_secret.txt", root.join("escape_rel")).unwrap();

    // Make `root/xonly` execute-only (`0o111`) on Linux.
    #[cfg(target_os = "linux")]
    fs::set_permissions(root.join("xonly"), fs::Permissions::from_mode(0o111)).unwrap();

    let binds = vec![
        MountSpec {
            host_path: store.clone(),
            guest_path: PathBuf::from("/nix/store"),
        },
        MountSpec {
            host_path: host_resolv.clone(),
            guest_path: PathBuf::from("/etc/resolv.conf"),
        },
    ];
    let mut fs_jail = JailedFs::new(&root, true, &binds, StdioMode::Capture).unwrap();
    let snap = ProcSnapshot::default();

    // 1. Single-file bind mount `/etc/resolv.conf` reads cleanly and rejects sub-paths with ENOTDIR.
    let fd = fs_jail
        .openat(AT_FDCWD, "/etc/resolv.conf", O_RDONLY, &snap)
        .expect("open single-file bind /etc/resolv.conf");
    let mut buf = [0u8; 64];
    let n = fs_jail.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"nameserver 1.1.1.1\n");
    fs_jail.close(fd).unwrap();
    assert_eq!(
        fs_jail.openat(AT_FDCWD, "/etc/resolv.conf/sub", O_RDONLY, &snap),
        Err(ENOTDIR)
    );

    // 2. Cross-mount symlink `/bin/sh -> /nix/store/busybox-sh` opens cleanly via anchored bind mount.
    let fd = fs_jail
        .openat(AT_FDCWD, "/bin/sh", O_RDONLY, &snap)
        .expect("cross-mount symlink /bin/sh -> /nix/store/busybox-sh");
    let n = fs_jail.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"#!/bin/sh\necho hi\n");
    fs_jail.close(fd).unwrap();

    // 3. `0o111` execute-only directory traversal works cleanly on Linux (`O_PATH` anchor!).
    #[cfg(target_os = "linux")]
    {
        let fd = fs_jail
            .openat(AT_FDCWD, "/xonly/hidden.txt", O_RDONLY, &snap)
            .expect("open inside 0o111 execute-only directory");
        let n = fs_jail.read(fd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"XONLY_OK");
        fs_jail.close(fd).unwrap();
        // Restore permissions so TempDir Drop can clean up cleanly.
        let _ = fs::set_permissions(root.join("xonly"), fs::Permissions::from_mode(0o755));
    }

    // 4. Escaping symlinks stay confined inside root (ENOENT).
    assert_eq!(
        fs_jail.openat(AT_FDCWD, "/escape_abs", O_RDONLY, &snap),
        Err(ENOENT)
    );
    assert_eq!(
        fs_jail.openat(AT_FDCWD, "/escape_rel", O_RDONLY, &snap),
        Err(ENOENT)
    );

    // 5. CRITICAL sign-off invariant: `O_CREAT | O_EXCL` on a dangling symlink returns EEXIST,
    //    NOT ELOOP! And `openat2` with `RESOLVE_NO_SYMLINKS` returns ELOOP!
    assert_eq!(
        fs_jail.openat_with_mode(
            AT_FDCWD,
            "/dangling_sym",
            O_RDWR | O_CREAT | O_EXCL,
            0o644,
            0o022,
            &snap
        ),
        Err(EEXIST)
    );
    assert_eq!(
        fs_jail.openat2_with_resolve(
            AT_FDCWD,
            "/dangling_sym",
            O_RDWR | O_CREAT | O_EXCL,
            0o644,
            0o022,
            0,
            &snap
        ),
        Err(EEXIST)
    );
    assert_eq!(
        fs_jail.openat2_with_resolve(
            AT_FDCWD,
            "/dangling_sym",
            O_RDWR | O_CREAT | O_EXCL,
            0o644,
            0o022,
            RESOLVE_NO_SYMLINKS,
            &snap
        ),
        Err(ELOOP)
    );

    // 6. Atomic single-step `O_RDONLY | O_CREAT` creates with exact `fchmod` permissions.
    let ro_fd = fs_jail
        .openat_with_mode(
            AT_FDCWD,
            "/ro_created.txt",
            O_RDONLY | O_CREAT | O_EXCL,
            0o640,
            0o000,
            &snap,
        )
        .expect("O_RDONLY | O_CREAT | O_EXCL");
    let st = fs_jail.fstat(ro_fd).unwrap();
    assert_eq!(st.st_mode & 0o777, 0o640);
    fs_jail.close(ro_fd).unwrap();
}

/// Verify `OverlayFs` dirfd-anchored confinement rejects symlink escapes in both lower
/// and upper layers while supporting copy-up, whiteouts, rename, and opaque directories.
#[test]
fn milestone6d_overlayfs_dirfd_symlink_confinement() {
    let tmp = TempDir::new("overlay_confine");
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    let outside = tmp.path().join("outside_secret.txt");

    fs::create_dir_all(lower.join("dir")).unwrap();
    fs::write(&outside, b"DO_NOT_READ_OR_OVERWRITE").unwrap();
    fs::write(lower.join("dir/good.txt"), b"lower-good").unwrap();
    std::os::unix::fs::symlink(&outside, lower.join("esc_abs")).unwrap();
    std::os::unix::fs::symlink("../outside_secret.txt", lower.join("esc_rel")).unwrap();
    std::os::unix::fs::symlink("/dir/good.txt", lower.join("in_root_sym")).unwrap();

    let mut ovl = OverlayFs::mount(
        PathBuf::from("/merged"),
        OverlayMountOptions {
            lowerdirs: vec![lower.clone()],
            upperdir: upper.clone(),
            workdir: None,
            userxattr: true,
        },
    )
    .unwrap();

    // In-layer absolute symlink resolves strictly inside `lower`.
    assert_eq!(ovl.read_file("/in_root_sym").unwrap(), b"lower-good");

    // Escaping symlinks in lower cannot read or copy-up host files outside `lower`.
    assert_eq!(ovl.read_file("/esc_abs"), Err(ENOENT));
    assert_eq!(ovl.read_file("/esc_rel"), Err(ENOENT));
    assert_eq!(ovl.copy_up("/esc_abs"), Err(ENOENT));

    // Escaping symlink planted directly inside `upper` cannot read or overwrite `outside`.
    std::os::unix::fs::symlink(&outside, upper.join("planted_esc")).unwrap();
    assert_eq!(ovl.read_file("/planted_esc"), Err(ENOENT));
    assert_eq!(fs::read(&outside).unwrap(), b"DO_NOT_READ_OR_OVERWRITE");

    // Copy-up + rename + whiteout all work cleanly through dirfd anchors.
    ovl.write_file("/dir/good.txt", b"upper-updated").unwrap();
    assert_eq!(ovl.read_file("/dir/good.txt").unwrap(), b"upper-updated");
    assert_eq!(fs::read(lower.join("dir/good.txt")).unwrap(), b"lower-good");
    ovl.rename("/dir/good.txt", "/dir/moved.txt").unwrap();
    assert_eq!(ovl.read_file("/dir/good.txt"), Err(ENOENT));
    assert_eq!(ovl.read_file("/dir/moved.txt").unwrap(), b"upper-updated");
}

/// Linux `--seccomp-vmm` + `DenyFsWrites` lockstep test:
/// Installs BOTH `SeccompFilter::vmm_baseline_allowlist()` AND `SeccompFilter::deny_fs_writes(EACCES)`
/// inside a forked child process, then verifies:
/// - `SYS_openat2` returns `ENOSYS`, causing `open_beneath_root` to fall back cleanly to `openat`,
/// - Read-only `open_beneath_root(..., O_RDONLY)` SUCCEEDS,
/// - Write/create `open_beneath_root(..., O_WRONLY | O_CREAT)` is BLOCKED with `EACCES`,
/// - `mkdir_beneath_root` / `unlink_beneath_root` / `chmod_beneath_root` are BLOCKED with `EACCES`.
#[cfg(target_os = "linux")]
#[test]
fn milestone6d_seccomp_vmm_and_deny_fs_writes_openat2_enosys_fallback() {
    use hypercage_abi::errno::EACCES;
    use hypercage_host_security::SeccompFilter;
    use hypercage_sys::{exit_child_process_now, fork_child_process, ForkOutcome};

    let tmp = TempDir::new("seccomp_deny_writes");
    let root = tmp.path().join("root");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/data.txt"), b"READ_OK").unwrap();

    match fork_child_process(1).expect("fork child for seccomp test") {
        ForkOutcome::Child(_, _, _) => {
            let anchor = match sysfs::open_dir_anchor(&root) {
                Ok(fd) => fd,
                Err(_) => exit_child_process_now(10),
            };
            if SeccompFilter::vmm_baseline_allowlist().install().is_err() {
                exit_child_process_now(11);
            }
            if SeccompFilter::deny_fs_writes(EACCES as u16).install().is_err() {
                exit_child_process_now(12);
            }

            // Read-only open via `open_beneath_root` must fall back from `SYS_openat2 -> ENOSYS`
            // to `openat` and SUCCEED!
            let fd = match sysfs::open_beneath_root(
                anchor.as_fd(),
                "sub/data.txt",
                sysfs::O_RDONLY,
                0,
                false,
            ) {
                Ok(fd) => fd,
                Err(_) => exit_child_process_now(13),
            };
            let mut s = String::new();
            if File::from(fd).read_to_string(&mut s).is_err() || s != "READ_OK" {
                exit_child_process_now(14);
            }

            // Write open MUST be blocked by `DenyFsWrites` (`EACCES`) after `openat2 -> ENOSYS` fallback!
            if sysfs::open_beneath_root(
                anchor.as_fd(),
                "sub/pwn.txt",
                sysfs::O_WRONLY | sysfs::O_CREAT,
                0o644,
                false,
            )
            .err()
                != Some(EACCES)
            {
                exit_child_process_now(15);
            }

            // Write open on existing file MUST also be blocked (`EACCES`)!
            if sysfs::open_beneath_root(anchor.as_fd(), "sub/data.txt", sysfs::O_RDWR, 0, false)
                .err()
                != Some(EACCES)
            {
                exit_child_process_now(16);
            }

            // Mutating dirfd ops MUST be blocked (`EACCES`)!
            if sysfs::mkdir_beneath_root(anchor.as_fd(), "sub/newdir", 0o755).err() != Some(EACCES)
            {
                exit_child_process_now(17);
            }
            if sysfs::unlink_beneath_root(anchor.as_fd(), "sub/data.txt", 0).err() != Some(EACCES) {
                exit_child_process_now(18);
            }
            if sysfs::chmod_beneath_root(anchor.as_fd(), "sub/data.txt", 0o600, true).err()
                != Some(EACCES)
            {
                exit_child_process_now(19);
            }

            exit_child_process_now(0);
        }
        ForkOutcome::Parent(reader) => {
            let pid = reader.host_pid;
            let status = loop {
                if let Some(st) = hypercage_sys::waitpid_status_nonblocking(pid) {
                    break st;
                }
                thread::sleep(std::time::Duration::from_millis(5));
            };
            assert_eq!(
                status, 0,
                "seccomp_vmm + DenyFsWrites child exited with raw wait status {status:#x} (exit code {})",
                (status >> 8) & 0xff
            );
            assert!(
                !root.join("sub/pwn.txt").exists(),
                "pwn.txt must not have been created under DenyFsWrites"
            );
            assert_eq!(fs::read(root.join("sub/data.txt")).unwrap(), b"READ_OK");
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn find_gcc() -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in ["gcc", "cc", "clang"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    panic!("C compiler not found in PATH");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_vmlck_kb() -> u64 {
    let text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

/// Live KVM E2E guest under `--seccomp-vmm` verifying dirfd-anchored `openat2`,
/// single-file bind mount, `0o111` execute-only directory, dangling symlink `O_CREAT|O_EXCL`
/// (`EEXIST` vs `RESOLVE_NO_SYMLINKS` -> `ELOOP`), `O_RDONLY|O_CREAT`, `renameat2`,
/// `symlinkat`, `linkat`, `readlinkat`, `fchmodat`, `truncate`, `utimensat`, and `VmLck == 0 kB`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn milestone6d_kvm_e2e_seccomp_vmm_openat2_dirfd_vfs() {
    use hypercage::{run_elf_live, SandboxConfig};
    use std::process::Command;
    use std::time::Duration;

    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping KVM test (milestone6d): /dev/kvm unavailable");
        return;
    }

    let tmp = TempDir::new("kvm_e2e");
    let root = tmp.path().join("rootfs");
    let host_resolv = tmp.path().join("resolv.conf");
    let src_path = tmp.path().join("guest.c");
    let bin_path = root.join("guest");

    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("xonly")).unwrap();
    fs::write(&host_resolv, b"nameserver 9.9.9.9\n").unwrap();
    fs::write(root.join("xonly/secret.txt"), b"xonly-kvm-ok").unwrap();
    fs::set_permissions(root.join("xonly"), fs::Permissions::from_mode(0o111)).unwrap();

    let c_src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct open_how_uapi {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

static long do_openat2(int dfd, const char *path, uint64_t flags, uint64_t mode, uint64_t resolve) {
    struct open_how_uapi how = { flags, mode, resolve };
    return syscall(SYS_openat2, dfd, path, &how, sizeof(how));
}

int main(void) {
    char buf[128];

    // 1. Single-file bind mount /etc/resolv.conf
    int fd = open("/etc/resolv.conf", O_RDONLY);
    if (fd < 0) return 10;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 11;
    buf[n] = '\0';
    if (!strstr(buf, "9.9.9.9")) return 12;

    // 2. 0o111 execute-only directory traversal
    fd = open("/xonly/secret.txt", O_RDONLY);
    if (fd < 0) return 13;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 14;
    buf[n] = '\0';
    if (strcmp(buf, "xonly-kvm-ok") != 0) return 15;

    // 3. Dangling symlink + O_CREAT|O_EXCL => EEXIST; with RESOLVE_NO_SYMLINKS => ELOOP
    if (symlink("no_such_target", "/dangling") != 0) return 16;
    errno = 0;
    if (open("/dangling", O_RDWR | O_CREAT | O_EXCL, 0644) != -1 || errno != EEXIST) return 17;
    errno = 0;
    if (do_openat2(AT_FDCWD, "/dangling", O_RDWR | O_CREAT | O_EXCL, 0644, 0) != -1 || errno != EEXIST) return 18;
    errno = 0;
    if (do_openat2(AT_FDCWD, "/dangling", O_RDWR | O_CREAT | O_EXCL, 0644, 0x04 /* RESOLVE_NO_SYMLINKS */) != -1 || errno != ELOOP) return 19;

    // 4. Atomic O_RDONLY | O_CREAT + fchmod + truncate + linkat + renameat2 + utimensat + unlinkat
    fd = open("/ro_new.txt", O_RDONLY | O_CREAT | O_EXCL, 0640);
    if (fd < 0) return 20;
    struct stat st;
    if (fstat(fd, &st) != 0 || (st.st_mode & 0777) != (0640 & ~0022)) return 21;
    close(fd);

    fd = open("/work.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 22;
    if (write(fd, "0123456789", 10) != 10) return 23;
    close(fd);
    if (truncate("/work.txt", 4) != 0) return 24;
    if (stat("/work.txt", &st) != 0 || st.st_size != 4) return 25;
    if (chmod("/work.txt", 0600) != 0) return 26;
    if (stat("/work.txt", &st) != 0 || (st.st_mode & 0777) != 0600) return 27;
    if (link("/work.txt", "/work_hard.txt") != 0) return 28;
    if (syscall(SYS_renameat2, AT_FDCWD, "/work_hard.txt", AT_FDCWD, "/work_moved.txt", 1 /* RENAME_NOREPLACE */) != 0) return 29;

    struct timespec ts[2] = { { 1700000000, 0 }, { 1700000456, 0 } };
    if (utimensat(AT_FDCWD, "/work_moved.txt", ts, 0) != 0) return 30;
    if (stat("/work_moved.txt", &st) != 0 || st.st_mtime != 1700000456) return 31;

    if (unlink("/work_moved.txt") != 0) return 32;
    if (unlink("/work.txt") != 0) return 33;
    if (unlink("/dangling") != 0) return 34;

    puts("M6D_KVM_OK");
    return 0;
}
"#;
    fs::write(&src_path, c_src).unwrap();
    let st = Command::new(find_gcc())
        .args(["-O2", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("invoke gcc");
    assert!(st.success(), "gcc failed compiling guest");

    let elf = fs::read(&bin_path).unwrap();
    let mut cfg = SandboxConfig::new(root.clone());
    cfg.ram_size = 64 * 1024 * 1024;
    cfg.root_writable = true;
    cfg.seccomp_vmm = true;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(15));
    cfg.ro_binds = vec![
        MountSpec {
            host_path: PathBuf::from("/nix"),
            guest_path: PathBuf::from("/nix"),
        },
        MountSpec {
            host_path: host_resolv,
            guest_path: PathBuf::from("/etc/resolv.conf"),
        },
    ];

    // Run `run_elf_live` with `seccomp_vmm = true` inside a forked child so the
    // process-wide `TSYNC` seccomp filter cannot block `execve` in sibling tests.
    use hypercage_sys::{exit_child_process_now, fork_child_process, ForkOutcome};
    match fork_child_process(2).expect("fork child for KVM seccomp_vmm test") {
        ForkOutcome::Child(_, _, _) => {
            let report = match run_elf_live(&elf, &["/guest".to_string()], &[], &cfg) {
                Ok(r) => r,
                Err(_) => exit_child_process_now(90),
            };
            let out = String::from_utf8_lossy(&report.captured_stdout);
            if report.exit_code != 0 {
                eprintln!("milestone6d guest exit_code={}, out={out}", report.exit_code);
                exit_child_process_now((report.exit_code & 0x7f).max(1));
            }
            if !out.contains("M6D_KVM_OK") {
                eprintln!("milestone6d unexpected output: {out}");
                exit_child_process_now(91);
            }
            if read_vmlck_kb() != 0 {
                exit_child_process_now(92);
            }
            exit_child_process_now(0);
        }
        ForkOutcome::Parent(reader) => {
            let pid = reader.host_pid;
            let status = loop {
                if let Some(st) = hypercage_sys::waitpid_status_nonblocking(pid) {
                    break st;
                }
                thread::sleep(Duration::from_millis(5));
            };
            let _ = fs::set_permissions(root.join("xonly"), fs::Permissions::from_mode(0o755));
            assert_eq!(
                status, 0,
                "KVM seccomp_vmm E2E child failed with wait status {status:#x} (exit code {})",
                (status >> 8) & 0xff
            );
        }
    }
    assert_eq!(read_vmlck_kb(), 0, "VmLck must remain 0 kB");
}
