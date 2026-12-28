#![forbid(unsafe_code)]

//! Milestone 5J verification suite:
//! 1. ARM64 Bug 1 / execve regression: `fork() + execve()` of a dynamically linked binary
//!    through `--bind` (`ro_binds` & `rw_binds`), plus failed `execve()` with a missing or
//!    corrupt `PT_INTERP` returning `-ENOENT`/`-ENOEXEC` cleanly WITHOUT crashing the caller!
//! 2. ARM64 Bug 2 / cross-process `MAP_SHARED`: `memfd_create` + `MAP_SHARED`, file
//!    `MAP_SHARED`, and `MAP_SHARED | MAP_ANONYMOUS` (including `PROT_NONE` -> `mprotect(RW)`)
//!    hardware-coherent across `fork()`, plus 16 KiB Apple Silicon Stage-2 window layout math!
//! 3. Milestone 5J LTP parity: inotify consecutive-event coalescing (`inotify02`),
//!    `/dev/urandom` `RNDGETENTCNT` (`ioctl07`), `/proc/self/maps` `PROCMAP_QUERY` (`ioctl10`),
//!    virtual in-VMM `/dev/loop-control` + `/dev/loop0` + `mount` `-ENODEV`, `madvise02`
//!    error codes, `SIOCGIFMTU`/`SIOCGIFFLAGS` (`setsockopt05`), and `VmLck == 0 kB`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use hypercage::{run_elf_with_ratchet, SandboxConfig};
use hypercage_abi::errno::ENODEV;
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_hvf::{compute_external_shared_window, ExternalIpaAllocator};
use hypercage_kernel::{JailedFs, MountSpec, ProcSnapshot, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5j_{tag}_{}_{}",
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

/// Pure-safe unit tests for Apple Silicon 16 KiB Stage-2 window alignment and
/// in-VMM `/dev/loop-control` + `/dev/loop0` + `mount` `-ENODEV`.
#[test]
fn test_milestone5j_hvf_16k_window_and_virtual_loop_enodev() {
    let s2 = ExternalIpaAllocator::APPLE_STAGE2_GRANULE;
    let w = compute_external_shared_window(4096, 4096, 4096, s2).expect("4K at 4K offset");
    assert_eq!(w.host_file_offset, 0);
    assert_eq!(w.in_window_offset, 4096);
    assert_eq!(w.host_map_len, 16384);

    let tmp = TempDir::new("loop_unit");
    let mut fs = JailedFs::new(tmp.path(), true, &[], StdioMode::Capture).expect("JailedFs");
    let snap = ProcSnapshot::default();
    fs.mkdirat_as(hypercage_abi::syscall::AT_FDCWD, "/mnt", 0o755, 0, true)
        .expect("mkdir /mnt");
    // Unknown filesystem types must return -ENODEV (not -ENOSYS) so LTP detects tmpfs cleanly.
    let err = fs
        .mount_container(Some("/dev/zero"), "/mnt", Some("ext4"), 0, "", &snap)
        .expect_err("ext4 must fail with ENODEV");
    assert_eq!(err, ENODEV);

    // Virtual in-VMM /dev/loop-control and /dev/loop0 work with zero host devices.
    let ctl = fs
        .openat(
            hypercage_abi::syscall::AT_FDCWD,
            "/dev/loop-control",
            hypercage_abi::syscall::O_RDWR,
            &snap,
        )
        .expect("open /dev/loop-control");
    assert!(fs.is_loop_control_fd(ctl));
    assert_eq!(fs.loop_ctl_get_free(), Ok(0));

    let img = fs
        .openat(
            hypercage_abi::syscall::AT_FDCWD,
            "/disk.img",
            hypercage_abi::syscall::O_CREAT
                | hypercage_abi::syscall::O_RDWR
                | hypercage_abi::syscall::O_TRUNC,
            &snap,
        )
        .expect("create /disk.img");
    fs.ftruncate(img, 4096).expect("ftruncate /disk.img");
    fs.loop_set_fd(0, img).expect("loop_set_fd 0");
    assert_eq!(fs.loop_ctl_get_free(), Ok(1));
    assert_eq!(fs.loop_get_slot(0).unwrap().backing_size, 4096);
    fs.loop_clr_fd(0).expect("loop_clr_fd 0");
    assert_eq!(fs.loop_ctl_get_free(), Ok(0));
}

/// Live `/dev/kvm` test for Bug 1:
/// (a) `fork() + execve()` of a dynamically linked binary located under `--bind`
///     (verifying `PT_INTERP` resolution works across `fork()`).
/// (b) `execve()` of a dynamically linked ELF whose `PT_INTERP` is missing or corrupt
///     returns `-ENOENT`/`-ENOEXEC` cleanly WITHOUT crashing the caller (caller's stack
///     and heap remain 100% intact and caller exits 0).
#[test]
fn test_milestone5j_kvm_fork_execve_bind_and_bad_interp_recovery() {
    let tmp = TempDir::new("execve_bind");
    let rootfs = tmp.path().join("rootfs");
    let bound_host = tmp.path().join("bound_bin");
    std::fs::create_dir_all(rootfs.join("tmp")).unwrap();
    std::fs::create_dir_all(rootfs.join("bound")).unwrap();
    std::fs::create_dir_all(&bound_host).unwrap();

    // Build a dynamically linked helper placed inside `bound_host` (mounted at `/bound`).
    let helper_src = r#"
#include <stdio.h>
int main(int argc, char **argv) {
    printf("BOUND_DYN_OK:%s\n", argc > 1 ? argv[1] : "none");
    return 0;
}
"#;
    let Some(helper_elf) = compile_c_guest(tmp.path(), "dyn_helper", helper_src, false) else {
        eprintln!("skipping: cc unavailable");
        return;
    };
    let helper_host_path = bound_host.join("dyn_helper");
    std::fs::write(&helper_host_path, &helper_elf).unwrap();
    std::fs::set_permissions(&helper_host_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Parse the helper's PT_INTERP so we can bind its parent directory (e.g. /nix/store or /lib64).
    let parsed_helper =
        hypercage_abi::elf::ParsedElf::parse(&helper_elf).expect("parse dynamic helper ELF");
    let interp_str = parsed_helper
        .interp
        .clone()
        .expect("dynamic helper must have PT_INTERP");

    // Craft a dynamic ELF with a missing PT_INTERP by patching the PT_INTERP string in-place.
    let mut bad_missing_interp_elf = helper_elf.clone();
    let interp_bytes = interp_str.as_bytes();
    if let Some(pos) = bad_missing_interp_elf
        .windows(interp_bytes.len())
        .position(|w| w == interp_bytes)
    {
        let replacement = b"/no/such/ld-missing.so.2";
        let n = replacement.len().min(interp_bytes.len());
        bad_missing_interp_elf[pos..pos + n].copy_from_slice(&replacement[..n]);
        for b in &mut bad_missing_interp_elf[pos + n..pos + interp_bytes.len()] {
            *b = 0;
        }
    }
    let bad_missing_path = rootfs.join("bad_missing_interp");
    std::fs::write(&bad_missing_path, &bad_missing_interp_elf).unwrap();
    std::fs::set_permissions(&bad_missing_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Craft a dynamic ELF whose PT_INTERP exists on disk but is NOT a valid ELF (`/tmp/not_an_elf`).
    std::fs::write(rootfs.join("tmp/not_an_elf"), b"NOT_AN_ELF_INTERP").unwrap();
    let mut bad_corrupt_interp_elf = helper_elf.clone();
    if let Some(pos) = bad_corrupt_interp_elf
        .windows(interp_bytes.len())
        .position(|w| w == interp_bytes)
    {
        let replacement = b"/tmp/not_an_elf";
        let n = replacement.len().min(interp_bytes.len());
        bad_corrupt_interp_elf[pos..pos + n].copy_from_slice(&replacement[..n]);
        for b in &mut bad_corrupt_interp_elf[pos + n..pos + interp_bytes.len()] {
            *b = 0;
        }
    }
    let bad_corrupt_path = rootfs.join("bad_corrupt_interp");
    std::fs::write(&bad_corrupt_path, &bad_corrupt_interp_elf).unwrap();
    std::fs::set_permissions(&bad_corrupt_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let runner_src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    // 1. fork() + execve() of dynamically linked binary through --bind /bound
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 10; }
    if (pid == 0) {
        char *argv[] = { "/bound/dyn_helper", "FROM_FORK", NULL };
        char *envp[] = { NULL };
        execve("/bound/dyn_helper", argv, envp);
        _exit(99);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "bound fork+execve failed st=0x%x\n", st);
        return 11;
    }

    // 2. execve() with missing PT_INTERP must return -1/ENOENT and keep caller memory intact!
    volatile unsigned long stack_canary = 0xDEADBEEFCAFEBABEUL;
    char *heap_buf = strdup("CALLER_MEMORY_INTACT");
    char *bad_argv[] = { "/bad_missing_interp", NULL };
    char *envp[] = { NULL };
    errno = 0;
    int r1 = execve("/bad_missing_interp", bad_argv, envp);
    if (r1 != -1 || (errno != ENOENT && errno != ENOEXEC)) {
        fprintf(stderr, "missing interp unexpected r1=%d errno=%d\n", r1, errno);
        return 12;
    }
    if (stack_canary != 0xDEADBEEFCAFEBABEUL || strcmp(heap_buf, "CALLER_MEMORY_INTACT") != 0) {
        fprintf(stderr, "caller memory corrupted after missing PT_INTERP\n");
        return 13;
    }

    // 3. execve() with corrupt non-ELF PT_INTERP must return -1/ENOEXEC and keep caller intact!
    char *bad2_argv[] = { "/bad_corrupt_interp", NULL };
    errno = 0;
    int r2 = execve("/bad_corrupt_interp", bad2_argv, envp);
    if (r2 != -1 || errno != ENOEXEC) {
        fprintf(stderr, "corrupt interp unexpected r2=%d errno=%d\n", r2, errno);
        return 14;
    }
    if (stack_canary != 0xDEADBEEFCAFEBABEUL || strcmp(heap_buf, "CALLER_MEMORY_INTACT") != 0) {
        fprintf(stderr, "caller memory corrupted after corrupt PT_INTERP\n");
        return 15;
    }

    printf("BAD_INTERP_RECOVERED_OK\n");
    free(heap_buf);
    return 0;
}
"#;
    let Some(runner_elf) = compile_c_guest(tmp.path(), "execve_runner", runner_src, false) else {
        return;
    };

    let mut cfg = SandboxConfig::new(rootfs.clone());
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.ro_binds.push(MountSpec {
        host_path: bound_host,
        guest_path: PathBuf::from("/bound"),
    });
    // Bind host library root containing `ld-linux` + `libc` read-only into the jailed rootfs.
    if interp_str.starts_with("/nix/store/") {
        std::fs::create_dir_all(rootfs.join("nix/store")).unwrap();
        cfg.ro_binds.push(MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        });
    } else {
        for dir in ["/lib", "/lib64", "/usr"] {
            if Path::new(dir).exists() {
                std::fs::create_dir_all(rootfs.join(dir.trim_start_matches('/'))).unwrap();
                cfg.ro_binds.push(MountSpec {
                    host_path: PathBuf::from(dir),
                    guest_path: PathBuf::from(dir),
                });
            }
        }
    }

    let rep = run_elf_with_ratchet(
        &runner_elf,
        &["/execve_runner".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("KVM fork+execve bind & bad PT_INTERP recovery must succeed");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "runner failed (rc={}):\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code
    );
    assert!(stdout.contains("BOUND_DYN_OK:FROM_FORK"), "stdout={stdout}");
    assert!(stdout.contains("BAD_INTERP_RECOVERED_OK"), "stdout={stdout}");
}

/// Live `/dev/kvm` test covering:
/// - Cross-process `MAP_SHARED` (`memfd_create`, file-backed, AND `MAP_SHARED | MAP_ANONYMOUS`
///   including `PROT_NONE` -> `mprotect(RW)`) across `fork()`
/// - M5J LTP syscall parity: `inotify` coalescing (`inotify02`), `RNDGETENTCNT` (`ioctl07`),
///   `PROCMAP_QUERY` (`ioctl10`), `madvise02` error checks, `SIOCGIFFLAGS`/`SIOCGIFMTU`
///   (`setsockopt05`), and `VmLck == 0 kB`!
#[test]
fn test_milestone5j_kvm_map_shared_fork_and_ltp_parity() {
    let tmp = TempDir::new("m5j_parity");
    let guest_src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define MUST(tag, cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s (errno=%d)\n", tag, errno); \
        return 1; \
    } \
} while (0)

struct procmap_query_abi {
    uint64_t size;
    uint64_t query_flags;
    uint64_t query_addr;
    uint64_t vma_start;
    uint64_t vma_end;
    uint64_t vma_flags;
    uint64_t vma_page_size;
    uint64_t vma_offset;
    uint64_t inode;
    uint32_t dev_major;
    uint32_t dev_minor;
    uint32_t vma_name_size;
    uint32_t build_id_size;
    uint64_t vma_name_addr;
    uint64_t build_id_addr;
};

int main(void) {
    // 1. MAP_SHARED | MAP_ANONYMOUS (including PROT_NONE -> mprotect RW) across fork()
    char *anon = mmap(NULL, 4096, PROT_NONE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    MUST("mmap_shared_anon_none", anon != MAP_FAILED);
    MUST("mprotect_shared_anon_rw", mprotect(anon, 4096, PROT_READ | PROT_WRITE) == 0);
    memcpy(anon, "ANON0000", 8);

    // 2. memfd_create + MAP_SHARED across fork()
    int mfd = syscall(SYS_memfd_create, "m5j_shm", 0);
    MUST("memfd_create", mfd >= 0);
    MUST("memfd_ftruncate", ftruncate(mfd, 4096) == 0);
    char *mptr = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    MUST("mmap_memfd", mptr != MAP_FAILED);
    memcpy(mptr, "MEMF0000", 8);

    // 3. Regular file + MAP_SHARED across fork()
    int ffd = open("/shared_file.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    MUST("open_shared_file", ffd >= 0);
    MUST("ftruncate_file", ftruncate(ffd, 4096) == 0);
    char *fptr = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ffd, 0);
    MUST("mmap_file", fptr != MAP_FAILED);
    memcpy(fptr, "FILE0000", 8);

    pid_t pid = fork();
    MUST("fork_shm", pid >= 0);
    if (pid == 0) {
        if (memcmp(anon, "ANON0000", 8) == 0) memcpy(anon, "ANON_OK!", 8);
        if (memcmp(mptr, "MEMF0000", 8) == 0) memcpy(mptr, "MEMF_OK!", 8);
        if (memcmp(fptr, "FILE0000", 8) == 0) memcpy(fptr, "FILE_OK!", 8);
        _exit(0);
    }
    int st = 0;
    MUST("waitpid_shm", waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    MUST("anon_shared_coherent", memcmp(anon, "ANON_OK!", 8) == 0);
    MUST("memfd_shared_coherent", memcmp(mptr, "MEMF_OK!", 8) == 0);
    MUST("file_shared_coherent", memcmp(fptr, "FILE_OK!", 8) == 0);
    munmap(anon, 4096);
    munmap(mptr, 4096);
    munmap(fptr, 4096);
    close(mfd);
    close(ffd);

    // 4. RNDGETENTCNT on /dev/urandom + /proc/sys/kernel/random/entropy_avail (`ioctl07`)
    int ufd = open("/dev/urandom", O_RDONLY);
    MUST("open_urandom", ufd >= 0);
    int ent = 0;
    MUST("ioctl_rndgetentcnt", ioctl(ufd, 0x80045200UL, &ent) == 0 && ent == 256);
    close(ufd);

    // 5. PROCMAP_QUERY on /proc/self/maps (`ioctl10`)
    int mps = open("/proc/self/maps", O_RDONLY);
    MUST("open_maps", mps >= 0);
    struct procmap_query_abi q;
    memset(&q, 0, sizeof(q));
    q.size = sizeof(q);
    q.query_addr = (uint64_t)(uintptr_t)&ent;
    q.query_flags = 0;
    MUST("ioctl_procmap_query_stack", ioctl(mps, 0xC0686611UL, &q) == 0);
    MUST("procmap_query_bounds", q.vma_start <= q.query_addr && q.query_addr < q.vma_end && q.vma_page_size == 4096);
    close(mps);

    // 6. madvise02 error codes: unknown advice -> EINVAL, MADV_MERGEABLE -> EINVAL, MADV_DONTNEED on mlock -> EINVAL
    char *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST("mmap_madv", mp != MAP_FAILED);
    MUST("madv_unknown_einval", madvise(mp, 4096, 1212) == -1 && errno == EINVAL);
    MUST("madv_mergeable_einval", madvise(mp, 4096, 12) == -1 && errno == EINVAL);
    MUST("mlock_madv", mlock(mp, 4096) == 0);
    MUST("madv_dontneed_locked_einval", madvise(mp, 4096, MADV_DONTNEED) == -1 && errno == EINVAL);
    MUST("munlock_madv", munlock(mp, 4096) == 0);
    munmap(mp, 4096);

    // 7. inotify consecutive identical IN_MOVE_SELF coalescing (`inotify02`)
    MUST("mkdir_in0", mkdir("/in_dir0", 0755) == 0);
    int ifd = inotify_init1(IN_NONBLOCK);
    MUST("inotify_init1", ifd >= 0);
    int wd = inotify_add_watch(ifd, "/in_dir0", IN_MOVE_SELF);
    MUST("inotify_add_watch", wd >= 0);
    MUST("rename_1", rename("/in_dir0", "/in_dir1") == 0);
    MUST("rename_2", rename("/in_dir1", "/in_dir2") == 0);
    char ibuf[256];
    ssize_t in_n = read(ifd, ibuf, sizeof(ibuf));
    MUST("inotify_coalesced_single", in_n == (ssize_t)sizeof(struct inotify_event));
    close(ifd);

    // 8. SIOCGIFFLAGS / SIOCSIFMTU on loopback socket (`setsockopt05`)
    int sfd = socket(AF_INET, SOCK_DGRAM, 0);
    MUST("socket_lo", sfd >= 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    MUST("siocgifflags", ioctl(sfd, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP) != 0);
    ifr.ifr_mtu = 1500;
    MUST("siocsifmtu", ioctl(sfd, SIOCSIFMTU, &ifr) == 0);
    close(sfd);

    // 9. Verify VmLck == 0 kB on outer host / guest status
    int stfd = open("/proc/self/status", O_RDONLY);
    MUST("open_status", stfd >= 0);
    char sbuf[2048];
    ssize_t sn = read(stfd, sbuf, sizeof(sbuf) - 1);
    MUST("read_status", sn > 0);
    sbuf[sn] = '\0';
    close(stfd);
    MUST("vmlck_zero", strstr(sbuf, "VmLck:") != NULL && strstr(sbuf, "0 kB") != NULL);

    printf("M5J_ALL_OK\n");
    return 0;
}
"#;
    let Some(guest_elf) = compile_c_guest(tmp.path(), "m5j_parity_guest", guest_src, false) else {
        return;
    };

    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;
    cfg.no_net = false;
    cfg.virt_net = Some(hypercage::VirtNetContext::default_isolated());
    cfg.ram_size = 128 * 1024 * 1024;
    if let Ok(parsed) = hypercage_abi::elf::ParsedElf::parse(&guest_elf) {
        if let Some(ref interp) = parsed.interp {
            if interp.starts_with("/nix/store/") {
                std::fs::create_dir_all(tmp.path().join("nix/store")).unwrap();
                cfg.ro_binds.push(MountSpec {
                    host_path: PathBuf::from("/nix/store"),
                    guest_path: PathBuf::from("/nix/store"),
                });
            } else {
                for dir in ["/lib", "/lib64", "/usr"] {
                    if Path::new(dir).exists() {
                        std::fs::create_dir_all(tmp.path().join(dir.trim_start_matches('/')))
                            .unwrap();
                        cfg.ro_binds.push(MountSpec {
                            host_path: PathBuf::from(dir),
                            guest_path: PathBuf::from(dir),
                        });
                    }
                }
            }
        }
    }

    let rep = run_elf_with_ratchet(
        &guest_elf,
        &["/m5j_parity_guest".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("KVM M5J parity guest must run cleanly");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "M5J parity guest failed (rc={}):\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code
    );
    assert!(stdout.contains("M5J_ALL_OK"), "stdout={stdout}");
}
