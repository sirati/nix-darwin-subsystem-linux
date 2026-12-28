#![forbid(unsafe_code)]

//! Live `/dev/kvm` Phase 4 integration tests:
//! 1. Unmodified NixOS `sh`/`bash` + coreutils (`cat`, `echo`, `uname`, `env`, `stat`, `grep`)
//!    + multi-process pipelines (`echo "hello $X" | cat && uname -s && pwd`, `for` loops)
//!    + Phase 4 mainstream Linux x86_64 syscalls (`fchdir`, `faccessat2`, `fchmodat`,
//!      `utimensat`, `truncate`, `setpgid`/`getpgid`/`getpgrp`/`setsid`/`getsid`, `waitid`,
//!      `ioctl(FIONREAD/TIOCGPGRP)`, `sendmsg`/`recvmsg`, `clone3`).
//! 2. Live irrevocable co-permission dropping proof on the outer Linux kernel
//!    (`/proc/self/status` `NoNewPrivs:\t1`, `CapEff:\t0000000000000000`, `Seccomp:\t2`,
//!    and direct host-level `open("/etc/shadow")` + outside-jail `open()` rejected with `EACCES`).
//! 3. Capability-gated host portal forwarding (`--allow-vulkan-unsafe`, `--allow-audio`,
//!    `--allow-wayland`, `--allow-dbus`): default-deny under `--sandbox` vs per-capability opt-in.

use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use hypercage::{run_elf_live, run_elf_with_ratchet, CapabilityPolicy, SandboxConfig};
use hypercage_abi::elf::build_minimal_elf64;
use hypercage_abi::errno::{EACCES, ENOSYS, ENOTTY, EPERM};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::structs::LinuxSigInfo;
use hypercage_abi::syscall::{
    AF_UNIX, AT_FDCWD, CLD_EXITED, FIONREAD, LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_TRUNCATE,
    LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_RULE_PATH_BENEATH, LINUX_CAPABILITY_VERSION_3,
    MAP_ANONYMOUS, MAP_PRIVATE, O_DIRECTORY, O_PATH, O_RDONLY, O_RDWR,
    PR_SET_NO_NEW_PRIVS, PROT_READ, PROT_WRITE, P_PID, R_OK, SECCOMP_SET_MODE_FILTER, SIGCHLD,
    SOCK_STREAM, SYS_CAPSET, SYS_CLONE3, SYS_CLOSE, SYS_EXIT_GROUP, SYS_FACCESSAT2, SYS_FCHDIR,
    SYS_FCHMOD, SYS_FCHMODAT, SYS_FORK, SYS_GETCWD, SYS_GETPEERNAME, SYS_GETPGID, SYS_GETPGRP,
    SYS_GETPID, SYS_GETSID, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_IOCTL, SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF, SYS_MMAP, SYS_NEWFSTATAT, SYS_OPENAT,
    SYS_PIPE2, SYS_PRCTL, SYS_RECVMSG, SYS_RSEQ, SYS_SECCOMP, SYS_SENDMSG, SYS_SETPGID, SYS_SETSID,
    SYS_SETSOCKOPT, SYS_SHUTDOWN, SYS_SOCKETPAIR, SYS_TRUNCATE, SYS_UTIMENSAT, SYS_WAITID,
    SYS_WRITE, TCGETS, TIOCGPGRP, TIOCGWINSZ, WEXITED, W_OK, X_OK,
};
use hypercage_host_security::read_proc_status_from_file;
use hypercage_kernel::StdioMode;

const CODE_VA: u64 = 0x0040_0000;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p4_{tag}_{}_{}",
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

/// Pure-Rust x86_64 machine-code emitter for benign Ring-3 test ELFs.
struct Asm {
    buf: Vec<u8>,
}

impl Asm {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn mov_rax_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xB8]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rdi_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBF]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rsi_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBE]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rdx_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBA]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r10_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xBA]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r8_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xB8]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r9_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xB9]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rbx_rax(&mut self) {
        self.emit(&[0x48, 0x89, 0xC3]);
    }

    fn mov_r12_rax(&mut self) {
        self.emit(&[0x49, 0x89, 0xC4]);
    }

    fn mov_r13_rax(&mut self) {
        self.emit(&[0x49, 0x89, 0xC5]);
    }

    fn mov_r15_rax(&mut self) {
        self.emit(&[0x49, 0x89, 0xC7]);
    }

    fn mov_rdi_rax(&mut self) {
        self.emit(&[0x48, 0x89, 0xC7]);
    }

    fn mov_rdi_r12(&mut self) {
        self.emit(&[0x4C, 0x89, 0xE7]);
    }

    fn mov_rdi_r13(&mut self) {
        self.emit(&[0x4C, 0x89, 0xEF]);
    }

    fn mov_rsi_r15(&mut self) {
        self.emit(&[0x4C, 0x89, 0xFE]);
    }

    fn syscall(&mut self) {
        self.emit(&[0x0F, 0x05]);
    }

    fn exit_group(&mut self, code: u64) {
        self.mov_rax_imm64(SYS_EXIT_GROUP);
        self.mov_rdi_imm64(code);
        self.syscall();
    }

    fn je_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x84, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn jne_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x85, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn patch_rel32(&mut self, patch_pos: usize) {
        let target = self.buf.len();
        let rel = (target as isize - (patch_pos as isize + 4)) as i32;
        self.buf[patch_pos..patch_pos + 4].copy_from_slice(&rel.to_le_bytes());
    }

    fn assert_rax_eq(&mut self, expected: i64, fail_code: u8) {
        self.emit(&[0x49, 0xBE]);
        self.emit(&(expected as u64).to_le_bytes());
        self.emit(&[0x4C, 0x39, 0xF0]); // cmp rax, r14
        let je_ok = self.je_rel32_placeholder();
        self.exit_group(u64::from(fail_code));
        self.patch_rel32(je_ok);
    }

    fn assert_rax_nonneg(&mut self, fail_code: u8) {
        self.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
        self.emit(&[0x0F, 0x89, 0, 0, 0, 0]); // jns rel32
        let ok = self.buf.len() - 4;
        self.exit_group(u64::from(fail_code));
        self.patch_rel32(ok);
    }

    fn mmap_rw(&mut self, size: u64) {
        self.mov_rax_imm64(SYS_MMAP);
        self.mov_rdi_imm64(0);
        self.mov_rsi_imm64(size);
        self.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE));
        self.mov_r10_imm64(u64::from(MAP_PRIVATE | MAP_ANONYMOUS));
        self.mov_r8_imm64(u64::MAX);
        self.mov_r9_imm64(0);
        self.syscall();
    }

    fn lea_rdi_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xBB]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rsi_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xB3]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rdx_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0x93]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rax_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn store_bytes_rbx(&mut self, disp: i32, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let d = disp + i as i32;
            self.emit(&[0xC6, 0x83]);
            self.emit(&d.to_le_bytes());
            self.emit(&[b]);
        }
    }

    fn store_u32_rbx(&mut self, disp: i32, val: u32) {
        self.emit(&[0xC7, 0x83]);
        self.emit(&disp.to_le_bytes());
        self.emit(&val.to_le_bytes());
    }

    fn store_u64_rbx_from_rax(&mut self, disp: i32) {
        self.emit(&[0x48, 0x89, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_i32_rbx_into_eax(&mut self, disp: i32) {
        self.emit(&[0x8B, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_i32_rbx_into_rdi(&mut self, disp: i32) {
        self.emit(&[0x48, 0x63, 0xBB]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_u64_rbx_into_rax(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8B, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn into_elf(self) -> Vec<u8> {
        build_minimal_elf64(&self.buf, CODE_VA)
    }
}

fn find_system_sh() -> PathBuf {
    for candidate in ["/run/current-system/sw/bin/sh", "/bin/sh"] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return p;
        }
    }
    panic!("no system sh binary found");
}

fn run_sh_in_kvm(script: &str, extra_env: &[(&str, &str)]) -> hypercage::RunReport {
    let sh_path = find_system_sh();
    let canonical_sh = std::fs::canonicalize(&sh_path).unwrap_or_else(|_| sh_path.clone());
    let elf_bytes = std::fs::read(&canonical_sh).expect("read sh binary");

    let mut cfg = SandboxConfig::transparent();
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(canonical_sh.to_string_lossy().into_owned());

    let mut envp: Vec<String> = vec![
        format!(
            "PATH={}",
            std::env::var("PATH").unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        "HOME=/tmp".to_string(),
        "LC_ALL=C".to_string(),
    ];
    for (k, v) in extra_env {
        envp.push(format!("{k}={v}"));
    }

    let argv = vec![
        sh_path.to_string_lossy().into_owned(),
        "-c".to_string(),
        script.to_string(),
    ];
    run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .expect("sh execution in KVM failed")
}

// ============================================================================
// Milestone 1: Real Unmodified NixOS `bash` + Coreutils + Pipelines in `/dev/kvm`
// ============================================================================

#[test]
fn test_live_kvm_real_bash_pipeline_uname_pwd() {
    let cwd = std::env::current_dir().unwrap();
    let rep = run_sh_in_kvm(
        r#"X=hypercage; echo "hello $X" | cat && uname -s && pwd"#,
        &[],
    );
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "bash pipeline failed: exit={} stdout={stdout:?} stderr={stderr:?}",
        rep.exit_code
    );
    let expected = format!("hello hypercage\nLinux\n{}\n", cwd.display());
    assert_eq!(stdout, expected);
    eprintln!(
        "[phase4-bench] real bash pipeline (`echo | cat && uname -s && pwd`): setup={:.3} ms exec={:.3} ms syscalls={}",
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls
    );
}

#[test]
fn test_live_kvm_real_bash_for_loop() {
    let rep = run_sh_in_kvm("for i in 1 2 3; do echo $i; done", &[]);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "bash for-loop failed: exit={} stdout={stdout:?} stderr={stderr:?}",
        rep.exit_code
    );
    assert_eq!(stdout, "1\n2\n3\n");
    eprintln!(
        "[phase4-bench] real bash for-loop (`for i in 1 2 3`): setup={:.3} ms exec={:.3} ms syscalls={}",
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls
    );
}

#[test]
fn test_live_kvm_real_coreutils_env_stat_grep_pipeline() {
    let rep = run_sh_in_kvm(
        r#"printf 'alpha\nbeta\nhypercage\n' | grep hypercage && stat -c %F /tmp && env | grep '^HYPERCAGE_P4=' && echo COREUTILS-OK"#,
        &[("HYPERCAGE_P4", "live")],
    );
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "coreutils pipeline failed: exit={} stdout={stdout:?} stderr={stderr:?}",
        rep.exit_code
    );
    assert_eq!(
        stdout,
        "hypercage\ndirectory\nHYPERCAGE_P4=live\nCOREUTILS-OK\n"
    );
}

#[test]
fn test_live_kvm_phase4_syscalls_end_to_end() {
    let tmp = TempDir::new("syscalls");
    let sub = tmp.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let sample = sub.join("sample.txt");
    std::fs::write(&sample, b"0123456789").unwrap();
    std::fs::set_permissions(&sample, std::fs::Permissions::from_mode(0o644)).unwrap();

    let mut a = Asm::new();
    a.mmap_rw(16384);
    a.assert_rax_nonneg(10);
    a.mov_rbx_rax();

    // 1. fchdir(/sub) + getcwd -> "/sub"
    a.store_bytes_rbx(0x00, b"/sub\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x00);
    a.mov_rdx_imm64((O_RDONLY | O_DIRECTORY) as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(11);
    a.mov_r12_rax();

    a.mov_rax_imm64(SYS_FCHDIR);
    a.mov_rdi_r12();
    a.syscall();
    a.assert_rax_eq(0, 12);

    a.mov_rax_imm64(SYS_CLOSE);
    a.mov_rdi_r12();
    a.syscall();

    a.mov_rax_imm64(SYS_GETCWD);
    a.lea_rdi_rbx(0x40);
    a.mov_rsi_imm64(64);
    a.syscall();
    a.assert_rax_eq(5, 13); // "/sub\0"

    // 2. faccessat2("sample.txt", R_OK|W_OK) == 0, X_OK == -EACCES before fchmodat(0o755)
    a.store_bytes_rbx(0x80, b"sample.txt\0");
    a.mov_rax_imm64(SYS_FACCESSAT2);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.mov_rdx_imm64((R_OK | W_OK) as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 14);

    a.mov_rax_imm64(SYS_FACCESSAT2);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.mov_rdx_imm64(X_OK as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(EACCES as i64), 15);

    // fchmodat(AT_FDCWD, "sample.txt", 0o755, 0) -> X_OK now succeeds!
    a.mov_rax_imm64(SYS_FCHMODAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.mov_rdx_imm64(0o755);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 16);

    a.mov_rax_imm64(SYS_FACCESSAT2);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.mov_rdx_imm64(X_OK as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 17);

    // 3. truncate("sample.txt", 4) + utimensat(mtime = 1700000000s) + fchmod
    a.mov_rax_imm64(SYS_TRUNCATE);
    a.lea_rdi_rbx(0x80);
    a.mov_rsi_imm64(4);
    a.syscall();
    a.assert_rax_eq(0, 18);

    // struct timespec[2] at [rbx + 0x100]: atime=1700000000, mtime=1700000000
    a.mov_rax_imm64(1_700_000_000);
    a.store_u64_rbx_from_rax(0x100);
    a.mov_rax_imm64(0);
    a.store_u64_rbx_from_rax(0x108);
    a.mov_rax_imm64(1_700_000_000);
    a.store_u64_rbx_from_rax(0x110);
    a.mov_rax_imm64(0);
    a.store_u64_rbx_from_rax(0x118);

    a.mov_rax_imm64(SYS_UTIMENSAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.lea_rdx_rbx(0x100);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 19);

    // newfstatat to verify st_size == 4 and st_mtime == 1700000000
    a.mov_rax_imm64(SYS_NEWFSTATAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.lea_rdx_rbx(0x140);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 20);
    a.load_u64_rbx_into_rax(0x140 + 48); // st_size
    a.assert_rax_eq(4, 21);
    a.load_u64_rbx_into_rax(0x140 + 88); // st_mtime
    a.assert_rax_eq(1_700_000_000, 22);

    // fchmod on open fd -> 0o640
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x80);
    a.mov_rdx_imm64(O_RDWR as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(23);
    a.mov_r12_rax();
    a.mov_rax_imm64(SYS_FCHMOD);
    a.mov_rdi_r12();
    a.mov_rsi_imm64(0o640);
    a.syscall();
    a.assert_rax_eq(0, 24);
    a.mov_rax_imm64(SYS_CLOSE);
    a.mov_rdi_r12();
    a.syscall();

    // 4. Process group & session syscalls: getpgrp, getpgid, setpgid, getsid, setsid
    a.mov_rax_imm64(SYS_GETPID);
    a.syscall();
    a.mov_r12_rax();

    a.mov_rax_imm64(SYS_GETPGRP);
    a.syscall();
    a.emit(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    let je_pg = a.je_rel32_placeholder();
    a.exit_group(25);
    a.patch_rel32(je_pg);

    a.mov_rax_imm64(SYS_GETPGID);
    a.mov_rdi_imm64(0);
    a.syscall();
    a.emit(&[0x4C, 0x39, 0xE0]);
    let je_pgid = a.je_rel32_placeholder();
    a.exit_group(26);
    a.patch_rel32(je_pgid);

    a.mov_rax_imm64(SYS_SETPGID);
    a.mov_rdi_imm64(0);
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 27);

    a.mov_rax_imm64(SYS_GETSID);
    a.mov_rdi_imm64(0);
    a.syscall();
    a.emit(&[0x4C, 0x39, 0xE0]);
    let je_sid = a.je_rel32_placeholder();
    a.exit_group(28);
    a.patch_rel32(je_sid);

    // Already a process group leader after setpgid(0, 0): POSIX setsid() returns -EPERM.
    a.mov_rax_imm64(SYS_SETSID);
    a.syscall();
    a.assert_rax_eq(-(EPERM as i64), 29);

    // 5. clone3 & rseq -> clean -ENOSYS fallback
    a.mov_rax_imm64(SYS_CLONE3);
    a.mov_rdi_imm64(0);
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(ENOSYS as i64), 30);

    a.mov_rax_imm64(SYS_RSEQ);
    a.mov_rdi_imm64(0);
    a.mov_rsi_imm64(0);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(ENOSYS as i64), 31);

    // 6. ioctl(TCGETS/TIOCGPGRP -> -ENOTTY, TIOCGWINSZ -> 24x80, FIONREAD on pipe -> 5)
    a.mov_rax_imm64(SYS_IOCTL);
    a.mov_rdi_imm64(1);
    a.mov_rsi_imm64(TCGETS);
    a.lea_rdx_rbx(0x200);
    a.syscall();
    a.assert_rax_eq(-(ENOTTY as i64), 32);

    a.mov_rax_imm64(SYS_IOCTL);
    a.mov_rdi_imm64(1);
    a.mov_rsi_imm64(TIOCGPGRP);
    a.lea_rdx_rbx(0x200);
    a.syscall();
    a.assert_rax_eq(-(ENOTTY as i64), 33);

    a.mov_rax_imm64(SYS_IOCTL);
    a.mov_rdi_imm64(1);
    a.mov_rsi_imm64(TIOCGWINSZ);
    a.lea_rdx_rbx(0x200);
    a.syscall();
    a.assert_rax_eq(0, 34);
    // ws_row=24 (u16), ws_col=80 (u16) -> u32 == (80 << 16) | 24
    a.load_i32_rbx_into_eax(0x200);
    a.assert_rax_eq(((80u32 << 16) | 24u32) as i64, 35);

    a.mov_rax_imm64(SYS_PIPE2);
    a.lea_rdi_rbx(0x210);
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 36);

    a.store_bytes_rbx(0x220, b"HELLO");
    a.mov_rax_imm64(SYS_WRITE);
    a.load_i32_rbx_into_rdi(0x214);
    a.lea_rsi_rbx(0x220);
    a.mov_rdx_imm64(5);
    a.syscall();
    a.assert_rax_eq(5, 37);

    a.mov_rax_imm64(SYS_IOCTL);
    a.load_i32_rbx_into_rdi(0x210);
    a.mov_rsi_imm64(FIONREAD);
    a.lea_rdx_rbx(0x230);
    a.syscall();
    a.assert_rax_eq(0, 38);
    a.load_i32_rbx_into_eax(0x230);
    a.assert_rax_eq(5, 39);

    a.mov_rax_imm64(SYS_CLOSE);
    a.load_i32_rbx_into_rdi(0x210);
    a.syscall();
    a.mov_rax_imm64(SYS_CLOSE);
    a.load_i32_rbx_into_rdi(0x214);
    a.syscall();

    // 7. socketpair(AF_UNIX, SOCK_STREAM) + sendmsg/recvmsg (2-iovec) + getsockname/getpeername/setsockopt/getsockopt/shutdown
    a.mov_rax_imm64(SYS_SOCKETPAIR);
    a.mov_rdi_imm64(u64::from(AF_UNIX));
    a.mov_rsi_imm64(SOCK_STREAM as u64);
    a.mov_rdx_imm64(0);
    a.lea_r10_rbx(0x240);
    a.syscall();
    a.assert_rax_eq(0, 40);

    // Send 2 iovecs: "HE" (2 bytes) + "LLO" (3 bytes) via sendmsg
    a.store_bytes_rbx(0x260, b"HE");
    a.store_bytes_rbx(0x268, b"LLO");
    // iovec[0] at 0x280
    a.lea_rax_rbx(0x260);
    a.store_u64_rbx_from_rax(0x280);
    a.mov_rax_imm64(2);
    a.store_u64_rbx_from_rax(0x288);
    // iovec[1] at 0x290
    a.lea_rax_rbx(0x268);
    a.store_u64_rbx_from_rax(0x290);
    a.mov_rax_imm64(3);
    a.store_u64_rbx_from_rax(0x298);
    // msghdr at 0x2C0 (56 bytes zeroed by mmap; set msg_iov at +16, msg_iovlen=2 at +24)
    a.lea_rax_rbx(0x280);
    a.store_u64_rbx_from_rax(0x2C0 + 16);
    a.mov_rax_imm64(2);
    a.store_u64_rbx_from_rax(0x2C0 + 24);

    a.mov_rax_imm64(SYS_SENDMSG);
    a.load_i32_rbx_into_rdi(0x240);
    a.lea_rsi_rbx(0x2C0);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_eq(5, 41);

    // recvmsg into [rbx + 0x300] (5 bytes)
    a.lea_rax_rbx(0x300);
    a.store_u64_rbx_from_rax(0x320);
    a.mov_rax_imm64(5);
    a.store_u64_rbx_from_rax(0x328);
    a.lea_rax_rbx(0x320);
    a.store_u64_rbx_from_rax(0x340 + 16);
    a.mov_rax_imm64(1);
    a.store_u64_rbx_from_rax(0x340 + 24);

    a.mov_rax_imm64(SYS_RECVMSG);
    a.load_i32_rbx_into_rdi(0x244);
    a.lea_rsi_rbx(0x340);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_eq(5, 42);

    // getsockname, getpeername, setsockopt, getsockopt, shutdown
    a.store_u32_rbx(0x380, 16);
    a.mov_rax_imm64(SYS_GETSOCKNAME);
    a.load_i32_rbx_into_rdi(0x240);
    a.lea_rsi_rbx(0x390);
    a.lea_rdx_rbx(0x380);
    a.syscall();
    a.assert_rax_eq(0, 43);

    a.store_u32_rbx(0x384, 16);
    a.mov_rax_imm64(SYS_GETPEERNAME);
    a.load_i32_rbx_into_rdi(0x240);
    a.lea_rsi_rbx(0x3A0);
    a.lea_rdx_rbx(0x384);
    a.syscall();
    a.assert_rax_eq(0, 44);

    a.mov_rax_imm64(SYS_SETSOCKOPT);
    a.load_i32_rbx_into_rdi(0x240);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(2);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 45);

    a.store_u32_rbx(0x388, 4);
    a.mov_rax_imm64(SYS_GETSOCKOPT);
    a.load_i32_rbx_into_rdi(0x240);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(4);
    a.lea_r10_rbx(0x38C);
    a.lea_r8_rbx(0x388);
    a.syscall();
    a.assert_rax_eq(0, 46);

    a.mov_rax_imm64(SYS_SHUTDOWN);
    a.load_i32_rbx_into_rdi(0x240);
    a.mov_rsi_imm64(2);
    a.syscall();
    a.assert_rax_eq(0, 47);

    a.mov_rax_imm64(SYS_CLOSE);
    a.load_i32_rbx_into_rdi(0x240);
    a.syscall();
    a.mov_rax_imm64(SYS_CLOSE);
    a.load_i32_rbx_into_rdi(0x244);
    a.syscall();

    // 8. fork() + waitid(P_PID, child_pid, &siginfo, WEXITED)
    a.mov_rax_imm64(SYS_FORK);
    a.syscall();
    a.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
    let jnz_parent = a.jne_rel32_placeholder();
    // Child exits with code 42
    a.exit_group(42);

    a.patch_rel32(jnz_parent);
    a.assert_rax_nonneg(48);
    a.mov_r15_rax(); // r15 = child_pid

    a.mov_rax_imm64(SYS_WAITID);
    a.mov_rdi_imm64(P_PID as u64);
    a.mov_rsi_r15();
    a.lea_rdx_rbx(0x400); // siginfo_t (128 bytes)
    a.mov_r10_imm64(WEXITED as u64);
    a.mov_r8_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 49);

    // Verify siginfo_t: si_signo == SIGCHLD, si_code == CLD_EXITED, si_status == 42
    a.load_i32_rbx_into_eax(0x400);
    a.assert_rax_eq(i64::from(SIGCHLD), 50);
    a.load_i32_rbx_into_eax(0x400 + 8);
    a.assert_rax_eq(i64::from(CLD_EXITED), 51);
    a.load_i32_rbx_into_eax(0x400 + 24);
    a.assert_rax_eq(42, 52);

    // Emit received recvmsg payload ("HELLO") to stdout and exit 0!
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0x300);
    a.mov_rdx_imm64(5);
    a.syscall();
    a.assert_rax_eq(5, 53);
    let _ = LinuxSigInfo::SIZE;
    a.exit_group(0);

    let elf = a.into_elf();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let rep = run_elf_with_ratchet(
        &elf,
        &["/phase4_syscalls".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("phase4 syscall suite failed");
    assert_eq!(rep.exit_code, 0, "phase4 syscall test failed with code {}", rep.exit_code);
    assert_eq!(rep.captured_stdout, b"HELLO");
    assert_eq!(
        std::fs::metadata(&sample).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

// Helper for r10/r8 lea on Asm
impl Asm {
    fn lea_r10_rbx(&mut self, disp: i32) {
        self.emit(&[0x4C, 0x8D, 0x93]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_r8_rbx(&mut self, disp: i32) {
        self.emit(&[0x4C, 0x8D, 0x83]);
        self.emit(&disp.to_le_bytes());
    }
}

// ============================================================================
// Milestone 2: Live Irrevocable Co-Permission Dropping Proof (Outer Linux Kernel)
// ============================================================================

#[test]
fn test_live_kvm_co_permission_dropping_proc_status_and_host_denial() {
    const ENV_KEY: &str = "HYPERCAGE_P4_CODROP_ROOT";
    if let Ok(root_str) = std::env::var(ENV_KEY) {
        run_co_drop_proof_child(Path::new(&root_str));
        return;
    }

    let tmp = TempDir::new("codrop_proof");
    let exe = std::env::current_exe().expect("current test binary");
    let out = Command::new(exe)
        .env(ENV_KEY, tmp.path())
        .args([
            "--exact",
            "test_live_kvm_co_permission_dropping_proc_status_and_host_denial",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated co-drop proof child");

    assert!(
        out.status.success(),
        "co-permission dropping proof child failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_co_drop_proof_child(root: &Path) {
    let jail = root.join("jail");
    let allowed = jail.join("allowed");
    let outside = root.join("outside_host_secret.txt");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::write(allowed.join("ok.txt"), b"JAIL-OK").unwrap();
    std::fs::write(&outside, b"OUTSIDE-HOST-SECRET").unwrap();

    // Pre-open `/proc/self/status` before Landlock restricts fresh opens outside `allowed`.
    let mut status_file = File::open("/proc/self/status").expect("open /proc/self/status");
    let (before, _) = read_proc_status_from_file(&mut status_file).unwrap();
    assert_eq!(before.no_new_privs, 0);
    assert_eq!(before.seccomp, 0);

    // Build Ring-3 guest that invokes:
    //   1. prctl(PR_SET_NO_NEW_PRIVS, 1)
    //   2. capset(LINUX_CAPABILITY_VERSION_3, all zeros)
    //   3. landlock_restrict_self (allowing read-only inside `/allowed`)
    //   4. seccomp(SECCOMP_SET_MODE_FILTER)
    let mut a = Asm::new();
    a.mmap_rw(4096);
    a.assert_rax_nonneg(10);
    a.mov_rbx_rax();

    // 1. prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    a.mov_rax_imm64(SYS_PRCTL);
    a.mov_rdi_imm64(PR_SET_NO_NEW_PRIVS);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 11);

    // 2. capset(&hdr { version: V3, pid: 0 }, &data[2] { all 0 })
    a.store_u32_rbx(0x00, LINUX_CAPABILITY_VERSION_3);
    a.store_u32_rbx(0x04, 0);
    a.mov_rax_imm64(SYS_CAPSET);
    a.lea_rdi_rbx(0x00);
    a.lea_rsi_rbx(0x10); // zeroed by mmap
    a.syscall();
    a.assert_rax_eq(0, 12);

    // 3. Landlock ruleset permitting read-only under `/allowed`
    a.store_bytes_rbx(0x40, b"/allowed\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rbx(0x40);
    a.mov_rdx_imm64((O_PATH | O_DIRECTORY) as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(13);
    a.mov_r12_rax();

    let handled = LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_TRUNCATE;
    a.store_bytes_rbx(0x60, &handled.to_le_bytes());
    a.mov_rax_imm64(SYS_LANDLOCK_CREATE_RULESET);
    a.lea_rdi_rbx(0x60);
    a.mov_rsi_imm64(8);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(14);
    a.mov_r13_rax();

    let allowed_ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    a.store_bytes_rbx(0x70, &allowed_ro.to_le_bytes());
    // mov dword ptr [rbx + 0x78], r12d
    a.emit(&[0x44, 0x89, 0xA3]);
    a.emit(&0x78i32.to_le_bytes());
    a.mov_rax_imm64(SYS_LANDLOCK_ADD_RULE);
    a.mov_rdi_r13();
    a.mov_rsi_imm64(u64::from(LANDLOCK_RULE_PATH_BENEATH));
    a.lea_rdx_rbx(0x70);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 15);

    a.mov_rax_imm64(SYS_LANDLOCK_RESTRICT_SELF);
    a.mov_rdi_r13();
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 16);

    // 4. seccomp(SECCOMP_SET_MODE_FILTER, 0, &allow_fprog)
    a.store_bytes_rbx(0x80, &[1, 0, 0, 0, 0, 0, 0, 0]);
    a.store_bytes_rbx(0x90, &[0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F]);
    a.lea_rax_rbx(0x90);
    // mov qword ptr [rbx + 0x88], rax
    a.emit(&[0x48, 0x89, 0x83]);
    a.emit(&0x88i32.to_le_bytes());
    a.mov_rax_imm64(SYS_SECCOMP);
    a.mov_rdi_imm64(SECCOMP_SET_MODE_FILTER);
    a.mov_rsi_imm64(0);
    a.lea_rdx_rbx(0x80);
    a.syscall();
    a.assert_rax_eq(0, 17);

    a.exit_group(0);

    let elf = a.into_elf();
    let mut cfg = SandboxConfig::new(jail);
    cfg.stdio = StdioMode::Capture;

    let rep = run_elf_live(&elf, &["codrop_proof".to_string()], &[], &cfg)
        .expect("live co-drop guest failed");
    assert_eq!(rep.exit_code, 0);
    assert!(rep.ratchet.no_new_privs);
    assert_eq!(rep.ratchet.cap_drops_applied, 1);
    assert_eq!(rep.ratchet.landlock_domains_applied, 1);
    assert!(rep.ratchet.seccomp_filters_applied >= 2);

    // Verify LIVE outer Linux kernel `/proc/self/status` on the host VMM process!
    let (after, raw_status) = read_proc_status_from_file(&mut status_file).unwrap();
    assert_eq!(after.no_new_privs, 1);
    assert_eq!(after.cap_eff, 0);
    assert_eq!(after.seccomp, 2);
    assert!(
        raw_status.contains("NoNewPrivs:\t1"),
        "expected literal 'NoNewPrivs:\\t1' in /proc/self/status"
    );
    assert!(
        raw_status.contains("CapEff:\t0000000000000000"),
        "expected literal 'CapEff:\\t0000000000000000' in /proc/self/status"
    );
    assert!(
        raw_status.contains("Seccomp:\t2"),
        "expected literal 'Seccomp:\\t2' in /proc/self/status"
    );

    // Direct host-level `open("/etc/shadow")` and outside-jail `open()` from the
    // VMM thread MUST be rejected by the outer Linux kernel (Landlock -> EACCES)!
    let shadow_err = File::open("/etc/shadow")
        .expect_err("outer Linux kernel must reject host open(/etc/shadow)");
    assert_eq!(shadow_err.raw_os_error(), Some(EACCES));

    let outside_err = File::open(&outside)
        .expect_err("outer Linux kernel must reject outside-jail open()");
    assert_eq!(outside_err.raw_os_error(), Some(EACCES));

    // Direct host-level socket() MUST be rejected by outer Linux kernel seccomp (EPERM)!
    let net_err = std::net::TcpListener::bind("127.0.0.1:0")
        .expect_err("outer Linux kernel seccomp must reject socket()");
    assert_eq!(net_err.raw_os_error(), Some(EPERM));

    // Exact parity: reading allowed/ok.txt still succeeds!
    assert_eq!(std::fs::read_to_string(allowed.join("ok.txt")).unwrap(), "JAIL-OK");

    eprintln!(
        "[phase4-codrop] outer /proc/self/status verified: NoNewPrivs={} CapEff={:016x} Seccomp={} Seccomp_filters={}",
        after.no_new_privs, after.cap_eff, after.seccomp, after.seccomp_filters
    );
}

#[test]
fn test_live_cli_sandbox_drop_caps_and_seccomp_vmm() {
    let tmp = TempDir::new("cli_sandbox");
    let mut a = Asm::new();
    a.mmap_rw(4096);
    a.assert_rax_nonneg(10);
    a.mov_rbx_rax();
    a.store_bytes_rbx(0, b"SANDBOX-CLI-OK");
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0);
    a.mov_rdx_imm64(14);
    a.syscall();
    a.assert_rax_eq(14, 11);
    a.exit_group(0);

    let guest_bin = tmp.path().join("guest.elf");
    std::fs::write(&guest_bin, a.into_elf()).unwrap();

    let bin = env!("CARGO_BIN_EXE_hypercage");
    let out = Command::new(bin)
        .args([
            "run",
            "--sandbox",
            tmp.path().to_str().unwrap(),
            "--drop-caps",
            "--seccomp-vmm",
            "--stats",
            "--",
            guest_bin.to_str().unwrap(),
        ])
        .output()
        .expect("run hypercage --sandbox --drop-caps --seccomp-vmm");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "hypercage CLI failed!\nstdout={stdout}\nstderr={stderr}"
    );
    assert_eq!(stdout, "SANDBOX-CLI-OK");
    assert!(stderr.contains("mode=jailed"), "stderr={stderr}");
    assert!(stderr.contains("no_new_privs=true"), "stderr={stderr}");
    assert!(stderr.contains("landlock_domains=1"), "stderr={stderr}");
    assert!(stderr.contains("seccomp_filters=1"), "stderr={stderr}");
    assert!(stderr.contains("cap_drops=1"), "stderr={stderr}");
}

// ============================================================================
// Milestone 3: Capability-Gated Host Forwarding (`--allow-vulkan-unsafe`,
//              `--allow-audio`, `--allow-wayland`, `--allow-dbus`)
// ============================================================================

/// Build a Ring-3 ELF that tries `openat(AT_FDCWD, path, O_RDONLY)` on 8 paths and
/// emits an 8-byte ASCII status string (`'Y'` for opened, `'D'` for `-EACCES`, `'X'` other):
///   [0] /regular.txt
///   [1] /dev/dri/renderD128
///   [2] /run/user/1000/vulkan.sock
///   [3] /run/user/1000/pipewire-0
///   [4] /run/user/1000/pulse/native
///   [5] /run/user/1000/wayland-0
///   [6] /run/user/1000/bus
///   [7] /run/dbus/system_bus_socket
fn build_portal_probe_elf() -> Vec<u8> {
    let paths: [&[u8]; 8] = [
        b"/regular.txt\0",
        b"/dev/dri/renderD128\0",
        b"/run/user/1000/vulkan.sock\0",
        b"/run/user/1000/pipewire-0\0",
        b"/run/user/1000/pulse/native\0",
        b"/run/user/1000/wayland-0\0",
        b"/run/user/1000/bus\0",
        b"/run/dbus/system_bus_socket\0",
    ];

    let mut a = Asm::new();
    a.mmap_rw(4096);
    a.assert_rax_nonneg(10);
    a.mov_rbx_rax();

    for (idx, path) in paths.iter().enumerate() {
        let p_off = 0x100 + (idx as i32) * 0x40;
        a.store_bytes_rbx(p_off, path);
        a.mov_rax_imm64(SYS_OPENAT);
        a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
        a.lea_rsi_rbx(p_off);
        a.mov_rdx_imm64(O_RDONLY as u64);
        a.mov_r10_imm64(0);
        a.syscall();

        // Check rax >= 0 -> 'Y' (and close fd)
        a.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
        a.emit(&[0x0F, 0x88, 0, 0, 0, 0]); // js not_open
        let js_not_open = a.buf.len() - 4;
        a.mov_rdi_rax();
        a.mov_rax_imm64(SYS_CLOSE);
        a.syscall();
        a.store_bytes_rbx(idx as i32, b"Y");
        a.emit(&[0xE9, 0, 0, 0, 0]); // jmp done
        let jmp_done1 = a.buf.len() - 4;

        a.patch_rel32(js_not_open);
        a.emit(&[0x49, 0xBE]);
        a.emit(&((-(EACCES as i64)) as u64).to_le_bytes());
        a.emit(&[0x4C, 0x39, 0xF0]); // cmp rax, -EACCES
        let jne_other = a.jne_rel32_placeholder();
        a.store_bytes_rbx(idx as i32, b"D");
        a.emit(&[0xE9, 0, 0, 0, 0]);
        let jmp_done2 = a.buf.len() - 4;

        a.patch_rel32(jne_other);
        a.store_bytes_rbx(idx as i32, b"X");

        a.patch_rel32(jmp_done1);
        a.patch_rel32(jmp_done2);
    }

    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0);
    a.mov_rdx_imm64(8);
    a.syscall();
    a.assert_rax_eq(8, 11);
    a.exit_group(0);
    a.into_elf()
}

#[test]
fn test_live_kvm_capability_gated_host_forwarding_all_four_portals() {
    let tmp = TempDir::new("cap_portals");
    let root = tmp.path();

    // Create simulated portal endpoints inside the sandbox directory so tests run
    // deterministically regardless of host GPU/audio/Wayland/D-Bus hardware presence.
    for rel in [
        "regular.txt",
        "dev/dri/renderD128",
        "run/user/1000/vulkan.sock",
        "run/user/1000/pipewire-0",
        "run/user/1000/pulse/native",
        "run/user/1000/wayland-0",
        "run/user/1000/bus",
        "run/dbus/system_bus_socket",
    ] {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"portal").unwrap();
    }

    let elf = build_portal_probe_elf();
    let run_case = |vulkan: bool, audio: bool, wayland: bool, dbus: bool| -> String {
        let mut policy = CapabilityPolicy::sandbox_default();
        policy.xdg_runtime_dir = Some(PathBuf::from("/run/user/1000"));
        policy.wayland_display = Some("wayland-0".to_string());
        policy.set_dbus_address("unix:path=/run/user/1000/bus");

        let mut cfg = SandboxConfig::new(root.to_path_buf());
        cfg.stdio = StdioMode::Capture;
        cfg.enforce_portals = true;
        cfg.allow_vulkan_unsafe = vulkan;
        cfg.allow_audio = audio;
        cfg.allow_wayland = wayland;
        cfg.allow_dbus = dbus;
        cfg.capability_policy_override = Some(policy);

        let rep = run_elf_with_ratchet(
            &elf,
            &["/portal_probe".to_string()],
            &[],
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
        .expect("portal probe guest failed");
        assert_eq!(rep.exit_code, 0);
        String::from_utf8(rep.captured_stdout).unwrap()
    };

    // Index map: [0]=regular [1..=2]=vulkan [3..=4]=audio [5]=wayland [6..=7]=dbus
    assert_eq!(run_case(false, false, false, false), "YDDDDDDD", "default sandbox denies all 4 portals");
    assert_eq!(run_case(true, false, false, false), "YYYDDDDD", "--allow-vulkan-unsafe grants Vulkan only");
    assert_eq!(run_case(false, true, false, false), "YDDYYDDD", "--allow-audio grants PipeWire + PulseAudio only");
    assert_eq!(run_case(false, false, true, false), "YDDDDYDD", "--allow-wayland grants Wayland only");
    assert_eq!(run_case(false, false, false, true), "YDDDDDYY", "--allow-dbus grants Session + System D-Bus only");
    assert_eq!(run_case(true, true, true, true), "YYYYYYYY", "all 4 capabilities granted");

    // Verify CLI logs explicit security boundary warning for `--allow-vulkan-unsafe`
    // and accepts `--allow-audio`, `--allow-wayland`, `--allow-dbus`.
    let probe_bin = root.join("probe.elf");
    std::fs::write(&probe_bin, &elf).unwrap();
    let cli = env!("CARGO_BIN_EXE_hypercage");
    let out = Command::new(cli)
        .args([
            "run",
            "--root",
            root.to_str().unwrap(),
            "--allow-vulkan-unsafe",
            "--allow-audio",
            "--allow-wayland",
            "--allow-dbus",
            "--stats",
            "--",
            probe_bin.to_str().unwrap(),
        ])
        .output()
        .expect("run hypercage CLI with all 4 capability flags");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "CLI failed: stderr={stderr}");
    assert!(
        stderr.contains("NOT a security boundary"),
        "expected explicit Vulkan security boundary warning in stderr: {stderr}"
    );
    assert!(stderr.contains("allow_vulkan_unsafe=true"));
    assert!(stderr.contains("allow_audio=true"));
    assert!(stderr.contains("allow_wayland=true"));
    assert!(stderr.contains("allow_dbus=true"));
}
