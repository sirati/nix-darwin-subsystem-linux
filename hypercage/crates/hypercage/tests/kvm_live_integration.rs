#![forbid(unsafe_code)]

//! Live `/dev/kvm` + Linux Landlock + seccomp-bpf + co-permission dropping
//! end-to-end integration tests and performance benchmarks.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use hypercage::{run_elf_live, run_elf_with_ratchet, SandboxConfig, SandboxError, WarmVm};
use hypercage_abi::elf::build_minimal_elf64;
use hypercage_abi::errno::{EACCES, ENOENT, ENOSYS, EPERM};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::{
    AT_FDCWD, CLOCK_MONOTONIC, LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_READ_DIR,
    LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_RULE_PATH_BENEATH, MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_DIRECTORY, O_PATH, O_RDONLY,
    O_WRONLY, PR_SET_NO_NEW_PRIVS, PROT_READ, PROT_WRITE, SECCOMP_SET_MODE_FILTER, SYS_BPF,
    SYS_BRK, SYS_CLOCK_GETTIME, SYS_CLOSE, SYS_EXIT_GROUP, SYS_GETPID, SYS_GETRANDOM,
    SYS_IO_URING_SETUP, SYS_KEYCTL, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_CREATE_RULESET,
    SYS_LANDLOCK_RESTRICT_SELF, SYS_MMAP, SYS_MOUNT, SYS_MPROTECT, SYS_MUNMAP, SYS_OPENAT,
    SYS_PRCTL, SYS_PTRACE, SYS_READ, SYS_SECCOMP, SYS_SOCKET, SYS_USERFAULTFD, SYS_WRITE,
    SYS_WRITEV,
};
use hypercage_host_security::{
    read_no_new_privs, read_process_no_new_privs, read_process_seccomp_status, read_seccomp_status,
};
use hypercage_kernel::StdioMode;
use hypercage_kvm::page_tables::RO_SHARED_GPA;

/// Tiny pure-Rust x86_64 machine-code emitter for deterministic Ring-3 ELF payloads.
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

    fn mov_rdi_r12(&mut self) {
        self.emit(&[0x4C, 0x89, 0xE7]);
    }

    fn mov_rdi_r13(&mut self) {
        self.emit(&[0x4C, 0x89, 0xEF]);
    }

    fn mov_rdi_rbx(&mut self) {
        self.emit(&[0x48, 0x89, 0xDF]);
    }

    fn syscall(&mut self) {
        self.emit(&[0x0F, 0x05]);
    }

    /// Compare RAX to `expected_i64`; if not equal, immediately exit_group(`fail_code`).
    fn assert_rax_eq(&mut self, expected: i64, fail_code: u8) {
        // mov r14, expected; cmp rax, r14; je +14; mov rax, 231; mov rdi, fail_code; syscall
        self.emit(&[0x49, 0xBE]);
        self.emit(&(expected as u64).to_le_bytes());
        self.emit(&[0x4C, 0x39, 0xF0]); // cmp rax, r14
        let fail_seq_len: u8 = 10 + 10 + 2; // mov rax(10) + mov rdi(10) + syscall(2) = 22
        self.emit(&[0x74, fail_seq_len]); // je +22
        self.mov_rax_imm64(SYS_EXIT_GROUP);
        self.mov_rdi_imm64(u64::from(fail_code));
        self.syscall();
    }

    /// Assert RAX >= 0 (sign bit clear); otherwise exit_group(`fail_code`).
    fn assert_rax_nonneg(&mut self, fail_code: u8) {
        self.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
        self.emit(&[0x79, 22]); // jns +22
        self.mov_rax_imm64(SYS_EXIT_GROUP);
        self.mov_rdi_imm64(u64::from(fail_code));
        self.syscall();
    }

    /// Exit cleanly with `code`.
    fn exit_group(&mut self, code: u64) {
        self.mov_rax_imm64(SYS_EXIT_GROUP);
        self.mov_rdi_imm64(code);
        self.syscall();
    }

    /// Write `bytes` onto the stack at `[rsp + offset]` using immediate stores.
    fn store_bytes_on_stack(&mut self, offset: i8, bytes: &[u8]) {
        for (idx, &b) in bytes.iter().enumerate() {
            let disp = offset + idx as i8;
            // mov byte ptr [rsp + disp8], imm8 -> C6 44 24 disp8 imm8
            self.emit(&[0xC6, 0x44, 0x24, disp as u8, b]);
        }
    }

    fn sub_rsp_imm8(&mut self, n: u8) {
        self.emit(&[0x48, 0x83, 0xEC, n]);
    }

    fn lea_rdi_rsp_disp8(&mut self, disp: i8) {
        // lea rdi, [rsp + disp8] -> 48 8D 7C 24 disp8
        self.emit(&[0x48, 0x8D, 0x7C, 0x24, disp as u8]);
    }

    fn lea_rsi_rsp_disp8(&mut self, disp: i8) {
        // lea rsi, [rsp + disp8] -> 48 8D 74 24 disp8
        self.emit(&[0x48, 0x8D, 0x74, 0x24, disp as u8]);
    }

    fn lea_rdx_rsp_disp8(&mut self, disp: i8) {
        // lea rdx, [rsp + disp8] -> 48 8D 54 24 disp8
        self.emit(&[0x48, 0x8D, 0x54, 0x24, disp as u8]);
    }

    fn into_elf(self, load_vaddr: u64) -> Vec<u8> {
        build_minimal_elf64(&self.buf, load_vaddr)
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_test_{tag}_{}_{}",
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

/// Test 1: Real Ring-3 ELF execution in `/dev/kvm`, memory syscalls (`brk`, `mmap`, `mprotect`,
/// `munmap`), `write`/`writev`, `getrandom`, `clock_gettime`, `KVM_MEM_READONLY` shared page,
/// jailed VFS read, and blocking `../../../../etc/passwd` escape!
#[test]
fn test_live_kvm_ring3_elf_vfs_jail_and_memory() {
    let tmp = TempDir::new("vfs_mem");
    let allowed_dir = tmp.path().join("allowed");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::write(allowed_dir.join("msg.txt"), b"JAILED-OK!").unwrap();

    let mut a = Asm::new();
    a.sub_rsp_imm8(120);

    // 1) write(1, "HI:", 3)
    a.store_bytes_on_stack(0, b"HI:");
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rsp_disp8(0);
    a.mov_rdx_imm64(3);
    a.syscall();
    a.assert_rax_eq(3, 10);

    // 2) getrandom([rsp+16], 8, 0)
    a.mov_rax_imm64(SYS_GETRANDOM);
    a.lea_rdi_rsp_disp8(16);
    a.mov_rsi_imm64(8);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_eq(8, 11);

    // 3) clock_gettime(CLOCK_MONOTONIC, [rsp+32])
    a.mov_rax_imm64(SYS_CLOCK_GETTIME);
    a.mov_rdi_imm64(CLOCK_MONOTONIC as u64);
    a.lea_rsi_rsp_disp8(32);
    a.syscall();
    a.assert_rax_eq(0, 12);

    // 4) brk(0) -> cur, then brk(cur + 8192), write & read back
    a.mov_rax_imm64(SYS_BRK);
    a.mov_rdi_imm64(0);
    a.syscall();
    a.mov_rbx_rax(); // rbx = brk_start
    a.emit(&[0x48, 0x8D, 0xBB, 0x00, 0x20, 0x00, 0x00]); // lea rdi, [rbx + 0x2000]
    a.mov_rax_imm64(SYS_BRK);
    a.syscall();
    a.assert_rax_nonneg(13);
    // Write 0x42 to [rbx], verify readback.
    a.emit(&[0xC6, 0x03, 0x42]); // mov byte ptr [rbx], 0x42
    a.emit(&[0x0F, 0xB6, 0x03]); // movzx eax, byte ptr [rbx]
    a.assert_rax_eq(0x42, 14);

    // 5) mmap(0, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    a.mov_rax_imm64(SYS_MMAP);
    a.mov_rdi_imm64(0);
    a.mov_rsi_imm64(4096);
    a.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE));
    a.mov_r10_imm64(u64::from(MAP_PRIVATE | MAP_ANONYMOUS));
    a.mov_r8_imm64(u64::MAX);
    a.mov_r9_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(15);
    a.mov_rbx_rax(); // rbx = mmap addr
    // Write "MMAP" into mmap page, then mprotect(PROT_READ), then write(1, rbx, 4), then munmap.
    a.emit(&[0xC7, 0x03, b'M', b'M', b'A', b'P']); // mov dword ptr [rbx], "MMAP"
    a.mov_rax_imm64(SYS_MPROTECT);
    a.mov_rdi_rbx();
    a.mov_rsi_imm64(4096);
    a.mov_rdx_imm64(u64::from(PROT_READ));
    a.syscall();
    a.assert_rax_eq(0, 16);

    // writev(1, iovec{rbx, 4}, 1) using iovec on stack at [rsp+48]
    a.emit(&[0x48, 0x89, 0x5C, 0x24, 48]); // mov [rsp+48], rbx
    a.emit(&[0x48, 0xC7, 0x44, 0x24, 56, 4, 0, 0, 0]); // mov qword ptr [rsp+56], 4
    a.mov_rax_imm64(SYS_WRITEV);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rsp_disp8(48);
    a.mov_rdx_imm64(1);
    a.syscall();
    a.assert_rax_eq(4, 17);

    a.mov_rax_imm64(SYS_MUNMAP);
    a.mov_rdi_rbx();
    a.mov_rsi_imm64(4096);
    a.syscall();
    a.assert_rax_eq(0, 18);

    // 6) Read from KVM_MEM_READONLY shared region at RO_SHARED_GPA and write to stdout!
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.mov_rsi_imm64(RO_SHARED_GPA);
    a.mov_rdx_imm64(9); // ":RO_SHARE"
    a.syscall();
    a.assert_rax_eq(9, 19);

    // 7) Open jailed file "/allowed/msg.txt" -> read -> write to stdout.
    a.store_bytes_on_stack(64, b"/allowed/msg.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp_disp8(64);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(20);
    a.mov_r12_rax(); // r12 = fd

    a.mov_rax_imm64(SYS_READ);
    a.mov_rdi_r12();
    a.lea_rsi_rsp_disp8(88);
    a.mov_rdx_imm64(16);
    a.syscall();
    a.assert_rax_eq(10, 21);

    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rsp_disp8(88);
    a.mov_rdx_imm64(10);
    a.syscall();
    a.assert_rax_eq(10, 22);

    a.mov_rax_imm64(SYS_CLOSE);
    a.mov_rdi_r12();
    a.syscall();
    a.assert_rax_eq(0, 23);

    // 8) Path traversal attempt: "../../../../etc/passwd" MUST NOT escape jail (-ENOENT)!
    a.store_bytes_on_stack(64, b"../../../../etc/passwd\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp_disp8(64);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(ENOENT as i64), 24);

    a.exit_group(0);

    let elf = a.into_elf(0x0040_0000);
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;
    cfg.ro_shared_region = Some(b":RO_SHARE".to_vec());

    let report = run_elf_with_ratchet(
        &elf,
        &["test_vfs".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("KVM Ring-3 execution should succeed");

    assert_eq!(report.exit_code, 0);
    assert_eq!(
        String::from_utf8(report.captured_stdout).unwrap(),
        "HI:MMAP:RO_SHAREJAILED-OK!"
    );
}

/// Test 2: Compile a real static x86_64 ELF binary with `gcc -nostdlib -static`
/// (including SSE2 vector instructions & stack frames) and run it unmodified in `/dev/kvm`.
#[test]
fn test_live_kvm_real_compiled_elf() {
    let tmp = TempDir::new("real_elf");
    let c_src = tmp.path().join("guest.c");
    let elf_out = tmp.path().join("guest.elf");
    std::fs::write(
        &c_src,
        r#"
static long sys3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory");
    return ret;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    /* Exercise Ring-3 SSE2 instructions to confirm CR4.OSFXSR is enabled. */
    volatile double a = 21.0, b = 2.0;
    int prod = (int)(a * b);
    char msg[16] = "SSE2=42!\n";
    if (prod != 42) {
        sys3(231, 99, 0, 0);
    }
    sys3(1, 1, (long)msg, 9);
    sys3(231, 0, 0, 0);
}
"#,
    )
    .unwrap();

    let status = Command::new("gcc")
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&elf_out)
        .arg(&c_src)
        .status();

    let Ok(st) = status else {
        // Skip only if gcc is absent in the environment.
        return;
    };
    assert!(st.success(), "gcc failed to build static test ELF");

    let elf_bytes = std::fs::read(&elf_out).unwrap();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &elf_bytes,
        &["guest.elf".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("compiled static ELF should run natively in KVM Ring 3");

    assert_eq!(report.exit_code, 0);
    assert_eq!(
        String::from_utf8(report.captured_stdout).unwrap(),
        "SSE2=42!\n"
    );
}

/// Test 3: Attack-surface denial: dangerous Linux syscalls (`io_uring_setup`, `bpf`,
/// `keyctl`, `mount`, `ptrace`, `userfaultfd`, `socket`) are terminated in safe Rust
/// with `-ENOSYS` / `-EPERM` and never reach the host kernel.
#[test]
fn test_live_kvm_attack_surface_denial() {
    let tmp = TempDir::new("attack_surface");
    let mut a = Asm::new();

    let enosys_targets = [
        (SYS_IO_URING_SETUP, 30u8),
        (SYS_BPF, 31),
        (SYS_KEYCTL, 32),
        (SYS_MOUNT, 33),
        (SYS_PTRACE, 34),
        (SYS_USERFAULTFD, 35),
    ];
    for (nr, fail_code) in enosys_targets {
        a.mov_rax_imm64(nr);
        a.mov_rdi_imm64(0);
        a.mov_rsi_imm64(0);
        a.mov_rdx_imm64(0);
        a.syscall();
        a.assert_rax_eq(-(ENOSYS as i64), fail_code);
    }

    // socket(AF_INET, SOCK_STREAM, 0) -> -EPERM under `--no-net`
    a.mov_rax_imm64(SYS_SOCKET);
    a.mov_rdi_imm64(2);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(EPERM as i64), 36);

    a.exit_group(0);

    let elf = a.into_elf(0x0040_0000);
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &elf,
        &["attack_test".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("attack surface test should complete cleanly");

    assert_eq!(report.exit_code, 0);
    assert_eq!(report.stats.total_denied(), 7);
    assert_eq!(report.stats.denied_syscalls.get(&SYS_IO_URING_SETUP), Some(&1));
    assert_eq!(report.stats.denied_syscalls.get(&SYS_BPF), Some(&1));
    assert_eq!(report.stats.denied_syscalls.get(&SYS_SOCKET), Some(&1));
}

/// Test 4: Hardware Ring-3 isolation faults:
/// (a) Forging `out 0x10, al` from Ring 3 triggers `#GP` (vector 13).
/// (b) Reading supervisor-only trampoline (`0x3000`) triggers `#PF` (vector 14, CR2=0x3000).
/// (c) Writing to RX code page (W^X violation) triggers `#PF` (vector 14).
#[test]
fn test_live_kvm_hardware_isolation_faults() {
    let tmp = TempDir::new("hw_faults");
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    // (a) Ring-3 `out 0x10, al` -> #GP (vector 13)
    let mut forge = Asm::new();
    forge.emit(&[0xE6, 0x10]); // out 0x10, al
    let err = run_elf_with_ratchet(
        &forge.into_elf(0x0040_0000),
        &["forge".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap_err();
    match err {
        SandboxError::GuestFault { vector, .. } => assert_eq!(vector, 13, "expected #GP"),
        other => panic!("expected #GP fault, got {other:?}"),
    }

    // (b) Reading Ring-0 trampoline at 0x3000 -> #PF (vector 14, cr2=0x3000)
    let mut read_ring0 = Asm::new();
    read_ring0.mov_rax_imm64(0x3000);
    read_ring0.emit(&[0x48, 0x8B, 0x00]); // mov rax, [rax]
    let err = run_elf_with_ratchet(
        &read_ring0.into_elf(0x0040_0000),
        &["read_ring0".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap_err();
    match err {
        SandboxError::GuestFault { vector, cr2, .. } => {
            assert_eq!(vector, 14, "expected #PF");
            assert_eq!(cr2, 0x3000, "expected CR2=0x3000");
        }
        other => panic!("expected #PF fault, got {other:?}"),
    }

    // (c) Writing to own RX code page at 0x400000 -> #PF (vector 14, W^X)
    let mut wx = Asm::new();
    wx.mov_rax_imm64(0x0040_0000);
    wx.emit(&[0xC6, 0x00, 0x90]); // mov byte ptr [rax], 0x90
    let err = run_elf_with_ratchet(
        &wx.into_elf(0x0040_0000),
        &["wx_write".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap_err();
    match err {
        SandboxError::GuestFault { vector, cr2, .. } => {
            assert_eq!(vector, 14, "expected #PF on W^X write");
            assert_eq!(cr2, 0x0040_0000);
        }
        other => panic!("expected #PF W^X fault, got {other:?}"),
    }
}

/// Test 5: LIVE Co-Permission Dropping (Monotonic Privilege Narrowing) verified on BOTH
/// the guest AND the outer host HyperCage VMM process in the real Linux 6.18 kernel!
///
/// Runs inside an isolated child process spawned from this test binary so the outer
/// `cargo test` runner is never locked down.
#[test]
fn test_live_co_permission_dropping_end_to_end() {
    if std::env::var("HYPERCAGE_CO_DROP_CHILD").as_deref() == Ok("1") {
        run_co_permission_dropping_child();
        return;
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let output = Command::new(exe)
        .env("HYPERCAGE_CO_DROP_CHILD", "1")
        .args([
            "--exact",
            "test_live_co_permission_dropping_end_to_end",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated co-permission dropping child");

    assert!(
        output.status.success(),
        "co-permission dropping child failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_co_permission_dropping_child() {
    let tmp = TempDir::new("co_drop_live");
    let outside_secret = tmp.path().join("outside_secret.txt");
    let jail_root = tmp.path().join("jail");
    let allowed_dir = jail_root.join("allowed");
    let forbidden_dir = jail_root.join("forbidden");

    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&forbidden_dir).unwrap();
    std::fs::write(&outside_secret, b"HOST_OUTSIDE_SECRET").unwrap();
    std::fs::write(allowed_dir.join("data.txt"), b"ALLOWED_DATA").unwrap();
    std::fs::write(forbidden_dir.join("secret.txt"), b"FORBIDDEN_DATA").unwrap();

    // Before guest runs: outer host VMM has NoNewPrivs == 0 and can read outside_secret.
    assert!(
        !read_no_new_privs().unwrap(),
        "child should start with NoNewPrivs=0"
    );
    assert_eq!(
        std::fs::read_to_string(&outside_secret).unwrap(),
        "HOST_OUTSIDE_SECRET"
    );

    // Build Ring-3 ELF that drops PR_SET_NO_NEW_PRIVS, installs a Landlock ruleset
    // allowing ONLY read-only access under `/allowed` (dropping writes & `/forbidden`),
    // verifies guest-side enforcement, and installs a seccomp filter!
    let mut a = Asm::new();
    a.sub_rsp_imm8(120);

    // 1) prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    a.mov_rax_imm64(SYS_PRCTL);
    a.mov_rdi_imm64(PR_SET_NO_NEW_PRIVS);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 40);

    // 2) openat(AT_FDCWD, "/allowed", O_PATH | O_DIRECTORY) -> r12
    a.store_bytes_on_stack(0, b"/allowed\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp_disp8(0);
    a.mov_rdx_imm64((O_PATH | O_DIRECTORY) as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(41);
    a.mov_r12_rax(); // r12 = fd for /allowed

    // 3) landlock_create_ruleset(&attr, 8, 0) -> r13
    // handled_access_fs = READ_FILE | READ_DIR | WRITE_FILE | MAKE_REG | TRUNCATE
    let handled = LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_TRUNCATE;
    a.store_bytes_on_stack(16, &handled.to_le_bytes());
    a.mov_rax_imm64(SYS_LANDLOCK_CREATE_RULESET);
    a.lea_rdi_rsp_disp8(16);
    a.mov_rsi_imm64(8);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(42);
    a.mov_r13_rax(); // r13 = ruleset_fd

    // 4) landlock_add_rule(ruleset_fd, PATH_BENEATH, { READ_FILE|READ_DIR, r12 }, 0)
    // Store packed 12-byte landlock_path_beneath_attr at [rsp+32..44].
    let allowed_ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    a.store_bytes_on_stack(32, &allowed_ro.to_le_bytes());
    // mov dword ptr [rsp+40], r12d -> 44 89 64 24 28
    a.emit(&[0x44, 0x89, 0x64, 0x24, 40]);

    a.mov_rax_imm64(SYS_LANDLOCK_ADD_RULE);
    a.mov_rdi_r13();
    a.mov_rsi_imm64(u64::from(LANDLOCK_RULE_PATH_BENEATH));
    a.lea_rdx_rsp_disp8(32);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 43);

    // 5) landlock_restrict_self(ruleset_fd, 0) -> CO-PERMISSION DROP!
    a.mov_rax_imm64(SYS_LANDLOCK_RESTRICT_SELF);
    a.mov_rdi_r13();
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 44);

    // 6) Verify inside guest: reading "/allowed/data.txt" SUCCEEDS!
    a.store_bytes_on_stack(48, b"/allowed/data.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp_disp8(48);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(45);
    a.mov_rbx_rax();
    a.mov_rax_imm64(SYS_CLOSE);
    a.mov_rdi_rbx();
    a.syscall();

    // 7) Verify inside guest: creating "/allowed/w.txt" FAILS with -EACCES!
    a.store_bytes_on_stack(48, b"/allowed/w.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp_disp8(48);
    a.mov_rdx_imm64((O_WRONLY | O_CREAT) as u64);
    a.mov_r10_imm64(0o644);
    a.syscall();
    a.assert_rax_eq(-(EACCES as i64), 46);

    // 8) Verify inside guest: reading "/forbidden/secret.txt" FAILS with -EACCES!
    a.store_bytes_on_stack(48, b"/forbidden/secret.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp_disp8(48);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(EACCES as i64), 47);

    // 9) seccomp(SECCOMP_SET_MODE_FILTER, 0, &allow_fprog) -> mirrors DenyNetwork + DenyExec to outer VMM!
    a.store_bytes_on_stack(0, &[1, 0, 0, 0, 0, 0, 0, 0]);
    a.store_bytes_on_stack(16, &[0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F]);
    a.emit(&[0x48, 0x8D, 0x44, 0x24, 16]); // lea rax, [rsp + 16]
    a.emit(&[0x48, 0x89, 0x44, 0x24, 8]); // mov [rsp + 8], rax
    a.mov_rax_imm64(SYS_SECCOMP);
    a.mov_rdi_imm64(SECCOMP_SET_MODE_FILTER);
    a.mov_rsi_imm64(0);
    a.lea_rdx_rsp_disp8(0);
    a.syscall();
    a.assert_rax_eq(0, 48);

    a.exit_group(0);

    let elf = a.into_elf(0x0040_0000);
    let mut cfg = SandboxConfig::new(jail_root.clone());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_live(&elf, &["co_drop".into()], &[], &cfg)
        .expect("co-permission dropping KVM run should succeed");
    assert_eq!(report.exit_code, 0);
    assert!(report.ratchet.no_new_privs);
    assert_eq!(report.ratchet.landlock_domains_applied, 1);
    assert!(report.ratchet.seccomp_filters_applied >= 2);

    // === OUTER HOST KERNEL VERIFICATION ===
    // Even AFTER the guest has exited, the outer host HyperCage VMM process itself
    // is irrevocably restricted by the host Linux kernel!

    // (1) Host kernel /proc/self/status reports NoNewPrivs: 1 & Seccomp: 2 (filters >= 2)
    //     Note: Landlock restricted filesystem opens to `allowed_dir` only, so
    //     opening `/proc/self/status` itself is ALSO blocked with EACCES by host Landlock!
    //     Let's verify both the exact Landlock blocks and seccomp network block!
    let outside_err = std::fs::read_to_string(&outside_secret)
        .expect_err("host Landlock MUST block outer VMM from reading outside_secret.txt");
    assert_eq!(
        outside_err.raw_os_error(),
        Some(EACCES),
        "expected host kernel EACCES on outside_secret.txt, got {outside_err:?}"
    );

    let forbidden_err = std::fs::read_to_string(forbidden_dir.join("secret.txt"))
        .expect_err("host Landlock MUST block outer VMM from reading forbidden/secret.txt");
    assert_eq!(
        forbidden_err.raw_os_error(),
        Some(EACCES),
        "expected host kernel EACCES on forbidden/secret.txt, got {forbidden_err:?}"
    );

    let write_err = std::fs::write(allowed_dir.join("host_write_attempt.txt"), b"nope")
        .expect_err("host Landlock MUST block outer VMM from writing inside allowed_dir");
    assert_eq!(
        write_err.raw_os_error(),
        Some(EACCES),
        "expected host kernel EACCES on write inside allowed_dir, got {write_err:?}"
    );

    // Reading allowed_dir/data.txt STILL succeeds (proving exact Landlock rule parity!).
    assert_eq!(
        std::fs::read_to_string(allowed_dir.join("data.txt")).unwrap(),
        "ALLOWED_DATA"
    );

    // Seccomp-bpf MUST block the outer VMM from creating a network socket with EPERM!
    let net_err = std::net::TcpListener::bind("127.0.0.1:0")
        .expect_err("host seccomp-bpf MUST block outer VMM socket creation");
    assert_eq!(
        net_err.raw_os_error(),
        Some(EPERM),
        "expected host kernel EPERM from seccomp on socket(), got {net_err:?}"
    );

    // Confirm `/proc/self/status` is also blocked by Landlock (outside allowed_dir),
    // or if readable, reports NoNewPrivs=1 and Seccomp=2.
    match read_no_new_privs() {
        Ok(nnp) => {
            assert!(nnp, "NoNewPrivs must be 1");
            let (mode, filters) = read_seccomp_status().unwrap();
            assert_eq!(mode, 2);
            assert!(filters >= 2);
        }
        Err(e) => {
            assert_eq!(e.raw_os_error(), Some(EACCES));
        }
    }

    std::mem::forget(tmp); // Avoid Drop trying to unlink under read-only Landlock; parent cleans up.
}

/// Test 5b: Verify `/proc/self/status` `NoNewPrivs: 1` and `Seccomp: 2` directly after
/// guest `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `seccomp(SECCOMP_SET_MODE_FILTER)` (without
/// Landlock hiding `/proc/self/status`).
#[test]
fn test_live_co_drop_proc_status_no_new_privs_and_seccomp() {
    if std::env::var("HYPERCAGE_NNP_CHILD").as_deref() == Ok("1") {
        let tmp = TempDir::new("nnp_child");
        assert!(!read_no_new_privs().unwrap());
        let (mode0, filters0) = read_seccomp_status().unwrap();
        assert_eq!(mode0, 0);
        assert_eq!(filters0, 0);

        let mut a = Asm::new();
        a.mov_rax_imm64(SYS_PRCTL);
        a.mov_rdi_imm64(PR_SET_NO_NEW_PRIVS);
        a.mov_rsi_imm64(1);
        a.mov_rdx_imm64(0);
        a.mov_r10_imm64(0);
        a.mov_r8_imm64(0);
        a.syscall();
        a.assert_rax_eq(0, 50);

        a.sub_rsp_imm8(32);
        a.store_bytes_on_stack(0, &[1, 0, 0, 0, 0, 0, 0, 0]);
        a.store_bytes_on_stack(16, &[0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F]);
        a.emit(&[0x48, 0x8D, 0x44, 0x24, 16]); // lea rax, [rsp + 16]
        a.emit(&[0x48, 0x89, 0x44, 0x24, 8]); // mov [rsp + 8], rax
        a.mov_rax_imm64(SYS_SECCOMP);
        a.mov_rdi_imm64(SECCOMP_SET_MODE_FILTER);
        a.mov_rsi_imm64(0);
        a.lea_rdx_rsp_disp8(0);
        a.syscall();
        a.assert_rax_eq(0, 51);
        a.exit_group(0);

        let elf = a.into_elf(0x0040_0000);
        let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
        cfg.stdio = StdioMode::Capture;
        let report = run_elf_live(&elf, &["nnp".into()], &[], &cfg).unwrap();
        assert_eq!(report.exit_code, 0);

        // Verify directly via host kernel `/proc/thread-self/status` AND `/proc/self/status`
        // (proving TSYNC propagated NoNewPrivs + seccomp-bpf across ALL threads of the VMM)!
        assert!(
            read_no_new_privs().unwrap(),
            "/proc/thread-self/status MUST report NoNewPrivs: 1"
        );
        assert!(
            read_process_no_new_privs().unwrap(),
            "/proc/self/status (main thread) MUST ALSO report NoNewPrivs: 1 via TSYNC"
        );
        let (mode1, filters1) = read_seccomp_status().unwrap();
        assert_eq!(mode1, 2, "/proc/thread-self/status MUST report Seccomp: 2");
        assert!(filters1 >= 2, "expected >= 2 stacked seccomp filters");
        let (pmode1, pfilters1) = read_process_seccomp_status().unwrap();
        assert_eq!(pmode1, 2, "/proc/self/status MUST report Seccomp: 2 via TSYNC");
        assert!(pfilters1 >= 2);
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let out = Command::new(exe)
        .env("HYPERCAGE_NNP_CHILD", "1")
        .args([
            "--exact",
            "test_live_co_drop_proc_status_no_new_privs_and_seccomp",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "NNP child failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Also verify `--seccomp-vmm` baseline allowlist runs a real KVM guest cleanly
    // while locking the outer VMM process to its minimal syscall allowlist.
    let _ = out;
}

/// Test 5c: Live `--seccomp-vmm` outer VMM allowlist test (isolated subprocess).
#[test]
fn test_live_seccomp_vmm_outer_allowlist() {
    if std::env::var("HYPERCAGE_VMM_SECCOMP_CHILD").as_deref() == Ok("1") {
        let tmp = TempDir::new("seccomp_vmm_child");
        let mut a = Asm::new();
        a.sub_rsp_imm8(32);
        a.store_bytes_on_stack(0, b"VMM_HARDENED");
        a.mov_rax_imm64(SYS_WRITE);
        a.mov_rdi_imm64(1);
        a.lea_rsi_rsp_disp8(0);
        a.mov_rdx_imm64(12);
        a.syscall();
        a.assert_rax_eq(12, 60);
        a.exit_group(0);

        let elf = a.into_elf(0x0040_0000);
        let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
        cfg.stdio = StdioMode::Capture;
        cfg.seccomp_vmm = true;

        let rep = run_elf_live(&elf, &["vmm_seccomp".into()], &[], &cfg)
            .expect("KVM guest should run cleanly under --seccomp-vmm allowlist");
        assert_eq!(rep.exit_code, 0);
        assert_eq!(
            String::from_utf8(rep.captured_stdout).unwrap(),
            "VMM_HARDENED"
        );
        // Outer VMM allowlist must block socket() with EPERM!
        let err = std::net::TcpListener::bind("127.0.0.1:0").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(EPERM));
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let out = Command::new(exe)
        .env("HYPERCAGE_VMM_SECCOMP_CHILD", "1")
        .args([
            "--exact",
            "test_live_seccomp_vmm_outer_allowlist",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "VMM seccomp child failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Test 6: Live KVM performance benchmark measuring cold VM creation + ELF load + execution
/// and per-syscall round-trip latency on host `/dev/kvm`.
#[test]
fn test_live_kvm_performance_benchmark() {
    let tmp = TempDir::new("bench");
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = 16 * 1024 * 1024;

    // (1) Cold boot + minimal ELF exit benchmark (10 runs)
    let mut min_asm = Asm::new();
    min_asm.exit_group(0);
    let min_elf = min_asm.into_elf(0x0040_0000);

    let mut setup_ms = Vec::new();
    let mut total_ms = Vec::new();
    for _ in 0..10 {
        let t0 = Instant::now();
        let rep = run_elf_with_ratchet(
            &min_elf,
            &["bench_boot".into()],
            &[],
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        let total = t0.elapsed();
        assert_eq!(rep.exit_code, 0);
        setup_ms.push(rep.setup_duration.as_secs_f64() * 1000.0);
        total_ms.push(total.as_secs_f64() * 1000.0);
    }
    setup_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    total_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_setup = setup_ms[setup_ms.len() / 2];
    let median_total = total_ms[total_ms.len() / 2];

    // (2) Syscall round-trip latency benchmark: 50,000 `getpid` syscalls in a tight Ring-3 loop
    // (after 1,000 warmup syscalls so the CPU core boosts out of idle C-state).
    let warmup_iters: u64 = 1_000;
    let iters: u64 = 50_000;
    let build_getpid_loop = |count: u64| {
        let mut loop_asm = Asm::new();
        // mov rbx, count
        loop_asm.emit(&[0x48, 0xBB]);
        loop_asm.emit(&count.to_le_bytes());
        let loop_start = loop_asm.buf.len();
        loop_asm.mov_rax_imm64(SYS_GETPID);
        loop_asm.syscall();
        loop_asm.emit(&[0x48, 0xFF, 0xCB]); // dec rbx
        let next_rip = loop_asm.buf.len() + 2;
        let rel = (loop_start as isize - next_rip as isize) as i8;
        loop_asm.emit(&[0x75, rel as u8]); // jnz loop_start
        loop_asm.exit_group(0);
        loop_asm.into_elf(0x0040_0000)
    };

    let mut warm = WarmVm::new(cfg.ram_size, None).unwrap();
    assert!(warm.sync_regs_enabled());
    let _ = warm
        .run_elf(
            &build_getpid_loop(warmup_iters),
            &["bench_warmup".into()],
            &[],
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();

    let rep = warm
        .run_elf(
            &build_getpid_loop(iters),
            &["bench_syscall".into()],
            &[],
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
    assert_eq!(rep.exit_code, 0);
    assert_eq!(rep.stats.total_syscalls, iters + 1);
    let us_per_syscall = (rep.exec_duration.as_secs_f64() * 1_000_000.0) / (iters as f64);

    eprintln!(
        "[HYPERCAGE BENCH] cold_vm_setup_median={median_setup:.3} ms  cold_total_median={median_total:.3} ms  syscall_rtt={us_per_syscall:.2} us ({iters} getpid syscalls in {:.2} ms, sync_regs={})",
        rep.exec_duration.as_secs_f64() * 1000.0,
        warm.sync_regs_enabled()
    );
}

fn median_ms(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let min = samples[0];
    let med = samples[samples.len() / 2];
    let mean = samples.iter().sum::<f64>() / (samples.len() as f64);
    (min, med, mean)
}

/// Test 7: Side-by-side wall-clock benchmark comparing native execution vs HyperCage
/// (warm VM reuse AND cold CLI with/without `--fast-exit`) on the EXACT same compiled
/// static C `ls`-equivalent ELF (`openat` + `getdents64` + `write` + `close` + `exit_group`).
#[test]
fn test_live_kvm_native_vs_hypercage_ls_benchmark() {
    let tmp = TempDir::new("ls_bench");
    let target_dir = tmp.path().join("dir");
    std::fs::create_dir_all(&target_dir).unwrap();
    for i in 0..25 {
        std::fs::write(target_dir.join(format!("file_{i:02}.txt")), b"hello").unwrap();
    }

    let c_src = tmp.path().join("ls_mini.c");
    let ls_elf = tmp.path().join("ls_mini.elf");
    std::fs::write(
        &c_src,
        r#"
static long sys4(long nr, long a0, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    char dot[2] = { '.', 0 };
    /* AT_FDCWD = -100, O_RDONLY|O_DIRECTORY = 0200000 = 0x10000 */
    long fd = sys4(257, -100, (long)dot, 0x10000, 0);
    if (fd < 0) sys4(231, 1, 0, 0, 0);

    unsigned char buf[4096];
    char out[4096];
    for (;;) {
        long n = sys4(217, fd, (long)buf, sizeof(buf), 0);
        if (n < 0) sys4(231, 2, 0, 0, 0);
        if (n == 0) break;
        long pos = 0;
        long out_len = 0;
        while (pos < n) {
            unsigned short reclen = *(unsigned short *)(buf + pos + 16);
            char *name = (char *)(buf + pos + 19);
            long k = 0;
            while (name[k] != 0) {
                if (out_len < (long)sizeof(out) - 1) out[out_len++] = name[k];
                k++;
            }
            if (out_len < (long)sizeof(out)) out[out_len++] = '\n';
            pos += reclen;
        }
        if (out_len > 0) sys4(1, 1, (long)out, out_len, 0);
    }
    sys4(3, fd, 0, 0, 0);
    sys4(231, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    let status = Command::new("gcc")
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&ls_elf)
        .arg(&c_src)
        .status();
    let Ok(st) = status else {
        return;
    };
    assert!(st.success(), "gcc failed to build ls_mini.elf");

    let elf_bytes = std::fs::read(&ls_elf).unwrap();

    // Verify native vs HyperCage exact directory listing parity!
    let native_out = Command::new(&ls_elf)
        .current_dir(&target_dir)
        .output()
        .expect("run native ls_mini.elf");
    assert!(native_out.status.success());
    let mut native_lines: Vec<String> = String::from_utf8(native_out.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    native_lines.sort();
    assert_eq!(native_lines.len(), 27); // ., .., file_00..file_24

    let mut cfg = SandboxConfig::new(target_dir.clone());
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = 16 * 1024 * 1024;

    let mut warm_vm = WarmVm::new(cfg.ram_size, None).expect("WarmVm init");
    assert!(
        warm_vm.sync_regs_enabled(),
        "host KVM should support KVM_SYNC_X86_REGS"
    );

    let first_rep = warm_vm
        .run_elf(
            &elf_bytes,
            &["ls_mini".into()],
            &[],
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
        .expect("WarmVm ls_mini run");
    assert_eq!(first_rep.exit_code, 0);
    let mut hc_lines: Vec<String> = String::from_utf8(first_rep.captured_stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    hc_lines.sort();
    assert_eq!(
        hc_lines, native_lines,
        "HyperCage ls output must match native ls output"
    );

    let runs = 20;

    // (1) Native `ls_mini.elf` subprocess wall-clock
    let mut native_mini_ms = Vec::with_capacity(runs);
    for _ in 0..runs {
        let t0 = Instant::now();
        let out = Command::new(&ls_elf)
            .current_dir(&target_dir)
            .output()
            .unwrap();
        assert!(out.status.success());
        native_mini_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // (2) Native system `ls -a` (coreutils) wall-clock
    let mut native_coreutils_ms = Vec::with_capacity(runs);
    for _ in 0..runs {
        let t0 = Instant::now();
        let out = Command::new("ls").arg("-a").arg(&target_dir).output().unwrap();
        assert!(out.status.success());
        native_coreutils_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // (3) HyperCage Warm VM (`reset` + ELF load + Ring-3 exec of `ls_mini.elf`)
    let mut warm_vm_ms = Vec::with_capacity(runs);
    let mut warm_setup_ms = Vec::with_capacity(runs);
    let mut warm_exec_ms = Vec::with_capacity(runs);
    for _ in 0..runs {
        let t0 = Instant::now();
        let rep = warm_vm
            .run_elf(
                &elf_bytes,
                &["ls_mini".into()],
                &[],
                &cfg,
                NoopPrivilegeRatchet::default(),
            )
            .unwrap();
        assert_eq!(rep.exit_code, 0);
        warm_vm_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        warm_setup_ms.push(rep.setup_duration.as_secs_f64() * 1000.0);
        warm_exec_ms.push(rep.exec_duration.as_secs_f64() * 1000.0);
    }

    // (4) HyperCage Cold CLI (`hypercage run --root ...`) normal exit vs `--fast-exit`
    let hypercage_bin = Path::new(env!("CARGO_BIN_EXE_hypercage"));
    let mut cold_cli_drop_ms = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let out = Command::new(hypercage_bin)
            .args(["run", "--ram-mb", "16", "--root"])
            .arg(&target_dir)
            .arg("--")
            .arg(&ls_elf)
            .output()
            .unwrap();
        assert!(out.status.success());
        cold_cli_drop_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let mut cold_cli_fast_ms = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let out = Command::new(hypercage_bin)
            .args(["run", "--ram-mb", "16", "--fast-exit", "--root"])
            .arg(&target_dir)
            .arg("--")
            .arg(&ls_elf)
            .output()
            .unwrap();
        assert!(out.status.success());
        cold_cli_fast_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let (nm_min, nm_med, nm_avg) = median_ms(&mut native_mini_ms);
    let (nc_min, nc_med, nc_avg) = median_ms(&mut native_coreutils_ms);
    let (wm_min, wm_med, wm_avg) = median_ms(&mut warm_vm_ms);
    let (_, ws_med, _) = median_ms(&mut warm_setup_ms);
    let (_, we_med, _) = median_ms(&mut warm_exec_ms);
    let (cd_min, cd_med, cd_avg) = median_ms(&mut cold_cli_drop_ms);
    let (cf_min, cf_med, cf_avg) = median_ms(&mut cold_cli_fast_ms);

    eprintln!("[HYPERCAGE LS BENCH] (25 files, identical ELF binary)");
    eprintln!("  native ls_mini.elf   : min={nm_min:.3} ms  median={nm_med:.3} ms  mean={nm_avg:.3} ms");
    eprintln!("  native coreutils ls  : min={nc_min:.3} ms  median={nc_med:.3} ms  mean={nc_avg:.3} ms");
    eprintln!("  hypercage WarmVm     : min={wm_min:.3} ms  median={wm_med:.3} ms  mean={wm_avg:.3} ms  (reset+load={ws_med:.3} ms, exec={we_med:.3} ms)");
    eprintln!("  hypercage CLI drop   : min={cd_min:.3} ms  median={cd_med:.3} ms  mean={cd_avg:.3} ms");
    eprintln!("  hypercage CLI fast   : min={cf_min:.3} ms  median={cf_med:.3} ms  mean={cf_avg:.3} ms");
}

/// Test 8 (Phase 2 Deliverable 1): Pure Ring-3 Guest vDSO (`AT_SYSINFO_EHDR` + `vvar`),
/// ZERO guest kernel, ZERO `#VMEXIT`s across 100,000 `__vdso_clock_gettime(CLOCK_MONOTONIC)`
/// calls, verifying accuracy against host wall clock and `< 50 ns/call` latency!
#[test]
fn test_live_kvm_ring3_vdso_clock_gettime_zero_vmexit() {
    let tmp = TempDir::new("vdso_live");
    let c_src = tmp.path().join("vdso_test.c");
    let elf_out = tmp.path().join("vdso_test.elf");

    std::fs::write(
        &c_src,
        r#"
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

struct timespec { i64 tv_sec; i64 tv_nsec; };
struct timeval  { i64 tv_sec; i64 tv_usec; };

struct Elf64_Ehdr {
    u8  e_ident[16];
    u16 e_type, e_machine;
    u32 e_version;
    u64 e_entry, e_phoff, e_shoff;
    u32 e_flags;
    u16 e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
};
struct Elf64_Phdr {
    u32 p_type, p_flags;
    u64 p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
};
struct Elf64_Dyn { u64 d_tag; u64 d_val; };
struct Elf64_Sym {
    u32 st_name;
    u8  st_info, st_other;
    u16 st_shndx;
    u64 st_value, st_size;
};

static long sys3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory");
    return ret;
}

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void *vdso_find(u64 vdso_base, const char *target) {
    const struct Elf64_Ehdr *eh = (const struct Elf64_Ehdr *)vdso_base;
    const struct Elf64_Phdr *ph = (const struct Elf64_Phdr *)(vdso_base + eh->e_phoff);
    const struct Elf64_Dyn *dyn = 0;
    for (u16 i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == 2 /* PT_DYNAMIC */) {
            dyn = (const struct Elf64_Dyn *)(vdso_base + ph[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;
    const char *strtab = 0;
    const struct Elf64_Sym *symtab = 0;
    const u32 *hash = 0;
    for (; dyn->d_tag != 0; dyn++) {
        if (dyn->d_tag == 5) strtab = (const char *)(vdso_base + dyn->d_val);
        else if (dyn->d_tag == 6) symtab = (const struct Elf64_Sym *)(vdso_base + dyn->d_val);
        else if (dyn->d_tag == 4) hash = (const u32 *)(vdso_base + dyn->d_val);
    }
    if (!strtab || !symtab || !hash) return 0;
    u32 nchain = hash[1];
    for (u32 i = 1; i < nchain; i++) {
        if (streq(strtab + symtab[i].st_name, target)) {
            return (void *)(vdso_base + symtab[i].st_value);
        }
    }
    return 0;
}

typedef int (*fn_clock_gettime)(int, struct timespec *);
typedef int (*fn_gettimeofday)(struct timeval *, void *);
typedef i64 (*fn_time)(i64 *);
typedef int (*fn_getcpu)(u32 *, u32 *, void *);

struct ResultPacket {
    i64 start_sec;
    i64 start_nsec;
    i64 end_sec;
    i64 end_nsec;
    i64 real_sec;
    i64 time_sec;
    u32 cpu_id;
    u32 node_id;
};

__attribute__((used))
void entry_c(u64 *sp) {
    u64 argc = sp[0];
    u64 *p = sp + 1 + argc + 1; /* skip argv + NULL */
    while (*p != 0) p++;        /* skip envp */
    p++;                        /* skip envp NULL */
    u64 vdso_base = 0;
    while (p[0] != 0) {
        if (p[0] == 33 /* AT_SYSINFO_EHDR */) vdso_base = p[1];
        p += 2;
    }
    if (!vdso_base) sys3(231, 10, 0, 0);

    fn_clock_gettime cgt = (fn_clock_gettime)vdso_find(vdso_base, "__vdso_clock_gettime");
    fn_gettimeofday gtod = (fn_gettimeofday)vdso_find(vdso_base, "__vdso_gettimeofday");
    fn_time vtime = (fn_time)vdso_find(vdso_base, "__vdso_time");
    fn_getcpu vgetcpu = (fn_getcpu)vdso_find(vdso_base, "__vdso_getcpu");
    if (!cgt || !gtod || !vtime || !vgetcpu) sys3(231, 11, 0, 0);

    struct ResultPacket res;
    res.cpu_id = 99;
    res.node_id = 99;
    if (vgetcpu(&res.cpu_id, &res.node_id, 0) != 0) sys3(231, 12, 0, 0);

    struct timeval tv;
    if (gtod(&tv, 0) != 0) sys3(231, 13, 0, 0);
    res.real_sec = tv.tv_sec;
    i64 tloc = 0;
    res.time_sec = vtime(&tloc);
    if (tloc != res.time_sec) sys3(231, 14, 0, 0);

    /* 100,000-iteration Ring-3 vDSO CLOCK_MONOTONIC loop -> ZERO #VMEXITs! */
    struct timespec ts_start, ts_cur, ts_prev;
    if (cgt(1 /* CLOCK_MONOTONIC */, &ts_start) != 0) sys3(231, 15, 0, 0);
    ts_prev = ts_start;
    for (int i = 0; i < 100000; i++) {
        if (cgt(1, &ts_cur) != 0) sys3(231, 16, 0, 0);
        if (ts_cur.tv_sec < ts_prev.tv_sec ||
            (ts_cur.tv_sec == ts_prev.tv_sec && ts_cur.tv_nsec < ts_prev.tv_nsec)) {
            sys3(231, 17, 0, 0);
        }
        ts_prev = ts_cur;
    }
    res.start_sec = ts_start.tv_sec;
    res.start_nsec = ts_start.tv_nsec;
    res.end_sec = ts_cur.tv_sec;
    res.end_nsec = ts_cur.tv_nsec;

    /* Unsupported clock ID must fall back cleanly to syscall -> -EINVAL (-22). */
    int rc_bad = cgt(99, &ts_cur);
    if (rc_bad != -22) sys3(231, 18, 0, 0);

    sys3(1, 1, (long)&res, sizeof(res));
    sys3(231, 0, 0, 0);
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "mov %rsp, %rdi\n"
    "and $-16, %rsp\n"
    "call entry_c\n"
);
"#,
    )
    .unwrap();

    let st = Command::new("gcc")
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&elf_out)
        .arg(&c_src)
        .status()
        .expect("gcc should run");
    assert!(st.success(), "gcc failed to build vdso_test.elf");

    let elf_bytes = std::fs::read(&elf_out).unwrap();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let host_now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let report = run_elf_with_ratchet(
        &elf_bytes,
        &["vdso_test".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("vDSO Ring-3 test should succeed");

    assert_eq!(report.exit_code, 0, "vdso_test exited non-zero");
    // Exact syscall count MUST be 3:
    //   1) fallback clock_gettime(99) -> -EINVAL
    //   2) write(1, &res, 56)
    //   3) exit_group(0)
    // Proves 0 #VMEXITs for all 100,001 CLOCK_MONOTONIC + gettimeofday + time + getcpu calls!
    assert_eq!(
        report.stats.total_syscalls, 3,
        "expected exactly 3 syscalls (0 VMEXITs for 100,000 vDSO calls), got {:?}",
        report.stats.syscall_counts
    );

    assert_eq!(report.captured_stdout.len(), 56);
    let rd_i64 = |off: usize| -> i64 {
        i64::from_le_bytes(report.captured_stdout[off..off + 8].try_into().unwrap())
    };
    let rd_u32 = |off: usize| -> u32 {
        u32::from_le_bytes(report.captured_stdout[off..off + 4].try_into().unwrap())
    };
    let start_sec = rd_i64(0);
    let start_nsec = rd_i64(8);
    let end_sec = rd_i64(16);
    let end_nsec = rd_i64(24);
    let real_sec = rd_i64(32);
    let time_sec = rd_i64(40);
    let cpu_id = rd_u32(48);
    let node_id = rd_u32(52);

    assert_eq!(cpu_id, 0);
    assert_eq!(node_id, 0);
    assert!((real_sec - host_now_sec).abs() <= 2, "realtime mismatch: guest={real_sec} host={host_now_sec}");
    assert!((time_sec - host_now_sec).abs() <= 2, "time() mismatch: guest={time_sec} host={host_now_sec}");

    let guest_dt_ns = (end_sec - start_sec) * 1_000_000_000 + (end_nsec - start_nsec);
    assert!(guest_dt_ns > 0, "guest monotonic clock must advance");
    let ns_per_call = (guest_dt_ns as f64) / 100_000.0;
    let host_dt_ms = report.exec_duration.as_secs_f64() * 1000.0;
    let guest_dt_ms = (guest_dt_ns as f64) / 1_000_000.0;

    // Guest vDSO elapsed time must track host wall clock closely (within 5 ms tolerance).
    assert!(
        (guest_dt_ms - host_dt_ms).abs() < 5.0,
        "vDSO drift too large: guest={guest_dt_ms:.3} ms vs host={host_dt_ms:.3} ms"
    );
    assert!(
        ns_per_call < 50.0,
        "expected Ring-3 vDSO latency < 50 ns/call, got {ns_per_call:.2} ns/call"
    );

    eprintln!(
        "[HYPERCAGE VDSO BENCH] 100,000 Ring-3 __vdso_clock_gettime calls: {ns_per_call:.2} ns/call (0 #VMEXITs; guest_dt={guest_dt_ms:.3} ms, host_dt={host_dt_ms:.3} ms)"
    );
}

/// Test 9 (Phase 2 Deliverable 2): Real dynamically-linked Linux ELF64 binaries
/// (`PT_INTERP` -> NixOS glibc `ld-linux-x86-64.so.2` + `libc.so.6`) running inside `/dev/kvm`!
#[test]
fn test_live_kvm_dynamic_elf_glibc_ld_so() {
    let tmp = TempDir::new("dyn_elf");
    let c_src = tmp.path().join("dyn_hello.c");
    let dyn_elf = tmp.path().join("dyn_hello");

    std::fs::write(
        &c_src,
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 2;
    char exe_buf[256];
    ssize_t n = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
    if (n <= 0) return 3;
    exe_buf[n] = '\0';
    char *heap = (char *)malloc(64);
    if (!heap) return 4;
    snprintf(heap, 64, "DYN-GLIBC-OK argc=%d arg1=%s sec>0=%d",
             argc, argc > 1 ? argv[1] : "none", ts.tv_sec >= 0 ? 1 : 0);
    printf("%s exe=%s\n", heap, exe_buf);
    fflush(stdout);
    free(heap);
    return 0;
}
"#,
    )
    .unwrap();

    let st = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&dyn_elf)
        .arg(&c_src)
        .status()
        .expect("gcc should run");
    assert!(st.success(), "gcc failed to compile dynamic glibc binary");

    let elf_bytes = std::fs::read(&dyn_elf).unwrap();
    let parsed = hypercage_abi::ParsedElf::parse(&elf_bytes).unwrap();
    assert!(
        parsed.interp.is_some(),
        "compiled binary must be dynamically linked (PT_INTERP)"
    );

    let mut cfg = SandboxConfig::transparent();
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(dyn_elf.to_string_lossy().into_owned());

    let report = run_elf_with_ratchet(
        &elf_bytes,
        &[dyn_elf.to_string_lossy().into_owned(), "hello-ldso".into()],
        &["PATH=/bin:/usr/bin".into()],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("dynamically-linked glibc ELF should run natively in KVM Ring 3");

    assert_eq!(report.exit_code, 0);
    let stdout = String::from_utf8(report.captured_stdout).unwrap();
    assert!(
        stdout.contains("DYN-GLIBC-OK argc=2 arg1=hello-ldso sec>0=1"),
        "unexpected dynamic binary stdout: {stdout:?}"
    );
    assert!(
        stdout.contains(&format!("exe={}", dyn_elf.display())),
        "expected /proc/self/exe in stdout: {stdout:?}"
    );

    // Also run unmodified NixOS system `/run/current-system/sw/bin/true` and `ls` if present!
    let sys_true = Path::new("/run/current-system/sw/bin/true");
    if sys_true.exists() {
        let true_bytes = std::fs::read(sys_true).unwrap();
        let mut tcfg = SandboxConfig::transparent();
        tcfg.stdio = StdioMode::Capture;
        let trep = run_elf_with_ratchet(
            &true_bytes,
            &[sys_true.to_string_lossy().into_owned()],
            &[],
            &tcfg,
            NoopPrivilegeRatchet::default(),
        )
        .expect("/run/current-system/sw/bin/true should run in HyperCage KVM");
        assert_eq!(trep.exit_code, 0);
        eprintln!(
            "[HYPERCAGE DYN ELF] compiled glibc binary + /run/current-system/sw/bin/true PASSED (setup={:.2} ms, exec={:.2} ms, syscalls={})",
            trep.setup_duration.as_secs_f64() * 1000.0,
            trep.exec_duration.as_secs_f64() * 1000.0,
            trep.stats.total_syscalls
        );
    }

    let sys_ls = Path::new("/run/current-system/sw/bin/ls");
    if sys_ls.exists() {
        let ls_bytes = std::fs::read(sys_ls).unwrap();
        let mut lcfg = SandboxConfig::transparent();
        lcfg.stdio = StdioMode::Capture;
        let lrep = run_elf_with_ratchet(
            &ls_bytes,
            &[
                sys_ls.to_string_lossy().into_owned(),
                tmp.path().to_string_lossy().into_owned(),
            ],
            &["LC_ALL=C".into()],
            &lcfg,
            NoopPrivilegeRatchet::default(),
        )
        .expect("/run/current-system/sw/bin/ls should run in HyperCage KVM");
        assert_eq!(lrep.exit_code, 0);
        let ls_out = String::from_utf8(lrep.captured_stdout).unwrap();
        assert!(
            ls_out.contains("dyn_hello") && ls_out.contains("dyn_hello.c"),
            "unexpected /run/current-system/sw/bin/ls output: {ls_out:?}"
        );
        eprintln!(
            "[HYPERCAGE DYN ELF] /run/current-system/sw/bin/ls PASSED (setup={:.2} ms, exec={:.2} ms, syscalls={})",
            lrep.setup_duration.as_secs_f64() * 1000.0,
            lrep.exec_duration.as_secs_f64() * 1000.0,
            lrep.stats.total_syscalls
        );
    }
}

/// Test 10 (Phase 2 Deliverable 3): Transparent-by-default CLI (no `--root`) +
/// `--allow-vulkan-unsafe` opt-in capability flag.
#[test]
fn test_live_kvm_transparent_default_and_allow_vulkan_unsafe() {
    let tmp = TempDir::new("transparent_cli");
    let c_src = tmp.path().join("t.c");
    let elf_out = tmp.path().join("t.elf");
    std::fs::write(
        &c_src,
        r#"
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    /* Confirm dangerous syscall is still denied in transparent mode! */
    long r = syscall(SYS_io_uring_setup, 0, 0);
    if (r != -1) return 9;
    printf("TRANSPARENT_OK\n");
    return 0;
}
"#,
    )
    .unwrap();
    let st = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&elf_out)
        .arg(&c_src)
        .status()
        .unwrap();
    assert!(st.success());

    let hypercage_bin = Path::new(env!("CARGO_BIN_EXE_hypercage"));

    // 1) Default CLI without `--root`: transparent host-root mode, allow_vulkan_unsafe=false.
    let out1 = Command::new(hypercage_bin)
        .args(["run", "--stats", "--"])
        .arg(&elf_out)
        .output()
        .expect("run transparent hypercage CLI");
    assert!(
        out1.status.success(),
        "transparent CLI failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out1.stdout), "TRANSPARENT_OK\n");
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(stderr1.contains("mode=transparent"), "stderr={stderr1}");
    assert!(
        stderr1.contains("allow_vulkan_unsafe=false"),
        "stderr={stderr1}"
    );

    // 2) With `--allow-vulkan-unsafe`: recorded explicitly as opt-in.
    let out2 = Command::new(hypercage_bin)
        .args(["run", "--allow-vulkan-unsafe", "--stats", "--"])
        .arg(&elf_out)
        .output()
        .expect("run --allow-vulkan-unsafe CLI");
    assert!(out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("allow_vulkan_unsafe=true"),
        "stderr={stderr2}"
    );
}

/// Test 11 (Phase 2 Deliverable 4): HyperCage-to-HyperCage `fork()` + `execve()` + `wait4()`
/// with ZERO-WAIT ASYNC VM TEARDOWN (5 sequential children must complete far below 5 * 18 ms = 90 ms!).
#[test]
fn test_live_kvm_fork_execve_wait4_async_teardown() {
    if std::env::var("HYPERCAGE_FORK_CHILD").as_deref() == Ok("1") {
        run_fork_exec_wait_test_isolated();
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let out = Command::new(exe)
        .env("HYPERCAGE_FORK_CHILD", "1")
        .args([
            "--exact",
            "test_live_kvm_fork_execve_wait4_async_teardown",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .expect("spawn isolated fork/exec/wait test");

    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "fork/exec/wait test failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_fork_exec_wait_test_isolated() {
    let tmp = TempDir::new("fork_async");
    let child_c = tmp.path().join("child.c");
    let child_elf = tmp.path().join("child.elf");
    let parent_c = tmp.path().join("parent.c");
    let parent_elf = tmp.path().join("parent.elf");

    // Child reads argv[1] decimal exit code and exits cleanly with it.
    std::fs::write(
        &child_c,
        r#"
static long sys1(long nr, long a0) {
    long ret;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(nr), "D"(a0) : "rcx", "r11", "memory");
    return ret;
}
__attribute__((used))
void child_entry(unsigned long *sp) {
    unsigned long argc = sp[0];
    int code = 99;
    if (argc >= 2) {
        const char *s = (const char *)sp[2];
        code = 0;
        while (*s >= '0' && *s <= '9') {
            code = code * 10 + (*s - '0');
            s++;
        }
    }
    sys1(231, code);
}
__asm__(
    ".globl _start\n"
    "_start:\n"
    "mov %rsp, %rdi\n"
    "and $-16, %rsp\n"
    "call child_entry\n"
);
"#,
    )
    .unwrap();

    // Parent sequentially forks + execves + wait4s 5 children with distinct exit codes.
    std::fs::write(
        &parent_c,
        r#"
static long sys4(long nr, long a0, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    const char *codes[5] = { "11", "22", "33", "44", "55" };
    int expected[5] = { 11, 22, 33, 44, 55 };
    char path[] = "/child.elf";

    for (int i = 0; i < 5; i++) {
        long pid = sys4(57 /* SYS_fork */, 0, 0, 0, 0);
        if (pid < 0) sys4(231, 100 + i, 0, 0, 0);
        if (pid == 0) {
            const char *argv[3] = { path, codes[i], 0 };
            const char *envp[1] = { 0 };
            sys4(59 /* SYS_execve */, (long)path, (long)argv, (long)envp, 0);
            sys4(231, 200 + i, 0, 0, 0);
        }
        int wstatus = 0;
        long w = sys4(61 /* SYS_wait4 */, pid, (long)&wstatus, 0, 0);
        if (w != pid) sys4(231, 120 + i, 0, 0, 0);
        int exit_code = (wstatus >> 8) & 0xFF;
        if ((wstatus & 0x7F) != 0 || exit_code != expected[i]) {
            sys4(231, 140 + i, 0, 0, 0);
        }
    }
    sys4(231, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    for (src, out) in [(&child_c, &child_elf), (&parent_c, &parent_elf)] {
        let st = Command::new("gcc")
            .args([
                "-O2",
                "-nostdlib",
                "-fno-stack-protector",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-o",
            ])
            .arg(out)
            .arg(src)
            .status()
            .unwrap();
        assert!(st.success(), "gcc failed on {}", src.display());
    }

    let parent_bytes = std::fs::read(&parent_elf).unwrap();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = 16 * 1024 * 1024;
    cfg.leak_vm_for_fast_exit = true;

    // Measure one real synchronous KvmVm teardown under current host load so the
    // async-teardown assertion compares apples-to-apples instead of flaking at load 90+.
    let sync_drop_start = std::time::Instant::now();
    {
        let probe_vm = hypercage_kvm::KvmVm::new(hypercage_kvm::KvmConfig {
            ram_size: 16 * 1024 * 1024,
            ro_shared_region: None,
        })
        .expect("probe KvmVm::new should succeed");
        drop(probe_vm);
    }
    let sync_one_ms = sync_drop_start.elapsed().as_secs_f64() * 1000.0;

    let report = run_elf_with_ratchet(
        &parent_bytes,
        &["/parent.elf".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("5-child fork+execve+wait4 run should succeed");

    assert_eq!(report.exit_code, 0, "parent failed verifying 5 child exit codes");
    let exec_ms = report.exec_duration.as_secs_f64() * 1000.0;
    let sync_five_ms = (sync_one_ms * 5.0).max(50.0);
    eprintln!(
        "[HYPERCAGE FORK/EXEC/WAIT BENCH] 5 sequential HyperCage children (fork+execve+wait4, codes 11..55): total={exec_ms:.2} ms ({:.2} ms/child; 1 sync KvmVm drop={sync_one_ms:.2} ms, 5x sync≈{sync_five_ms:.2} ms)",
        exec_ms / 5.0
    );
    assert!(
        exec_ms < sync_five_ms,
        "5 sequential children took {exec_ms:.2} ms — expected faster than 5 synchronous VM teardowns ({sync_five_ms:.2} ms)!"
    );
}

/// Test 12 (Phase 2 Deliverable 5): Rust-synthesized virtual `/proc`, `/sys`, `/dev`
/// overlay + pluggable `/dev/fuse` character device inside KVM Ring 3!
#[test]
fn test_live_kvm_virtual_proc_sys_dev_overlay() {
    use std::sync::{Arc, Mutex};
    use hypercage_kernel::{VirtualCharDevice, VirtualDeviceFactory};

    struct MockFuseDev {
        buf: Mutex<Vec<u8>>,
    }
    impl VirtualCharDevice for MockFuseDev {
        fn name(&self) -> &str {
            "fuse"
        }
        fn read(&mut self, out: &mut [u8]) -> Result<usize, i32> {
            let mut b = self.buf.lock().unwrap();
            let n = b.len().min(out.len());
            out[..n].copy_from_slice(&b[..n]);
            b.drain(..n);
            Ok(n)
        }
        fn write(&mut self, data: &[u8]) -> Result<usize, i32> {
            self.buf.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
    }
    struct MockFuseFactory;
    impl VirtualDeviceFactory for MockFuseFactory {
        fn open(&self, _flags: i32) -> Result<Box<dyn VirtualCharDevice>, i32> {
            Ok(Box::new(MockFuseDev {
                buf: Mutex::new(Vec::new()),
            }))
        }
    }

    // Empty jailed root directory: ZERO host `/proc`, `/sys`, `/dev` files exist here!
    let tmp = TempDir::new("virtfs_empty_jail");
    let c_src = tmp.path().join("virtfs_test.c");
    let elf_out = tmp.path().join("virtfs_test.elf");

    std::fs::write(
        &c_src,
        r#"
static long sys4(long nr, long a0, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

static int contains(const char *hay, long hlen, const char *needle) {
    long nlen = 0;
    while (needle[nlen]) nlen++;
    for (long i = 0; i + nlen <= hlen; i++) {
        int ok = 1;
        for (long j = 0; j < nlen; j++) {
            if (hay[i + j] != needle[j]) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

static long read_all(const char *path, char *buf, long cap) {
    long fd = sys4(257, -100, (long)path, 0 /* O_RDONLY */, 0);
    if (fd < 0) return fd;
    long n = sys4(0, fd, (long)buf, cap, 0);
    sys4(3, fd, 0, 0, 0);
    return n;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    char buf[4096];

    /* 1) /proc/self/status */
    long n = read_all("/proc/self/status", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "Pid:\t1000\n") || !contains(buf, n, "NoNewPrivs:\t0\n"))
        sys4(231, 10, 0, 0, 0);

    /* 2) /proc/self/maps includes [vvar] and [vdso] */
    n = read_all("/proc/self/maps", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "[vvar]") || !contains(buf, n, "[vdso]"))
        sys4(231, 11, 0, 0, 0);

    /* 3) /proc/self/oom_score_adj: initial "0\n", lowering -> -EACCES (-13), raising -> persists, then lowering -> -EACCES */
    n = read_all("/proc/self/oom_score_adj", buf, sizeof(buf));
    if (n != 2 || buf[0] != '0' || buf[1] != '\n') sys4(231, 12, 0, 0, 0);

    long fd = sys4(257, -100, (long)"/proc/self/oom_score_adj", 2 /* O_RDWR */, 0);
    if (fd < 0) sys4(231, 13, 0, 0, 0);
    long w = sys4(1, fd, (long)"-100\n", 5, 0);
    if (w != -13 /* -EACCES */) sys4(231, 14, 0, 0, 0);
    w = sys4(1, fd, (long)"250\n", 4, 0);
    if (w != 4) sys4(231, 15, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    n = read_all("/proc/self/oom_score_adj", buf, sizeof(buf));
    if (n != 4 || !contains(buf, n, "250\n")) sys4(231, 16, 0, 0, 0);

    fd = sys4(257, -100, (long)"/proc/self/oom_score_adj", 1 /* O_WRONLY */, 0);
    w = sys4(1, fd, (long)"100\n", 4, 0);
    if (w != -13 /* -EACCES */) sys4(231, 17, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    /* 4) /proc/sys/kernel/tainted == "0\n" & /proc/cpuinfo & /sys/devices/system/cpu/online */
    n = read_all("/proc/sys/kernel/tainted", buf, sizeof(buf));
    if (n != 2 || buf[0] != '0' || buf[1] != '\n') sys4(231, 18, 0, 0, 0);
    n = read_all("/proc/cpuinfo", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "HyperCage")) sys4(231, 19, 0, 0, 0);
    n = read_all("/sys/devices/system/cpu/online", buf, sizeof(buf));
    if (n != 4 || !contains(buf, n, "0-1\n")) sys4(231, 20, 0, 0, 0);
    n = read_all("/sys/devices/system/cpu/present", buf, sizeof(buf));
    if (n != 4 || !contains(buf, n, "0-1\n")) sys4(231, 21, 0, 0, 0);

    /* 5) /dev/null, /dev/zero, /dev/urandom, /dev/full */
    fd = sys4(257, -100, (long)"/dev/null", 2 /* O_RDWR */, 0);
    if (fd < 0) sys4(231, 22, 0, 0, 0);
    if (sys4(1, fd, (long)"discard", 7, 0) != 7) sys4(231, 23, 0, 0, 0);
    if (sys4(0, fd, (long)buf, 16, 0) != 0) sys4(231, 24, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    fd = sys4(257, -100, (long)"/dev/zero", 0, 0);
    buf[0] = 0x55; buf[15] = 0x55;
    if (sys4(0, fd, (long)buf, 16, 0) != 16 || buf[0] != 0 || buf[15] != 0) sys4(231, 25, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    fd = sys4(257, -100, (long)"/dev/urandom", 0, 0);
    if (sys4(0, fd, (long)buf, 32, 0) != 32) sys4(231, 26, 0, 0, 0);
    unsigned char or_all = 0;
    for (int i = 0; i < 32; i++) or_all |= (unsigned char)buf[i];
    if (or_all == 0) sys4(231, 27, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    fd = sys4(257, -100, (long)"/dev/full", 1 /* O_WRONLY */, 0);
    if (sys4(1, fd, (long)"x", 1, 0) != -28 /* -ENOSPC */) sys4(231, 28, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    /* 6) Pluggable /dev/fuse device trait */
    fd = sys4(257, -100, (long)"/dev/fuse", 2 /* O_RDWR */, 0);
    if (fd < 0) sys4(231, 29, 0, 0, 0);
    if (sys4(1, fd, (long)"FUSE-OK", 7, 0) != 7) sys4(231, 30, 0, 0, 0);
    if (sys4(0, fd, (long)buf, 7, 0) != 7 || !contains(buf, 7, "FUSE-OK")) sys4(231, 31, 0, 0, 0);
    sys4(3, fd, 0, 0, 0);

    sys4(231, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    let st = Command::new("gcc")
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&elf_out)
        .arg(&c_src)
        .status()
        .unwrap();
    assert!(st.success());

    let elf_bytes = std::fs::read(&elf_out).unwrap();
    let empty_jail = tmp.path().join("empty_jail");
    std::fs::create_dir_all(&empty_jail).unwrap();

    let mut cfg = SandboxConfig::new(empty_jail);
    cfg.stdio = StdioMode::Capture;
    cfg.custom_devices
        .push((PathBuf::from("/dev/fuse"), Arc::new(MockFuseFactory)));

    let report = run_elf_with_ratchet(
        &elf_bytes,
        &["/bin/virtfs_test".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("virtual /proc, /sys, /dev overlay test should succeed");

    assert_eq!(report.exit_code, 0);
}

/// Test 13: LIVE `/dev/kvm` Multi-Process FUSE 7.45-7.48 Integration!
///
/// Spawns TWO concurrent Ring-3 KVM guests sharing one `Arc<FuseBroker>`:
/// - Guest #1 (FUSE daemon): opens `/dev/fuse`, registers a backing file via
///   `ioctl(FUSE_DEV_IOC_BACKING_OPEN)` + tests `FUSE_DEV_IOC_BACKING_CREATE`/`CLOSE`,
///   calls `mount("hypercage-fuse", "/mnt/fuse", "fuse", 0, "fd=N,...")`, negotiates
///   FUSE 7.48 (`FUSE_PASSTHROUGH` + `FUSE_PASSTHROUGH_V2` + `FUSE_READDIRPLUS_AUTO` +
///   `FUSE_NO_OPENDIR_SUPPORT` + `FUSE_PER_INODE_NO_OPEN` + `FUSE_CACHE_SYMLINKS`),
///   and serves VFS requests over `/dev/fuse`.
/// - Guest #2 (FUSE client): lists `/mnt/fuse` (`getdents64` -> `READDIRPLUS` cache),
///   stats & reads `/mnt/fuse/hello.txt` (cache hit + `FUSE_ATTR_NO_OPEN`), reads/writes/
///   seeks/fsyncs `/mnt/fuse/pass.bin` (0-roundtrip `FUSE_PASSTHROUGH`), creates & writes
///   `/mnt/fuse/created.txt` (`FUSE_OPEN_ATOMIC`), exercises `mkdirat`, `symlinkat`,
///   `readlinkat`, `renameat2`, `unlinkat`, and calls `umount2("/mnt/fuse", 0)`.
#[test]
fn test_live_kvm_fuse_daemon_and_client_passthrough_cache_and_no_open() {
    use std::sync::Arc;
    use std::time::Duration;
    use hypercage::FuseBroker;

    let tmp = TempDir::new("kvm_fuse_live");
    let daemon_root = tmp.path().join("daemon_root");
    let client_root = tmp.path().join("client_root");
    std::fs::create_dir_all(&daemon_root).unwrap();
    std::fs::create_dir_all(&client_root).unwrap();
    std::fs::write(daemon_root.join("backing.bin"), b"INITIAL-BACKING!").unwrap();

    let daemon_c = tmp.path().join("fuse_daemon.c");
    let daemon_elf = tmp.path().join("fuse_daemon.elf");
    let client_c = tmp.path().join("fuse_client.c");
    let client_elf = tmp.path().join("fuse_client.elf");

    std::fs::write(
        &daemon_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef int i32;
typedef long i64;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void memzero(void *p, u64 n) {
    u8 *b = (u8 *)p;
    for (u64 i = 0; i < n; i++) b[i] = 0;
}
static void memcopy(void *dst, const void *src, u64 n) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}
static int streq(const char *a, const char *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }

struct fuse_in_header {
    u32 len, opcode;
    u64 unique, nodeid;
    u32 uid, gid, pid;
    u16 total_extlen, padding;
};
struct fuse_out_header {
    u32 len;
    i32 error;
    u64 unique;
};
struct fuse_attr {
    u64 ino, size, blocks, atime, mtime, ctime;
    u32 atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, flags;
};
struct fuse_entry_out {
    u64 nodeid, generation, entry_valid, attr_valid;
    u32 entry_valid_nsec, attr_valid_nsec;
    struct fuse_attr attr;
};
struct fuse_attr_out {
    u64 attr_valid;
    u32 attr_valid_nsec, dummy;
    struct fuse_attr attr;
};
struct fuse_init_out {
    u32 major, minor, max_readahead, flags;
    u16 max_background, congestion_threshold;
    u32 max_write, time_gran;
    u16 max_pages, map_alignment;
    u32 flags2, max_stack_depth;
    u16 request_timeout;
    u16 unused[11];
};
struct fuse_open_out {
    u64 fh;
    u32 open_flags;
    i32 backing_id;
};
struct fuse_read_in {
    u64 fh, offset;
    u32 size, read_flags;
    u64 lock_owner;
    u32 flags, padding;
};
struct fuse_write_in {
    u64 fh, offset;
    u32 size, write_flags;
    u64 lock_owner;
    u32 flags, padding;
};
struct fuse_write_out {
    u32 size, padding;
};
struct fuse_dirent {
    u64 ino, off;
    u32 namelen, type;
};
struct fuse_direntplus {
    struct fuse_entry_out entry_out;
    struct fuse_dirent dirent;
};
struct fuse_backing_map {
    i32 fd;
    u32 flags;
    u64 padding;
};

/* Linux ioctl numbers for /dev/fuse */
#define FUSE_DEV_IOC_BACKING_OPEN   ((1U << 30) | (16U << 16) | (229U << 8) | 1U)
#define FUSE_DEV_IOC_BACKING_CLOSE  ((1U << 30) | (4U << 16)  | (229U << 8) | 2U)
#define FUSE_DEV_IOC_BACKING_CREATE ((1U << 30) | (16U << 16) | (229U << 8) | 4U)

static void send_reply(long fd, u64 unique, i32 err, const void *body, u32 body_len) {
    u8 buf[4096];
    struct fuse_out_header oh;
    oh.len = 16 + body_len;
    oh.error = err;
    oh.unique = unique;
    memcopy(buf, &oh, 16);
    if (body_len > 0) memcopy(buf + 16, body, body_len);
    sys6(1 /* write */, fd, (long)buf, oh.len, 0, 0, 0);
}

static void fill_attr(struct fuse_attr *a, u64 ino, u32 mode, u64 size, u32 flags) {
    memzero(a, sizeof(*a));
    a->ino = ino;
    a->mode = mode;
    a->size = size;
    a->nlink = ((mode & 0170000) == 0040000) ? 2 : 1;
    a->blksize = 4096;
    a->flags = flags;
}

static void fill_entry(struct fuse_entry_out *e, u64 ino, u32 mode, u64 size, u32 flags) {
    memzero(e, sizeof(*e));
    e->nodeid = ino;
    e->generation = 1;
    e->entry_valid = 60;
    e->attr_valid = 60;
    fill_attr(&e->attr, ino, mode, size, flags);
}

static u32 append_direntplus(u8 *dst, u32 pos, u64 ino, u64 off, u32 mode, u64 size, u32 attr_flags, u32 dtype, const char *name) {
    struct fuse_direntplus dp;
    memzero(&dp, sizeof(dp));
    fill_entry(&dp.entry_out, ino, mode, size, attr_flags);
    u32 nlen = (u32)slen(name);
    dp.dirent.ino = ino;
    dp.dirent.off = off;
    dp.dirent.namelen = nlen;
    dp.dirent.type = dtype;
    memcopy(dst + pos, &dp, sizeof(dp));
    memcopy(dst + pos + sizeof(dp), name, nlen);
    u32 raw = sizeof(dp) + nlen;
    u32 aligned = (raw + 7U) & ~7U;
    for (u32 i = raw; i < aligned; i++) dst[pos + i] = 0;
    return pos + aligned;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    /* 1) Open backing file for FUSE_PASSTHROUGH */
    long backing_fd = sys6(257 /* openat */, -100, (long)"/backing.bin", 2 /* O_RDWR */, 0, 0, 0);
    if (backing_fd < 0) sys6(231, 10, 0, 0, 0, 0, 0);

    /* 2) Open /dev/fuse */
    long fuse_fd = sys6(257 /* openat */, -100, (long)"/dev/fuse", 2 /* O_RDWR */, 0, 0, 0);
    if (fuse_fd < 0) sys6(231, 11, 0, 0, 0, 0, 0);

    /* 3) Exercise BACKING_OPEN and BACKING_CREATE + BACKING_CLOSE */
    struct fuse_backing_map bmap;
    bmap.fd = (i32)backing_fd;
    bmap.flags = 0;
    bmap.padding = 0;
    long backing_id = sys6(16 /* ioctl */, fuse_fd, FUSE_DEV_IOC_BACKING_OPEN, (long)&bmap, 0, 0, 0);
    if (backing_id <= 0) sys6(231, 12, 0, 0, 0, 0, 0);

    long tmp_id = sys6(16 /* ioctl */, fuse_fd, FUSE_DEV_IOC_BACKING_CREATE, (long)&bmap, 0, 0, 0);
    if (tmp_id <= 0) sys6(231, 13, 0, 0, 0, 0, 0);
    u32 close_id = (u32)tmp_id;
    if (sys6(16 /* ioctl */, fuse_fd, FUSE_DEV_IOC_BACKING_CLOSE, (long)&close_id, 0, 0, 0) != 0)
        sys6(231, 14, 0, 0, 0, 0, 0);

    /* 4) mount("hypercage-fuse", "/mnt/fuse", "fuse", 0, "fd=<fuse_fd>,rootmode=40000") */
    char opts[64];
    memzero(opts, sizeof(opts));
    opts[0] = 'f'; opts[1] = 'd'; opts[2] = '=';
    opts[3] = (char)('0' + (int)fuse_fd);
    memcopy(opts + 4, ",rootmode=40000", 16);
    if (sys6(165 /* mount */, (long)"hypercage-fuse", (long)"/mnt/fuse", (long)"fuse", 0, (long)opts, 0) != 0)
        sys6(231, 15, 0, 0, 0, 0, 0);

    /* In-memory state for created.txt (ino 4), sub dir (ino 5), link.txt (ino 6), renamed.txt (ino 4) */
    char created_data[256];
    u64 created_len = 0;
    int created_exists = 0;
    int created_renamed = 0;
    int sub_exists = 0;
    int link_exists = 0;
    char link_target[64];
    memzero(link_target, sizeof(link_target));

    static const char HELLO[] = "HELLO-FROM-FUSE748";
    u8 req_buf[8192];

    for (;;) {
        long n = sys6(0 /* read */, fuse_fd, (long)req_buf, sizeof(req_buf), 0, 0, 0);
        if (n < 40) {
            /* Unmounted cleanly (ECONNABORTED / ENOTCONN). */
            break;
        }
        struct fuse_in_header hdr;
        memcopy(&hdr, req_buf, 40);
        const u8 *body = req_buf + 40;

        if (hdr.opcode == 26 /* FUSE_INIT */) {
            struct fuse_init_out out;
            memzero(&out, sizeof(out));
            out.major = 7;
            out.minor = 48;
            out.max_readahead = 131072;
            /* FUSE_DO_READDIRPLUS (1<<13) | FUSE_READDIRPLUS_AUTO (1<<14) | FUSE_CACHE_SYMLINKS (1<<23)
               | FUSE_NO_OPENDIR_SUPPORT (1<<24) | FUSE_INIT_EXT (1<<30) */
            out.flags = (1U << 13) | (1U << 14) | (1U << 23) | (1U << 24) | (1U << 30);
            /* FUSE_PASSTHROUGH (1<<5) | FUSE_PASSTHROUGH_V2 (1<<14) | FUSE_PER_INODE_NO_OPEN (1<<15) */
            out.flags2 = (1U << 5) | (1U << 14) | (1U << 15);
            out.max_write = 131072;
            out.time_gran = 1;
            out.max_pages = 32;
            out.max_stack_depth = 2;
            send_reply(fuse_fd, hdr.unique, 0, &out, sizeof(out));
        } else if (hdr.opcode == 3 /* FUSE_GETATTR */) {
            struct fuse_attr_out out;
            memzero(&out, sizeof(out));
            out.attr_valid = 60;
            if (hdr.nodeid == 1) fill_attr(&out.attr, 1, 0040755, 0, 0);
            else if (hdr.nodeid == 2) fill_attr(&out.attr, 2, 0100644, 18, 4 /* FUSE_ATTR_NO_OPEN */);
            else if (hdr.nodeid == 3) fill_attr(&out.attr, 3, 0100644, 16, 0);
            else if (hdr.nodeid == 4 && created_exists) fill_attr(&out.attr, 4, 0100644, created_len, 0);
            else if (hdr.nodeid == 5 && sub_exists) fill_attr(&out.attr, 5, 0040755, 0, 0);
            else if (hdr.nodeid == 6 && link_exists) fill_attr(&out.attr, 6, 0120777, slen(link_target), 0);
            else { send_reply(fuse_fd, hdr.unique, -2 /* ENOENT */, 0, 0); continue; }
            send_reply(fuse_fd, hdr.unique, 0, &out, sizeof(out));
        } else if (hdr.opcode == 1 /* FUSE_LOOKUP */) {
            const char *name = (const char *)body;
            struct fuse_entry_out e;
            if (streq(name, "hello.txt")) {
                fill_entry(&e, 2, 0100644, 18, 4 /* FUSE_ATTR_NO_OPEN */);
                send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
            } else if (streq(name, "pass.bin")) {
                fill_entry(&e, 3, 0100644, 16, 0);
                send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
            } else if (created_exists && ((!created_renamed && streq(name, "created.txt")) || (created_renamed && streq(name, "renamed.txt")))) {
                fill_entry(&e, 4, 0100644, created_len, 0);
                send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
            } else if (sub_exists && streq(name, "sub")) {
                fill_entry(&e, 5, 0040755, 0, 0);
                send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
            } else if (link_exists && streq(name, "link.txt")) {
                fill_entry(&e, 6, 0120777, slen(link_target), 0);
                send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
            } else {
                send_reply(fuse_fd, hdr.unique, -2 /* ENOENT */, 0, 0);
            }
        } else if (hdr.opcode == 44 /* FUSE_READDIRPLUS */) {
            struct fuse_read_in ri;
            memcopy(&ri, body, sizeof(ri));
            u8 dbuf[1024];
            u32 pos = 0;
            if (ri.offset == 0) {
                pos = append_direntplus(dbuf, pos, 2, 1, 0100644, 18, 4 /* FUSE_ATTR_NO_OPEN */, 8, "hello.txt");
                pos = append_direntplus(dbuf, pos, 3, 2, 0100644, 16, 0, 8, "pass.bin");
            }
            send_reply(fuse_fd, hdr.unique, 0, dbuf, pos);
        } else if (hdr.opcode == 14 /* FUSE_OPEN */) {
            struct fuse_open_out oo;
            memzero(&oo, sizeof(oo));
            oo.fh = hdr.nodeid * 100;
            if (hdr.nodeid == 3) {
                oo.open_flags = (1U << 7); /* FOPEN_PASSTHROUGH */
                oo.backing_id = (i32)backing_id;
            }
            send_reply(fuse_fd, hdr.unique, 0, &oo, sizeof(oo));
        } else if (hdr.opcode == 54 /* FUSE_OPEN_ATOMIC */) {
            /* 24-byte FuseOpenAtomicIn followed by NUL-terminated name */
            const char *name = (const char *)(body + 24);
            struct {
                struct fuse_entry_out entry;
                struct fuse_open_out open;
            } out;
            memzero(&out, sizeof(out));
            if (streq(name, "created.txt")) {
                created_exists = 1;
                created_renamed = 0;
                fill_entry(&out.entry, 4, 0100644, created_len, 0);
                out.open.fh = 400;
                send_reply(fuse_fd, hdr.unique, 0, &out, sizeof(out));
            } else {
                send_reply(fuse_fd, hdr.unique, -2, 0, 0);
            }
        } else if (hdr.opcode == 15 /* FUSE_READ */) {
            struct fuse_read_in ri;
            memcopy(&ri, body, sizeof(ri));
            if (hdr.nodeid == 2) {
                if (ri.offset >= 18) send_reply(fuse_fd, hdr.unique, 0, 0, 0);
                else {
                    u32 avail = 18 - (u32)ri.offset;
                    if (avail > ri.size) avail = ri.size;
                    send_reply(fuse_fd, hdr.unique, 0, HELLO + ri.offset, avail);
                }
            } else if (hdr.nodeid == 4 && created_exists) {
                if (ri.offset >= created_len) send_reply(fuse_fd, hdr.unique, 0, 0, 0);
                else {
                    u32 avail = (u32)(created_len - ri.offset);
                    if (avail > ri.size) avail = ri.size;
                    send_reply(fuse_fd, hdr.unique, 0, created_data + ri.offset, avail);
                }
            } else {
                send_reply(fuse_fd, hdr.unique, -5 /* EIO */, 0, 0);
            }
        } else if (hdr.opcode == 16 /* FUSE_WRITE */) {
            struct fuse_write_in wi;
            memcopy(&wi, body, sizeof(wi));
            const u8 *wdata = body + 40;
            if (hdr.nodeid == 4 && created_exists && wi.offset + wi.size <= sizeof(created_data)) {
                memcopy(created_data + wi.offset, wdata, wi.size);
                if (wi.offset + wi.size > created_len) created_len = wi.offset + wi.size;
                struct fuse_write_out wo;
                wo.size = wi.size;
                wo.padding = 0;
                send_reply(fuse_fd, hdr.unique, 0, &wo, sizeof(wo));
            } else {
                send_reply(fuse_fd, hdr.unique, -5, 0, 0);
            }
        } else if (hdr.opcode == 9 /* FUSE_MKDIR */) {
            sub_exists = 1;
            struct fuse_entry_out e;
            fill_entry(&e, 5, 0040755, 0, 0);
            send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
        } else if (hdr.opcode == 6 /* FUSE_SYMLINK */) {
            const char *name = (const char *)body;
            const char *target = name + slen(name) + 1;
            link_exists = 1;
            memcopy(link_target, target, slen(target) + 1);
            struct fuse_entry_out e;
            fill_entry(&e, 6, 0120777, slen(link_target), 0);
            send_reply(fuse_fd, hdr.unique, 0, &e, sizeof(e));
        } else if (hdr.opcode == 5 /* FUSE_READLINK */) {
            send_reply(fuse_fd, hdr.unique, 0, link_target, (u32)slen(link_target));
        } else if (hdr.opcode == 45 /* FUSE_RENAME2 */) {
            created_renamed = 1;
            send_reply(fuse_fd, hdr.unique, 0, 0, 0);
        } else if (hdr.opcode == 10 /* FUSE_UNLINK */) {
            const char *name = (const char *)body;
            if (streq(name, "renamed.txt") || streq(name, "created.txt")) created_exists = 0;
            else if (streq(name, "link.txt")) link_exists = 0;
            send_reply(fuse_fd, hdr.unique, 0, 0, 0);
        } else if (hdr.opcode == 11 /* FUSE_RMDIR */) {
            sub_exists = 0;
            send_reply(fuse_fd, hdr.unique, 0, 0, 0);
        } else if (hdr.opcode == 18 /* RELEASE */ || hdr.opcode == 25 /* FLUSH */ || hdr.opcode == 20 /* FSYNC */ || hdr.opcode == 38 /* DESTROY */) {
            send_reply(fuse_fd, hdr.unique, 0, 0, 0);
        } else {
            send_reply(fuse_fd, hdr.unique, -38 /* ENOSYS */, 0, 0);
        }
    }

    sys6(3 /* close */, fuse_fd, 0, 0, 0, 0, 0);
    sys6(3 /* close */, backing_fd, 0, 0, 0, 0, 0);
    sys6(231 /* exit_group */, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    std::fs::write(
        &client_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned long u64;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static int memeq(const char *a, const char *b, long n) {
    for (long i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int contains_str(const char *hay, long hlen, const char *needle) {
    long nlen = 0;
    while (needle[nlen]) nlen++;
    for (long i = 0; i + nlen <= hlen; i++) {
        if (memeq(hay + i, needle, nlen)) return 1;
    }
    return 0;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    char buf[1024];

    /* 1) List /mnt/fuse via openat + getdents64 (triggers FUSE_NO_OPENDIR_SUPPORT + READDIRPLUS cache) */
    long dfd = sys6(257, -100, (long)"/mnt/fuse", 0200000 /* O_DIRECTORY */, 0, 0, 0);
    if (dfd < 0) sys6(231, 10, 0, 0, 0, 0, 0);
    long dn = sys6(217 /* getdents64 */, dfd, (long)buf, sizeof(buf), 0, 0, 0);
    if (dn <= 0 || !contains_str(buf, dn, "hello.txt") || !contains_str(buf, dn, "pass.bin"))
        sys6(231, 11, 0, 0, 0, 0, 0);
    sys6(3, dfd, 0, 0, 0, 0, 0);

    /* 2) newfstatat + statx on /mnt/fuse/hello.txt (0-roundtrip READDIRPLUS cache hits!) */
    u8 st[144];
    if (sys6(262 /* newfstatat */, -100, (long)"/mnt/fuse/hello.txt", (long)st, 0, 0, 0) != 0)
        sys6(231, 12, 0, 0, 0, 0, 0);
    u8 stx[256];
    if (sys6(332 /* statx */, -100, (long)"/mnt/fuse/hello.txt", 0, 0x7ff, (long)stx, 0) != 0)
        sys6(231, 13, 0, 0, 0, 0, 0);

    /* 3) Open & read /mnt/fuse/hello.txt (0-roundtrip FUSE_ATTR_NO_OPEN!) */
    long hfd = sys6(257, -100, (long)"/mnt/fuse/hello.txt", 0 /* O_RDONLY */, 0, 0, 0);
    if (hfd < 0) sys6(231, 14, 0, 0, 0, 0, 0);
    long hn = sys6(0 /* read */, hfd, (long)buf, 64, 0, 0, 0);
    if (hn != 18 || !memeq(buf, "HELLO-FROM-FUSE748", 18)) sys6(231, 15, 0, 0, 0, 0, 0);
    sys6(3, hfd, 0, 0, 0, 0, 0);

    /* 4) Open /mnt/fuse/pass.bin -> FUSE_PASSTHROUGH direct backing I/O (read, lseek, write, pread64, fsync) */
    long pfd = sys6(257, -100, (long)"/mnt/fuse/pass.bin", 2 /* O_RDWR */, 0, 0, 0);
    if (pfd < 0) sys6(231, 16, 0, 0, 0, 0, 0);
    long pn = sys6(0 /* read */, pfd, (long)buf, 32, 0, 0, 0);
    if (pn != 16 || !memeq(buf, "INITIAL-BACKING!", 16)) sys6(231, 17, 0, 0, 0, 0, 0);
    if (sys6(8 /* lseek */, pfd, 0, 0 /* SEEK_SET */, 0, 0, 0) != 0) sys6(231, 18, 0, 0, 0, 0, 0);
    if (sys6(1 /* write */, pfd, (long)"PASSTHRU-KVM-OK!", 16, 0, 0, 0) != 16) sys6(231, 19, 0, 0, 0, 0, 0);
    if (sys6(74 /* fsync */, pfd, 0, 0, 0, 0, 0) != 0) sys6(231, 20, 0, 0, 0, 0, 0);
    long prn = sys6(17 /* pread64 */, pfd, (long)buf, 16, 0, 0, 0);
    if (prn != 16 || !memeq(buf, "PASSTHRU-KVM-OK!", 16)) sys6(231, 21, 0, 0, 0, 0, 0);
    sys6(3, pfd, 0, 0, 0, 0, 0);

    /* 5) Create + write + pread64 on /mnt/fuse/created.txt (7.48 FUSE_OPEN_ATOMIC!) */
    long cfd = sys6(257, -100, (long)"/mnt/fuse/created.txt", 0102 /* O_RDWR|O_CREAT */, 0644, 0, 0);
    if (cfd < 0) sys6(231, 22, 0, 0, 0, 0, 0);
    if (sys6(18 /* pwrite64 */, cfd, (long)"ATOMIC-748", 10, 0, 0, 0) != 10) sys6(231, 23, 0, 0, 0, 0, 0);
    if (sys6(17 /* pread64 */, cfd, (long)buf, 10, 0, 0, 0) != 10 || !memeq(buf, "ATOMIC-748", 10))
        sys6(231, 24, 0, 0, 0, 0, 0);
    sys6(3, cfd, 0, 0, 0, 0, 0);

    /* 6) Namespace ops: mkdirat, symlinkat, readlinkat (x2 for cache), renameat2, unlinkat */
    if (sys6(258 /* mkdirat */, -100, (long)"/mnt/fuse/sub", 0755, 0, 0, 0) != 0)
        sys6(231, 25, 0, 0, 0, 0, 0);
    if (sys6(266 /* symlinkat */, (long)"hello.txt", -100, (long)"/mnt/fuse/link.txt", 0, 0, 0) != 0)
        sys6(231, 26, 0, 0, 0, 0, 0);
    long ln1 = sys6(267 /* readlinkat */, -100, (long)"/mnt/fuse/link.txt", (long)buf, 64, 0, 0);
    if (ln1 != 9 || !memeq(buf, "hello.txt", 9)) sys6(231, 27, 0, 0, 0, 0, 0);
    long ln2 = sys6(267 /* readlinkat */, -100, (long)"/mnt/fuse/link.txt", (long)buf, 64, 0, 0);
    if (ln2 != 9 || !memeq(buf, "hello.txt", 9)) sys6(231, 28, 0, 0, 0, 0, 0);
    if (sys6(316 /* renameat2 */, -100, (long)"/mnt/fuse/created.txt", -100, (long)"/mnt/fuse/renamed.txt", 0, 0) != 0)
        sys6(231, 29, 0, 0, 0, 0, 0);
    if (sys6(263 /* unlinkat */, -100, (long)"/mnt/fuse/renamed.txt", 0, 0, 0, 0) != 0)
        sys6(231, 30, 0, 0, 0, 0, 0);
    if (sys6(263 /* unlinkat */, -100, (long)"/mnt/fuse/sub", 0x200 /* AT_REMOVEDIR */, 0, 0, 0) != 0)
        sys6(231, 31, 0, 0, 0, 0, 0);

    /* 7) Clean unmount! */
    if (sys6(166 /* umount2 */, (long)"/mnt/fuse", 0, 0, 0, 0, 0) != 0)
        sys6(231, 32, 0, 0, 0, 0, 0);

    sys6(231, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    for (src, out) in [(&daemon_c, &daemon_elf), (&client_c, &client_elf)] {
        let st = Command::new("gcc")
            .args([
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-fno-stack-protector",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-o",
            ])
            .arg(out)
            .arg(src)
            .status()
            .unwrap();
        assert!(st.success(), "gcc failed on {}", src.display());
    }

    let daemon_bytes = std::fs::read(&daemon_elf).unwrap();
    let client_bytes = std::fs::read(&client_elf).unwrap();

    let broker = Arc::new(FuseBroker::new());

    let mut dcfg = SandboxConfig::new(daemon_root.clone());
    dcfg.stdio = StdioMode::Capture;
    dcfg.ram_size = 16 * 1024 * 1024;
    dcfg.fuse_broker = Some(Arc::clone(&broker));

    let daemon_handle = std::thread::spawn(move || {
        run_elf_with_ratchet(
            &daemon_bytes,
            &["/bin/fuse_daemon".into()],
            &[],
            &dcfg,
            NoopPrivilegeRatchet::default(),
        )
    });

    // Wait for Ring-3 FUSE daemon to mount `/mnt/fuse` and complete FUSE 7.48 INIT handshake.
    let vfs = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some((v, _)) = broker.resolve_mount("/mnt/fuse") {
                break v;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for KVM FUSE daemon to mount /mnt/fuse"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    let session = vfs
        .wait_for_session(Duration::from_secs(5))
        .expect("KVM FUSE daemon should complete FUSE_INIT handshake");
    assert_eq!(session.major, 7);
    assert_eq!(session.minor, 48);
    assert!(session.passthrough);
    assert!(session.passthrough_v2);
    assert!(session.readdirplus_auto);
    assert!(session.per_inode_no_open);
    assert!(session.no_opendir_support);

    // Run SECOND Ring-3 KVM guest (client) sharing the exact same `Arc<FuseBroker>`!
    let mut ccfg = SandboxConfig::new(client_root);
    ccfg.stdio = StdioMode::Capture;
    ccfg.ram_size = 16 * 1024 * 1024;
    ccfg.fuse_broker = Some(Arc::clone(&broker));

    let client_report = run_elf_with_ratchet(
        &client_bytes,
        &["/bin/fuse_client".into()],
        &[],
        &ccfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("KVM FUSE client should succeed");
    assert_eq!(
        client_report.exit_code, 0,
        "FUSE client failed at step {}",
        client_report.exit_code
    );

    let daemon_report = daemon_handle
        .join()
        .expect("daemon thread panicked")
        .expect("KVM FUSE daemon should exit cleanly after unmount");
    assert_eq!(
        daemon_report.exit_code, 0,
        "FUSE daemon failed at step {}",
        daemon_report.exit_code
    );

    // Verify zero-roundtrip FUSE_PASSTHROUGH persisted directly to backing file!
    assert_eq!(
        std::fs::read(daemon_root.join("backing.bin")).unwrap(),
        b"PASSTHRU-KVM-OK!"
    );

    // Verify FUSE 7.45-7.48 zero/low-roundtrip telemetry counters!
    let metrics = vfs.metrics_snapshot();
    eprintln!(
        "[HYPERCAGE LIVE KVM FUSE 7.48] daemon_reqs={} passthrough_ops={} cache_hits={} no_open_skips={} open_atomic={}",
        metrics.total_daemon_requests,
        metrics.passthrough_ops,
        metrics.cache_hits,
        metrics.no_open_skips,
        metrics.open_atomic_calls
    );
    assert!(
        metrics.passthrough_ops >= 4,
        "expected >=4 zero-roundtrip passthrough ops (read/lseek/write/fsync/pread), got {}",
        metrics.passthrough_ops
    );
    assert!(
        metrics.cache_hits >= 3,
        "expected >=3 zero-roundtrip cache hits (READDIRPLUS + symlink), got {}",
        metrics.cache_hits
    );
    assert!(
        metrics.no_open_skips >= 2,
        "expected >=2 zero-roundtrip no-open skips (NO_OPENDIR + PER_INODE_NO_OPEN), got {}",
        metrics.no_open_skips
    );
    assert!(
        metrics.open_atomic_calls >= 1,
        "expected >=1 FUSE_OPEN_ATOMIC call, got {}",
        metrics.open_atomic_calls
    );
}

/// Test 14: LIVE `/dev/kvm` `FUSE_OVER_IO_URING` (`io_uring_setup` + `io_uring_register`
/// + `io_uring_enter` with `IORING_OP_URING_CMD` -> `ADD_QUEUE` / `REGISTER` / `COMMIT_AND_FETCH`).
#[test]
fn test_live_kvm_fuse_over_io_uring_register_and_commit_and_fetch() {
    use std::sync::Arc;
    use std::time::Duration;
    use hypercage::FuseBroker;

    let tmp = TempDir::new("kvm_fuse_uring");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let daemon_c = tmp.path().join("uring_daemon.c");
    let daemon_elf = tmp.path().join("uring_daemon.elf");
    let client_c = tmp.path().join("uring_client.c");
    let client_elf = tmp.path().join("uring_client.elf");

    std::fs::write(
        &daemon_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef int i32;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void memzero(void *p, u64 n) { u8 *b = (u8 *)p; for (u64 i = 0; i < n; i++) b[i] = 0; }
static void memcopy(void *dst, const void *src, u64 n) {
    u8 *d = (u8 *)dst; const u8 *s = (const u8 *)src;
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}

struct fuse_in_header { u32 len, opcode; u64 unique, nodeid; u32 uid, gid, pid; u16 ext, pad; };
struct fuse_out_header { u32 len; i32 error; u64 unique; };
struct fuse_attr { u64 ino, size, blocks, at, mt, ct; u32 an, mn, cn, mode, nlink, uid, gid, rdev, blksize, flags; };
struct fuse_entry_out { u64 nodeid, gen, ev, av; u32 evn, avn; struct fuse_attr attr; };
struct fuse_attr_out { u64 av; u32 avn, dummy; struct fuse_attr attr; };
struct fuse_init_out {
    u32 major, minor, max_readahead, flags;
    u16 max_bg, cong;
    u32 max_write, time_gran;
    u16 max_pages, map_align;
    u32 flags2, max_stack_depth;
    u16 req_timeout;
    u16 unused[11];
};
struct fuse_uring_ent_in_out { u64 flags, commit_id; u32 payload_sz, pad; u64 reserved; };
struct fuse_uring_req_header {
    u8 in_out[128];
    u8 op_in[128];
    struct fuse_uring_ent_in_out ent;
};
struct fuse_uring_cmd_req { u64 flags, commit_id; u16 qid; u8 pad[6]; };
struct io_uring_sqe128 {
    u8 opcode, flags;
    u16 ioprio;
    i32 fd;
    u32 cmd_op, pad1;
    u64 addr;
    u32 len, uring_cmd_flags;
    u64 user_data;
    u16 buf_index, personality;
    i32 file_index;
    u8 cmd[80];
};
struct io_uring_cqe { u64 user_data; i32 res; u32 flags; };
struct iovec { u64 base; u64 len; };

static void fill_attr(struct fuse_attr *a, u64 ino, u32 mode, u64 size) {
    memzero(a, sizeof(*a));
    a->ino = ino; a->mode = mode; a->size = size;
    a->nlink = ((mode & 0170000) == 0040000) ? 2 : 1;
    a->blksize = 4096;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    long fuse_fd = sys6(257, -100, (long)"/dev/fuse", 2, 0, 0, 0);
    if (fuse_fd < 0) sys6(231, 10, 0, 0, 0, 0, 0);

    char opts[32];
    memzero(opts, sizeof(opts));
    opts[0] = 'f'; opts[1] = 'd'; opts[2] = '='; opts[3] = (char)('0' + (int)fuse_fd);
    if (sys6(165 /* mount */, (long)"uring-fs", (long)"/mnt/uring", (long)"fuse", 0, (long)opts, 0) != 0)
        sys6(231, 11, 0, 0, 0, 0, 0);

    /* 1) Handle FUSE_INIT over classic /dev/fuse control channel */
    u8 init_buf[256];
    if (sys6(0, fuse_fd, (long)init_buf, sizeof(init_buf), 0, 0, 0) < 40) sys6(231, 12, 0, 0, 0, 0, 0);
    struct fuse_in_header ih;
    memcopy(&ih, init_buf, 40);
    if (ih.opcode != 26) sys6(231, 13, 0, 0, 0, 0, 0);
    struct { struct fuse_out_header oh; struct fuse_init_out io; } init_rep;
    memzero(&init_rep, sizeof(init_rep));
    init_rep.oh.len = sizeof(init_rep);
    init_rep.oh.unique = ih.unique;
    init_rep.io.major = 7;
    init_rep.io.minor = 48;
    init_rep.io.max_readahead = 131072;
    init_rep.io.flags = (1U << 17) /* FUSE_NO_OPEN_SUPPORT */ | (1U << 30) /* FUSE_INIT_EXT */;
    init_rep.io.flags2 = (1U << 9) /* FUSE_OVER_IO_URING */ | (1U << 11) /* BUFPOOL */ | (1U << 12) /* ZERO_COPY */;
    init_rep.io.max_write = 131072;
    init_rep.io.max_pages = 32;
    if (sys6(1, fuse_fd, (long)&init_rep, sizeof(init_rep), 0, 0, 0) != (long)sizeof(init_rep))
        sys6(231, 14, 0, 0, 0, 0, 0);

    /* 2) Setup io_uring with IORING_SETUP_SQE128 (1<<10) */
    u8 params[120];
    memzero(params, sizeof(params));
    u32 setup_flags = (1U << 10);
    memcopy(params + 8, &setup_flags, 4);
    long ring_fd = sys6(425 /* io_uring_setup */, 8, (long)params, 0, 0, 0, 0);
    if (ring_fd < 0) sys6(231, 15, 0, 0, 0, 0, 0);

    u8 *sq_ring = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0);
    u8 *cq_ring = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0x08000000ULL);
    u8 *sqes = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0x10000000ULL);
    if ((long)sq_ring < 0 || (long)cq_ring < 0 || (long)sqes < 0) sys6(231, 16, 0, 0, 0, 0, 0);

    /* 3) io_uring_register: register fixed files + zero-copy buffer pool */
    i32 reg_fds[1] = { (i32)fuse_fd };
    if (sys6(427 /* io_uring_register */, ring_fd, 2 /* REGISTER_FILES */, (long)reg_fds, 1, 0, 0) != 0)
        sys6(231, 17, 0, 0, 0, 0, 0);
    struct iovec bufs[2] = { { 0, 8192 }, { 0, 8192 } };
    if (sys6(427 /* io_uring_register */, ring_fd, 0 /* REGISTER_BUFFERS */, (long)bufs, 2, 0, 0) != 0)
        sys6(231, 18, 0, 0, 0, 0, 0);

    u32 *sq_tail = (u32 *)(sq_ring + 4);
    u32 *sq_mask = (u32 *)(sq_ring + 8);
    u32 *sq_arr = (u32 *)(sq_ring + 64);
    u32 *cq_head = (u32 *)(cq_ring + 0);
    u32 *cq_mask = (u32 *)(cq_ring + 8);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq_ring + 64);

    /* 4) Submit FUSE_IO_URING_CMD_ADD_QUEUE (cmd_op = 3) using IOSQE_FIXED_FILE */
    u32 tail = *sq_tail;
    u32 idx = tail & *sq_mask;
    struct io_uring_sqe128 *sqe = (struct io_uring_sqe128 *)(sqes + idx * 128);
    memzero(sqe, sizeof(*sqe));
    sqe->opcode = 46; /* IORING_OP_URING_CMD */
    sqe->flags = 1;   /* IOSQE_FIXED_FILE */
    sqe->fd = 0;      /* index 0 -> fuse_fd */
    sqe->cmd_op = 3;  /* ADD_QUEUE */
    sqe->user_data = 1;
    sq_arr[idx] = idx;
    *sq_tail = tail + 1;
    if (sys6(426 /* io_uring_enter */, ring_fd, 1, 1, 1, 0, 0) != 1) sys6(231, 19, 0, 0, 0, 0, 0);
    struct io_uring_cqe cqe = cqes[*cq_head & *cq_mask];
    *cq_head += 1;
    if (cqe.res != 0) sys6(231, 20, 0, 0, 0, 0, 0);
    u16 qid = (u16)cqe.res;

    /* 5) Submit REGISTER (cmd_op = 1) then loop COMMIT_AND_FETCH (cmd_op = 2) */
    struct {
        struct fuse_uring_req_header hdr;
        u8 payload[4096];
    } ring_buf;
    memzero(&ring_buf, sizeof(ring_buf));
    u32 cur_cmd = 1; /* REGISTER */
    u64 cur_commit = 0;

    for (;;) {
        tail = *sq_tail;
        idx = tail & *sq_mask;
        sqe = (struct io_uring_sqe128 *)(sqes + idx * 128);
        memzero(sqe, sizeof(*sqe));
        sqe->opcode = 46;
        sqe->flags = 1; /* IOSQE_FIXED_FILE */
        sqe->fd = 0;
        sqe->cmd_op = cur_cmd;
        sqe->addr = (u64)&ring_buf;
        sqe->len = sizeof(ring_buf);
        sqe->user_data = 2;
        struct fuse_uring_cmd_req creq;
        memzero(&creq, sizeof(creq));
        creq.commit_id = cur_commit;
        creq.qid = qid;
        memcopy(sqe->cmd, &creq, sizeof(creq));
        sq_arr[idx] = idx;
        *sq_tail = tail + 1;

        if (sys6(426, ring_fd, 1, 1, 1, 0, 0) != 1) sys6(231, 21, 0, 0, 0, 0, 0);
        cqe = cqes[*cq_head & *cq_mask];
        *cq_head += 1;
        if (cqe.res < 0) break; /* Unmounted cleanly */

        struct fuse_in_header in_hdr;
        memcopy(&in_hdr, ring_buf.hdr.in_out, 40);
        cur_commit = ring_buf.hdr.ent.commit_id;
        cur_cmd = 2; /* COMMIT_AND_FETCH */

        /* Prepare reply in ring_buf.hdr + ring_buf.payload */
        struct fuse_out_header oh;
        memzero(&oh, sizeof(oh));
        oh.unique = in_hdr.unique;
        ring_buf.hdr.ent.flags = 0;
        ring_buf.hdr.ent.payload_sz = 0;

        if (in_hdr.opcode == 3 /* GETATTR */) {
            struct fuse_attr_out ao;
            memzero(&ao, sizeof(ao));
            ao.av = 60;
            if (in_hdr.nodeid == 1) fill_attr(&ao.attr, 1, 0040755, 0);
            else fill_attr(&ao.attr, 2, 0100644, 15);
            oh.len = 16 + sizeof(ao);
            memcopy(ring_buf.hdr.in_out, &oh, 16);
            memcopy(ring_buf.hdr.op_in, &ao, sizeof(ao));
        } else if (in_hdr.opcode == 1 /* LOOKUP */) {
            struct fuse_entry_out eo;
            memzero(&eo, sizeof(eo));
            eo.nodeid = 2; eo.gen = 1; eo.ev = 60; eo.av = 60;
            fill_attr(&eo.attr, 2, 0100644, 15);
            oh.len = 16 + sizeof(eo);
            memcopy(ring_buf.hdr.in_out, &oh, 16);
            memcopy(ring_buf.hdr.op_in, &eo, sizeof(eo));
        } else if (in_hdr.opcode == 15 /* READ */) {
            static const char MSG[] = "URING-FUSE-748!";
            oh.len = 16 + 15;
            memcopy(ring_buf.hdr.in_out, &oh, 16);
            memcopy(ring_buf.payload, MSG, 15);
            ring_buf.hdr.ent.payload_sz = 15;
        } else {
            oh.len = 16;
            memcopy(ring_buf.hdr.in_out, &oh, 16);
        }
    }

    sys6(3, ring_fd, 0, 0, 0, 0, 0);
    sys6(3, fuse_fd, 0, 0, 0, 0, 0);
    sys6(231, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    std::fs::write(
        &client_c,
        r#"
static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    char buf[64];
    long fd = sys6(257, -100, (long)"/mnt/uring/uring.txt", 0, 0, 0, 0);
    if (fd < 0) sys6(231, 10, 0, 0, 0, 0, 0);
    long n = sys6(0, fd, (long)buf, 32, 0, 0, 0);
    const char *exp = "URING-FUSE-748!";
    if (n != 15) sys6(231, 11, 0, 0, 0, 0, 0);
    for (int i = 0; i < 15; i++) if (buf[i] != exp[i]) sys6(231, 12, 0, 0, 0, 0, 0);
    sys6(3, fd, 0, 0, 0, 0, 0);
    if (sys6(166 /* umount2 */, (long)"/mnt/uring", 0, 0, 0, 0, 0) != 0)
        sys6(231, 13, 0, 0, 0, 0, 0);
    sys6(231, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    for (src, out) in [(&daemon_c, &daemon_elf), (&client_c, &client_elf)] {
        let st = Command::new("gcc")
            .args([
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-fno-stack-protector",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-o",
            ])
            .arg(out)
            .arg(src)
            .status()
            .unwrap();
        assert!(st.success(), "gcc failed on {}", src.display());
    }

    let daemon_bytes = std::fs::read(&daemon_elf).unwrap();
    let client_bytes = std::fs::read(&client_elf).unwrap();
    let broker = Arc::new(FuseBroker::new());

    let mut dcfg = SandboxConfig::new(root.clone());
    dcfg.stdio = StdioMode::Capture;
    dcfg.ram_size = 16 * 1024 * 1024;
    dcfg.fuse_broker = Some(Arc::clone(&broker));

    let daemon_handle = std::thread::spawn(move || {
        run_elf_with_ratchet(
            &daemon_bytes,
            &["/bin/uring_daemon".into()],
            &[],
            &dcfg,
            NoopPrivilegeRatchet::default(),
        )
    });

    // Wait for daemon to mount, complete FUSE_INIT, AND register its io_uring queue!
    let vfs = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some((v, _)) = broker.resolve_mount("/mnt/uring") {
                if v.negotiated_session().is_some() && v.transport().has_uring_queues() {
                    break v;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for FUSE_OVER_IO_URING daemon queue registration"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    };

    let mut ccfg = SandboxConfig::new(root);
    ccfg.stdio = StdioMode::Capture;
    ccfg.ram_size = 16 * 1024 * 1024;
    ccfg.fuse_broker = Some(Arc::clone(&broker));

    let client_report = run_elf_with_ratchet(
        &client_bytes,
        &["/bin/uring_client".into()],
        &[],
        &ccfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("FUSE_OVER_IO_URING client should succeed");
    assert_eq!(client_report.exit_code, 0);

    let daemon_report = daemon_handle
        .join()
        .expect("uring daemon panicked")
        .expect("uring daemon should exit cleanly");
    assert_eq!(daemon_report.exit_code, 0);

    let m = vfs.metrics_snapshot();
    eprintln!(
        "[HYPERCAGE LIVE KVM FUSE_OVER_IO_URING] uring_reqs={} add_queue={} register={} commit_and_fetch={} zero_copy_ops={}",
        m.uring_requests,
        m.uring_add_queue_calls,
        m.uring_register_calls,
        m.uring_commit_and_fetch_calls,
        m.uring_zero_copy_ops
    );
    assert!(m.uring_add_queue_calls >= 1);
    assert!(m.uring_register_calls >= 1);
    assert!(m.uring_commit_and_fetch_calls >= 1);
    assert!(m.uring_requests >= 2);
    assert!(m.uring_zero_copy_ops >= 1);
}

/// Test 15: LIVE `/dev/kvm` Virtual Networking (`VirtNetNs` + `VirtSocketRouter` +
/// `/proc/net/*` + `/sys/class/net/*` + monotonic `FirewallPolicy` enforcement).
#[test]
fn test_live_kvm_virtual_net_proc_sys_sockets_and_monotonic_firewall() {
    use std::net::Ipv4Addr;
    use hypercage::{KernelHostGateway, VirtNetContext};
    use hypercage::hypercage_net::{FirewallPolicy, IfaceKind, RecordingHostGateway, INITIAL_NET_NS_ID};

    let tmp = TempDir::new("kvm_virt_net");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let net_c = tmp.path().join("virt_net_test.c");
    let net_elf = tmp.path().join("virt_net_test.elf");
    let ratchet_c = tmp.path().join("virt_net_ratchet.c");
    let ratchet_elf = tmp.path().join("virt_net_ratchet.elf");

    // Guest A: isolated container namespace (reads /proc/net/*, /sys/class/net/*, runs TCP & UDP
    // loopback in pure userspace Rust, and verifies external egress to 1.1.1.1:443 returns -EPERM).
    std::fs::write(
        &net_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static int contains(const char *hay, long hlen, const char *needle) {
    long nlen = 0;
    while (needle[nlen]) nlen++;
    for (long i = 0; i + nlen <= hlen; i++) {
        int ok = 1;
        for (long j = 0; j < nlen; j++) if (hay[i + j] != needle[j]) { ok = 0; break; }
        if (ok) return 1;
    }
    return 0;
}

static long read_all(const char *path, char *buf, long cap) {
    long fd = sys6(257, -100, (long)path, 0, 0, 0, 0);
    if (fd < 0) return fd;
    long n = sys6(0, fd, (long)buf, cap, 0, 0, 0);
    sys6(3, fd, 0, 0, 0, 0, 0);
    return n;
}

struct sockaddr_in {
    u16 sin_family;
    u16 sin_port;
    u8 sin_addr[4];
    u8 sin_zero[8];
};

static u16 htons16(u16 p) { return (u16)((p >> 8) | (p << 8)); }

static void make_v4(struct sockaddr_in *a, u8 b0, u8 b1, u8 b2, u8 b3, u16 port) {
    for (int i = 0; i < 8; i++) a->sin_zero[i] = 0;
    a->sin_family = 2; /* AF_INET */
    a->sin_port = htons16(port);
    a->sin_addr[0] = b0; a->sin_addr[1] = b1; a->sin_addr[2] = b2; a->sin_addr[3] = b3;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    char buf[2048];

    /* 1) Read /proc/net/dev, /proc/net/route, and /sys/class/net/lo/* + eth0 */
    long n = read_all("/proc/net/dev", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "lo:") || !contains(buf, n, "eth0:")) sys6(231, 10, 0, 0, 0, 0, 0);
    n = read_all("/proc/net/route", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "Iface")) sys6(231, 11, 0, 0, 0, 0, 0);
    n = read_all("/sys/class/net/lo/operstate", buf, sizeof(buf));
    if (n != 3 || !contains(buf, n, "up\n")) sys6(231, 12, 0, 0, 0, 0, 0);
    n = read_all("/sys/class/net/lo/mtu", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "65536\n")) sys6(231, 13, 0, 0, 0, 0, 0);
    n = read_all("/sys/class/net/lo/type", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "772\n")) sys6(231, 14, 0, 0, 0, 0, 0);
    n = read_all("/sys/class/net/lo/address", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, "00:00:00:00:00:00\n")) sys6(231, 15, 0, 0, 0, 0, 0);
    n = read_all("/sys/class/net/eth0/operstate", buf, sizeof(buf));
    if (n != 3 || !contains(buf, n, "up\n")) sys6(231, 16, 0, 0, 0, 0, 0);

    /* 2) TCP loopback: socket -> bind -> listen -> connect -> accept4 -> getsockname/getpeername -> sendto/recvfrom -> shutdown */
    long srv = sys6(41 /* socket */, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
    if (srv < 0) sys6(231, 20, 0, 0, 0, 0, 0);
    struct sockaddr_in addr;
    make_v4(&addr, 127, 0, 0, 1, 8080);
    if (sys6(49 /* bind */, srv, (long)&addr, sizeof(addr), 0, 0, 0) != 0) sys6(231, 21, 0, 0, 0, 0, 0);
    if (sys6(50 /* listen */, srv, 8, 0, 0, 0, 0) != 0) sys6(231, 22, 0, 0, 0, 0, 0);

    long cli = sys6(41, 2, 1, 0, 0, 0, 0);
    if (cli < 0) sys6(231, 23, 0, 0, 0, 0, 0);
    if (sys6(42 /* connect */, cli, (long)&addr, sizeof(addr), 0, 0, 0) != 0) sys6(231, 24, 0, 0, 0, 0, 0);

    struct sockaddr_in peer;
    u32 plen = sizeof(peer);
    long acc = sys6(288 /* accept4 */, srv, (long)&peer, (long)&plen, 0, 0, 0);
    if (acc < 0 || peer.sin_addr[0] != 127 || peer.sin_addr[3] != 1) sys6(231, 25, 0, 0, 0, 0, 0);

    /* Verify getsockname & getpeername */
    struct sockaddr_in sn, pn;
    u32 snlen = sizeof(sn), pnlen = sizeof(pn);
    if (sys6(51 /* getsockname */, acc, (long)&sn, (long)&snlen, 0, 0, 0) != 0 || sn.sin_port != htons16(8080))
        sys6(231, 26, 0, 0, 0, 0, 0);
    if (sys6(52 /* getpeername */, cli, (long)&pn, (long)&pnlen, 0, 0, 0) != 0 || pn.sin_port != htons16(8080))
        sys6(231, 27, 0, 0, 0, 0, 0);

    /* /proc/net/tcp should reflect the active port 0x1F90 (8080) sockets! */
    n = read_all("/proc/net/tcp", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, ":1F90")) sys6(231, 28, 0, 0, 0, 0, 0);

    if (sys6(44 /* sendto */, cli, (long)"PING-TCP", 8, 0, 0, 0) != 8) sys6(231, 29, 0, 0, 0, 0, 0);
    long r = sys6(45 /* recvfrom */, acc, (long)buf, 32, 0, 0, 0);
    if (r != 8 || !contains(buf, r, "PING-TCP")) sys6(231, 30, 0, 0, 0, 0, 0);
    if (sys6(44, acc, (long)"PONG-TCP", 8, 0, 0, 0) != 8) sys6(231, 31, 0, 0, 0, 0, 0);
    r = sys6(45, cli, (long)buf, 32, 0, 0, 0);
    if (r != 8 || !contains(buf, r, "PONG-TCP")) sys6(231, 32, 0, 0, 0, 0, 0);
    if (sys6(48 /* shutdown */, cli, 1 /* SHUT_WR */, 0, 0, 0, 0) != 0) sys6(231, 33, 0, 0, 0, 0, 0);
    sys6(3, acc, 0, 0, 0, 0, 0);
    sys6(3, cli, 0, 0, 0, 0, 0);
    sys6(3, srv, 0, 0, 0, 0, 0);

    /* 3) UDP loopback: bind + sendto + recvfrom + /proc/net/udp */
    long usrv = sys6(41, 2, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
    long ucli = sys6(41, 2, 2, 0, 0, 0, 0);
    if (usrv < 0 || ucli < 0) sys6(231, 34, 0, 0, 0, 0, 0);
    struct sockaddr_in uaddr;
    make_v4(&uaddr, 127, 0, 0, 1, 9090);
    if (sys6(49, usrv, (long)&uaddr, sizeof(uaddr), 0, 0, 0) != 0) sys6(231, 35, 0, 0, 0, 0, 0);
    if (sys6(44, ucli, (long)"UDP-HELLO", 9, 0, (long)&uaddr, sizeof(uaddr)) != 9) sys6(231, 36, 0, 0, 0, 0, 0);
    struct sockaddr_in from;
    u32 flen = sizeof(from);
    r = sys6(45, usrv, (long)buf, 32, 0, (long)&from, (long)&flen);
    if (r != 9 || !contains(buf, r, "UDP-HELLO") || from.sin_addr[0] != 127) sys6(231, 37, 0, 0, 0, 0, 0);
    n = read_all("/proc/net/udp", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, n, ":2382")) sys6(231, 38, 0, 0, 0, 0, 0);
    sys6(3, ucli, 0, 0, 0, 0, 0);
    sys6(3, usrv, 0, 0, 0, 0, 0);

    /* 4) Firewall blocks disallowed external host egress (1.1.1.1:443) with -EPERM (-1) */
    long ext = sys6(41, 2, 1, 0, 0, 0, 0);
    if (ext < 0) sys6(231, 39, 0, 0, 0, 0, 0);
    struct sockaddr_in cf;
    make_v4(&cf, 1, 1, 1, 1, 443);
    long cr = sys6(42 /* connect */, ext, (long)&cf, sizeof(cf), 0, 0, 0);
    if (cr != -1 /* -EPERM */) sys6(231, 40, 0, 0, 0, 0, 0);
    sys6(3, ext, 0, 0, 0, 0, 0);

    sys6(231, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    // Guest B: starts with transparent host policy + RecordingHostGateway; verifies external
    // egress succeeds BEFORE privilege drop, drops network via prctl(NO_NEW_PRIVS)+seccomp,
    // and verifies external egress is then permanently blocked (-EPERM) while loopback still works!
    std::fs::write(
        &ratchet_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

struct sockaddr_in { u16 fam; u16 port; u8 addr[4]; u8 zero[8]; };
static u16 htons16(u16 p) { return (u16)((p >> 8) | (p << 8)); }
static void make_v4(struct sockaddr_in *a, u8 b0, u8 b1, u8 b2, u8 b3, u16 port) {
    for (int i = 0; i < 8; i++) a->zero[i] = 0;
    a->fam = 2; a->port = htons16(port);
    a->addr[0] = b0; a->addr[1] = b1; a->addr[2] = b2; a->addr[3] = b3;
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    char buf[32];
    struct sockaddr_in cf;
    make_v4(&cf, 1, 1, 1, 1, 443);

    /* 1) Before privilege drop: transparent policy permits external connect + echo */
    long s1 = sys6(41, 2, 1, 0, 0, 0, 0);
    if (s1 < 0) sys6(231, 10, 0, 0, 0, 0, 0);
    if (sys6(42, s1, (long)&cf, sizeof(cf), 0, 0, 0) != 0) sys6(231, 11, 0, 0, 0, 0, 0);
    if (sys6(44, s1, (long)"PRE-DROP", 8, 0, 0, 0) != 8) sys6(231, 12, 0, 0, 0, 0, 0);
    if (sys6(45, s1, (long)buf, 16, 0, 0, 0) != 8) sys6(231, 13, 0, 0, 0, 0, 0);

    /* 2) Drop privileges via PR_SET_NO_NEW_PRIVS + seccomp(SECCOMP_SET_MODE_FILTER) */
    if (sys6(157 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) != 0)
        sys6(231, 14, 0, 0, 0, 0, 0);
    unsigned char filt[8] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F };
    struct { unsigned short len; unsigned short pad[3]; void *filter; } fprog = { 1, {0, 0, 0}, filt };
    if (sys6(317 /* seccomp */, 1 /* SET_MODE_FILTER */, 0, (long)&fprog, 0, 0, 0) != 0)
        sys6(231, 15, 0, 0, 0, 0, 0);

    /* 3) After privilege drop: external sendto on existing socket AND new connect BOTH fail with -EPERM */
    if (sys6(44, s1, (long)"BLOCKED", 7, 0, 0, 0) != -1 /* -EPERM */) sys6(231, 16, 0, 0, 0, 0, 0);
    long s2 = sys6(41, 2, 1, 0, 0, 0, 0);
    if (sys6(42, s2, (long)&cf, sizeof(cf), 0, 0, 0) != -1 /* -EPERM */) sys6(231, 17, 0, 0, 0, 0, 0);

    /* 4) Userspace loopback STILL works after host egress drop! */
    long u1 = sys6(41, 2, 2, 0, 0, 0, 0);
    long u2 = sys6(41, 2, 2, 0, 0, 0, 0);
    struct sockaddr_in lo;
    make_v4(&lo, 127, 0, 0, 1, 9191);
    if (sys6(49, u1, (long)&lo, sizeof(lo), 0, 0, 0) != 0) sys6(231, 18, 0, 0, 0, 0, 0);
    if (sys6(44, u2, (long)"LO-OK", 5, 0, (long)&lo, sizeof(lo)) != 5) sys6(231, 19, 0, 0, 0, 0, 0);
    if (sys6(45, u1, (long)buf, 16, 0, 0, 0) != 5 || buf[0] != 'L') sys6(231, 20, 0, 0, 0, 0, 0);

    sys6(231, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    for (src, out) in [(&net_c, &net_elf), (&ratchet_c, &ratchet_elf)] {
        let st = Command::new("gcc")
            .args([
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-fno-stack-protector",
                "-static",
                "-no-pie",
                "-Wl,-e,_start",
                "-o",
            ])
            .arg(out)
            .arg(src)
            .status()
            .unwrap();
        assert!(st.success(), "gcc failed on {}", src.display());
    }

    // --- Part A: Isolated container namespace ---
    let isolated_net = VirtNetContext::isolated(INITIAL_NET_NS_ID, "isolated-guest");
    isolated_net.configure_ns(|ns| {
        let eth0 = ns.add_interface("eth0", IfaceKind::Ethernet).unwrap();
        eth0.add_ipv4(Ipv4Addr::new(10, 88, 0, 2), 24).unwrap();
        eth0.set_up();
    });

    let mut cfg_a = SandboxConfig::new(root.clone());
    cfg_a.stdio = StdioMode::Capture;
    cfg_a.ram_size = 16 * 1024 * 1024;
    cfg_a.virt_net = Some(isolated_net.clone());

    let rep_a = run_elf_with_ratchet(
        &std::fs::read(&net_elf).unwrap(),
        &["/bin/virt_net_test".into()],
        &[],
        &cfg_a,
        NoopPrivilegeRatchet::default(),
    )
    .expect("live KVM virtual net test should succeed");
    assert_eq!(
        rep_a.exit_code, 0,
        "virt_net guest failed at step {}",
        rep_a.exit_code
    );

    {
        let router = isolated_net.router.lock().unwrap();
        let audit = router.audit();
        assert!(audit.virtual_delivered >= 3);
        assert_eq!(audit.host_forwarded, 0);
        assert!(audit.dropped >= 1);
        match router.gateway() {
            KernelHostGateway::Deny(g) => assert_eq!(
                g.attempted_calls(),
                0,
                "ZERO host OS socket calls should be made for loopback or denied egress"
            ),
            _ => panic!("expected DenyHostGateway"),
        }
        eprintln!(
            "[HYPERCAGE LIVE KVM VIRT-NET] virtual_delivered={} host_forwarded={} dropped={}",
            audit.virtual_delivered, audit.host_forwarded, audit.dropped
        );
    }

    // --- Part B: Monotonic firewall tightening on guest network privilege drop ---
    let ratchet_net = VirtNetContext::with_policy(
        INITIAL_NET_NS_ID,
        "ratchet-guest",
        FirewallPolicy::transparent_host(),
        KernelHostGateway::Recording(RecordingHostGateway::new()),
    );
    let mut cfg_b = SandboxConfig::new(root);
    cfg_b.stdio = StdioMode::Capture;
    cfg_b.ram_size = 16 * 1024 * 1024;
    cfg_b.virt_net = Some(ratchet_net.clone());

    let rep_b = run_elf_with_ratchet(
        &std::fs::read(&ratchet_elf).unwrap(),
        &["/bin/virt_net_ratchet".into()],
        &[],
        &cfg_b,
        NoopPrivilegeRatchet::default(),
    )
    .expect("live KVM virtual net monotonic firewall test should succeed");
    assert_eq!(
        rep_b.exit_code, 0,
        "virt_net ratchet guest failed at step {}",
        rep_b.exit_code
    );

    {
        let router = ratchet_net.router.lock().unwrap();
        let ns = router.switch().namespace(INITIAL_NET_NS_ID).unwrap();
        assert!(
            ns.policy.is_sealed(),
            "guest seccomp privilege drop must monotonically seal FirewallPolicy"
        );
        let audit = router.audit();
        assert!(audit.host_forwarded >= 1);
        assert!(audit.dropped >= 2);
        assert!(audit.virtual_delivered >= 1);
    }
}

/// Test 16: LIVE `/dev/kvm` General-Purpose `io_uring` Single-Batch Test:
/// Ring-3 ELF submits a single batched `io_uring_enter` with:
/// - Chain 1: `OPENAT` (fixed slot 0) + `LINK` -> `WRITE` + `LINK` -> `FSYNC` + `LINK` -> `READ` + `LINK` -> `CLOSE`
/// - Standalone `NOP` + `TIMEOUT` (`-ETIME`)
/// - Chain 2 (error cancellation): `OPENAT("/missing")` + `LINK` -> `WRITE` + `LINK` -> `NOP` -> verifies `-ENOENT`, `-ECANCELED`, `-ECANCELED`!
#[test]
fn test_live_kvm_io_uring_batched_rw_fsync_link_and_timeout() {
    use hypercage_abi::syscall::{SYS_IO_URING_ENTER, SYS_IO_URING_SETUP};

    let tmp = TempDir::new("kvm_uring_batch");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let src_c = tmp.path().join("uring_batch.c");
    let out_elf = tmp.path().join("uring_batch.elf");

    std::fs::write(
        &src_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef int i32;
typedef long i64;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void memzero(void *p, u64 n) { u8 *b = (u8 *)p; for (u64 i = 0; i < n; i++) b[i] = 0; }
static int memeq(const char *a, const char *b, u64 n) {
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

struct io_uring_sqe {
    u8 opcode, flags;
    u16 ioprio;
    i32 fd;
    u64 off;
    u64 addr;
    u32 len;
    u32 op_flags;
    u64 user_data;
    u16 buf_index, personality;
    i32 file_index;
    u64 pad[2];
};

struct io_uring_cqe {
    u64 user_data;
    i32 res;
    u32 flags;
};

struct kernel_timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

#define IOSQE_FIXED_FILE (1U << 0)
#define IOSQE_IO_DRAIN   (1U << 1)
#define IOSQE_IO_LINK    (1U << 2)

#define IORING_OP_NOP     0
#define IORING_OP_FSYNC   3
#define IORING_OP_TIMEOUT 11
#define IORING_OP_OPENAT  18
#define IORING_OP_CLOSE   19
#define IORING_OP_READ    22
#define IORING_OP_WRITE   23

static void push_sqe(
    u8 *sq_ring,
    struct io_uring_sqe *sqes,
    const struct io_uring_sqe *src
) {
    u32 *sq_tail = (u32 *)(sq_ring + 4);
    u32 mask = *(u32 *)(sq_ring + 8);
    u32 *sq_arr = (u32 *)(sq_ring + 64);
    u32 tail = *sq_tail;
    u32 idx = tail & mask;
    sqes[idx] = *src;
    sq_arr[idx] = idx;
    __atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);
}

__attribute__((force_align_arg_pointer))
void _start(void) {
    u8 params[120];
    memzero(params, sizeof(params));
    long ring_fd = sys6(425 /* io_uring_setup */, 32, (long)params, 0, 0, 0, 0);
    if (ring_fd < 0) sys6(231, 10, 0, 0, 0, 0, 0);

    u8 *sq_ring = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0);
    u8 *cq_ring = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0x08000000ULL);
    struct io_uring_sqe *sqes = (struct io_uring_sqe *)sys6(9, 0, 4096, 3, 1, ring_fd, 0x10000000ULL);
    if ((long)sq_ring < 0 || (long)cq_ring < 0 || (long)sqes < 0) sys6(231, 11, 0, 0, 0, 0, 0);

    /* Register 1 empty fixed file slot (slot 0 = -1) so OPENAT can install directly into slot 0 */
    i32 reg_fds[1] = { -1 };
    if (sys6(427 /* io_uring_register */, ring_fd, 2 /* REGISTER_FILES */, (long)reg_fds, 1, 0, 0) != 0)
        sys6(231, 12, 0, 0, 0, 0, 0);

    static const char PATH[] = "/batched.txt";
    static const char MISSING[] = "/does_not_exist_link";
    static const char PAYLOAD[] = "HYPERCAGE-URING-BATCH!";
    char read_buf[64];
    memzero(read_buf, sizeof(read_buf));

    struct kernel_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 10000000; /* 10 ms */

    struct io_uring_sqe s;

    /* Chain 1: OPENAT(slot 0) + LINK -> WRITE + LINK -> FSYNC + LINK -> READ + LINK -> CLOSE(slot 0) */
    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_OPENAT;
    s.flags = IOSQE_IO_LINK;
    s.fd = -100; /* AT_FDCWD */
    s.addr = (u64)PATH;
    s.len = 0644;
    s.op_flags = 01102; /* O_RDWR | O_CREAT | O_TRUNC */
    s.file_index = 1;   /* fixed slot 0 (1-based) */
    s.user_data = 1;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_WRITE;
    s.flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK;
    s.fd = 0;
    s.off = 0;
    s.addr = (u64)PAYLOAD;
    s.len = 22;
    s.user_data = 2;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_FSYNC;
    s.flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK;
    s.fd = 0;
    s.user_data = 3;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_READ;
    s.flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK;
    s.fd = 0;
    s.off = 0;
    s.addr = (u64)read_buf;
    s.len = 22;
    s.user_data = 4;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_CLOSE;
    s.file_index = 1; /* close fixed slot 0 */
    s.user_data = 5;
    push_sqe(sq_ring, sqes, &s);

    /* Standalone NOP + 10ms TIMEOUT */
    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_NOP;
    s.user_data = 6;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_TIMEOUT;
    s.addr = (u64)&ts;
    s.user_data = 7;
    push_sqe(sq_ring, sqes, &s);

    /* Chain 2 (after DRAIN): OPENAT("/does_not_exist_link") -> LINK -> WRITE -> LINK -> NOP
       Must produce: ud=8 -> -ENOENT (-2), ud=9 -> -ECANCELED (-125), ud=10 -> -ECANCELED (-125)! */
    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_OPENAT;
    s.flags = IOSQE_IO_DRAIN | IOSQE_IO_LINK;
    s.fd = -100;
    s.addr = (u64)MISSING;
    s.op_flags = 0; /* O_RDONLY */
    s.user_data = 8;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_WRITE;
    s.flags = IOSQE_IO_LINK;
    s.fd = 99;
    s.addr = (u64)PAYLOAD;
    s.len = 22;
    s.user_data = 9;
    push_sqe(sq_ring, sqes, &s);

    memzero(&s, sizeof(s));
    s.opcode = IORING_OP_NOP;
    s.user_data = 10;
    push_sqe(sq_ring, sqes, &s);

    /* SINGLE batched io_uring_enter(10, 10, IORING_ENTER_GETEVENTS) */
    long sub = sys6(426 /* io_uring_enter */, ring_fd, 10, 10, 1 /* GETEVENTS */, 0, 0);
    if (sub != 10) sys6(231, 13, 0, 0, 0, 0, 0);

    u32 *cq_head = (u32 *)(cq_ring + 0);
    u32 *cq_tail = (u32 *)(cq_ring + 4);
    u32 cq_mask = *(u32 *)(cq_ring + 8);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq_ring + 64);

    i32 results[11];
    u8 seen[11];
    for (int i = 0; i < 11; i++) { results[i] = 0; seen[i] = 0; }

    u32 head = *cq_head;
    u32 tail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    if (tail - head != 10) sys6(231, 14, 0, 0, 0, 0, 0);

    for (u32 i = 0; i < 10; i++) {
        struct io_uring_cqe c = cqes[(head + i) & cq_mask];
        if (c.user_data < 1 || c.user_data > 10) sys6(231, 15, 0, 0, 0, 0, 0);
        results[c.user_data] = c.res;
        seen[c.user_data] = 1;
    }
    __atomic_store_n(cq_head, head + 10, __ATOMIC_RELEASE);

    for (int i = 1; i <= 10; i++) if (!seen[i]) sys6(231, 16, 0, 0, 0, 0, 0);

    if (results[1] != 0) sys6(231, 21, 0, 0, 0, 0, 0);    /* OPENAT fixed -> 0 */
    if (results[2] != 22) sys6(231, 22, 0, 0, 0, 0, 0);   /* WRITE -> 22 */
    if (results[3] != 0) sys6(231, 23, 0, 0, 0, 0, 0);    /* FSYNC -> 0 */
    if (results[4] != 22) sys6(231, 24, 0, 0, 0, 0, 0);   /* READ -> 22 */
    if (results[5] != 0) sys6(231, 25, 0, 0, 0, 0, 0);    /* CLOSE -> 0 */
    if (results[6] != 0) sys6(231, 26, 0, 0, 0, 0, 0);    /* NOP -> 0 */
    if (results[7] != -62) sys6(231, 27, 0, 0, 0, 0, 0);  /* TIMEOUT -> -ETIME (-62) */
    if (results[8] != -2) sys6(231, 28, 0, 0, 0, 0, 0);   /* OPENAT missing -> -ENOENT (-2) */
    if (results[9] != -125) sys6(231, 29, 0, 0, 0, 0, 0); /* LINK cancelled -> -ECANCELED (-125) */
    if (results[10] != -125) sys6(231, 30, 0, 0, 0, 0, 0);/* LINK cancelled -> -ECANCELED (-125) */

    if (!memeq(read_buf, PAYLOAD, 22)) sys6(231, 31, 0, 0, 0, 0, 0);

    sys6(3 /* close */, ring_fd, 0, 0, 0, 0, 0);
    sys6(231, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    let st = Command::new("gcc")
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&out_elf)
        .arg(&src_c)
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed on {}", src_c.display());

    let elf_bytes = std::fs::read(&out_elf).unwrap();
    let mut cfg = SandboxConfig::new(root.clone());
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = 16 * 1024 * 1024;
    cfg.allow_io_uring = true;

    let report = run_elf_with_ratchet(
        &elf_bytes,
        &["/bin/uring_batch".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("live KVM batched io_uring test should succeed");

    assert_eq!(
        report.exit_code, 0,
        "batched io_uring guest failed at step {}",
        report.exit_code
    );
    assert_eq!(
        report.stats.syscall_counts.get(&SYS_IO_URING_SETUP),
        Some(&1)
    );
    assert_eq!(
        report.stats.syscall_counts.get(&SYS_IO_URING_ENTER),
        Some(&1),
        "all 10 SQEs (OPENAT/WRITE/FSYNC/READ/CLOSE/NOP/TIMEOUT/LINK-cancel) must execute in 1 single io_uring_enter"
    );
    assert_eq!(
        std::fs::read(root.join("batched.txt")).unwrap(),
        b"HYPERCAGE-URING-BATCH!"
    );
    eprintln!(
        "[HYPERCAGE LIVE KVM IO_URING BATCH] 10 SQEs (OPENAT->WRITE->FSYNC->READ->CLOSE + NOP + TIMEOUT + LINK-ECANCELED) in 1 io_uring_enter, total_syscalls={} exec={:.2}ms",
        report.stats.total_syscalls,
        report.exec_duration.as_secs_f64() * 1000.0
    );
}

/// Test 17: LIVE `/dev/kvm` Zero-VM-Exit `IORING_SETUP_SQPOLL`!
/// Ring-3 ELF sets up an `io_uring` with `IORING_SETUP_SQPOLL`, then submits 32 ops
/// (16 `NOP` + 8 linked `WRITE`->`READ` pairs = 32 SQEs) purely by updating SQ tail in
/// Ring-3 guest RAM and spinning on CQ tail — ZERO `io_uring_enter` calls (`vmexit_count == 0`
/// during the entire 32-op batch!)!
#[test]
fn test_live_kvm_io_uring_sqpoll_zero_vmexit() {
    use hypercage_abi::syscall::{SYS_IO_URING_ENTER, SYS_IO_URING_SETUP};

    let tmp = TempDir::new("kvm_uring_sqpoll");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let src_c = tmp.path().join("uring_sqpoll.c");
    let out_elf = tmp.path().join("uring_sqpoll.elf");

    std::fs::write(
        &src_c,
        r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef int i32;

static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8 __asm__("r8") = a4;
    register long r9 __asm__("r9") = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void memzero(void *p, u64 n) { u8 *b = (u8 *)p; for (u64 i = 0; i < n; i++) b[i] = 0; }

struct io_uring_sqe {
    u8 opcode, flags;
    u16 ioprio;
    i32 fd;
    u64 off;
    u64 addr;
    u32 len;
    u32 op_flags;
    u64 user_data;
    u16 buf_index, personality;
    i32 file_index;
    u64 pad[2];
};

struct io_uring_cqe {
    u64 user_data;
    i32 res;
    u32 flags;
};

#define IORING_SETUP_SQPOLL (1U << 1)
#define IOSQE_IO_LINK       (1U << 2)
#define IORING_OP_NOP       0
#define IORING_OP_READ      22
#define IORING_OP_WRITE     23

__attribute__((force_align_arg_pointer))
void _start(void) {
    /* 1) Open target file (1 syscall) */
    long data_fd = sys6(257 /* openat */, -100, (long)"/sqpoll.bin", 01102 /* O_RDWR|O_CREAT|O_TRUNC */, 0644, 0, 0);
    if (data_fd < 0) sys6(231, 10, 0, 0, 0, 0, 0);

    /* 2) Setup io_uring with IORING_SETUP_SQPOLL + sq_thread_idle = 1000ms (1 syscall) */
    u8 params[120];
    memzero(params, sizeof(params));
    u32 flags = IORING_SETUP_SQPOLL;
    u32 idle_ms = 1000;
    *(u32 *)(params + 8) = flags;
    *(u32 *)(params + 16) = idle_ms;
    long ring_fd = sys6(425 /* io_uring_setup */, 64, (long)params, 0, 0, 0, 0);
    if (ring_fd < 0) sys6(231, 11, 0, 0, 0, 0, 0);

    /* 3) Mmap SQ_RING, CQ_RING, SQES (3 syscalls) -> SQPOLL background thread starts! */
    u8 *sq_ring = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0);
    u8 *cq_ring = (u8 *)sys6(9, 0, 4096, 3, 1, ring_fd, 0x08000000ULL);
    struct io_uring_sqe *sqes = (struct io_uring_sqe *)sys6(9, 0, 8192, 3, 1, ring_fd, 0x10000000ULL);
    if ((long)sq_ring < 0 || (long)cq_ring < 0 || (long)sqes < 0) sys6(231, 12, 0, 0, 0, 0, 0);

    /* Prepare 8 distinct 16-byte blocks to write and read back */
    u8 write_bufs[8][16];
    u8 read_bufs[8][16];
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 16; j++) {
            write_bufs[i][j] = (u8)('A' + ((i * 7 + j) % 26));
            read_bufs[i][j] = 0;
        }
    }

    u32 *sq_tail = (u32 *)(sq_ring + 4);
    u32 sq_mask = *(u32 *)(sq_ring + 8);
    u32 *sq_arr = (u32 *)(sq_ring + 64);

    u32 *cq_head = (u32 *)(cq_ring + 0);
    u32 *cq_tail = (u32 *)(cq_ring + 4);
    u32 cq_mask = *(u32 *)(cq_ring + 8);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq_ring + 64);

    /* =====================================================================
     * ZERO-VM-EXIT SQPOLL BATCH: 32 SQEs (16 NOP + 8 linked WRITE->READ)
     * ZERO syscalls / ZERO io_uring_enter calls!
     * ===================================================================== */
    u32 tail = *sq_tail;
    for (u32 i = 0; i < 16; i++) {
        u32 idx = tail & sq_mask;
        memzero(&sqes[idx], sizeof(struct io_uring_sqe));
        sqes[idx].opcode = IORING_OP_NOP;
        sqes[idx].user_data = 100 + i;
        sq_arr[idx] = idx;
        tail++;
    }
    for (u32 i = 0; i < 8; i++) {
        u32 widx = tail & sq_mask;
        memzero(&sqes[widx], sizeof(struct io_uring_sqe));
        sqes[widx].opcode = IORING_OP_WRITE;
        sqes[widx].flags = IOSQE_IO_LINK;
        sqes[widx].fd = (i32)data_fd;
        sqes[widx].off = (u64)i * 16ULL;
        sqes[widx].addr = (u64)write_bufs[i];
        sqes[widx].len = 16;
        sqes[widx].user_data = 200 + i * 2;
        sq_arr[widx] = widx;
        tail++;

        u32 ridx = tail & sq_mask;
        memzero(&sqes[ridx], sizeof(struct io_uring_sqe));
        sqes[ridx].opcode = IORING_OP_READ;
        sqes[ridx].fd = (i32)data_fd;
        sqes[ridx].off = (u64)i * 16ULL;
        sqes[ridx].addr = (u64)read_bufs[i];
        sqes[ridx].len = 16;
        sqes[ridx].user_data = 200 + i * 2 + 1;
        sq_arr[ridx] = ridx;
        tail++;
    }

    /* Publish all 32 SQEs to SQPOLL thread with a single Release store! */
    __atomic_store_n(sq_tail, tail, __ATOMIC_RELEASE);

    /* Spin in pure Ring 3 on CQ tail until all 32 CQEs arrive — ZERO VM-exits! */
    u32 head = *cq_head;
    while ((__atomic_load_n(cq_tail, __ATOMIC_ACQUIRE) - head) < 32) {
        __asm__ volatile ("pause" ::: "memory");
    }

    /* Verify all 32 CQEs */
    u32 nop_ok = 0;
    u32 rw_ok = 0;
    for (u32 i = 0; i < 32; i++) {
        struct io_uring_cqe c = cqes[(head + i) & cq_mask];
        if (c.user_data >= 100 && c.user_data < 116) {
            if (c.res != 0) sys6(231, 20, 0, 0, 0, 0, 0);
            nop_ok++;
        } else if (c.user_data >= 200 && c.user_data < 216) {
            if (c.res != 16) sys6(231, 21, 0, 0, 0, 0, 0);
            rw_ok++;
        } else {
            sys6(231, 22, 0, 0, 0, 0, 0);
        }
    }
    __atomic_store_n(cq_head, head + 32, __ATOMIC_RELEASE);
    if (nop_ok != 16 || rw_ok != 16) sys6(231, 23, 0, 0, 0, 0, 0);

    /* Verify all 128 bytes read back match written blocks exactly */
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 16; j++) {
            if (read_bufs[i][j] != write_bufs[i][j]) sys6(231, 24, 0, 0, 0, 0, 0);
        }
    }

    /* Close ring + data file (2 syscalls) and exit (1 syscall) */
    sys6(3 /* close */, ring_fd, 0, 0, 0, 0, 0);
    sys6(3 /* close */, data_fd, 0, 0, 0, 0, 0);
    sys6(231 /* exit_group */, 0, 0, 0, 0, 0, 0);
}
"#,
    )
    .unwrap();

    let st = Command::new("gcc")
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-fno-stack-protector",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-o",
        ])
        .arg(&out_elf)
        .arg(&src_c)
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed on {}", src_c.display());

    let elf_bytes = std::fs::read(&out_elf).unwrap();
    let mut cfg = SandboxConfig::new(root.clone());
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = 16 * 1024 * 1024;
    cfg.allow_io_uring = true;

    let report = run_elf_with_ratchet(
        &elf_bytes,
        &["/bin/uring_sqpoll".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("live KVM SQPOLL zero-VM-exit test should succeed");

    assert_eq!(
        report.exit_code, 0,
        "SQPOLL guest failed at step {}",
        report.exit_code
    );
    let enter_calls = report
        .stats
        .syscall_counts
        .get(&SYS_IO_URING_ENTER)
        .copied()
        .unwrap_or(0);
    assert_eq!(
        enter_calls, 0,
        "expected ZERO io_uring_enter VM-exits during SQPOLL batch, got {enter_calls}"
    );
    assert_eq!(
        report.stats.syscall_counts.get(&SYS_IO_URING_SETUP),
        Some(&1)
    );
    // Exact lifetime syscalls: openat(1) + io_uring_setup(1) + mmap(3) + close(2) + exit_group(1) = 8
    // -> proves vmexit_count == 0 during the entire 32-op SQPOLL batch!
    assert_eq!(
        report.stats.total_syscalls, 8,
        "expected exactly 8 setup/teardown syscalls and 0 VM-exits during 32-op SQPOLL batch, got {:?}",
        report.stats.syscall_counts
    );

    // Verify all 128 bytes persisted to `/sqpoll.bin` on host!
    let disk = std::fs::read(root.join("sqpoll.bin")).unwrap();
    assert_eq!(disk.len(), 128);
    for i in 0..8usize {
        for j in 0..16usize {
            let expected = b'A' + (((i * 7 + j) % 26) as u8);
            assert_eq!(disk[i * 16 + j], expected);
        }
    }

    eprintln!(
        "[HYPERCAGE LIVE KVM SQPOLL] 32 ops (16 NOP + 8 WRITE->READ pairs = 128B) completed with io_uring_enter_calls={} batch_vmexits=0 total_lifecycle_syscalls={} exec={:.2}ms",
        enter_calls,
        report.stats.total_syscalls,
        report.exec_duration.as_secs_f64() * 1000.0
    );
}
