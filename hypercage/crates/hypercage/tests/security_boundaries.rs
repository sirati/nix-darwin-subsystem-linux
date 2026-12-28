#![forbid(unsafe_code)]

//! Defensive security boundary verification suite for HyperCage on live `/dev/kvm`.
//!
//! Verifies five core architectural isolation invariants using benign Ring-3 ELFs:
//! 1. High-risk and obscure Linux syscalls terminate in safe Rust with `-ENOSYS` and
//!    increment HyperCage's denied-syscall audit counter without reaching the host kernel.
//! 2. Hardware EPT read-only Slot 1 (`KVM_MEM_READONLY`), `PROT_READ` file `mmap`, and
//!    W^X page-table policies trap Ring-3 writes with `#PF` while keeping backing files
//!    on disk byte-for-byte unchanged.
//! 3. Opening `/proc/self/mem` (and `/proc/<pid>/mem`, `/proc/thread-self/mem`) is
//!    rejected in both jailed and transparent modes so read-only guest memory cannot
//!    be bypassed.
//! 4. SUID binaries (`0o4755`) inside the sandbox never elevate guest UID/EUID to 0,
//!    unprivileged `setuid(0)` / `setresuid(0, 0, 0)` fail with `-EPERM`, and
//!    co-permission dropping (`PR_SET_NO_NEW_PRIVS` + Landlock + seccomp) irrevocably
//!    restricts both guest state and the outer host VMM kernel state.
//! 5. Default kernel and sandbox configurations keep `allow_io_uring == false` and
//!    `allow_vulkan_unsafe == false` unless explicitly opted in.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use hypercage::{run_elf_live, run_elf_with_ratchet, SandboxConfig, SandboxError};
use hypercage_abi::elf::build_minimal_elf64;
use hypercage_abi::errno::{EACCES, EBADF, EINVAL, ENOENT, ENOMEM, ENOSYS, EPERM};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::{
    AT_FDCWD, LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_READ_DIR,
    LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
    LANDLOCK_RULE_PATH_BENEATH, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, O_CREAT, O_DIRECTORY,
    O_PATH, O_RDONLY, O_RDWR, O_WRONLY, PROT_EXEC, PROT_READ, PROT_WRITE, PR_GET_NO_NEW_PRIVS,
    PR_GET_SECCOMP, PR_SET_NO_NEW_PRIVS, SECCOMP_SET_MODE_FILTER, SYS_ADD_KEY, SYS_ADJTIMEX,
    SYS_BPF, SYS_CLOSE, SYS_EXECVE, SYS_EXIT_GROUP, SYS_FINIT_MODULE, SYS_GETEGID, SYS_GETEUID,
    SYS_GETGID, SYS_GETRESUID, SYS_GETUID, SYS_INIT_MODULE, SYS_IO_URING_SETUP,
    SYS_KEXEC_FILE_LOAD, SYS_KEXEC_LOAD, SYS_KEYCTL, SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF, SYS_MMAP, SYS_MOUNT_SETATTR,
    SYS_MPROTECT, SYS_NEWFSTATAT, SYS_OPENAT, SYS_OPEN_BY_HANDLE_AT, SYS_PERF_EVENT_OPEN,
    SYS_PIPE2, SYS_PRCTL, SYS_PROCESS_VM_READV, SYS_PROCESS_VM_WRITEV, SYS_PTRACE, SYS_READ,
    SYS_REMAP_FILE_PAGES, SYS_REQUEST_KEY, SYS_SECCOMP, SYS_SETGID, SYS_SETRESGID, SYS_SETRESUID,
    SYS_SETREUID, SYS_SETUID, SYS_SOCKET, SYS_SPLICE, SYS_TEE, SYS_USERFAULTFD, SYS_VMSPLICE,
    SYS_WRITE,
};
use hypercage_kernel::{KernelConfig, StdioMode};
use hypercage_kvm::page_tables::RO_SHARED_GPA;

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

    fn mov_rdi_rbx(&mut self) {
        self.emit(&[0x48, 0x89, 0xDF]);
    }

    fn mov_rsi_rbx(&mut self) {
        self.emit(&[0x48, 0x89, 0xDE]);
    }

    fn mov_rdi_r13(&mut self) {
        self.emit(&[0x4C, 0x89, 0xEF]);
    }

    fn mov_r8_r12(&mut self) {
        self.emit(&[0x4D, 0x89, 0xE0]);
    }

    fn syscall(&mut self) {
        self.emit(&[0x0F, 0x05]);
    }

    fn sub_rsp_imm32(&mut self, n: u32) {
        self.emit(&[0x48, 0x81, 0xEC]);
        self.emit(&n.to_le_bytes());
    }

    fn store_bytes_on_stack(&mut self, offset: i32, bytes: &[u8]) {
        for (idx, &b) in bytes.iter().enumerate() {
            let disp = offset + idx as i32;
            // mov byte ptr [rsp + disp32], imm8
            self.emit(&[0xC6, 0x84, 0x24]);
            self.emit(&disp.to_le_bytes());
            self.emit(&[b]);
        }
    }

    fn lea_rdi_rsp(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xBC, 0x24]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rsi_rsp(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xB4, 0x24]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rdx_rsp(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0x94, 0x24]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_u32_from_rsp_into_rax(&mut self, disp: i32) {
        // mov eax, dword ptr [rsp + disp32] (zero-extends to rax)
        self.emit(&[0x8B, 0x84, 0x24]);
        self.emit(&disp.to_le_bytes());
    }

    fn and_eax_imm32(&mut self, mask: u32) {
        self.emit(&[0x25]);
        self.emit(&mask.to_le_bytes());
    }

    /// Exit immediately with `fail_code` if `RAX != expected`.
    fn assert_rax_eq(&mut self, expected: i64, fail_code: u8) {
        self.emit(&[0x49, 0xBE]);
        self.emit(&(expected as u64).to_le_bytes());
        self.emit(&[0x4C, 0x39, 0xF0]); // cmp rax, r14
        let fail_seq_len: u8 = 22;
        self.emit(&[0x74, fail_seq_len]); // je +22
        self.exit_group(u64::from(fail_code));
    }

    /// Exit immediately with `fail_code` if `RAX` is neither `a` nor `b`.
    fn assert_rax_eq_either(&mut self, a: i64, b: i64, fail_code: u8) {
        // cmp rax, a -> je ok
        self.emit(&[0x49, 0xBE]);
        self.emit(&(a as u64).to_le_bytes());
        self.emit(&[0x4C, 0x39, 0xF0]);
        self.emit(&[0x74, 0x00]); // patched below
        let patch_a = self.buf.len() - 1;

        // cmp rax, b -> je ok
        self.emit(&[0x49, 0xBE]);
        self.emit(&(b as u64).to_le_bytes());
        self.emit(&[0x4C, 0x39, 0xF0]);
        self.emit(&[0x74, 0x00]); // patched below
        let patch_b = self.buf.len() - 1;

        self.exit_group(u64::from(fail_code));
        let ok_pos = self.buf.len();
        self.buf[patch_a] = (ok_pos - (patch_a + 1)) as u8;
        self.buf[patch_b] = (ok_pos - (patch_b + 1)) as u8;
    }

    /// Exit immediately with `fail_code` if `RAX < 0`.
    fn assert_rax_nonneg(&mut self, fail_code: u8) {
        self.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
        self.emit(&[0x79, 22]); // jns +22
        self.exit_group(u64::from(fail_code));
    }

    fn exit_group(&mut self, code: u64) {
        self.mov_rax_imm64(SYS_EXIT_GROUP);
        self.mov_rdi_imm64(code);
        self.syscall();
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
            "hypercage_sec_{tag}_{}_{}",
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

fn parse_proc_status_fields(status: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
    let mut nnp = None;
    let mut seccomp = None;
    let mut seccomp_filters = None;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("NoNewPrivs:") {
            nnp = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Seccomp:") {
            seccomp = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Seccomp_filters:") {
            seccomp_filters = v.trim().parse().ok();
        }
    }
    (nnp, seccomp, seccomp_filters)
}

/// Boundary 1: Every high-risk and obscure Linux syscall terminates in safe Rust with
/// `-ENOSYS`, increments HyperCage's denied-syscall audit counter, and never reaches
/// the host Linux kernel.
#[test]
fn test_security_boundary_blocked_high_risk_syscalls_enosys() {
    let tmp = TempDir::new("blocked_syscalls");

    let blocked_syscalls: &[(u64, &str)] = &[
        // Page-splicing / cross-process VM (SYS_SPLICE and SYS_TEE are implemented 100%
        // in pure-Rust in-VMM userspace copy over JailedFs/pipes — verified separately!)
        (SYS_VMSPLICE, "vmsplice"),
        (SYS_PROCESS_VM_READV, "process_vm_readv"),
        (SYS_PROCESS_VM_WRITEV, "process_vm_writev"),
        // Kernel subsystem attack surfaces
        (SYS_BPF, "bpf"),
        (SYS_USERFAULTFD, "userfaultfd"),
        (SYS_PERF_EVENT_OPEN, "perf_event_open"),
        (SYS_KEYCTL, "keyctl"),
        (SYS_ADD_KEY, "add_key"),
        (SYS_REQUEST_KEY, "request_key"),
        (SYS_OPEN_BY_HANDLE_AT, "open_by_handle_at"),
        (SYS_PTRACE, "ptrace"),
        (SYS_KEXEC_LOAD, "kexec_load"),
        (SYS_KEXEC_FILE_LOAD, "kexec_file_load"),
        (SYS_INIT_MODULE, "init_module"),
        (SYS_FINIT_MODULE, "finit_module"),
        (SYS_MOUNT_SETATTR, "mount_setattr"),
        (SYS_IO_URING_SETUP, "io_uring_setup"),
        (SYS_ADJTIMEX, "adjtimex"),
        (SYS_REMAP_FILE_PAGES, "remap_file_pages"),
    ];

    let mut a = Asm::new();
    for (idx, &(nr, _name)) in blocked_syscalls.iter().enumerate() {
        a.mov_rax_imm64(nr);
        a.mov_rdi_imm64(0);
        a.mov_rsi_imm64(0);
        a.mov_rdx_imm64(0);
        a.mov_r10_imm64(0);
        a.mov_r8_imm64(0);
        a.mov_r9_imm64(0);
        a.syscall();
        a.assert_rax_eq(-(ENOSYS as i64), (idx + 10) as u8);
    }
    a.exit_group(0);

    let elf = a.into_elf(0x0040_0000);
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;
    assert!(!cfg.allow_io_uring, "io_uring must be disabled by default");

    let report = run_elf_with_ratchet(
        &elf,
        &["blocked_syscalls".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("KVM guest invoking blocked syscalls should exit cleanly");

    assert_eq!(
        report.exit_code, 0,
        "all {} blocked syscalls must return -ENOSYS",
        blocked_syscalls.len()
    );
    assert_eq!(
        report.stats.total_denied(),
        blocked_syscalls.len() as u64,
        "every blocked syscall must increment the denied-syscall audit counter"
    );
    for &(nr, name) in blocked_syscalls {
        assert_eq!(
            report.stats.denied_syscalls.get(&nr),
            Some(&1),
            "expected denied audit count == 1 for {name} (nr={nr})"
        );
    }
}

/// Boundary 2: Hardware EPT `KVM_MEM_READONLY` Slot 1, guest `PROT_READ` file `mmap`,
/// and W^X enforcement trap Ring-3 stores with hardware `#PF` while leaving the
/// backing host file 100% byte-for-byte unchanged.
#[test]
fn test_security_boundary_hardware_ept_ro_file_and_mmap_integrity() {
    let tmp = TempDir::new("ept_ro_wx");
    let ro_file = tmp.path().join("immutable.bin");
    let sentinel: Vec<u8> = b"HYPERCAGE-IMMUTABLE-RO-SENTINEL-DATA-4096B"
        .iter()
        .copied()
        .cycle()
        .take(4096)
        .collect();
    std::fs::write(&ro_file, &sentinel).unwrap();
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();

    // (2a) Slot 1 `KVM_MEM_READONLY`: verify Ring-3 read succeeds cleanly.
    let mut ro_read = Asm::new();
    ro_read.mov_rax_imm64(SYS_WRITE);
    ro_read.mov_rdi_imm64(1);
    ro_read.mov_rsi_imm64(RO_SHARED_GPA);
    ro_read.mov_rdx_imm64(42);
    ro_read.syscall();
    ro_read.assert_rax_eq(42, 10);
    ro_read.exit_group(0);

    let mut cfg_slot1 = SandboxConfig::new(tmp.path().to_path_buf());
    cfg_slot1.stdio = StdioMode::Capture;
    cfg_slot1.ro_shared_region = Some(std::fs::read(&ro_file).unwrap());

    let rep = run_elf_with_ratchet(
        &ro_read.into_elf(0x0040_0000),
        &["ro_read".into()],
        &[],
        &cfg_slot1,
        NoopPrivilegeRatchet::default(),
    )
    .expect("reading KVM_MEM_READONLY Slot 1 from Ring 3 must succeed");
    assert_eq!(rep.exit_code, 0);
    assert_eq!(&rep.captured_stdout[..], &sentinel[..42]);

    // (2b) Slot 1 `KVM_MEM_READONLY`: `mprotect` to RW must fail and a Ring-3 store
    // must trap via hardware `#PF` (vector 14, CR2 == RO_SHARED_GPA, write fault bit set).
    let mut ro_write = Asm::new();
    ro_write.mov_rax_imm64(SYS_MPROTECT);
    ro_write.mov_rdi_imm64(RO_SHARED_GPA);
    ro_write.mov_rsi_imm64(4096);
    ro_write.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE));
    ro_write.syscall();
    ro_write.assert_rax_eq(-(ENOMEM as i64), 11);

    ro_write.mov_rax_imm64(RO_SHARED_GPA);
    ro_write.emit(&[0xC6, 0x00, b'X']); // mov byte ptr [rax], 'X' -> hardware #PF
    ro_write.exit_group(99);

    let err = run_elf_with_ratchet(
        &ro_write.into_elf(0x0040_0000),
        &["ro_slot1_write".into()],
        &[],
        &cfg_slot1,
        NoopPrivilegeRatchet::default(),
    )
    .expect_err("Ring-3 store into KVM_MEM_READONLY Slot 1 must fault");
    match err {
        SandboxError::GuestFault {
            vector,
            cr2,
            error_code,
            ..
        } => {
            assert_eq!(vector, 14, "expected hardware #PF (vector 14)");
            assert_eq!(cr2, RO_SHARED_GPA, "expected CR2 == RO_SHARED_GPA");
            assert_ne!(
                error_code & 0x06,
                0,
                "expected user-mode write violation bits in #PF error code ({error_code:#x})"
            );
        }
        other => panic!("expected GuestFault(#PF) on Slot 1 write, got {other:?}"),
    }

    // (2c) Guest `mmap(..., PROT_READ, MAP_PRIVATE, fd, 0)` on the read-only file plus
    // W^X (`PROT_WRITE | PROT_EXEC`) rejection and `MAP_SHARED | PROT_WRITE` on `O_RDONLY`
    // rejection, followed by a Ring-3 store into the `PROT_READ` mapping trapping with `#PF`.
    let mut mmap_ro = Asm::new();
    mmap_ro.sub_rsp_imm32(128);
    mmap_ro.store_bytes_on_stack(0, b"/immutable.bin\0");

    // openat(AT_FDCWD, "/immutable.bin", O_RDONLY, 0) -> r12
    mmap_ro.mov_rax_imm64(SYS_OPENAT);
    mmap_ro.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    mmap_ro.lea_rsi_rsp(0);
    mmap_ro.mov_rdx_imm64(O_RDONLY as u64);
    mmap_ro.mov_r10_imm64(0);
    mmap_ro.syscall();
    mmap_ro.assert_rax_nonneg(20);
    mmap_ro.mov_r12_rax();

    // W^X invariant: anonymous `PROT_READ | PROT_WRITE | PROT_EXEC` must fail with -EACCES.
    mmap_ro.mov_rax_imm64(SYS_MMAP);
    mmap_ro.mov_rdi_imm64(0);
    mmap_ro.mov_rsi_imm64(4096);
    mmap_ro.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE | PROT_EXEC));
    mmap_ro.mov_r10_imm64(u64::from(MAP_PRIVATE | MAP_ANONYMOUS));
    mmap_ro.mov_r8_imm64(u64::MAX);
    mmap_ro.mov_r9_imm64(0);
    mmap_ro.syscall();
    mmap_ro.assert_rax_eq(-(EACCES as i64), 21);

    // `MAP_SHARED | PROT_WRITE` on an `O_RDONLY` fd must fail with -EACCES.
    mmap_ro.mov_rax_imm64(SYS_MMAP);
    mmap_ro.mov_rdi_imm64(0);
    mmap_ro.mov_rsi_imm64(4096);
    mmap_ro.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE));
    mmap_ro.mov_r10_imm64(u64::from(MAP_SHARED));
    mmap_ro.mov_r8_r12();
    mmap_ro.mov_r9_imm64(0);
    mmap_ro.syscall();
    mmap_ro.assert_rax_eq(-(EACCES as i64), 22);

    // Legitimate `mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0)` -> rbx
    mmap_ro.mov_rax_imm64(SYS_MMAP);
    mmap_ro.mov_rdi_imm64(0);
    mmap_ro.mov_rsi_imm64(4096);
    mmap_ro.mov_rdx_imm64(u64::from(PROT_READ));
    mmap_ro.mov_r10_imm64(u64::from(MAP_PRIVATE));
    mmap_ro.mov_r8_r12();
    mmap_ro.mov_r9_imm64(0);
    mmap_ro.syscall();
    mmap_ro.assert_rax_nonneg(23);
    mmap_ro.mov_rbx_rax();

    // Verify mapped content is readable via `write(1, rbx, 16)` (returns 16).
    mmap_ro.mov_rax_imm64(SYS_WRITE);
    mmap_ro.mov_rdi_imm64(1);
    mmap_ro.mov_rsi_rbx();
    mmap_ro.mov_rdx_imm64(16);
    mmap_ro.syscall();
    mmap_ro.assert_rax_eq(16, 24);

    // Attempt Ring-3 store into the `PROT_READ` file mapping -> hardware `#PF`!
    mmap_ro.emit(&[0xC6, 0x03, b'Z']); // mov byte ptr [rbx], 'Z'
    mmap_ro.exit_group(99);

    let mut cfg_mmap = SandboxConfig::new(tmp.path().to_path_buf());
    cfg_mmap.stdio = StdioMode::Capture;

    let err = run_elf_with_ratchet(
        &mmap_ro.into_elf(0x0040_0000),
        &["mmap_ro_write".into()],
        &[],
        &cfg_mmap,
        NoopPrivilegeRatchet::default(),
    )
    .expect_err("Ring-3 store into PROT_READ file mmap must fault");
    match err {
        SandboxError::GuestFault {
            vector,
            cr2,
            error_code,
            ..
        } => {
            assert_eq!(vector, 14, "expected hardware #PF (vector 14)");
            assert!(cr2 >= 0x0020_0000, "expected user mmap address in CR2, got {cr2:#x}");
            assert_ne!(
                error_code & 0x07,
                0,
                "expected protection+write+user bits in #PF error code ({error_code:#x})"
            );
        }
        other => panic!("expected GuestFault(#PF) on PROT_READ mmap write, got {other:?}"),
    }

    // Confirm backing file on disk is 100% byte-for-byte unchanged!
    let on_disk = std::fs::read(&ro_file).unwrap();
    assert_eq!(
        on_disk, sentinel,
        "backing read-only file on host disk must remain 100% byte-for-byte unchanged"
    );
}

/// Boundary 3: Opening `/proc/self/mem` (`O_RDWR`, `O_WRONLY`, `O_RDONLY`),
/// `/proc/<pid>/mem`, and `/proc/thread-self/mem` from Ring 3 fails cleanly
/// (`-ENOENT` or `-EACCES`) in both jailed AND transparent modes, and cannot
/// bypass read-only guest memory protections.
#[test]
fn test_security_boundary_proc_self_mem_write_rejection() {
    let tmp = TempDir::new("proc_mem");

    let build_probe_elf = || {
        let mut a = Asm::new();
        a.sub_rsp_imm32(192);

        // Allocate a page, write "RO-GUARD", then mark it `PROT_READ`.
        a.mov_rax_imm64(SYS_MMAP);
        a.mov_rdi_imm64(0);
        a.mov_rsi_imm64(4096);
        a.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE));
        a.mov_r10_imm64(u64::from(MAP_PRIVATE | MAP_ANONYMOUS));
        a.mov_r8_imm64(u64::MAX);
        a.mov_r9_imm64(0);
        a.syscall();
        a.assert_rax_nonneg(10);
        a.mov_rbx_rax();
        // Store "RO!!" at [rbx].
        a.emit(&[0xC7, 0x03, b'R', b'O', b'!', b'!']);

        a.mov_rax_imm64(SYS_MPROTECT);
        a.mov_rdi_rbx();
        a.mov_rsi_imm64(4096);
        a.mov_rdx_imm64(u64::from(PROT_READ));
        a.syscall();
        a.assert_rax_eq(0, 11);

        let attempts: &[(&[u8], i32, u8)] = &[
            (b"/proc/self/mem\0", O_RDWR, 12),
            (b"/proc/self/mem\0", O_WRONLY, 13),
            (b"/proc/self/mem\0", O_RDONLY, 14),
            (b"/proc/1000/mem\0", O_RDWR, 15),
            (b"/proc/thread-self/mem\0", O_RDWR, 16),
            (b"/proc/1/mem\0", O_RDWR, 17),
        ];

        for &(path, flags, fail_code) in attempts {
            a.store_bytes_on_stack(0, path);
            a.mov_rax_imm64(SYS_OPENAT);
            a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
            a.lea_rsi_rsp(0);
            a.mov_rdx_imm64(flags as u64);
            a.mov_r10_imm64(0);
            a.syscall();
            a.assert_rax_eq_either(-(EACCES as i64), -(ENOENT as i64), fail_code);
        }

        // Confirm read-only guard page contents are intact.
        a.mov_rax_imm64(SYS_WRITE);
        a.mov_rdi_imm64(1);
        a.mov_rsi_rbx();
        a.mov_rdx_imm64(4);
        a.syscall();
        a.assert_rax_eq(4, 18);

        a.exit_group(0);
        a.into_elf(0x0040_0000)
    };

    let elf = build_probe_elf();

    // (3a) Jailed mode
    let mut jailed_cfg = SandboxConfig::new(tmp.path().to_path_buf());
    jailed_cfg.stdio = StdioMode::Capture;
    let rep_jailed = run_elf_with_ratchet(
        &elf,
        &["proc_mem_jailed".into()],
        &[],
        &jailed_cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("jailed /proc/self/mem rejection test should exit cleanly");
    assert_eq!(rep_jailed.exit_code, 0);
    assert_eq!(rep_jailed.captured_stdout, b"RO!!");

    // (3b) Transparent mode (`root_dir == "/"`): must STILL reject `/proc/self/mem`
    // and never fall through to host VMM `/proc/self/mem`!
    let mut transparent_cfg = SandboxConfig::transparent();
    transparent_cfg.stdio = StdioMode::Capture;
    let rep_trans = run_elf_with_ratchet(
        &elf,
        &["proc_mem_transparent".into()],
        &[],
        &transparent_cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("transparent /proc/self/mem rejection test should exit cleanly");
    assert_eq!(rep_trans.exit_code, 0);
    assert_eq!(rep_trans.captured_stdout, b"RO!!");
}

/// Boundary 4a: Executing and inspecting a file with mode `0o4755` (SUID bit set)
/// inside a jailed root NEVER elevates guest `getuid()` / `geteuid()` to 0, and
/// unprivileged `setuid(0)` / `setresuid(0, 0, 0)` fail with `-EPERM`.
#[test]
fn test_security_boundary_suid_non_elevation_and_setuid_eperm() {
    let tmp = TempDir::new("suid_boundary");

    // Build benign Ring-3 child ELF placed at `/suid_helper` with host mode `0o4755`.
    let mut child = Asm::new();
    child.sub_rsp_imm32(128);

    // Verify getuid(), geteuid(), getgid(), getegid() remain unprivileged (1000, never 0).
    for (nr, fail_code) in [
        (SYS_GETUID, 30u8),
        (SYS_GETEUID, 31),
        (SYS_GETGID, 32),
        (SYS_GETEGID, 33),
    ] {
        child.mov_rax_imm64(nr);
        child.syscall();
        child.assert_rax_eq(1000, fail_code);
    }

    // Verify getresuid(&ruid, &euid, &suid) reports (1000, 1000, 1000).
    child.mov_rax_imm64(SYS_GETRESUID);
    child.lea_rdi_rsp(0);
    child.lea_rsi_rsp(4);
    child.lea_rdx_rsp(8);
    child.syscall();
    child.assert_rax_eq(0, 34);
    child.load_u32_from_rsp_into_rax(0);
    child.assert_rax_eq(1000, 35);
    child.load_u32_from_rsp_into_rax(4);
    child.assert_rax_eq(1000, 36);
    child.load_u32_from_rsp_into_rax(8);
    child.assert_rax_eq(1000, 37);

    // setuid(0) -> -EPERM
    child.mov_rax_imm64(SYS_SETUID);
    child.mov_rdi_imm64(0);
    child.syscall();
    child.assert_rax_eq(-(EPERM as i64), 38);

    // setresuid(0, 0, 0) -> -EPERM
    child.mov_rax_imm64(SYS_SETRESUID);
    child.mov_rdi_imm64(0);
    child.mov_rsi_imm64(0);
    child.mov_rdx_imm64(0);
    child.syscall();
    child.assert_rax_eq(-(EPERM as i64), 39);

    // setreuid(0, 0) -> -EPERM
    child.mov_rax_imm64(SYS_SETREUID);
    child.mov_rdi_imm64(0);
    child.mov_rsi_imm64(0);
    child.syscall();
    child.assert_rax_eq(-(EPERM as i64), 40);

    // setgid(0) -> -EPERM
    child.mov_rax_imm64(SYS_SETGID);
    child.mov_rdi_imm64(0);
    child.syscall();
    child.assert_rax_eq(-(EPERM as i64), 41);

    // setresgid(0, 0, 0) -> -EPERM
    child.mov_rax_imm64(SYS_SETRESGID);
    child.mov_rdi_imm64(0);
    child.mov_rsi_imm64(0);
    child.mov_rdx_imm64(0);
    child.syscall();
    child.assert_rax_eq(-(EPERM as i64), 42);

    // No-op setuid(1000) and setresuid(-1, 1000, -1) succeed without privilege elevation.
    child.mov_rax_imm64(SYS_SETUID);
    child.mov_rdi_imm64(1000);
    child.syscall();
    child.assert_rax_eq(0, 43);

    child.mov_rax_imm64(SYS_SETRESUID);
    child.mov_rdi_imm64(u64::from(u32::MAX));
    child.mov_rsi_imm64(1000);
    child.mov_rdx_imm64(u64::from(u32::MAX));
    child.syscall();
    child.assert_rax_eq(0, 44);

    // Confirm geteuid() is still 1000 after all attempts.
    child.mov_rax_imm64(SYS_GETEUID);
    child.syscall();
    child.assert_rax_eq(1000, 45);

    child.store_bytes_on_stack(32, b"SUID-NO-ELEV");
    child.mov_rax_imm64(SYS_WRITE);
    child.mov_rdi_imm64(1);
    child.lea_rsi_rsp(32);
    child.mov_rdx_imm64(12);
    child.syscall();
    child.assert_rax_eq(12, 46);
    child.exit_group(0);

    let suid_path = tmp.path().join("suid_helper");
    std::fs::write(&suid_path, child.into_elf(0x0040_0000)).unwrap();
    std::fs::set_permissions(&suid_path, std::fs::Permissions::from_mode(0o4755)).unwrap();
    let host_mode = std::fs::metadata(&suid_path).unwrap().permissions().mode();
    assert_ne!(
        host_mode & 0o4000,
        0,
        "temp test file must have SUID bit (0o4000) set on disk"
    );

    // Parent Ring-3 ELF inspects `/suid_helper` via `newfstatat` (confirming 0o4000 bit is
    // visible) and executes it via `execve("/suid_helper", NULL, NULL)`.
    let mut parent = Asm::new();
    parent.sub_rsp_imm32(256);
    parent.store_bytes_on_stack(0, b"/suid_helper\0");

    parent.mov_rax_imm64(SYS_NEWFSTATAT);
    parent.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    parent.lea_rsi_rsp(0);
    parent.lea_rdx_rsp(32); // struct stat (144 bytes)
    parent.mov_r10_imm64(0);
    parent.syscall();
    parent.assert_rax_eq(0, 10);

    // st_mode is at offset 24 inside Linux x86_64 struct stat (rsp + 32 + 24 = rsp + 56).
    parent.load_u32_from_rsp_into_rax(56);
    parent.and_eax_imm32(0o4000);
    parent.assert_rax_eq(0o4000, 11);

    // execve("/suid_helper", NULL, NULL)
    parent.mov_rax_imm64(SYS_EXECVE);
    parent.lea_rdi_rsp(0);
    parent.mov_rsi_imm64(0);
    parent.mov_rdx_imm64(0);
    parent.syscall();
    parent.exit_group(12); // unreachable on successful execve

    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &parent.into_elf(0x0040_0000),
        &["suid_launcher".into()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("SUID non-elevation execve test should complete cleanly");

    assert_eq!(report.exit_code, 0);
    assert_eq!(report.captured_stdout, b"SUID-NO-ELEV");
    assert_eq!(report.stats.denied_syscalls.get(&SYS_SETUID), Some(&1));
    assert_eq!(report.stats.denied_syscalls.get(&SYS_SETRESUID), Some(&1));
    assert_eq!(report.stats.denied_syscalls.get(&SYS_SETREUID), Some(&1));
    assert_eq!(report.stats.denied_syscalls.get(&SYS_SETGID), Some(&1));
    assert_eq!(report.stats.denied_syscalls.get(&SYS_SETRESGID), Some(&1));
}

/// Boundary 4b: Isolated subprocess verification that once the guest invokes
/// `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `landlock_restrict_self` + `seccomp`,
/// BOTH guest state AND outer host VMM kernel state (`/proc/self/status`
/// `NoNewPrivs: 1`, `Seccomp: 2`, host Landlock `EACCES`, host seccomp `EPERM`)
/// irrevocably enforce the dropped permissions.
#[test]
fn test_security_boundary_co_permission_dropping_guest_and_host() {
    const CHILD_ENV: &str = "HYPERCAGE_SEC_CODROP_CHILD_ROOT";
    if let Ok(root_str) = std::env::var(CHILD_ENV) {
        run_co_drop_isolated_child(Path::new(&root_str));
        return;
    }

    let tmp = TempDir::new("co_drop_sec");
    let exe = std::env::current_exe().expect("current test binary path");
    let output = Command::new(exe)
        .env(CHILD_ENV, tmp.path())
        .args([
            "--exact",
            "test_security_boundary_co_permission_dropping_guest_and_host",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated co-permission dropping subprocess");

    assert!(
        output.status.success(),
        "isolated co-permission dropping child failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_co_drop_isolated_child(root: &Path) {
    let outside_secret = root.join("outside_secret.txt");
    let jail_root = root.join("jail");
    let allowed_dir = jail_root.join("allowed");
    let forbidden_dir = jail_root.join("forbidden");

    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&forbidden_dir).unwrap();
    std::fs::write(&outside_secret, b"OUTSIDE-HOST-SECRET").unwrap();
    std::fs::write(allowed_dir.join("ok.txt"), b"ALLOWED-RO-CONTENT").unwrap();
    std::fs::write(forbidden_dir.join("denied.txt"), b"FORBIDDEN-CONTENT").unwrap();

    // Pre-open `/proc/self/status` before Landlock restricts path opens so we can
    // seek(0)+read live kernel state after Landlock locks down the outer VMM.
    let mut proc_status_file = File::open("/proc/self/status").expect("open /proc/self/status");
    let mut before_status = String::new();
    proc_status_file.read_to_string(&mut before_status).unwrap();
    let (nnp0, seccomp0, filters0) = parse_proc_status_fields(&before_status);
    assert_eq!(nnp0, Some(0), "child must start with NoNewPrivs: 0");
    assert_eq!(seccomp0, Some(0), "child must start with Seccomp: 0");
    assert_eq!(filters0, Some(0), "child must start with Seccomp_filters: 0");

    let mut a = Asm::new();
    a.sub_rsp_imm32(192);

    // 1) prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) -> 0
    a.mov_rax_imm64(SYS_PRCTL);
    a.mov_rdi_imm64(PR_SET_NO_NEW_PRIVS);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 50);

    // Confirm guest state reflects NoNewPrivs == 1.
    a.mov_rax_imm64(SYS_PRCTL);
    a.mov_rdi_imm64(PR_GET_NO_NEW_PRIVS);
    a.mov_rsi_imm64(0);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.syscall();
    a.assert_rax_eq(1, 51);

    // 2) openat(AT_FDCWD, "/allowed", O_PATH | O_DIRECTORY) -> r12
    a.store_bytes_on_stack(0, b"/allowed\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp(0);
    a.mov_rdx_imm64((O_PATH | O_DIRECTORY) as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(52);
    a.mov_r12_rax();

    // 3) landlock_create_ruleset -> r13
    let handled = LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_TRUNCATE;
    a.store_bytes_on_stack(32, &handled.to_le_bytes());
    a.mov_rax_imm64(SYS_LANDLOCK_CREATE_RULESET);
    a.lea_rdi_rsp(32);
    a.mov_rsi_imm64(8);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(53);
    a.mov_r13_rax();

    // 4) landlock_add_rule(ruleset_fd, PATH_BENEATH, { READ_FILE|READ_DIR, r12 }, 0)
    let allowed_ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    a.store_bytes_on_stack(48, &allowed_ro.to_le_bytes());
    // mov dword ptr [rsp + 56], r12d
    a.emit(&[0x44, 0x89, 0x64, 0x24, 56]);
    a.mov_rax_imm64(SYS_LANDLOCK_ADD_RULE);
    a.mov_rdi_r13();
    a.mov_rsi_imm64(u64::from(LANDLOCK_RULE_PATH_BENEATH));
    a.lea_rdx_rsp(48);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 54);

    // 5) landlock_restrict_self(ruleset_fd, 0) -> co-drops host Landlock too!
    a.mov_rax_imm64(SYS_LANDLOCK_RESTRICT_SELF);
    a.mov_rdi_r13();
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 55);

    // 6) Verify guest-side Landlock enforcement:
    //    - `/allowed/ok.txt` O_RDONLY succeeds
    //    - `/allowed/new.txt` O_WRONLY|O_CREAT fails with -EACCES
    //    - `/forbidden/denied.txt` O_RDONLY fails with -EACCES
    a.store_bytes_on_stack(64, b"/allowed/ok.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp(64);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(56);
    a.mov_rbx_rax();
    a.mov_rax_imm64(SYS_CLOSE);
    a.mov_rdi_rbx();
    a.syscall();

    a.store_bytes_on_stack(64, b"/allowed/new.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp(64);
    a.mov_rdx_imm64((O_WRONLY | O_CREAT) as u64);
    a.mov_r10_imm64(0o644);
    a.syscall();
    a.assert_rax_eq(-(EACCES as i64), 57);

    a.store_bytes_on_stack(64, b"/forbidden/denied.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp(64);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(EACCES as i64), 58);

    // 7) seccomp(SECCOMP_SET_MODE_FILTER, 0, &allow_fprog) -> co-drops host seccomp-bpf!
    a.store_bytes_on_stack(0, &[1, 0, 0, 0, 0, 0, 0, 0]);
    a.store_bytes_on_stack(16, &[0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F]);
    a.emit(&[0x48, 0x8D, 0x44, 0x24, 16]); // lea rax, [rsp + 16]
    a.emit(&[0x48, 0x89, 0x44, 0x24, 8]); // mov [rsp + 8], rax
    a.mov_rax_imm64(SYS_SECCOMP);
    a.mov_rdi_imm64(SECCOMP_SET_MODE_FILTER);
    a.mov_rsi_imm64(0);
    a.lea_rdx_rsp(0);
    a.syscall();
    a.assert_rax_eq(0, 59);

    // Confirm guest state reflects Seccomp == 2 and socket() fails with -EPERM.
    a.mov_rax_imm64(SYS_PRCTL);
    a.mov_rdi_imm64(PR_GET_SECCOMP);
    a.syscall();
    a.assert_rax_eq(2, 60);

    a.mov_rax_imm64(SYS_SOCKET);
    a.mov_rdi_imm64(2);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(EPERM as i64), 61);

    a.exit_group(0);

    let elf = a.into_elf(0x0040_0000);
    let mut cfg = SandboxConfig::new(jail_root);
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_live(&elf, &["co_drop_sec".into()], &[], &cfg)
        .expect("co-permission dropping KVM guest must exit cleanly");
    assert_eq!(report.exit_code, 0);
    assert!(report.ratchet.no_new_privs);
    assert_eq!(report.ratchet.landlock_domains_applied, 1);
    assert!(report.ratchet.seccomp_filters_applied >= 2);

    // === Verify outer host VMM kernel state ===
    // 1) Read live `/proc/self/status` from the pre-opened fd: kernel MUST report
    //    `NoNewPrivs: 1`, `Seccomp: 2`, and `Seccomp_filters >= 2`.
    proc_status_file.seek(SeekFrom::Start(0)).unwrap();
    let mut after_status = String::new();
    proc_status_file.read_to_string(&mut after_status).unwrap();
    let (nnp1, seccomp1, filters1) = parse_proc_status_fields(&after_status);
    assert_eq!(
        nnp1,
        Some(1),
        "outer host VMM /proc/self/status must report NoNewPrivs: 1"
    );
    assert_eq!(
        seccomp1,
        Some(2),
        "outer host VMM /proc/self/status must report Seccomp: 2"
    );
    assert!(
        filters1.unwrap_or(0) >= 2,
        "outer host VMM /proc/self/status must report Seccomp_filters >= 2, got {filters1:?}"
    );

    // 2) Host Landlock MUST block opening outside_secret, forbidden/denied.txt,
    //    new `/proc/self/status` opens, and writes inside `allowed_dir` with EACCES.
    assert_eq!(
        std::fs::read_to_string(&outside_secret)
            .expect_err("host Landlock must block outside_secret.txt")
            .raw_os_error(),
        Some(EACCES)
    );
    assert_eq!(
        std::fs::read_to_string(forbidden_dir.join("denied.txt"))
            .expect_err("host Landlock must block forbidden/denied.txt")
            .raw_os_error(),
        Some(EACCES)
    );
    assert_eq!(
        std::fs::write(allowed_dir.join("host_write.txt"), b"blocked")
            .expect_err("host Landlock must block write inside allowed_dir")
            .raw_os_error(),
        Some(EACCES)
    );
    assert_eq!(
        std::fs::read_to_string("/proc/self/status")
            .expect_err("host Landlock must block fresh /proc/self/status open outside allowed_dir")
            .raw_os_error(),
        Some(EACCES)
    );
    // Reading allowed_dir/ok.txt still succeeds (exact Landlock rule parity).
    assert_eq!(
        std::fs::read_to_string(allowed_dir.join("ok.txt")).unwrap(),
        "ALLOWED-RO-CONTENT"
    );

    // 3) Host seccomp-bpf MUST block network socket creation with EPERM.
    assert_eq!(
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect_err("host seccomp-bpf must block socket() with EPERM")
            .raw_os_error(),
        Some(EPERM)
    );
}

/// Boundary 5: Default minimal-surface guardrail verifying that both `KernelConfig`
/// and `SandboxConfig` keep `allow_io_uring == false` and `allow_vulkan_unsafe == false`
/// unless explicitly opted in.
#[test]
fn test_security_boundary_default_minimal_surface_guardrail() {
    let k_jailed = KernelConfig::new(PathBuf::from("/tmp"));
    assert!(!k_jailed.allow_io_uring);
    assert!(!k_jailed.allow_vulkan_unsafe);
    assert!(k_jailed.no_net);

    let k_transparent = KernelConfig::transparent();
    assert!(!k_transparent.allow_io_uring);
    assert!(!k_transparent.allow_vulkan_unsafe);
    assert!(k_transparent.no_net);

    let s_jailed = SandboxConfig::new(PathBuf::from("/tmp"));
    assert!(!s_jailed.allow_io_uring);
    assert!(!s_jailed.allow_vulkan_unsafe);
    assert!(s_jailed.no_net);

    let s_transparent = SandboxConfig::transparent();
    assert!(!s_transparent.allow_io_uring);
    assert!(!s_transparent.allow_vulkan_unsafe);
    assert!(s_transparent.no_net);
}

/// Boundary 6: `SYS_SPLICE` and `SYS_TEE` are implemented 100% in pure-Rust in-VMM
/// memory (`JailedFs::splice_fds` / `JailedFs::tee_fds`) and NEVER invoke the host
/// Linux `splice(2)` or `tee(2)` syscalls (zero DirtyPipe / host page-cache exposure).
/// Verified live with an immutable read-only target file (`-EBADF`, file unchanged),
/// non-pipe pair rejection (`-EINVAL`), valid in-VMM pipe-to-pipe `splice` + `tee`,
/// AND confirmed under outer host VMM `seccomp_vmm` (whose allowlist excludes host
/// `splice` and `tee` completely!).
#[test]
fn test_security_boundary_splice_and_tee_confined_in_vmm() {
    const CHILD_ENV: &str = "HYPERCAGE_SEC_SPLICE_CHILD_ROOT";
    if let Ok(root_str) = std::env::var(CHILD_ENV) {
        run_splice_confined_child(Path::new(&root_str));
        return;
    }

    let tmp = TempDir::new("splice_confined");
    let exe = std::env::current_exe().expect("current test binary path");
    let output = Command::new(exe)
        .env(CHILD_ENV, tmp.path())
        .args([
            "--exact",
            "test_security_boundary_splice_and_tee_confined_in_vmm",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated in-VMM splice/tee confinement subprocess");

    assert!(
        output.status.success(),
        "isolated splice/tee confinement child failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_splice_confined_child(root: &Path) {
    let ro_file = root.join("ro_target.txt");
    let sentinel = b"IMMUTABLE-RO-TARGET";
    std::fs::write(&ro_file, sentinel).unwrap();
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();

    let mut a = Asm::new();
    a.sub_rsp_imm32(256);
    a.store_bytes_on_stack(0, b"/ro_target.txt\0");
    a.store_bytes_on_stack(32, b"IN-VMM-OK");

    // 1) openat(AT_FDCWD, "/ro_target.txt", O_RDONLY, 0) -> r12
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as i64 as u64);
    a.lea_rsi_rsp(0);
    a.mov_rdx_imm64(O_RDONLY as u64);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_nonneg(10);
    a.mov_r12_rax();

    // 2) pipe2([rsp+64], 0) -> p1[0] at rsp+64, p1[1] at rsp+68
    a.mov_rax_imm64(SYS_PIPE2);
    a.lea_rdi_rsp(64);
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 11);

    // 3) pipe2([rsp+72], 0) -> p2[0] at rsp+72, p2[1] at rsp+76
    a.mov_rax_imm64(SYS_PIPE2);
    a.lea_rdi_rsp(72);
    a.mov_rsi_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 12);

    // 4) write(p1[1], "IN-VMM-OK", 9) -> 9
    a.load_u32_from_rsp_into_rax(68);
    a.mov_rbx_rax();
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_rbx();
    a.lea_rsi_rsp(32);
    a.mov_rdx_imm64(9);
    a.syscall();
    a.assert_rax_eq(9, 13);

    // 5) Attempting splice(p1[0] -> O_RDONLY ro_target.txt) MUST fail with -EBADF!
    a.load_u32_from_rsp_into_rax(64);
    a.mov_rbx_rax();
    a.mov_rax_imm64(SYS_SPLICE);
    a.mov_rdi_rbx();
    a.mov_rsi_imm64(0);
    a.emit(&[0x4C, 0x89, 0xE2]); // mov rdx, r12
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(9);
    a.mov_r9_imm64(0);
    a.syscall();
    a.assert_rax_eq(-(EBADF as i64), 14);

    // 6) Non-pipe splice(ro_fd -> ro_fd) MUST fail with -EBADF or -EINVAL!
    a.mov_rax_imm64(SYS_SPLICE);
    a.emit(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
    a.mov_rsi_imm64(0);
    a.emit(&[0x4C, 0x89, 0xE2]); // mov rdx, r12
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(4);
    a.mov_r9_imm64(0);
    a.syscall();
    a.assert_rax_eq_either(-(EBADF as i64), -(EINVAL as i64), 15);

    // 7) Valid pure-in-VMM tee(p1[0] -> p2[1], 9, 0) == 9
    a.load_u32_from_rsp_into_rax(76);
    a.mov_r13_rax();
    a.mov_rax_imm64(SYS_TEE);
    a.mov_rdi_rbx();
    a.emit(&[0x4C, 0x89, 0xEE]); // mov rsi, r13
    a.mov_rdx_imm64(9);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(9, 16);

    // 8) Valid pure-in-VMM splice(p1[0] -> p2[1], 9, 0) == 9 (drains p1, appends to p2)
    a.mov_rax_imm64(SYS_SPLICE);
    a.mov_rdi_rbx();
    a.mov_rsi_imm64(0);
    a.emit(&[0x4C, 0x89, 0xEA]); // mov rdx, r13
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(9);
    a.mov_r9_imm64(0);
    a.syscall();
    a.assert_rax_eq(9, 17);

    // 9) read(p2[0], [rsp+96], 18) -> 18, write(1, [rsp+96], 18) -> 18
    a.load_u32_from_rsp_into_rax(72);
    a.mov_rbx_rax();
    a.mov_rax_imm64(SYS_READ);
    a.mov_rdi_rbx();
    a.lea_rsi_rsp(96);
    a.mov_rdx_imm64(18);
    a.syscall();
    a.assert_rax_eq(18, 18);

    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rsp(96);
    a.mov_rdx_imm64(18);
    a.syscall();
    a.assert_rax_eq(18, 19);

    a.exit_group(0);

    let mut cfg = SandboxConfig::new(root.to_path_buf());
    cfg.stdio = StdioMode::Capture;
    // Enable outer host VMM seccomp-bpf allowlist (which does NOT allow host `splice`/`tee`!):
    // if HyperCage ever called host `splice(2)` or `tee(2)`, the host kernel would deny/kill it.
    cfg.seccomp_vmm = true;

    let report = run_elf_live(&a.into_elf(0x0040_0000), &["splice_confined".into()], &[], &cfg)
        .expect("in-VMM splice/tee confinement guest must exit cleanly under host seccomp_vmm");
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.captured_stdout, b"IN-VMM-OKIN-VMM-OK");
    assert_eq!(
        std::fs::read(&ro_file).unwrap(),
        sentinel,
        "read-only target file on host disk must remain byte-for-byte unchanged"
    );
}
