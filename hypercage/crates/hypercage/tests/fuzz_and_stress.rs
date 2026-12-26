#![forbid(unsafe_code)]

//! Defensive Boundary Fuzzer & Concurrency Stress Suite (Wave 64-4 Milestone 6):
//! 1. Malformed & adversarial ELF64 header fuzzing (truncated, overlapping PT_LOAD,
//!    W+X segments, bogus entry/phoff/phentsize, integer overflows, 500+ deterministic mutations).
//! 2. Page-straddling, unmapped, supervisor-range, non-canonical, overflow, and read-only
//!    guest pointers passed to syscalls (`read`, `write`, `openat`, `statx`, `epoll_pwait`,
//!    `poll`, `futex`, `pipe2`, `rt_sigaction`, `uname`, `getcwd`, `getdents64`).
//! 3. Symlink escape & `..` traversal race stress against `JailedFs`.
//! 4. Concurrent `mprotect`/`munmap` vs active `SQPOLL` `hypercage-uring` workers AND
//!    multi-vCPU 4-thread `futex` stress on live `/dev/kvm`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hypercage::{run_elf_with_ratchet, SandboxConfig};
use hypercage_abi::elf::{
    build_minimal_elf64, build_minimal_elf64_aarch64, ElfError, ParsedElf, ELFCLASS64, ELFDATA2LSB,
    ELF_MAGIC, EM_X86_64, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD,
};
use hypercage_abi::errno::{EFAULT, EINVAL};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::structs::GuestRegs;
use hypercage_abi::syscall::{
    AT_FDCWD, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID,
    CLONE_SIGHAND, CLONE_THREAD, CLONE_VM, FUTEX_CMP_REQUEUE, FUTEX_PRIVATE_FLAG, FUTEX_WAIT,
    FUTEX_WAKE, MAP_ANONYMOUS, MAP_PRIVATE, O_RDONLY, PROT_READ, PROT_WRITE, SYS_CLONE,
    SYS_EPOLL_CREATE1, SYS_EPOLL_PWAIT, SYS_EXIT, SYS_EXIT_GROUP, SYS_FUTEX, SYS_GETCWD,
    SYS_GETDENTS64, SYS_LSEEK, SYS_MMAP, SYS_OPENAT, SYS_PIPE2, SYS_POLL, SYS_PREAD64, SYS_READ,
    SYS_RT_SIGACTION, SYS_STATX, SYS_UNAME, SYS_WRITE,
};
use hypercage_kernel::{
    load_elf64, GuestKernel, JailedFs, KernelConfig, LoadError, ProcSnapshot,
    SharedGuestRingMemory, StdioMode, SyscallOutcome,
};
use hypercage_kvm::page_tables::{RO_SHARED_GPA, USER_MIN_ADDR};
use hypercage_kvm::{KvmConfig, KvmVm};
use hypercage_uring::{
    IoUringEngine, IoUringParams, IoUringSqe, RingMemory, UringBackend, IORING_OP_NOP,
    IORING_OP_READ, IORING_OP_WRITE, IORING_SETUP_SQPOLL,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_fuzz_{tag}_{}_{}",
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

/// Deterministic XorShift64 PRNG for reproducible fuzz corpora.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Safe in-memory `GuestMemory` mock for high-throughput ELF loader & syscall boundary fuzzing.
struct MockMem {
    ram: Vec<u8>,
    ro_start: u64,
    ro_len: u64,
    fs_base: u64,
}

impl MockMem {
    fn new(size: usize) -> Self {
        Self {
            ram: vec![0u8; size],
            ro_start: RO_SHARED_GPA,
            ro_len: 4096,
            fs_base: 0,
        }
    }
}

impl GuestMemory for MockMem {
    fn ram_size(&self) -> u64 {
        self.ram.len() as u64
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        if buf.is_empty() {
            return Ok(());
        }
        if addr >= self.ro_start && addr < self.ro_start + self.ro_len {
            let end = addr
                .checked_add(buf.len() as u64)
                .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
            if end <= self.ro_start + self.ro_len {
                buf.fill(0xAA);
                return Ok(());
            }
            return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
        }
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
        }
        let start = usize::try_from(addr).map_err(|_| MemoryError::OutOfBounds {
            addr,
            len: buf.len(),
        })?;
        let end = start
            .checked_add(buf.len())
            .ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
        if end > self.ram.len() {
            return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
        }
        buf.copy_from_slice(&self.ram[start..end]);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        if addr >= self.ro_start && addr < self.ro_start + self.ro_len {
            return Err(MemoryError::ReadOnly { addr });
        }
        if addr < USER_MIN_ADDR {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            });
        }
        let start = usize::try_from(addr).map_err(|_| MemoryError::OutOfBounds {
            addr,
            len: data.len(),
        })?;
        let end = start
            .checked_add(data.len())
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            })?;
        if end > self.ram.len() {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            });
        }
        self.ram[start..end].copy_from_slice(data);
        Ok(())
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        if perms.write && perms.exec {
            return Err(MemoryError::WxViolation);
        }
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.ram.len() as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        Ok(())
    }

    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
            return Err(MemoryError::Unaligned { addr });
        }
        let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
            addr,
            len: len as usize,
        })?;
        if addr < USER_MIN_ADDR || end > self.ram.len() as u64 {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            });
        }
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.fs_base = base;
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.fs_base
    }
}

/// 1. Malformed/adversarial ELF64 header fuzzer: truncated, overlapping PT_LOAD W+X,
///    W+X segment flags, bogus entry/phoff/phentsize, integer overflows, and 500+ mutations.
#[test]
fn test_fuzz_malformed_and_adversarial_elf64_headers() {
    // (a) Truncated headers 0..64 bytes
    for len in 0..64 {
        let buf = vec![0u8; len];
        assert_eq!(ParsedElf::parse(&buf).unwrap_err(), ElfError::TooShort);
    }

    // (b) Explicit W+X segment (PF_R | PF_W | PF_X) must be rejected by loader.
    let mut wx_elf = build_minimal_elf64(&[0x90, 0x0F, 0x05], 0x0040_0000);
    wx_elf[64 + 4..64 + 8].copy_from_slice(&(PF_R | PF_W | PF_X).to_le_bytes());
    let mut mem = MockMem::new(16 * 1024 * 1024);
    assert!(matches!(
        load_elf64(&mut mem, &wx_elf, &[], &[], 1000, 1000),
        Err(LoadError::SegmentWxViolation { .. })
    ));

    // (c) Overlapping PT_LOAD segments sharing a page where one is RX and one is RW -> W^X rejection!
    let mut overlap_elf = vec![0u8; 0x2000];
    overlap_elf[0..4].copy_from_slice(&ELF_MAGIC);
    overlap_elf[4] = ELFCLASS64;
    overlap_elf[5] = ELFDATA2LSB;
    overlap_elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    overlap_elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    overlap_elf[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    overlap_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    overlap_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    overlap_elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    // Seg 0: RX at 0x0040_0000..0x0040_0800
    let ph0 = 64;
    overlap_elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    overlap_elf[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    overlap_elf[ph0 + 8..ph0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    overlap_elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    overlap_elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x800u64.to_le_bytes());
    overlap_elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x800u64.to_le_bytes());
    // Seg 1: RW at 0x0040_0800..0x0040_1000 (same 4 KiB page as Seg 0!)
    let ph1 = 64 + 56;
    overlap_elf[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    overlap_elf[ph1 + 4..ph1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    overlap_elf[ph1 + 8..ph1 + 16].copy_from_slice(&0x1800u64.to_le_bytes());
    overlap_elf[ph1 + 16..ph1 + 24].copy_from_slice(&0x0040_0800u64.to_le_bytes());
    overlap_elf[ph1 + 32..ph1 + 40].copy_from_slice(&0x800u64.to_le_bytes());
    overlap_elf[ph1 + 40..ph1 + 48].copy_from_slice(&0x800u64.to_le_bytes());
    assert!(matches!(
        load_elf64(&mut mem, &overlap_elf, &[], &[], 1000, 1000),
        Err(LoadError::SegmentWxViolation { .. })
    ));

    // (d) Integer overflow in p_vaddr + p_memsz and e_phoff + e_phnum * e_phentsize
    let mut ovf_vaddr = build_minimal_elf64(&[0x90], 0x0040_0000);
    ovf_vaddr[64 + 16..64 + 24].copy_from_slice(&(u64::MAX - 16).to_le_bytes());
    ovf_vaddr[64 + 40..64 + 48].copy_from_slice(&4096u64.to_le_bytes());
    assert_eq!(
        ParsedElf::parse(&ovf_vaddr).unwrap_err(),
        ElfError::SegmentOutOfBounds
    );

    let mut ovf_phoff = build_minimal_elf64(&[0x90], 0x0040_0000);
    ovf_phoff[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
    assert_eq!(
        ParsedElf::parse(&ovf_phoff).unwrap_err(),
        ElfError::ProgramHeaderOutOfBounds
    );

    let mut bad_phent = build_minimal_elf64(&[0x90], 0x0040_0000);
    bad_phent[54..56].copy_from_slice(&12u16.to_le_bytes());
    assert_eq!(
        ParsedElf::parse(&bad_phent).unwrap_err(),
        ElfError::ProgramHeaderOutOfBounds
    );

    // (e) Supervisor-range p_vaddr (< USER_MIN_ADDR) rejected by guest memory bounds.
    let sup_elf = build_minimal_elf64(&[0x90, 0x0F, 0x05], 0x0000_3000);
    assert!(load_elf64(&mut mem, &sup_elf, &[], &[], 1000, 1000).is_err());

    // (f) 500 deterministic random mutations of valid x86_64 and AArch64 ELF64 binaries — zero panics!
    let base_x86 = build_minimal_elf64(&[0x0F, 0x05, 0x90, 0x90, 0x0F, 0x05], 0x0040_0000);
    let base_arm = build_minimal_elf64_aarch64(&[0x01, 0x00, 0x00, 0xD4], 0x0040_0000);
    let mut rng = Rng(0xC0FF_EE12_3456_789A);
    for i in 0..500 {
        let mut mutated = if i % 2 == 0 {
            base_x86.clone()
        } else {
            base_arm.clone()
        };
        let n_flips = (rng.next() % 8) as usize + 1;
        for _ in 0..n_flips {
            let idx = (rng.next() as usize) % mutated.len();
            mutated[idx] ^= (rng.next() & 0xFF) as u8;
        }
        if rng.next().is_multiple_of(5) {
            let new_len = (rng.next() as usize) % mutated.len();
            mutated.truncate(new_len);
        }
        let _ = ParsedElf::parse(&mutated);
        let _ = ParsedElf::parse_aarch64(&mutated);
        let _ = load_elf64(&mut mem, &mutated, &[], &[], 1000, 1000);
    }
}

/// 2. Page-straddling, unmapped, supervisor, non-canonical, overflow, and read-only
///    guest pointers passed to syscalls must cleanly return `-EFAULT` / `-EINVAL` with zero panics.
#[test]
fn test_defensive_bad_guest_pointers_return_efault() {
    let tmp = TempDir::new("bad_ptrs");
    std::fs::write(tmp.path().join("sample.txt"), b"hello world").unwrap();

    let mut mem = MockMem::new(16 * 1024 * 1024);
    let elf = build_minimal_elf64(&[0x0F, 0x05], 0x0040_0000);
    let loaded = load_elf64(&mut mem, &elf, &["/bin/fuzz".into()], &[], 1000, 1000).unwrap();
    let cfg = KernelConfig::new(tmp.path().to_path_buf());
    let mut kernel =
        GuestKernel::new(cfg, &loaded, StdioMode::Capture, NoopPrivilegeRatchet::default())
            .unwrap();

    // Open a readable file and an epoll fd to exercise read/statx/epoll_pwait/getdents64.
    let valid_path_addr = 0x0050_0000u64;
    mem.map_pages(valid_path_addr, 4096, PagePerms::USER_RW).unwrap();
    mem.write_bytes(valid_path_addr, b"/sample.txt\0").unwrap();
    let file_fd = match kernel.handle_syscall(
        &mut mem,
        &GuestRegs {
            rax: SYS_OPENAT,
            rdi: AT_FDCWD as u64,
            rsi: valid_path_addr,
            rdx: O_RDONLY as u64,
            ..Default::default()
        },
    ) {
        SyscallOutcome::Continue(fd) if fd >= 3 => fd as u64,
        other => panic!("unexpected openat outcome: {other:?}"),
    };

    let epfd = match kernel.handle_syscall(
        &mut mem,
        &GuestRegs {
            rax: SYS_EPOLL_CREATE1,
            rdi: 0,
            ..Default::default()
        },
    ) {
        SyscallOutcome::Continue(fd) if fd >= 3 => fd as u64,
        other => panic!("unexpected epoll_create1 outcome: {other:?}"),
    };

    let ram_end = mem.ram_size();
    // Ensure the last byte of RAM is non-NUL so a C-string read at `ram_end - 1`
    // genuinely straddles the end of guest RAM instead of terminating as `""`.
    mem.write_bytes(ram_end - 1, b"A").unwrap();
    let bad_ptrs: [u64; 8] = [
        0,                            // NULL
        0x1000,                       // supervisor GDT
        0x3000,                       // supervisor trampoline
        ram_end - 1,                  // straddling end of guest RAM
        ram_end + 0x1000,             // past end of guest RAM
        u64::MAX - 4,                 // integer wraparound
        0xFFFF_8000_0000_0000,        // non-canonical kernel address
        RO_SHARED_GPA,                // hardware read-only slot
    ];

    for &bad in &bad_ptrs {
        // write(1, bad, 16) -> EFAULT (except RO_SHARED_GPA is readable!)
        let w = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_WRITE,
                rdi: 1,
                rsi: bad,
                rdx: 16,
                ..Default::default()
            },
        );
        if bad != RO_SHARED_GPA {
            assert_eq!(w, SyscallOutcome::Continue(-(EFAULT as i64)), "write({bad:#x})");
        }

        // Rewind file_fd to offset 0 so every bad pointer hits the guest-memory write path.
        let _ = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_LSEEK,
                rdi: file_fd,
                rsi: 0,
                rdx: 0,
                ..Default::default()
            },
        );
        // read(file_fd, bad, 16) -> EFAULT (even on RO_SHARED_GPA because read writes to guest buffer!)
        let r = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_READ,
                rdi: file_fd,
                rsi: bad,
                rdx: 16,
                ..Default::default()
            },
        );
        assert_eq!(r, SyscallOutcome::Continue(-(EFAULT as i64)), "read({bad:#x})");

        // pread64(file_fd, bad, 16, 0) -> EFAULT
        let pr = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_PREAD64,
                rdi: file_fd,
                rsi: bad,
                rdx: 16,
                r10: 0,
                ..Default::default()
            },
        );
        assert_eq!(pr, SyscallOutcome::Continue(-(EFAULT as i64)), "pread64({bad:#x})");

        // openat(AT_FDCWD, bad, O_RDONLY, 0) -> EFAULT
        if bad != RO_SHARED_GPA {
            let o = kernel.handle_syscall(
                &mut mem,
                &GuestRegs {
                    rax: SYS_OPENAT,
                    rdi: AT_FDCWD as u64,
                    rsi: bad,
                    rdx: O_RDONLY as u64,
                    ..Default::default()
                },
            );
            assert_eq!(o, SyscallOutcome::Continue(-(EFAULT as i64)), "openat({bad:#x})");
        }

        // statx(AT_FDCWD, valid_path, 0, 0, bad) -> EFAULT
        let sx = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_STATX,
                rdi: AT_FDCWD as u64,
                rsi: valid_path_addr,
                rdx: 0,
                r10: 0,
                r8: bad,
                ..Default::default()
            },
        );
        assert_eq!(sx, SyscallOutcome::Continue(-(EFAULT as i64)), "statx({bad:#x})");

        // uname(bad) -> EFAULT
        let un = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_UNAME,
                rdi: bad,
                ..Default::default()
            },
        );
        assert_eq!(un, SyscallOutcome::Continue(-(EFAULT as i64)), "uname({bad:#x})");

        // getcwd(bad, 64) -> EFAULT
        let cw = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_GETCWD,
                rdi: bad,
                rsi: 64,
                ..Default::default()
            },
        );
        assert_eq!(cw, SyscallOutcome::Continue(-(EFAULT as i64)), "getcwd({bad:#x})");

        // pipe2(bad, 0) -> EFAULT
        let pp = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_PIPE2,
                rdi: bad,
                rsi: 0,
                ..Default::default()
            },
        );
        assert_eq!(pp, SyscallOutcome::Continue(-(EFAULT as i64)), "pipe2({bad:#x})");

        // rt_sigaction(10, 0, bad, 8) -> 0 when oldact==NULL (POSIX no-op), EFAULT for all non-zero bad ptrs!
        let sa = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_RT_SIGACTION,
                rdi: 10,
                rsi: 0,
                rdx: bad,
                r10: 8,
                ..Default::default()
            },
        );
        if bad == 0 {
            assert_eq!(sa, SyscallOutcome::Continue(0), "rt_sigaction(NULL, NULL)");
        } else {
            assert_eq!(sa, SyscallOutcome::Continue(-(EFAULT as i64)), "rt_sigaction({bad:#x})");
        }

        // futex(bad, FUTEX_WAIT, 0, 0) -> EFAULT or EINVAL (if unaligned)
        if bad != RO_SHARED_GPA {
            let fx = kernel.handle_syscall(
                &mut mem,
                &GuestRegs {
                    rax: SYS_FUTEX,
                    rdi: bad,
                    rsi: u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                    rdx: 0,
                    ..Default::default()
                },
            );
            assert!(
                fx == SyscallOutcome::Continue(-(EFAULT as i64))
                    || fx == SyscallOutcome::Continue(-(EINVAL as i64)),
                "futex({bad:#x}) returned {fx:?}"
            );
        }

        // poll(bad, 1, 0) -> EFAULT (except RO_SHARED_GPA is readable)
        if bad != RO_SHARED_GPA {
            let pl = kernel.handle_syscall(
                &mut mem,
                &GuestRegs {
                    rax: SYS_POLL,
                    rdi: bad,
                    rsi: 1,
                    rdx: 0,
                    ..Default::default()
                },
            );
            assert_eq!(pl, SyscallOutcome::Continue(-(EFAULT as i64)), "poll({bad:#x})");
        }

        // epoll_pwait(epfd, bad, 4, 0, 0, 8) -> returns 0 (no ready events) or EFAULT for NULL
        let ep = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_EPOLL_PWAIT,
                rdi: epfd,
                rsi: bad,
                rdx: 4,
                r10: 0,
                ..Default::default()
            },
        );
        if bad == 0 {
            assert_eq!(ep, SyscallOutcome::Continue(-(EFAULT as i64)));
        }

        // getdents64(file_fd, bad, 64) -> error (ENOTDIR or EFAULT), never panic
        let gd = kernel.handle_syscall(
            &mut mem,
            &GuestRegs {
                rax: SYS_GETDENTS64,
                rdi: file_fd,
                rsi: bad,
                rdx: 64,
                ..Default::default()
            },
        );
        assert!(matches!(gd, SyscallOutcome::Continue(v) if v < 0));
    }
}

/// 3. Symlink escape & `..` traversal race stress against `JailedFs`.
#[test]
fn test_jailed_fs_symlink_escape_and_dotdot_race_stress() {
    let tmp = TempDir::new("symlink_race");
    let safe_file = tmp.path().join("safe.txt");
    std::fs::write(&safe_file, b"SAFE-IN-JAIL").unwrap();
    let link_path = tmp.path().join("race_link");
    std::os::unix::fs::symlink(&safe_file, &link_path).unwrap();

    let fs = JailedFs::new(tmp.path(), true, &[], StdioMode::Capture).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let escapes = Arc::new(AtomicUsize::new(0));

    let stop_bg = Arc::clone(&stop);
    let link_bg = link_path.clone();
    let safe_bg = safe_file.clone();
    let flipper = thread::spawn(move || {
        let mut toggle = false;
        while !stop_bg.load(Ordering::Acquire) {
            let tmp_link = link_bg.with_extension("tmp");
            let _ = std::fs::remove_file(&tmp_link);
            let target: &Path = if toggle {
                Path::new("/etc/passwd")
            } else {
                &safe_bg
            };
            if std::os::unix::fs::symlink(target, &tmp_link).is_ok() {
                let _ = std::fs::rename(&tmp_link, &link_bg);
            }
            toggle = !toggle;
        }
    });

    let snap = ProcSnapshot {
        pid: 1000,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        umask: 0o022,
        exe_path: "/bin/fuzz".to_string(),
        comm: "fuzz".to_string(),
        cmdline: vec!["fuzz".to_string()],
        cap_effective: 0,
        cap_permitted: 0,
        cap_inheritable: 0,
        cap_bounding: 0,
        no_new_privs: false,
        seccomp_mode: 0,
        seccomp_filters: 0,
        fd_count: 3,
        open_fds: Vec::new(),
        maps_text: String::new(),
        vm_size_kb: 0,
        ..ProcSnapshot::default()
    };

    let adversarial_paths = [
        "/race_link",
        "/../../../../etc/passwd",
        "/./../..//etc/hosts",
        "/race_link/../../etc/passwd",
        "../../../../../../../etc/passwd",
    ];

    let mut fs_local = fs;
    for iter in 0..600 {
        let p = adversarial_paths[iter % adversarial_paths.len()];
        if let Ok(fd) = fs_local.openat(AT_FDCWD, p, O_RDONLY, &snap) {
            let mut buf = [0u8; 64];
            if let Ok(n) = fs_local.read(fd, &mut buf) {
                let content = String::from_utf8_lossy(&buf[..n]);
                if content.contains("root:") || content.contains("localhost") {
                    escapes.fetch_add(1, Ordering::SeqCst);
                }
            }
            let _ = fs_local.close(fd);
        }
    }

    stop.store(true, Ordering::Release);
    flipper.join().unwrap();
    assert_eq!(
        escapes.load(Ordering::SeqCst),
        0,
        "JailedFs must NEVER allow symlink race or dotdot traversal to escape jail root"
    );
}

/// Minimal safe `UringBackend` serving `IORING_OP_READ` / `IORING_OP_WRITE` for SQPOLL concurrency stress.
struct StressUringBackend;

impl UringBackend for StressUringBackend {
    fn read(&self, _fd: i32, _offset: Option<u64>, buf: &mut [u8]) -> Result<usize, i32> {
        buf.fill(0x5A);
        Ok(buf.len())
    }

    fn write(&self, _fd: i32, _offset: Option<u64>, data: &[u8]) -> Result<usize, i32> {
        Ok(data.len())
    }
}

/// 4A. Concurrent `mprotect`/`munmap`/`mmap` page-table updates vs active `SQPOLL`
///     `hypercage-uring` workers sharing live `KvmVm` guest RAM — zero panics, zero UB!
#[test]
fn test_concurrent_mprotect_munmap_vs_active_sqpoll_uring() {
    let mut vm = KvmVm::new(KvmConfig {
        ram_size: 16 * 1024 * 1024,
        ro_shared_region: None,
    })
    .expect("KVM VM init failed");

    let ring_base = 0x0040_0000u64;
    let sqes_base = 0x0040_4000u64;
    let target_buf = 0x0050_0000u64;
    vm.map_pages(ring_base, 4 * 4096, PagePerms::USER_RW).unwrap();
    vm.map_pages(sqes_base, 4 * 4096, PagePerms::USER_RW).unwrap();
    vm.map_pages(target_buf, 4 * 4096, PagePerms::USER_RW).unwrap();

    let shared_mem = vm.shared_memory().unwrap();
    let ring_mem: Arc<dyn RingMemory> = Arc::new(SharedGuestRingMemory::new(Arc::clone(&shared_mem)));
    let backend = Arc::new(StressUringBackend);

    let params = IoUringParams {
        flags: IORING_SETUP_SQPOLL,
        sq_thread_idle: 50,
        ..Default::default()
    };
    let engine = Arc::new(IoUringEngine::new(32, &params, backend).unwrap());
    let encoded_params = engine.encode_params();
    let decoded_params = IoUringParams::decode(&encoded_params).unwrap();
    engine
        .record_mmap(
            hypercage_abi::syscall::IORING_OFF_SQ_RING,
            ring_base,
            Arc::clone(&ring_mem),
        )
        .unwrap();
    engine
        .record_mmap(
            hypercage_abi::syscall::IORING_OFF_SQES,
            sqes_base,
            Arc::clone(&ring_mem),
        )
        .unwrap();

    // Producer thread submits 120 IORING_OP_READ/WRITE/NOP SQEs into live SQPOLL ring.
    let stop = Arc::new(AtomicBool::new(false));
    let completed = Arc::new(AtomicUsize::new(0));
    let shared_prod = Arc::clone(&shared_mem);
    let engine_prod = Arc::clone(&engine);
    let comp_bg = Arc::clone(&completed);
    let sq_ring_entries = decoded_params.sq_entries;
    let sq_tail_off = ring_base + u64::from(decoded_params.sq_off.tail);
    let sq_array_off = ring_base + u64::from(decoded_params.sq_off.array);
    let cq_head_off = ring_base + u64::from(decoded_params.cq_off.head);
    let cq_tail_off = ring_base + u64::from(decoded_params.cq_off.tail);

    let producer = thread::spawn(move || {
        let mut sq_tail = 0u32;

        for i in 0..120u32 {
            let idx = sq_tail & (sq_ring_entries - 1);
            let sqe = IoUringSqe {
                opcode: match i % 3 {
                    0 => IORING_OP_NOP,
                    1 => IORING_OP_READ,
                    _ => IORING_OP_WRITE,
                },
                fd: 3,
                addr: target_buf + u64::from((i % 4) * 4096),
                len: 64,
                user_data: u64::from(i + 1),
                ..Default::default()
            };
            let _ = shared_prod.write_bytes(sqes_base + u64::from(idx) * 64, &sqe.encode(false));
            let _ = shared_prod.atomic_store_u32(
                sq_array_off + u64::from(idx) * 4,
                idx,
                Ordering::Release,
            );
            sq_tail = sq_tail.wrapping_add(1);
            let _ = shared_prod.atomic_store_u32(sq_tail_off, sq_tail, Ordering::Release);
            let _ = engine_prod.enter(0, 0, 0);

            let cq_t = shared_prod
                .atomic_load_u32(cq_tail_off, Ordering::Acquire)
                .unwrap_or(0);
            let cq_h = shared_prod
                .atomic_load_u32(cq_head_off, Ordering::Acquire)
                .unwrap_or(0);
            if cq_t != cq_h {
                comp_bg.fetch_add(cq_t.wrapping_sub(cq_h) as usize, Ordering::Relaxed);
                let _ = shared_prod.atomic_store_u32(cq_head_off, cq_t, Ordering::Release);
            }
            thread::sleep(Duration::from_micros(50));
        }
    });

    // Main thread concurrently hammers `mprotect` (RO <-> RW) and `munmap`/`mmap` on target_buf!
    for round in 0..100 {
        let perms = if round % 2 == 0 {
            PagePerms::USER_RO
        } else {
            PagePerms::USER_RW
        };
        vm.map_pages(target_buf, 4 * 4096, perms).unwrap();
        if round % 5 == 0 {
            vm.unmap_pages(target_buf + 4096, 4096).unwrap();
            vm.map_pages(target_buf + 4096, 4096, PagePerms::USER_RW).unwrap();
        }
        thread::sleep(Duration::from_micros(60));
    }

    stop.store(true, Ordering::Release);
    producer.join().unwrap();
    engine.shutdown();
}

/// 4B. Live `/dev/kvm` 4-vCPU concurrent `futex` + `FUTEX_CMP_REQUEUE` + `clear_child_tid` stress test.
#[test]
fn test_live_kvm_4vcpu_concurrent_futex_and_requeue_stress() {
    let tmp = TempDir::new("4vcpu_stress");
    let mut code = Vec::new();
    let emit = |buf: &mut Vec<u8>, b: &[u8]| buf.extend_from_slice(b);
    let mov64 = |buf: &mut Vec<u8>, op: &[u8], v: u64| {
        buf.extend_from_slice(op);
        buf.extend_from_slice(&v.to_le_bytes());
    };
    let patch32 = |buf: &mut Vec<u8>, p: usize| {
        let target = buf.len();
        let rel = (target as isize - (p as isize + 4)) as i32;
        buf[p..p + 4].copy_from_slice(&rel.to_le_bytes());
    };

    // Allocate 64 KiB shared arena in RBX:
    //   [rbx + 0x00..0x10]: child_tid[0..4] (4 x u32 for clear_child_tid join)
    //   [rbx + 0x10]: requeue_src (u32, initially 0)
    //   [rbx + 0x14]: requeue_dst (u32, initially 0)
    //   [rbx + 0x18]: parked_count (u32)
    //   [rbx + 0x1C]: total_increments (u32 — each of 4 workers increments 250 times = 1000!)
    //   [rbx + 0x2000 + i*0x2000]: worker stacks
    mov64(&mut code, &[0x48, 0xB8], SYS_MMAP);
    mov64(&mut code, &[0x48, 0xBF], 0);
    mov64(&mut code, &[0x48, 0xBE], 65536);
    mov64(&mut code, &[0x48, 0xBA], u64::from(PROT_READ | PROT_WRITE));
    mov64(&mut code, &[0x49, 0xBA], u64::from(MAP_PRIVATE | MAP_ANONYMOUS));
    mov64(&mut code, &[0x49, 0xB8], u64::MAX);
    mov64(&mut code, &[0x49, 0xB9], 0);
    emit(&mut code, &[0x0F, 0x05]);
    emit(&mut code, &[0x48, 0x89, 0xC3]); // mov rbx, rax

    let clone_flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_SETTID
        | CLONE_CHILD_CLEARTID;

    // Loop i = 0..4 in r12 spawning 4 worker vCPUs!
    mov64(&mut code, &[0x49, 0xBC], 0); // r12 = 0
    let spawn_loop = code.len();
    // rsi = rbx + 0x4000 + r12 * 0x2000
    emit(&mut code, &[0x4C, 0x89, 0xE6]); // mov rsi, r12
    emit(&mut code, &[0x48, 0xC1, 0xE6, 13]); // shl rsi, 13 (8192)
    emit(&mut code, &[0x48, 0x8D, 0xB4, 0x33, 0x00, 0x40, 0x00, 0x00]); // lea rsi, [rbx+rsi+0x4000]
    // rdx = r10 = rbx + r12 * 4
    emit(&mut code, &[0x4A, 0x8D, 0x14, 0xA3]); // lea rdx, [rbx + r12*4]
    emit(&mut code, &[0x49, 0x89, 0xD2]); // mov r10, rdx
    mov64(&mut code, &[0x48, 0xBF], clone_flags);
    mov64(&mut code, &[0x48, 0xB8], SYS_CLONE);
    emit(&mut code, &[0x0F, 0x05]);
    emit(&mut code, &[0x48, 0x85, 0xC0]); // test rax, rax
    emit(&mut code, &[0x0F, 0x85, 0, 0, 0, 0]); // jne parent_next
    let jne_parent = code.len() - 4;

    // === WORKER BODY ===
    // 1. Atomic increment parked_count ([rbx + 0x18]) and wake main.
    emit(&mut code, &[0xF0, 0x83, 0x43, 0x18, 0x01]);
    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    emit(&mut code, &[0x48, 0x8D, 0x7B, 0x18]);
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x48, 0xBA], 1);
    emit(&mut code, &[0x0F, 0x05]);

    // 2. Park on requeue_src ([rbx + 0x10]) while == 0 (main will FUTEX_CMP_REQUEUE us to requeue_dst!).
    let park_loop = code.len();
    emit(&mut code, &[0x8B, 0x43, 0x10]); // mov eax, [rbx+0x10]
    emit(&mut code, &[0x85, 0xC0]);
    emit(&mut code, &[0x0F, 0x85, 0, 0, 0, 0]);
    let jnz_unparked = code.len() - 4;
    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    emit(&mut code, &[0x48, 0x8D, 0x7B, 0x10]);
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x48, 0xBA], 0);
    mov64(&mut code, &[0x49, 0xBA], 0);
    emit(&mut code, &[0x0F, 0x05]);
    let rel_park = (park_loop as isize - (code.len() as isize + 5)) as i32;
    emit(&mut code, &[0xE9]);
    emit(&mut code, &rel_park.to_le_bytes());
    patch32(&mut code, jnz_unparked);

    // 3. Hammer shared atomic counter [rbx + 0x1C] 250 times concurrently across all 4 vCPUs!
    mov64(&mut code, &[0x49, 0xBD], 250); // r13 = 250
    let inc_loop = code.len();
    emit(&mut code, &[0xF0, 0x83, 0x43, 0x1C, 0x01]); // lock add dword ptr [rbx+0x1C], 1
    emit(&mut code, &[0x49, 0xFF, 0xCD]); // dec r13
    let rel_inc = (inc_loop as isize - (code.len() as isize + 6)) as i32;
    emit(&mut code, &[0x0F, 0x85]);
    emit(&mut code, &rel_inc.to_le_bytes());

    // 4. Exit worker thread (triggers clear_child_tid = 0 + futex wake!).
    mov64(&mut code, &[0x48, 0xB8], SYS_EXIT);
    mov64(&mut code, &[0x48, 0xBF], 0);
    emit(&mut code, &[0x0F, 0x05]);

    // === PARENT NEXT ===
    patch32(&mut code, jne_parent);
    emit(&mut code, &[0x49, 0xFF, 0xC4]); // inc r12
    emit(&mut code, &[0x49, 0x83, 0xFC, 4]); // cmp r12, 4
    let rel_spawn = (spawn_loop as isize - (code.len() as isize + 6)) as i32;
    emit(&mut code, &[0x0F, 0x8C]);
    emit(&mut code, &rel_spawn.to_le_bytes());

    // Wait until all 4 workers reached parked_count == 4.
    let wait_park = code.len();
    emit(&mut code, &[0x8B, 0x43, 0x18]);
    emit(&mut code, &[0x83, 0xF8, 4]);
    emit(&mut code, &[0x0F, 0x84, 0, 0, 0, 0]);
    let je_all_parked = code.len() - 4;
    emit(&mut code, &[0x89, 0xC2]); // mov edx, eax
    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    emit(&mut code, &[0x48, 0x8D, 0x7B, 0x18]);
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x49, 0xBA], 0);
    emit(&mut code, &[0x0F, 0x05]);
    let rel_wp = (wait_park as isize - (code.len() as isize + 5)) as i32;
    emit(&mut code, &[0xE9]);
    emit(&mut code, &rel_wp.to_le_bytes());
    patch32(&mut code, je_all_parked);

    // Release gate: set requeue_src = 1, wake 1 + requeue remaining to requeue_dst, then wake requeue_dst!
    emit(&mut code, &[0xC7, 0x43, 0x10, 1, 0, 0, 0]); // mov dword ptr [rbx+0x10], 1
    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    emit(&mut code, &[0x48, 0x8D, 0x7B, 0x10]); // uaddr = requeue_src
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x48, 0xBA], 1); // nr_wake = 1
    mov64(&mut code, &[0x49, 0xBA], 4); // nr_requeue = 4
    emit(&mut code, &[0x4C, 0x8D, 0x43, 0x14]); // uaddr2 = requeue_dst
    mov64(&mut code, &[0x49, 0xB9], 1); // val3 = expected (1)
    emit(&mut code, &[0x0F, 0x05]);

    // Wake all workers requeued onto requeue_dst ([rbx + 0x14]) AND any stragglers on requeue_src!
    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    emit(&mut code, &[0x48, 0x8D, 0x7B, 0x14]);
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x48, 0xBA], 4);
    emit(&mut code, &[0x0F, 0x05]);

    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    emit(&mut code, &[0x48, 0x8D, 0x7B, 0x10]);
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x48, 0xBA], 4);
    emit(&mut code, &[0x0F, 0x05]);

    // Join all 4 workers via clear_child_tid slots [rbx + 0..16]!
    mov64(&mut code, &[0x49, 0xBC], 0); // r12 = 0
    let join_loop = code.len();
    let join_spin = code.len();
    emit(&mut code, &[0x42, 0x8B, 0x04, 0xA3]); // mov eax, [rbx + r12*4]
    emit(&mut code, &[0x85, 0xC0]);
    emit(&mut code, &[0x0F, 0x84, 0, 0, 0, 0]);
    let je_this_joined = code.len() - 4;
    emit(&mut code, &[0x89, 0xC2]); // mov edx, eax
    emit(&mut code, &[0x4A, 0x8D, 0x3C, 0xA3]); // lea rdi, [rbx + r12*4]
    mov64(&mut code, &[0x48, 0xB8], SYS_FUTEX);
    mov64(&mut code, &[0x48, 0xBE], u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    mov64(&mut code, &[0x49, 0xBA], 0);
    emit(&mut code, &[0x0F, 0x05]);
    let rel_js = (join_spin as isize - (code.len() as isize + 5)) as i32;
    emit(&mut code, &[0xE9]);
    emit(&mut code, &rel_js.to_le_bytes());
    patch32(&mut code, je_this_joined);
    emit(&mut code, &[0x49, 0xFF, 0xC4]); // inc r12
    emit(&mut code, &[0x49, 0x83, 0xFC, 4]);
    let rel_jl = (join_loop as isize - (code.len() as isize + 6)) as i32;
    emit(&mut code, &[0x0F, 0x8C]);
    emit(&mut code, &rel_jl.to_le_bytes());

    // Verify total_increments ([rbx + 0x1C]) == 1000!
    emit(&mut code, &[0x8B, 0x43, 0x1C]);
    emit(&mut code, &[0x3D]);
    emit(&mut code, &1000u32.to_le_bytes()); // cmp eax, 1000
    emit(&mut code, &[0x0F, 0x84, 0, 0, 0, 0]);
    let je_1000 = code.len() - 4;
    mov64(&mut code, &[0x48, 0xB8], SYS_EXIT_GROUP);
    mov64(&mut code, &[0x48, 0xBF], 99);
    emit(&mut code, &[0x0F, 0x05]);
    patch32(&mut code, je_1000);

    mov64(&mut code, &[0x48, 0xB8], SYS_EXIT_GROUP);
    mov64(&mut code, &[0x48, 0xBF], 0);
    emit(&mut code, &[0x0F, 0x05]);

    let elf = build_minimal_elf64(&code, 0x0040_0000);
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &elf,
        &["/bin/stress4".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("4-vCPU futex stress failed");

    assert_eq!(
        report.exit_code, 0,
        "4-vCPU concurrent futex/requeue stress failed (expected 1000 atomic increments)"
    );
}
