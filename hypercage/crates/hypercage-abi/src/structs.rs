//! Safe-Rust Linux x86_64 ABI structs with explicit byte serialization
//! (zero `unsafe` transmutes or raw pointer casts).

/// General-purpose registers passed across the KVM <-> kernel boundary.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GuestRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

impl GuestRegs {
    /// Linux x86_64 syscall number (`RAX`).
    #[inline]
    pub const fn syscall_nr(&self) -> u64 {
        self.rax
    }

    /// Linux x86_64 syscall 6 arguments (`RDI, RSI, RDX, R10, R8, R9`).
    #[inline]
    pub const fn syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }
}

/// Linux `struct iovec` (16 bytes on x86_64).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxIovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

impl LinuxIovec {
    pub const SIZE: usize = 16;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            iov_base: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            iov_len: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }
}

/// Linux x86_64 `struct msghdr` (56 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxMsghdr {
    pub msg_name: u64,
    pub msg_namelen: u32,
    pub msg_iov: u64,
    pub msg_iovlen: u64,
    pub msg_control: u64,
    pub msg_controllen: u64,
    pub msg_flags: i32,
}

impl LinuxMsghdr {
    pub const SIZE: usize = 56;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            msg_name: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            msg_namelen: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            // 12..16 padding
            msg_iov: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            msg_iovlen: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            msg_control: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            msg_controllen: u64::from_le_bytes(b[40..48].try_into().unwrap()),
            msg_flags: i32::from_le_bytes(b[48..52].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.msg_name.to_le_bytes());
        out[8..12].copy_from_slice(&self.msg_namelen.to_le_bytes());
        out[16..24].copy_from_slice(&self.msg_iov.to_le_bytes());
        out[24..32].copy_from_slice(&self.msg_iovlen.to_le_bytes());
        out[32..40].copy_from_slice(&self.msg_control.to_le_bytes());
        out[40..48].copy_from_slice(&self.msg_controllen.to_le_bytes());
        out[48..52].copy_from_slice(&self.msg_flags.to_le_bytes());
        out
    }
}

/// Linux `struct timespec` (16 bytes on x86_64).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl LinuxTimespec {
    pub const SIZE: usize = 16;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            tv_sec: i64::from_le_bytes(b[0..8].try_into().unwrap()),
            tv_nsec: i64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.tv_nsec.to_le_bytes());
        out
    }
}

/// Linux `struct itimerspec` (32 bytes: `it_interval` + `it_value`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxItimerspec {
    pub it_interval: LinuxTimespec,
    pub it_value: LinuxTimespec,
}

impl LinuxItimerspec {
    pub const SIZE: usize = 32;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            it_interval: LinuxTimespec::from_bytes(b[0..16].try_into().unwrap()),
            it_value: LinuxTimespec::from_bytes(b[16..32].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..16].copy_from_slice(&self.it_interval.to_bytes());
        out[16..32].copy_from_slice(&self.it_value.to_bytes());
        out
    }
}

/// Linux `struct pollfd` (8 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxPollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

impl LinuxPollFd {
    pub const SIZE: usize = 8;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            fd: i32::from_le_bytes(b[0..4].try_into().unwrap()),
            events: i16::from_le_bytes(b[4..6].try_into().unwrap()),
            revents: i16::from_le_bytes(b[6..8].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.fd.to_le_bytes());
        out[4..6].copy_from_slice(&self.events.to_le_bytes());
        out[6..8].copy_from_slice(&self.revents.to_le_bytes());
        out
    }
}

/// Linux `struct epoll_event`: 12 bytes packed on x86_64 (`events: u32`, `data: u64`),
/// 16 bytes naturally aligned on AArch64 (`events: u32`, `pad: u32`, `data: u64`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxEpollEvent {
    pub events: u32,
    pub data: u64,
}

impl LinuxEpollEvent {
    pub const SIZE: usize = 12;
    pub const SIZE_X86_64: usize = 12;
    pub const SIZE_AARCH64: usize = 16;

    pub const fn size_for_arch(arch: crate::hypervisor::Arch) -> usize {
        match arch {
            crate::hypervisor::Arch::X86_64 => Self::SIZE_X86_64,
            crate::hypervisor::Arch::Aarch64 => Self::SIZE_AARCH64,
        }
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            events: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            data: u64::from_le_bytes(b[4..12].try_into().unwrap()),
        }
    }

    pub fn from_bytes_aarch64(b: &[u8; Self::SIZE_AARCH64]) -> Self {
        Self {
            events: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            // 4..8: 4-byte natural alignment padding on AArch64
            data: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }

    pub fn from_slice_for_arch(arch: crate::hypervisor::Arch, slice: &[u8]) -> Option<Self> {
        match arch {
            crate::hypervisor::Arch::X86_64 => {
                let arr: &[u8; Self::SIZE_X86_64] = slice.get(..Self::SIZE_X86_64)?.try_into().ok()?;
                Some(Self::from_bytes(arr))
            }
            crate::hypervisor::Arch::Aarch64 => {
                let arr: &[u8; Self::SIZE_AARCH64] =
                    slice.get(..Self::SIZE_AARCH64)?.try_into().ok()?;
                Some(Self::from_bytes_aarch64(arr))
            }
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.events.to_le_bytes());
        out[4..12].copy_from_slice(&self.data.to_le_bytes());
        out
    }

    pub fn to_bytes_aarch64(&self) -> [u8; Self::SIZE_AARCH64] {
        let mut out = [0u8; Self::SIZE_AARCH64];
        out[0..4].copy_from_slice(&self.events.to_le_bytes());
        out[8..16].copy_from_slice(&self.data.to_le_bytes());
        out
    }

    pub fn encode_for_arch(&self, arch: crate::hypervisor::Arch, out: &mut [u8; 16]) -> usize {
        match arch {
            crate::hypervisor::Arch::X86_64 => {
                let raw = self.to_bytes();
                out[..Self::SIZE_X86_64].copy_from_slice(&raw);
                Self::SIZE_X86_64
            }
            crate::hypervisor::Arch::Aarch64 => {
                *out = self.to_bytes_aarch64();
                Self::SIZE_AARCH64
            }
        }
    }
}

/// Linux x86_64 `struct kernel_sigaction` (32 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSigAction {
    pub sa_handler: u64,
    pub sa_flags: u64,
    pub sa_restorer: u64,
    pub sa_mask: u64,
}

impl LinuxSigAction {
    pub const SIZE: usize = 32;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            sa_handler: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            sa_flags: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            sa_restorer: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            sa_mask: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.sa_handler.to_le_bytes());
        out[8..16].copy_from_slice(&self.sa_flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.sa_restorer.to_le_bytes());
        out[24..32].copy_from_slice(&self.sa_mask.to_le_bytes());
        out
    }
}

/// Linux x86_64 `siginfo_t` (128 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub si_pid: i32,
    pub si_uid: u32,
    pub si_status: i32,
    /// Faulting address (`_sifields._sigfault.si_addr`, bytes 16..24) for `SIGSEGV`/`SIGBUS`/`SIGFPE`/`SIGILL`.
    pub si_addr: Option<u64>,
    /// Optional RT/sigqueue `union sigval` (`_sifields._rt.si_sigval`, bytes 24..32).
    pub si_value: Option<u64>,
    /// Optional `SIGSYS` (`SECCOMP_RET_TRAP`) `_sifields._sigsys` payload:
    /// `(si_call_addr, si_syscall, si_arch)` serialized at bytes 16..24, 24..28, 28..32.
    pub si_sigsys: Option<(u64, i32, u32)>,
}

impl LinuxSigInfo {
    pub const SIZE: usize = 128;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.si_signo.to_le_bytes());
        out[4..8].copy_from_slice(&self.si_errno.to_le_bytes());
        out[8..12].copy_from_slice(&self.si_code.to_le_bytes());
        // 12..16: x86_64/arm64 64-bit alignment padding before _sifields union
        if let Some((call_addr, syscall_nr, arch)) = self.si_sigsys {
            out[16..24].copy_from_slice(&call_addr.to_le_bytes());
            out[24..28].copy_from_slice(&syscall_nr.to_le_bytes());
            out[28..32].copy_from_slice(&arch.to_le_bytes());
        } else if let Some(addr) = self.si_addr {
            out[16..24].copy_from_slice(&addr.to_le_bytes());
        } else {
            out[16..20].copy_from_slice(&self.si_pid.to_le_bytes());
            out[20..24].copy_from_slice(&self.si_uid.to_le_bytes());
            if let Some(val) = self.si_value {
                out[24..32].copy_from_slice(&val.to_le_bytes());
            } else {
                out[24..28].copy_from_slice(&self.si_status.to_le_bytes());
            }
        }
        out
    }
}

/// Linux `struct signalfd_siginfo` (128 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
}

impl LinuxSignalfdSiginfo {
    pub const SIZE: usize = 128;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.ssi_signo.to_le_bytes());
        out[4..8].copy_from_slice(&self.ssi_errno.to_le_bytes());
        out[8..12].copy_from_slice(&self.ssi_code.to_le_bytes());
        out[12..16].copy_from_slice(&self.ssi_pid.to_le_bytes());
        out[16..20].copy_from_slice(&self.ssi_uid.to_le_bytes());
        out
    }
}

/// Linux x86_64 `struct ucontext` (304 bytes matching `arch/x86/include/uapi/asm/ucontext.h`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxUcontextX86_64 {
    pub regs: GuestRegs,
    pub err: u64,
    pub trapno: u64,
    pub oldmask: u64,
    pub cr2: u64,
}

impl LinuxUcontextX86_64 {
    pub const SIZE: usize = 304;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        // uc_flags (0..8), uc_link (8..16), uc_stack (16..40) = 0
        // uc_mcontext (sigcontext) at offset 40:
        b[40..48].copy_from_slice(&self.regs.r8.to_le_bytes());
        b[48..56].copy_from_slice(&self.regs.r9.to_le_bytes());
        b[56..64].copy_from_slice(&self.regs.r10.to_le_bytes());
        b[64..72].copy_from_slice(&self.regs.r11.to_le_bytes());
        b[72..80].copy_from_slice(&self.regs.r12.to_le_bytes());
        b[80..88].copy_from_slice(&self.regs.r13.to_le_bytes());
        b[88..96].copy_from_slice(&self.regs.r14.to_le_bytes());
        b[96..104].copy_from_slice(&self.regs.r15.to_le_bytes());
        b[104..112].copy_from_slice(&self.regs.rdi.to_le_bytes());
        b[112..120].copy_from_slice(&self.regs.rsi.to_le_bytes());
        b[120..128].copy_from_slice(&self.regs.rbp.to_le_bytes());
        b[128..136].copy_from_slice(&self.regs.rbx.to_le_bytes());
        b[136..144].copy_from_slice(&self.regs.rdx.to_le_bytes());
        b[144..152].copy_from_slice(&self.regs.rax.to_le_bytes());
        b[152..160].copy_from_slice(&self.regs.rcx.to_le_bytes());
        b[160..168].copy_from_slice(&self.regs.rsp.to_le_bytes());
        b[168..176].copy_from_slice(&self.regs.rip.to_le_bytes());
        b[176..184].copy_from_slice(&self.regs.rflags.to_le_bytes());
        // cs=0x2b, gs=0, fs=0, ss=0x23
        b[184..186].copy_from_slice(&0x002Bu16.to_le_bytes());
        b[190..192].copy_from_slice(&0x0023u16.to_le_bytes());
        // err (192..200), trapno (200..208), oldmask (208..216), cr2 (216..224)
        b[192..200].copy_from_slice(&self.err.to_le_bytes());
        b[200..208].copy_from_slice(&self.trapno.to_le_bytes());
        b[208..216].copy_from_slice(&self.oldmask.to_le_bytes());
        b[216..224].copy_from_slice(&self.cr2.to_le_bytes());
        // uc_sigmask at 296..304
        b[296..304].copy_from_slice(&self.oldmask.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let regs = GuestRegs {
            r8: u64_at(40),
            r9: u64_at(48),
            r10: u64_at(56),
            r11: u64_at(64),
            r12: u64_at(72),
            r13: u64_at(80),
            r14: u64_at(88),
            r15: u64_at(96),
            rdi: u64_at(104),
            rsi: u64_at(112),
            rbp: u64_at(120),
            rbx: u64_at(128),
            rdx: u64_at(136),
            rax: u64_at(144),
            rcx: u64_at(152),
            rsp: u64_at(160),
            rip: u64_at(168),
            rflags: u64_at(176),
        };
        Self {
            regs,
            err: u64_at(192),
            trapno: u64_at(200),
            oldmask: u64_at(296),
            cr2: u64_at(216),
        }
    }
}

/// Linux AArch64 `struct ucontext` + `struct sigcontext` + `struct fpsimd_context`
/// (`arch/arm64/include/uapi/asm/ucontext.h` and `sigcontext.h`, 1024-byte frame).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxUcontextAarch64 {
    pub regs: crate::hypervisor::Aarch64Regs,
    pub simd: crate::hypervisor::Aarch64SimdRegs,
    pub fault_address: u64,
    pub oldmask: u64,
}

impl LinuxUcontextAarch64 {
    /// Fixed serialized size: 176B header (`uc_flags`, `uc_link`, `uc_stack`, `uc_sigmask`,
    /// padding to 16B alignment) + 272B `sigcontext` (`fault_address`, `regs[31]`, `sp`, `pc`,
    /// `pstate`) + 528B `fpsimd_context` + 8B end terminator, rounded to 1024B.
    pub const SIZE: usize = 1024;
    pub const UC_SIGMASK_OFF: usize = 40;
    pub const UC_MCONTEXT_OFF: usize = 176;
    pub const MCONTEXT_RESERVED_OFF: usize = 176 + 272; // 448 (16-byte aligned)
    pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
    pub const FPSIMD_SIZE: u32 = 528; // 8B header + 4B fpsr + 4B fpcr + 32*16B vregs

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        // uc_sigmask at offset 40..48 (first 8 bytes of 128-byte sigset_t)
        b[Self::UC_SIGMASK_OFF..Self::UC_SIGMASK_OFF + 8]
            .copy_from_slice(&self.oldmask.to_le_bytes());
        let mc = Self::UC_MCONTEXT_OFF;
        b[mc..mc + 8].copy_from_slice(&self.fault_address.to_le_bytes());
        for i in 0..31 {
            let off = mc + 8 + i * 8;
            b[off..off + 8].copy_from_slice(&self.regs.x[i].to_le_bytes());
        }
        b[mc + 256..mc + 264].copy_from_slice(&self.regs.sp.to_le_bytes());
        b[mc + 264..mc + 272].copy_from_slice(&self.regs.pc.to_le_bytes());
        b[mc + 272..mc + 280].copy_from_slice(&self.regs.pstate.to_le_bytes());
        // 8 bytes padding so `__reserved` starts 16-byte aligned at mc + 288 (464).
        let fp = mc + 288;
        b[fp..fp + 4].copy_from_slice(&Self::FPSIMD_MAGIC.to_le_bytes());
        b[fp + 4..fp + 8].copy_from_slice(&Self::FPSIMD_SIZE.to_le_bytes());
        b[fp + 8..fp + 12].copy_from_slice(&self.simd.fpsr.to_le_bytes());
        b[fp + 12..fp + 16].copy_from_slice(&self.simd.fpcr.to_le_bytes());
        for i in 0..32 {
            let off = fp + 16 + i * 16;
            b[off..off + 16].copy_from_slice(&self.simd.vregs[i].to_le_bytes());
        }
        // End-of-records marker (magic = 0, size = 0) at fp + 528 is already zeroed.
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE], tpidr_el0: u64) -> Self {
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let oldmask = u64_at(Self::UC_SIGMASK_OFF);
        let mc = Self::UC_MCONTEXT_OFF;
        let fault_address = u64_at(mc);
        let mut x = [0u64; 31];
        for (i, slot) in x.iter_mut().enumerate() {
            *slot = u64_at(mc + 8 + i * 8);
        }
        let regs = crate::hypervisor::Aarch64Regs {
            x,
            sp: u64_at(mc + 256),
            pc: u64_at(mc + 264),
            pstate: u64_at(mc + 272),
            tpidr_el0,
        };
        let mut simd = crate::hypervisor::Aarch64SimdRegs::default();
        let fp = mc + 288;
        if u32_at(fp) == Self::FPSIMD_MAGIC && u32_at(fp + 4) == Self::FPSIMD_SIZE {
            simd.fpsr = u32_at(fp + 8);
            simd.fpcr = u32_at(fp + 12);
            for i in 0..32 {
                let off = fp + 16 + i * 16;
                simd.vregs[i] = u128::from_le_bytes(b[off..off + 16].try_into().unwrap());
            }
        }
        Self {
            regs,
            simd,
            fault_address,
            oldmask,
        }
    }
}

/// Linux `struct new_utsname` (6 * 65 = 390 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxUtsname {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domainname: [u8; 65],
}

impl LinuxUtsname {
    pub const SIZE: usize = 390;

    pub fn hypercage_default() -> Self {
        Self::with_uts("hypercage", "(none)")
    }

    pub fn with_uts(nodename: &str, domainname: &str) -> Self {
        Self::with_uts_for_arch(nodename, domainname, crate::hypervisor::Arch::X86_64)
    }

    pub fn with_uts_for_arch(
        nodename: &str,
        domainname: &str,
        arch: crate::hypervisor::Arch,
    ) -> Self {
        Self {
            sysname: copy_cstr65("Linux"),
            nodename: copy_cstr65(nodename),
            release: copy_cstr65("6.18.0-hypercage"),
            version: copy_cstr65("#1 HyperCage Rust Sandbox"),
            machine: copy_cstr65(arch.uname_machine()),
            domainname: copy_cstr65(domainname),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..65].copy_from_slice(&self.sysname);
        out[65..130].copy_from_slice(&self.nodename);
        out[130..195].copy_from_slice(&self.release);
        out[195..260].copy_from_slice(&self.version);
        out[260..325].copy_from_slice(&self.machine);
        out[325..390].copy_from_slice(&self.domainname);
        out
    }
}

fn copy_cstr65(s: &str) -> [u8; 65] {
    let mut out = [0u8; 65];
    let bytes = s.as_bytes();
    let n = bytes.len().min(64);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Linux x86_64 `struct stat` (144 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
}

impl LinuxStat {
    pub const SIZE: usize = 144;
    pub const SIZE_X86_64: usize = 144;
    pub const SIZE_AARCH64: usize = 128;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.st_dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.st_ino.to_le_bytes());
        b[16..24].copy_from_slice(&self.st_nlink.to_le_bytes());
        b[24..28].copy_from_slice(&self.st_mode.to_le_bytes());
        b[28..32].copy_from_slice(&self.st_uid.to_le_bytes());
        b[32..36].copy_from_slice(&self.st_gid.to_le_bytes());
        b[36..40].copy_from_slice(&self.pad0.to_le_bytes());
        b[40..48].copy_from_slice(&self.st_rdev.to_le_bytes());
        b[48..56].copy_from_slice(&self.st_size.to_le_bytes());
        b[56..64].copy_from_slice(&self.st_blksize.to_le_bytes());
        b[64..72].copy_from_slice(&self.st_blocks.to_le_bytes());
        b[72..80].copy_from_slice(&self.st_atime.to_le_bytes());
        b[80..88].copy_from_slice(&self.st_atime_nsec.to_le_bytes());
        b[88..96].copy_from_slice(&self.st_mtime.to_le_bytes());
        b[96..104].copy_from_slice(&self.st_mtime_nsec.to_le_bytes());
        b[104..112].copy_from_slice(&self.st_ctime.to_le_bytes());
        b[112..120].copy_from_slice(&self.st_ctime_nsec.to_le_bytes());
        // 120..144: __glibc_reserved[3] = 0
        b
    }

    /// Serialize into Linux AArch64 `asm-generic/stat.h` 128-byte `struct stat`.
    pub fn to_bytes_aarch64(&self) -> [u8; Self::SIZE_AARCH64] {
        let mut b = [0u8; Self::SIZE_AARCH64];
        b[0..8].copy_from_slice(&self.st_dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.st_ino.to_le_bytes());
        b[16..20].copy_from_slice(&self.st_mode.to_le_bytes());
        b[20..24].copy_from_slice(&(self.st_nlink as u32).to_le_bytes());
        b[24..28].copy_from_slice(&self.st_uid.to_le_bytes());
        b[28..32].copy_from_slice(&self.st_gid.to_le_bytes());
        b[32..40].copy_from_slice(&self.st_rdev.to_le_bytes());
        // 40..48: __pad1
        b[48..56].copy_from_slice(&self.st_size.to_le_bytes());
        b[56..60].copy_from_slice(&(self.st_blksize as i32).to_le_bytes());
        // 60..64: __pad2
        b[64..72].copy_from_slice(&self.st_blocks.to_le_bytes());
        b[72..80].copy_from_slice(&self.st_atime.to_le_bytes());
        b[80..88].copy_from_slice(&self.st_atime_nsec.to_le_bytes());
        b[88..96].copy_from_slice(&self.st_mtime.to_le_bytes());
        b[96..104].copy_from_slice(&self.st_mtime_nsec.to_le_bytes());
        b[104..112].copy_from_slice(&self.st_ctime.to_le_bytes());
        b[112..120].copy_from_slice(&self.st_ctime_nsec.to_le_bytes());
        // 120..128: __unused[2] = 0
        b
    }

    /// Encode into `out` for `arch` without heap allocation, returning exact byte length (144 or 128).
    pub fn encode_for_arch(&self, arch: crate::hypervisor::Arch, out: &mut [u8; 144]) -> usize {
        match arch {
            crate::hypervisor::Arch::X86_64 => {
                *out = self.to_bytes();
                Self::SIZE_X86_64
            }
            crate::hypervisor::Arch::Aarch64 => {
                let raw = self.to_bytes_aarch64();
                out[..Self::SIZE_AARCH64].copy_from_slice(&raw);
                Self::SIZE_AARCH64
            }
        }
    }

    /// Convert to Linux x86_64 `struct statx` (256 bytes).
    pub fn to_statx_bytes(&self) -> [u8; 256] {
        let mut b = [0u8; 256];
        let mask = crate::syscall::STATX_BASIC_STATS;
        b[0..4].copy_from_slice(&mask.to_le_bytes());
        b[4..8].copy_from_slice(&(self.st_blksize as u32).to_le_bytes());
        // 8..16: stx_attributes = 0
        b[16..20].copy_from_slice(&(self.st_nlink as u32).to_le_bytes());
        b[20..24].copy_from_slice(&self.st_uid.to_le_bytes());
        b[24..28].copy_from_slice(&self.st_gid.to_le_bytes());
        b[28..30].copy_from_slice(&(self.st_mode as u16).to_le_bytes());
        // 30..32: __spare0 = 0
        b[32..40].copy_from_slice(&self.st_ino.to_le_bytes());
        b[40..48].copy_from_slice(&(self.st_size as u64).to_le_bytes());
        b[48..56].copy_from_slice(&(self.st_blocks as u64).to_le_bytes());
        // 56..64: stx_attributes_mask = 0
        // 64..80: stx_atime (i64 sec, u32 nsec, i32 reserved)
        b[64..72].copy_from_slice(&self.st_atime.to_le_bytes());
        b[72..76].copy_from_slice(&(self.st_atime_nsec as u32).to_le_bytes());
        // 80..96: stx_btime = 0
        // 96..112: stx_ctime
        b[96..104].copy_from_slice(&self.st_ctime.to_le_bytes());
        b[104..108].copy_from_slice(&(self.st_ctime_nsec as u32).to_le_bytes());
        // 112..128: stx_mtime
        b[112..120].copy_from_slice(&self.st_mtime.to_le_bytes());
        b[120..124].copy_from_slice(&(self.st_mtime_nsec as u32).to_le_bytes());
        // rdev major/minor
        let rdev_major = ((self.st_rdev >> 8) & 0xfff) as u32 | (((self.st_rdev >> 32) & !0xfff) as u32);
        let rdev_minor = (self.st_rdev & 0xff) as u32 | (((self.st_rdev >> 12) & !0xff) as u32);
        let dev_major = ((self.st_dev >> 8) & 0xfff) as u32 | (((self.st_dev >> 32) & !0xfff) as u32);
        let dev_minor = (self.st_dev & 0xff) as u32 | (((self.st_dev >> 12) & !0xff) as u32);
        b[128..132].copy_from_slice(&rdev_major.to_le_bytes());
        b[132..136].copy_from_slice(&rdev_minor.to_le_bytes());
        b[136..140].copy_from_slice(&dev_major.to_le_bytes());
        b[140..144].copy_from_slice(&dev_minor.to_le_bytes());
        b
    }
}

/// Linux x86_64 `struct statfs` (120 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxStatfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
}

impl LinuxStatfs {
    pub const SIZE: usize = 120;

    pub fn hypercage_default() -> Self {
        Self {
            f_type: 0x0102_1994, // TMPFS_MAGIC
            f_bsize: 4096,
            f_blocks: 4_194_304,
            f_bfree: 2_097_152,
            f_bavail: 2_097_152,
            f_files: 1_048_576,
            f_ffree: 524_288,
            f_fsid: [0, 0],
            f_namelen: 255,
            f_frsize: 4096,
            f_flags: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.f_type.to_le_bytes());
        b[8..16].copy_from_slice(&self.f_bsize.to_le_bytes());
        b[16..24].copy_from_slice(&self.f_blocks.to_le_bytes());
        b[24..32].copy_from_slice(&self.f_bfree.to_le_bytes());
        b[32..40].copy_from_slice(&self.f_bavail.to_le_bytes());
        b[40..48].copy_from_slice(&self.f_files.to_le_bytes());
        b[48..56].copy_from_slice(&self.f_ffree.to_le_bytes());
        b[56..60].copy_from_slice(&self.f_fsid[0].to_le_bytes());
        b[60..64].copy_from_slice(&self.f_fsid[1].to_le_bytes());
        b[64..72].copy_from_slice(&self.f_namelen.to_le_bytes());
        b[72..80].copy_from_slice(&self.f_frsize.to_le_bytes());
        b[80..88].copy_from_slice(&self.f_flags.to_le_bytes());
        // 88..120: f_spare[4] = 0
        b
    }
}

/// Linux `struct rlimit64` (16 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxRlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

impl LinuxRlimit {
    pub const SIZE: usize = 16;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            rlim_cur: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            rlim_max: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.rlim_cur.to_le_bytes());
        out[8..16].copy_from_slice(&self.rlim_max.to_le_bytes());
        out
    }
}

/// Linux x86_64 `struct flock` (32 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxFlock {
    pub l_type: i16,
    pub l_whence: i16,
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
}

impl LinuxFlock {
    pub const SIZE: usize = 32;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            l_type: i16::from_le_bytes(b[0..2].try_into().unwrap()),
            l_whence: i16::from_le_bytes(b[2..4].try_into().unwrap()),
            l_start: i64::from_le_bytes(b[8..16].try_into().unwrap()),
            l_len: i64::from_le_bytes(b[16..24].try_into().unwrap()),
            l_pid: i32::from_le_bytes(b[24..28].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.l_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.l_whence.to_le_bytes());
        out[8..16].copy_from_slice(&self.l_start.to_le_bytes());
        out[16..24].copy_from_slice(&self.l_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.l_pid.to_le_bytes());
        out
    }
}

/// Linux x86_64 `struct sysinfo` (112 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSysinfo {
    pub uptime: i64,
    pub loads: [u64; 3],
    pub totalram: u64,
    pub freeram: u64,
    pub sharedram: u64,
    pub bufferram: u64,
    pub totalswap: u64,
    pub freeswap: u64,
    pub procs: u16,
    pub totalhigh: u64,
    pub freehigh: u64,
    pub mem_unit: u32,
}

impl LinuxSysinfo {
    pub const SIZE: usize = 112;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.uptime.to_le_bytes());
        b[8..16].copy_from_slice(&self.loads[0].to_le_bytes());
        b[16..24].copy_from_slice(&self.loads[1].to_le_bytes());
        b[24..32].copy_from_slice(&self.loads[2].to_le_bytes());
        b[32..40].copy_from_slice(&self.totalram.to_le_bytes());
        b[40..48].copy_from_slice(&self.freeram.to_le_bytes());
        b[48..56].copy_from_slice(&self.sharedram.to_le_bytes());
        b[56..64].copy_from_slice(&self.bufferram.to_le_bytes());
        b[64..72].copy_from_slice(&self.totalswap.to_le_bytes());
        b[72..80].copy_from_slice(&self.freeswap.to_le_bytes());
        b[80..82].copy_from_slice(&self.procs.to_le_bytes());
        // 82..88: pad
        b[88..96].copy_from_slice(&self.totalhigh.to_le_bytes());
        b[96..104].copy_from_slice(&self.freehigh.to_le_bytes());
        b[104..108].copy_from_slice(&self.mem_unit.to_le_bytes());
        b
    }
}

/// Linux `struct landlock_ruleset_attr` (extensible via `copy_struct_from_user`;
/// ABI v1..v3 = 8 bytes, ABI v4..v5 = 16 bytes, ABI v6 = 24 bytes, ABI v10 = 48 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
}

impl LandlockRulesetAttr {
    pub const MIN_SIZE: usize = 8;
    /// Kernel-known struct size for Landlock ABI v5 (`handled_access_fs` + `handled_access_net`).
    pub const ABI_V5_SIZE: usize = 16;
    /// Kernel-known struct size for Landlock ABI v6 (`handled_access_fs` + `handled_access_net` + `scoped`).
    pub const ABI_V6_SIZE: usize = 24;

    pub fn from_slice(data: &[u8]) -> Option<Self> {
        if data.len() < Self::MIN_SIZE || data.len() > 4096 {
            return None;
        }
        if data.len() > Self::ABI_V6_SIZE && data[Self::ABI_V6_SIZE..].iter().any(|&b| b != 0) {
            return None;
        }
        let mut padded = [0u8; 24];
        let copy_len = data.len().min(padded.len());
        padded[..copy_len].copy_from_slice(&data[..copy_len]);
        let handled_access_fs = u64::from_le_bytes(padded[0..8].try_into().ok()?);
        let handled_access_net = u64::from_le_bytes(padded[8..16].try_into().ok()?);
        let scoped = u64::from_le_bytes(padded[16..24].try_into().ok()?);
        Some(Self {
            handled_access_fs,
            handled_access_net,
            scoped,
        })
    }

    /// Parse `struct landlock_ruleset_attr` with Linux `copy_struct_from_user` semantics
    /// for ABI v5 (bytes beyond `ABI_V5_SIZE` must be all-zero, otherwise `E2BIG`).
    pub fn from_user_slice_abi_v5(data: &[u8]) -> Result<Self, i32> {
        if data.len() < Self::MIN_SIZE {
            return Err(crate::errno::EINVAL);
        }
        if data.len() > 4096 {
            return Err(crate::errno::E2BIG);
        }
        if data.len() > Self::ABI_V5_SIZE && data[Self::ABI_V5_SIZE..].iter().any(|&b| b != 0) {
            return Err(crate::errno::E2BIG);
        }
        let mut padded = [0u8; Self::ABI_V5_SIZE];
        let copy_len = data.len().min(Self::ABI_V5_SIZE);
        padded[..copy_len].copy_from_slice(&data[..copy_len]);
        let handled_access_fs = u64::from_le_bytes(padded[0..8].try_into().unwrap());
        let handled_access_net = u64::from_le_bytes(padded[8..16].try_into().unwrap());
        Ok(Self {
            handled_access_fs,
            handled_access_net,
            scoped: 0,
        })
    }

    /// Parse `struct landlock_ruleset_attr` with Linux `copy_struct_from_user` semantics
    /// for ABI v6 (`handled_access_fs` + `handled_access_net` + `scoped`; bytes beyond
    /// `ABI_V6_SIZE` up to 4096 must be all-zero, otherwise `E2BIG`).
    pub fn from_user_slice_abi_v6(data: &[u8]) -> Result<Self, i32> {
        if data.len() < Self::MIN_SIZE {
            return Err(crate::errno::EINVAL);
        }
        if data.len() > 4096 {
            return Err(crate::errno::E2BIG);
        }
        if data.len() > Self::ABI_V6_SIZE && data[Self::ABI_V6_SIZE..].iter().any(|&b| b != 0) {
            return Err(crate::errno::E2BIG);
        }
        let mut padded = [0u8; Self::ABI_V6_SIZE];
        let copy_len = data.len().min(Self::ABI_V6_SIZE);
        padded[..copy_len].copy_from_slice(&data[..copy_len]);
        let handled_access_fs = u64::from_le_bytes(padded[0..8].try_into().unwrap());
        let handled_access_net = u64::from_le_bytes(padded[8..16].try_into().unwrap());
        let scoped = u64::from_le_bytes(padded[16..24].try_into().unwrap());
        Ok(Self {
            handled_access_fs,
            handled_access_net,
            scoped,
        })
    }
}

/// Linux `struct landlock_path_beneath_attr` (packed, 12 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

impl LandlockPathBeneathAttr {
    pub const SIZE: usize = 12;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            allowed_access: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            parent_fd: i32::from_le_bytes(b[8..12].try_into().unwrap()),
        }
    }
}

/// Linux `struct landlock_net_port_attr` (16 bytes, ABI v4+).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LandlockNetPortAttr {
    pub allowed_access: u64,
    pub port: u64,
}

impl LandlockNetPortAttr {
    pub const SIZE: usize = 16;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            allowed_access: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            port: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }
}

/// Linux `struct __user_cap_header_struct` (8 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}

impl CapUserHeader {
    pub const SIZE: usize = 8;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            version: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            pid: i32::from_le_bytes(b[4..8].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.pid.to_le_bytes());
        out
    }
}

/// Linux `struct __user_cap_data_struct` (12 bytes per 32-bit word; version 3 uses 2 words = 24 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

impl CapUserData {
    pub const SIZE: usize = 12;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            effective: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            permitted: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            inheritable: u32::from_le_bytes(b[8..12].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.effective.to_le_bytes());
        out[4..8].copy_from_slice(&self.permitted.to_le_bytes());
        out[8..12].copy_from_slice(&self.inheritable.to_le_bytes());
        out
    }
}
