//! Platform-neutral hypervisor backend abstraction shared by Linux `/dev/kvm`
//! (`hypercage-kvm`, x86_64) and macOS `Hypervisor.framework` (`hypercage-hvf`, aarch64).
//!
//! Keeps `#![forbid(unsafe_code)]` intact so `hypercage-kernel`, `hypercage-fuse`,
//! `hypercage-net`, and `hypercage-uring` plug into any hardware hypervisor backend
//! without architecture-specific unsafe code.

use crate::memory::GuestMemory;
use crate::structs::GuestRegs;

/// Target guest CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arch {
    X86_64,
    Aarch64,
}

/// Alias matching the unified HyperLinux/HyperCage architecture terminology.
pub type GuestArch = Arch;

impl Arch {
    /// ELF `e_machine` constant (`EM_X86_64 = 62`, `EM_AARCH64 = 183`).
    #[inline]
    pub const fn elf_machine(self) -> u16 {
        match self {
            Self::X86_64 => crate::elf::EM_X86_64,
            Self::Aarch64 => crate::elf::EM_AARCH64,
        }
    }

    /// Infer `Arch` from an ELF `e_machine` header field.
    #[inline]
    pub const fn from_elf_machine(e_machine: u16) -> Option<Self> {
        match e_machine {
            crate::elf::EM_X86_64 => Some(Self::X86_64),
            crate::elf::EM_AARCH64 => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// `uname(2).machine` and `AT_PLATFORM` string.
    #[inline]
    pub const fn uname_machine(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Default Linux `AT_HWCAP` mask exposed on initial stack `auxv`.
    #[inline]
    pub const fn default_hwcap(self) -> u64 {
        match self {
            // Standard x86_64 baseline + SSE2 + FXSR + TSC
            Self::X86_64 => 0x178B_FBFF,
            // ARMv8.0-A FP | ASIMD | EVTSTRM | AES | PMULL | SHA1 | SHA2 | CRC32 | ATOMICS
            Self::Aarch64 => 0x0000_01FF,
        }
    }

    /// Serialized byte size of `struct stat` for this guest architecture.
    #[inline]
    pub const fn stat_size(self) -> usize {
        match self {
            Self::X86_64 => crate::structs::LinuxStat::SIZE_X86_64,
            Self::Aarch64 => crate::structs::LinuxStat::SIZE_AARCH64,
        }
    }

    /// Serialized byte size of `struct epoll_event` for this guest architecture.
    #[inline]
    pub const fn epoll_event_size(self) -> usize {
        match self {
            Self::X86_64 => crate::structs::LinuxEpollEvent::SIZE_X86_64,
            Self::Aarch64 => crate::structs::LinuxEpollEvent::SIZE_AARCH64,
        }
    }

    #[inline]
    pub const fn is_aarch64(self) -> bool {
        matches!(self, Self::Aarch64)
    }

    #[inline]
    pub const fn is_x86_64(self) -> bool {
        matches!(self, Self::X86_64)
    }
}

/// AArch64 NEON / FP-SIMD register bank (`Q0..=Q31`, `FPSR`, `FPCR`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64SimdRegs {
    pub vregs: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

/// General-purpose and execution state for an AArch64 EL0 guest vCPU.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64Regs {
    /// General-purpose registers `X0..=X30` (`X29 = FP`, `X30 = LR`).
    pub x: [u64; 31],
    /// EL0 stack pointer (`SP_EL0`).
    pub sp: u64,
    /// Program counter (`PC` / `ELR_EL1`).
    pub pc: u64,
    /// Processor state (`PSTATE` / `SPSR_EL1`).
    pub pstate: u64,
    /// EL0 thread-local storage pointer (`TPIDR_EL0`).
    pub tpidr_el0: u64,
}

impl Aarch64Regs {
    /// Linux AArch64 syscall number (`X8`).
    #[inline]
    pub const fn syscall_nr(&self) -> u64 {
        self.x[8]
    }

    /// Linux AArch64 syscall 6 arguments (`X0..=X5`).
    #[inline]
    pub const fn syscall_args(&self) -> [u64; 6] {
        [
            self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5],
        ]
    }

    /// Write Linux AArch64 syscall return value (`X0`).
    #[inline]
    pub fn set_return(&mut self, ret: i64) {
        self.x[0] = ret as u64;
    }

    /// Translate into canonical `GuestRegs` using `aarch64_to_x86_64` syscall mapping
    /// so `hypercage-kernel` can dispatch unmodified AArch64 Linux syscalls.
    pub fn to_canonical_syscall_regs(&self) -> Option<GuestRegs> {
        let x86_nr = crate::syscall::aarch64_to_x86_64(self.syscall_nr())?;
        let args = self.syscall_args();
        Some(GuestRegs {
            rax: x86_nr,
            rdi: args[0],
            rsi: args[1],
            rdx: args[2],
            r10: args[3],
            r8: args[4],
            r9: args[5],
            rsp: self.sp,
            rcx: self.pc,
            rip: self.pc,
            rflags: self.pstate,
            ..Default::default()
        })
    }
}

/// Architecture-tagged user-mode vCPU register snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuRegs {
    X86_64(GuestRegs),
    Aarch64(Aarch64Regs),
}

impl VcpuRegs {
    pub const fn arch(&self) -> Arch {
        match self {
            Self::X86_64(_) => Arch::X86_64,
            Self::Aarch64(_) => Arch::Aarch64,
        }
    }

    /// Raw architecture-native syscall number (`RAX` on x86_64, `X8` on AArch64).
    pub const fn raw_syscall_nr(&self) -> u64 {
        match self {
            Self::X86_64(r) => r.syscall_nr(),
            Self::Aarch64(r) => r.syscall_nr(),
        }
    }

    /// Canonical x86_64-numbered `GuestRegs` view for `hypercage-kernel` dispatch.
    pub fn to_kernel_regs(&self) -> Option<GuestRegs> {
        match self {
            Self::X86_64(r) => Some(*r),
            Self::Aarch64(r) => r.to_canonical_syscall_regs(),
        }
    }
}

/// Platform-neutral vCPU exit reason returned to the safe-Rust VMM loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum HypervisorExit {
    /// Guest executed a user-mode system call (`syscall` in Ring 3 or `svc #0` in EL0).
    Syscall(VcpuRegs),
    /// Guest triggered a hardware CPU fault (caught by the minimal supervisor trap stub).
    GuestFault {
        vector: u8,
        name: &'static str,
        pc: u64,
        fault_addr: u64,
        error_code: u64,
    },
    /// vCPU was asynchronously interrupted (e.g. `hv_vcpus_exit` for cross-process signal delivery).
    Interrupted(VcpuRegs),
    /// Guest halted or shut down cleanly.
    Halted,
}

/// Single hardware vCPU thread bound 1:1 to a host OS thread.
pub trait HypervisorVcpu: GuestMemory {
    /// Target architecture of this vCPU.
    fn arch(&self) -> Arch;

    /// Zero-based vCPU identifier within the VM.
    fn vcpu_id(&self) -> u32;

    /// Arm the vCPU to drop into unprivileged user mode (`Ring 3` / `EL0`) at `(entry_pc, initial_sp)`.
    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String>;

    /// Arm the vCPU to enter unprivileged user mode with an explicit full register state.
    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String>;

    /// Execute guest user-mode code until a syscall, CPU fault, or halt occurs.
    fn run_until_exit(&mut self) -> Result<HypervisorExit, String>;

    /// Commit a syscall return value (`RAX` on x86_64, `X0` on AArch64) and prepare for resume.
    fn complete_syscall(&mut self, ret: i64) -> Result<(), String>;

    /// Configure `prctl(PR_SET_TSC)` enforcement (`true` = `PR_TSC_SIGSEGV`, `false` = `PR_TSC_ENABLE`).
    fn set_tsc_sigsegv(&mut self, _enabled: bool) {}

    /// Optionally populate the Ring-3 `vvar` page with calibrated TSC parameters for fast
    /// coherent vDSO/syscall `clock_gettime`. Returns `None` to fall back to generic `vvar`.
    fn populate_vvar_page(
        &mut self,
        _vvar_addr: u64,
        _pid: u32,
        _tid: u32,
    ) -> Option<crate::vdso::VvarData> {
        None
    }
}

/// Multi-vCPU hypervisor VM backend capable of spawning additional 1:1 vCPUs
/// sharing the same guest physical RAM and W^X page tables.
pub trait HypervisorBackend {
    type Vcpu: HypervisorVcpu + Send;

    /// Target architecture of this hypervisor backend.
    fn arch(&self) -> Arch;

    /// Spawn a new vCPU inside the same VM (for `clone(CLONE_THREAD)`).
    fn create_vcpu(&self) -> Result<Self::Vcpu, String>;
}
