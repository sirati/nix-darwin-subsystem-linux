//! AArch64 EL0/EL1 exception syndrome (`ESR_EL1`/`ESR_EL2`) decoding, minimal
//! `VBAR_EL1` vector trampoline, ELF64 AArch64 loader, and Linux AArch64 syscall
//! ABI translation into canonical `hypercage-kernel` registers.

use std::collections::BTreeMap;

use hypercage_abi::elf::{ElfError, ParsedElf, PF_R, PF_W, PF_X};
use hypercage_abi::hypervisor::Aarch64Regs;
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
use hypercage_abi::structs::{GuestRegs, LinuxSigInfo};
use hypercage_abi::syscall::{
    SEGV_ACCERR, SEGV_MAPERR, SIGBUS, SIGILL, SIGSEGV, SIGTRAP, SS_DISABLE,
};
use hypercage_abi::vdso::{aarch64_vdso_image_16k, aarch64_vdso_image_4k, VvarData};

/// Exception Class (`ESR[31:26]`) values defined by the ARMv8-A Architecture Reference Manual.
pub const EC_UNKNOWN: u8 = 0x00;
pub const EC_SVC64: u8 = 0x15; // SVC instruction execution in AArch64 EL0
pub const EC_HVC64: u8 = 0x16; // HVC instruction execution in AArch64 EL1 (host trap)
pub const EC_SMC64: u8 = 0x17;
pub const EC_IABT_LOW: u8 = 0x20; // Instruction Abort from lower EL (EL0)
pub const EC_IABT_CUR: u8 = 0x21; // Instruction Abort without change in EL
pub const EC_PC_ALIGN: u8 = 0x22;
pub const EC_DABT_LOW: u8 = 0x24; // Data Abort from lower EL (EL0)
pub const EC_DABT_CUR: u8 = 0x25; // Data Abort without change in EL
pub const EC_SP_ALIGN: u8 = 0x26;
pub const EC_BRK64: u8 = 0x3C;

/// `HVC` immediate values emitted by our ~32-byte EL1 `VBAR_EL1` trampoline to
/// reflect EL0 `SVC #0` and faults straight to the host macOS HVF VMM loop.
pub const HVC_IMM_SYSCALL: u16 = 0x0010;
pub const HVC_IMM_FAULT_SYNC: u16 = 0x0020;
pub const HVC_IMM_FAULT_OTHER: u16 = 0x002F;

/// Decoded AArch64 exception syndrome (`ESR_ELx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedEsr {
    /// Exception Class (`ESR[31:26]`).
    pub ec: u8,
    /// Instruction Length (`ESR[25]`: 1 = 32-bit instruction).
    pub il: bool,
    /// Instruction-Specific Syndrome (`ESR[24:0]`).
    pub iss: u32,
}

impl DecodedEsr {
    #[inline]
    pub const fn decode(esr: u64) -> Self {
        Self {
            ec: ((esr >> 26) & 0x3F) as u8,
            il: ((esr >> 25) & 1) != 0,
            iss: (esr & 0x01FF_FFFF) as u32,
        }
    }

    /// True if this exception is an AArch64 EL0 `SVC #0` Linux system call (`EC = 0x15`, `imm16 = 0`).
    #[inline]
    pub const fn is_linux_svc(&self) -> bool {
        self.ec == EC_SVC64 && (self.iss & 0xFFFF) == 0
    }

    /// True if this exception is our EL1 trampoline `HVC #imm16` exit to host HVF.
    #[inline]
    pub const fn hvc_imm(&self) -> Option<u16> {
        if self.ec == EC_HVC64 {
            Some((self.iss & 0xFFFF) as u16)
        } else {
            None
        }
    }

    /// Human-readable fault name for diagnostics.
    pub const fn fault_name(&self) -> &'static str {
        match self.ec {
            EC_SVC64 => "SVC64",
            EC_HVC64 => "HVC64",
            EC_IABT_LOW | EC_IABT_CUR => "Instruction Abort",
            EC_DABT_LOW | EC_DABT_CUR => "Data Abort",
            EC_PC_ALIGN => "PC Alignment Fault",
            EC_SP_ALIGN => "SP Alignment Fault",
            EC_BRK64 => "BRK64 Trap",
            _ => "Unknown AArch64 Exception",
        }
    }

    /// Data/Instruction Fault Status Code (`DFSC`/`IFSC` = `ISS[5:0]`).
    #[inline]
    pub const fn fsc(&self) -> u8 {
        (self.iss & 0x3F) as u8
    }

    /// True if `EC` is an EL0 Instruction Abort (`EC = 0x20`).
    #[inline]
    pub const fn is_inst_abort_el0(&self) -> bool {
        self.ec == EC_IABT_LOW
    }

    /// True if `EC` is an EL0 Data Abort (`EC = 0x24`).
    #[inline]
    pub const fn is_data_abort_el0(&self) -> bool {
        self.ec == EC_DABT_LOW
    }

    /// True if Data Abort was caused by a write (`WnR = ISS[6]`).
    #[inline]
    pub const fn is_write_abort(&self) -> bool {
        matches!(self.ec, EC_DABT_LOW | EC_DABT_CUR) && (self.iss & (1 << 6)) != 0
    }

    /// True if `FAR_EL1` is NOT valid (`FnV = ISS[10]`).
    #[inline]
    pub const fn far_not_valid(&self) -> bool {
        (self.iss & (1 << 10)) != 0
    }

    /// True if `DFSC`/`IFSC` indicates a Stage-1 translation fault (levels 0..3: `0b000100..=0b000111`).
    #[inline]
    pub const fn is_translation_fault(&self) -> bool {
        let f = self.fsc();
        f >= 0x04 && f <= 0x07
    }

    /// True if `DFSC`/`IFSC` indicates a Stage-1 permission fault (levels 0..3: `0b001100..=0b001111`).
    #[inline]
    pub const fn is_permission_fault(&self) -> bool {
        let f = self.fsc();
        f >= 0x0C && f <= 0x0F
    }

    /// True if `DFSC` indicates an alignment fault (`0b100001`).
    #[inline]
    pub const fn is_alignment_fault(&self) -> bool {
        self.fsc() == 0x21
    }
}

/// Linux `BUS_ADRALN` `si_code` for alignment faults.
pub const BUS_ADRALN: i32 = 1;
/// Linux `ILL_ILLOPC` `si_code` for illegal opcode traps.
pub const ILL_ILLOPC: i32 = 1;
/// Linux `TRAP_BRKPT` `si_code` for `BRK` traps.
pub const TRAP_BRKPT: i32 = 1;

/// Action decided by the HVF VMM for an EL0 synchronous exception (`ESR_EL1` + `FAR_EL1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aarch64FaultAction {
    /// Flip the faulting page inside an opt-in Hardware W^X JIT VMA to `target_perms`
    /// (`USER_RX` on Instruction Abort, `USER_RW` on Data Abort) without ever mapping W+X.
    WxFlipPage { page_va: u64, target_perms: PagePerms },
    /// Deliver a synchronous POSIX signal (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGTRAP`) to EL0.
    DeliverSignal {
        signum: u32,
        si_code: i32,
        si_addr: u64,
    },
}

/// Decode an EL0 synchronous abort/trap (`ESR_EL1`, `FAR_EL1`, `ELR_EL1`) into either
/// an Apple Silicon Hardware W^X page flip or a Linux POSIX signal delivery descriptor.
pub const fn classify_el0_fault(
    esr: DecodedEsr,
    far_el1: u64,
    elr_el1: u64,
    page_size: u64,
    in_wx_jit_vma: bool,
) -> Aarch64FaultAction {
    let fault_addr = if esr.far_not_valid() { elr_el1 } else { far_el1 };
    let page_va = fault_addr & !(page_size - 1);

    if in_wx_jit_vma && (esr.is_translation_fault() || esr.is_permission_fault()) {
        if esr.is_inst_abort_el0() {
            return Aarch64FaultAction::WxFlipPage {
                page_va,
                target_perms: PagePerms::USER_RX,
            };
        }
        if esr.is_data_abort_el0() {
            return Aarch64FaultAction::WxFlipPage {
                page_va,
                target_perms: PagePerms::USER_RW,
            };
        }
    }

    match esr.ec {
        EC_IABT_LOW | EC_DABT_LOW => {
            if esr.is_alignment_fault() {
                Aarch64FaultAction::DeliverSignal {
                    signum: SIGBUS,
                    si_code: BUS_ADRALN,
                    si_addr: fault_addr,
                }
            } else {
                let si_code = if esr.is_permission_fault() {
                    SEGV_ACCERR
                } else {
                    SEGV_MAPERR
                };
                Aarch64FaultAction::DeliverSignal {
                    signum: SIGSEGV,
                    si_code,
                    si_addr: fault_addr,
                }
            }
        }
        EC_PC_ALIGN | EC_SP_ALIGN => Aarch64FaultAction::DeliverSignal {
            signum: SIGBUS,
            si_code: BUS_ADRALN,
            si_addr: elr_el1,
        },
        EC_BRK64 => Aarch64FaultAction::DeliverSignal {
            signum: SIGTRAP,
            si_code: TRAP_BRKPT,
            si_addr: elr_el1,
        },
        _ => Aarch64FaultAction::DeliverSignal {
            signum: SIGILL,
            si_code: ILL_ILLOPC,
            si_addr: elr_el1,
        },
    }
}

/// Linux AArch64 `struct sigcontext` (`arch/arm64/include/uapi/asm/sigcontext.h`).
///
/// Layout (288-byte fixed prefix + 16-byte terminator record in `__reserved`):
/// - `0..8`: `fault_address` (`FAR_EL1`)
/// - `8..256`: `regs[0..31]` (`X0..X30`)
/// - `256..264`: `sp` (`SP_EL0`)
/// - `264..272`: `pc` (`ELR_EL1`)
/// - `272..280`: `pstate` (`SPSR_EL1`)
/// - `280..288`: 8-byte alignment padding before 16-byte-aligned `__reserved`
/// - `288..304`: `_aarch64_ctx` end record (`magic = 0`, `size = 0`)
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64Sigcontext {
    pub fault_address: u64,
    pub regs: Aarch64Regs,
}

impl Aarch64Sigcontext {
    pub const FIXED_SIZE: usize = 304;

    pub fn to_bytes(&self) -> [u8; Self::FIXED_SIZE] {
        let mut out = [0u8; Self::FIXED_SIZE];
        out[0..8].copy_from_slice(&self.fault_address.to_le_bytes());
        for (i, &val) in self.regs.x.iter().enumerate() {
            let off = 8 + i * 8;
            out[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        out[256..264].copy_from_slice(&self.regs.sp.to_le_bytes());
        out[264..272].copy_from_slice(&self.regs.pc.to_le_bytes());
        out[272..280].copy_from_slice(&self.regs.pstate.to_le_bytes());
        // 280..288 padding; 288..304 end-of-context terminator (magic=0, size=0)
        out
    }

    pub fn from_bytes(b: &[u8; Self::FIXED_SIZE]) -> Self {
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let mut x = [0u64; 31];
        for (i, slot) in x.iter_mut().enumerate() {
            *slot = u64_at(8 + i * 8);
        }
        Self {
            fault_address: u64_at(0),
            regs: Aarch64Regs {
                x,
                sp: u64_at(256),
                pc: u64_at(264),
                pstate: u64_at(272),
                tpidr_el0: 0,
            },
        }
    }
}

/// Linux AArch64 `struct ucontext` (`arch/arm64/include/uapi/asm/ucontext.h`).
///
/// Offsets matching glibc / musl / Linux arm64 ABI:
/// - `0..8`: `uc_flags`
/// - `8..16`: `uc_link`
/// - `16..40`: `uc_stack` (`ss_sp`, `ss_flags`, `ss_size`)
/// - `40..168`: `uc_sigmask` (128-byte `sigset_t`, low 64 bits hold signals 1..64)
/// - `168..176`: 8-byte alignment pad so `uc_mcontext` starts at offset 176 (16-byte aligned)
/// - `176..480`: `uc_mcontext` (`Aarch64Sigcontext`)
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64Ucontext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub ss_sp: u64,
    pub ss_flags: u32,
    pub ss_size: u64,
    pub uc_sigmask: u64,
    pub mcontext: Aarch64Sigcontext,
}

impl Aarch64Ucontext {
    pub const MCONTEXT_OFFSET: usize = 176;
    pub const SIZE: usize = Self::MCONTEXT_OFFSET + Aarch64Sigcontext::FIXED_SIZE;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.uc_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.uc_link.to_le_bytes());
        out[16..24].copy_from_slice(&self.ss_sp.to_le_bytes());
        out[24..28].copy_from_slice(&self.ss_flags.to_le_bytes());
        out[32..40].copy_from_slice(&self.ss_size.to_le_bytes());
        out[40..48].copy_from_slice(&self.uc_sigmask.to_le_bytes());
        out[Self::MCONTEXT_OFFSET..Self::SIZE].copy_from_slice(&self.mcontext.to_bytes());
        out
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let mcontext = Aarch64Sigcontext::from_bytes(
            b[Self::MCONTEXT_OFFSET..Self::SIZE].try_into().unwrap(),
        );
        Self {
            uc_flags: u64_at(0),
            uc_link: u64_at(8),
            ss_sp: u64_at(16),
            ss_flags: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            ss_size: u64_at(32),
            uc_sigmask: u64_at(40),
            mcontext,
        }
    }
}

/// Linux AArch64 `struct rt_sigframe` laid out on the 16-byte aligned EL0 stack:
/// `[0..128)` = `siginfo_t`, `[128..608)` = `ucontext_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64RtSigframe {
    pub frame_sp: u64,
    pub siginfo_addr: u64,
    pub ucontext_addr: u64,
}

impl Aarch64RtSigframe {
    pub const SIZE: usize = LinuxSigInfo::SIZE + Aarch64Ucontext::SIZE;
}

/// Build an AArch64 Linux `rt_sigframe` on the EL0 user stack (or alternate signal
/// stack when `SA_ONSTACK` is active) and return `(Aarch64RtSigframe, handler_regs)`
/// ready to enter EL0 via `enter_user_with_regs`.
#[allow(clippy::too_many_arguments)]
pub fn setup_aarch64_rt_sigframe<M: GuestMemory>(
    mem: &mut M,
    interrupted: &Aarch64Regs,
    signum: u32,
    si_code: i32,
    si_addr: Option<u64>,
    old_sigmask: u64,
    handler_pc: u64,
    restorer_pc: u64,
    altstack: Option<(u64, u64, u32)>,
) -> Result<(Aarch64RtSigframe, Aarch64Regs), MemoryError> {
    let base_sp = match altstack {
        Some((ss_sp, ss_size, ss_flags)) if (ss_flags & SS_DISABLE) == 0 && ss_sp != 0 && ss_size >= Aarch64RtSigframe::SIZE as u64 => {
            ss_sp.saturating_add(ss_size)
        }
        _ => interrupted.sp,
    };
    let frame_sp = base_sp
        .checked_sub(Aarch64RtSigframe::SIZE as u64)
        .ok_or(MemoryError::OutOfBounds {
            addr: base_sp,
            len: Aarch64RtSigframe::SIZE,
        })?
        & !0xF;

    let siginfo_addr = frame_sp;
    let ucontext_addr = frame_sp + LinuxSigInfo::SIZE as u64;

    let siginfo = LinuxSigInfo {
        si_signo: signum as i32,
        si_errno: 0,
        si_code,
        si_pid: 0,
        si_uid: 0,
        si_status: 0,
        si_addr,
        si_value: None,
        si_sigsys: None,
    };
    let (ss_sp, ss_size, ss_flags) = altstack.unwrap_or((0, 0, SS_DISABLE));
    let ucontext = Aarch64Ucontext {
        uc_flags: 0,
        uc_link: 0,
        ss_sp,
        ss_flags,
        ss_size,
        uc_sigmask: old_sigmask,
        mcontext: Aarch64Sigcontext {
            fault_address: si_addr.unwrap_or(0),
            regs: *interrupted,
        },
    };

    mem.write_bytes(siginfo_addr, &siginfo.to_bytes())?;
    mem.write_bytes(ucontext_addr, &ucontext.to_bytes())?;

    let mut handler_regs = *interrupted;
    handler_regs.x[0] = u64::from(signum);
    handler_regs.x[1] = siginfo_addr;
    handler_regs.x[2] = ucontext_addr;
    handler_regs.x[30] = restorer_pc; // LR -> `__kernel_rt_sigreturn` (`mov x8, #139; svc #0`)
    handler_regs.sp = frame_sp;
    handler_regs.pc = handler_pc;
    handler_regs.pstate &= !0x1F; // EL0t

    Ok((
        Aarch64RtSigframe {
            frame_sp,
            siginfo_addr,
            ucontext_addr,
        },
        handler_regs,
    ))
}

/// Restore `(Aarch64Regs, old_sigmask)` from an AArch64 `rt_sigframe` on `SYS_RT_SIGRETURN` (`X8 = 139`).
pub fn restore_aarch64_rt_sigframe<M: GuestMemory>(
    mem: &M,
    frame_sp: u64,
    current_tpidr_el0: u64,
) -> Result<(Aarch64Regs, u64), MemoryError> {
    let ucontext_addr = frame_sp + LinuxSigInfo::SIZE as u64;
    let mut raw = [0u8; Aarch64Ucontext::SIZE];
    mem.read_bytes(ucontext_addr, &mut raw)?;
    let uc = Aarch64Ucontext::from_bytes(&raw);
    let mut restored = uc.mcontext.regs;
    restored.tpidr_el0 = current_tpidr_el0;
    restored.pstate &= !0x1F; // Keep EL0t privilege boundary immutable!
    Ok((restored, uc.uc_sigmask))
}

/// Offset inside the 2 KiB `VBAR_EL1` vector table for the EL1 I-cache + TLB
/// invalidation trampoline (`ic iallu; tlbi vmalle1; dsb ish; isb; eret`).
pub const VBAR_TLB_FLUSH_OFFSET: u64 = 0x408;

/// Build the minimal 2 KiB AArch64 `VBAR_EL1` exception vector table (ZERO guest kernel!).
///
/// Offset `0x400` (`Lower EL using AArch64 - Synchronous`):
///   `0x400`: `hvc #0x10`    (`0xD400_0202`) -> exits to host HVF VMM with `ESR_EL1`, `ELR_EL1`, `FAR_EL1`, `X0..X8` intact
///   `0x404`: `eret`         (`0xD69F_03E0`) -> fast-path return to EL0 (0 overhead when page tables didn't change)
///   `0x408`: `ic iallu`     (`0xD508_751F`) -> invalidate I-cache (when host updated mappings/protections)
///   `0x40C`: `tlbi vmalle1` (`0xD508_871F`) -> invalidate all Stage-1 EL0/EL1 TLB entries
///   `0x410`: `dsb ish`      (`0xD503_3B9F`) -> wait for IC + TLBI completion
///   `0x414`: `isb`          (`0xD503_3FDF`) -> synchronize instruction stream
///   `0x418`: `eret`         (`0xD69F_03E0`) -> return cleanly to EL0
/// All other vector slots execute `hvc #0x2F` (`0xD400_05E2`) to report unexpected faults cleanly.
pub fn build_el1_vector_table() -> [u8; 2048] {
    let mut table = [0u8; 2048];
    let hvc_other: u32 = 0xD400_0002 | (u32::from(HVC_IMM_FAULT_OTHER) << 5);
    let hvc_syscall: u32 = 0xD400_0002 | (u32::from(HVC_IMM_SYSCALL) << 5);
    let ic_iallu: u32 = 0xD508_751F;
    let tlbi_vmalle1: u32 = 0xD508_871F;
    let dsb_ish: u32 = 0xD503_3B9F;
    let isb: u32 = 0xD503_3FDF;
    let eret: u32 = 0xD69F_03E0;

    // 16 vector entries spaced 0x80 bytes apart.
    for slot in 0..16usize {
        let off = slot * 0x80;
        if off == 0x400 {
            // Lower EL (EL0) AArch64 Synchronous exception:
            table[off..off + 4].copy_from_slice(&hvc_syscall.to_le_bytes());
            table[off + 4..off + 8].copy_from_slice(&eret.to_le_bytes());
            // TLB + I-cache flush return trampoline at 0x408 (used when pt_gen advances):
            table[off + 8..off + 12].copy_from_slice(&ic_iallu.to_le_bytes());
            table[off + 12..off + 16].copy_from_slice(&tlbi_vmalle1.to_le_bytes());
            table[off + 16..off + 20].copy_from_slice(&dsb_ish.to_le_bytes());
            table[off + 20..off + 24].copy_from_slice(&isb.to_le_bytes());
            table[off + 24..off + 28].copy_from_slice(&eret.to_le_bytes());
        } else {
            table[off..off + 4].copy_from_slice(&hvc_other.to_le_bytes());
            table[off + 4..off + 8].copy_from_slice(&eret.to_le_bytes());
        }
    }
    table
}

/// Translate an AArch64 EL0 `SVC #0` register snapshot into canonical x86_64-numbered
/// `GuestRegs` for dispatch through `#![forbid(unsafe_code)]` `hypercage-kernel`.
pub fn translate_aarch64_syscall(regs: &Aarch64Regs) -> Option<GuestRegs> {
    regs.to_canonical_syscall_regs()
}

/// Result of loading an AArch64 ELF64 binary into guest memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedAarch64Elf {
    pub entry_pc: u64,
    pub initial_sp: u64,
    pub brk_start: u64,
    pub stack_bottom: u64,
    pub stack_top: u64,
    pub vvar_addr: u64,
    pub vdso_addr: u64,
    pub vdso_rt_sigreturn_addr: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Aarch64LoadError {
    Elf(ElfError),
    Memory(MemoryError),
    WxViolation(u64),
    StackCollision,
    Overflow,
}

impl From<ElfError> for Aarch64LoadError {
    fn from(e: ElfError) -> Self {
        Self::Elf(e)
    }
}

impl From<MemoryError> for Aarch64LoadError {
    fn from(e: MemoryError) -> Self {
        Self::Memory(e)
    }
}

/// Pure-safe AArch64 ELF64 loader mapping `PT_LOAD` segments with strict W^X
/// permissions and building the initial 16-byte aligned Linux EL0 stack.
pub fn load_aarch64_elf64<M: GuestMemory>(
    mem: &mut M,
    image: &[u8],
    argv: &[String],
    page_size: u64,
) -> Result<LoadedAarch64Elf, Aarch64LoadError> {
    let elf = ParsedElf::parse_aarch64(image)?;
    let bias: u64 = if elf.is_pie() { 0x0040_0000 } else { 0 };
    let align_down = |v: u64| v & !(page_size - 1);
    let align_up = |v: u64| {
        v.checked_add(page_size - 1)
            .map(|x| x & !(page_size - 1))
            .ok_or(Aarch64LoadError::Overflow)
    };

    let ram_size = mem.ram_size();
    let vdso_addr = ram_size
        .checked_sub(page_size)
        .ok_or(Aarch64LoadError::Overflow)?;
    let vvar_addr = vdso_addr
        .checked_sub(page_size)
        .ok_or(Aarch64LoadError::Overflow)?;
    let stack_top = vvar_addr
        .checked_sub(page_size)
        .ok_or(Aarch64LoadError::Overflow)?;
    let stack_size = (256 * 1024u64).max(4 * page_size);
    let stack_bottom = stack_top
        .checked_sub(stack_size)
        .ok_or(Aarch64LoadError::Overflow)?;
    let max_elf_addr = stack_bottom
        .checked_sub(page_size)
        .ok_or(Aarch64LoadError::StackCollision)?;

    let mut highest_end = bias;
    let mut mapped_pages: BTreeMap<u64, PagePerms> = BTreeMap::new();
    for seg in elf.load_segments() {
        let r = (seg.p_flags & PF_R) != 0;
        let w = (seg.p_flags & PF_W) != 0;
        let x = (seg.p_flags & PF_X) != 0;
        if w && x {
            return Err(Aarch64LoadError::WxViolation(seg.p_vaddr));
        }
        let vaddr = seg
            .p_vaddr
            .checked_add(bias)
            .ok_or(Aarch64LoadError::Overflow)?;
        let vend = vaddr
            .checked_add(seg.p_memsz)
            .ok_or(Aarch64LoadError::Overflow)?;
        let map_start = align_down(vaddr);
        let map_end = align_up(vend)?;
        if map_end > max_elf_addr {
            return Err(Aarch64LoadError::StackCollision);
        }
        let perms = PagePerms {
            read: r,
            write: w,
            exec: x,
            user: true,
        };
        let mut cur = map_start;
        while cur < map_end {
            if let Some(&prev) = mapped_pages.get(&cur) {
                let merged = PagePerms {
                    read: prev.read || perms.read,
                    write: prev.write || perms.write,
                    exec: prev.exec || perms.exec,
                    user: true,
                };
                if merged.write && merged.exec {
                    return Err(Aarch64LoadError::WxViolation(cur));
                }
                mem.map_pages(cur, page_size, merged)?;
                mapped_pages.insert(cur, merged);
            } else {
                mem.map_pages(cur, page_size, perms)?;
                mem.zero_bytes(cur, page_size as usize)?;
                mapped_pages.insert(cur, perms);
            }
            cur += page_size;
        }
        let fstart = seg.p_offset as usize;
        let fend = fstart + seg.p_filesz as usize;
        mem.write_bytes(vaddr, &image[fstart..fend])?;
        highest_end = highest_end.max(map_end);
    }

    // Map read-only `vvar` page immediately preceding `USER_RX` AArch64 `linux-vdso.so.1`.
    let vdso = if page_size == 16384 {
        aarch64_vdso_image_16k()
    } else {
        aarch64_vdso_image_4k()
    };
    mem.map_pages(vvar_addr, page_size, PagePerms::USER_RO)?;
    mem.zero_bytes(vvar_addr, page_size as usize)?;
    mem.write_bytes(vvar_addr, &VvarData::default().to_page())?;

    mem.map_pages(vdso_addr, page_size, PagePerms::USER_RX)?;
    mem.zero_bytes(vdso_addr, page_size as usize)?;
    mem.write_bytes(vdso_addr, &vdso.bytes)?;

    mem.map_pages(stack_bottom, stack_size, PagePerms::USER_RW)?;

    let mut sp = stack_top;
    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for arg in argv {
        let bytes = arg.as_bytes();
        sp -= (bytes.len() + 1) as u64;
        mem.write_bytes(sp, bytes)?;
        mem.write_bytes(sp + bytes.len() as u64, &[0])?;
        arg_ptrs.push(sp);
    }
    sp &= !0xF;
    // auxv: AT_PAGESZ (6), AT_SYSINFO_EHDR (33), AT_NULL (0)
    let auxv: [(u64, u64); 3] = [(6, page_size), (33, vdso_addr), (0, 0)];
    let qwords = 1 + arg_ptrs.len() + 1 + 1 + auxv.len() * 2;
    if !qwords.is_multiple_of(2) {
        sp -= 8;
    }
    let mut push = |val: u64| -> Result<(), MemoryError> {
        sp -= 8;
        mem.write_u64(sp, val)
    };
    for &(k, v) in auxv.iter().rev() {
        push(v)?;
        push(k)?;
    }
    push(0)?; // envp NULL
    push(0)?; // argv NULL
    for &p in arg_ptrs.iter().rev() {
        push(p)?;
    }
    push(arg_ptrs.len() as u64)?;

    let entry_pc = elf
        .header
        .e_entry
        .checked_add(bias)
        .ok_or(Aarch64LoadError::Overflow)?;

    Ok(LoadedAarch64Elf {
        entry_pc,
        initial_sp: sp,
        brk_start: highest_end,
        stack_bottom,
        stack_top,
        vvar_addr,
        vdso_addr,
        vdso_rt_sigreturn_addr: vdso_addr + vdso.rt_sigreturn_off,
    })
}
