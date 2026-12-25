//! AArch64 EL0/EL1 exception syndrome (`ESR_EL1`/`ESR_EL2`) decoding, minimal
//! `VBAR_EL1` vector trampoline, ELF64 AArch64 loader, and Linux AArch64 syscall
//! ABI translation into canonical `hypercage-kernel` registers.

use std::collections::BTreeMap;

use hypercage_abi::elf::{ElfError, ParsedElf, PF_R, PF_W, PF_X};
use hypercage_abi::hypervisor::Aarch64Regs;
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
use hypercage_abi::structs::GuestRegs;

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
}

/// Build the minimal 2 KiB AArch64 `VBAR_EL1` exception vector table (ZERO guest kernel!).
///
/// Offset `0x400` (`Lower EL using AArch64 - Synchronous`):
///   `hvc #0x10` (`0xD400_0202`) -> exits to host HVF VMM with `ESR_EL1`, `ELR_EL1`, `FAR_EL1`, `X0..X8` intact
///   `eret`      (`0xD69F_03E0`) -> resumes EL0 directly on the next `hv_vcpu_run`!
/// All other vector slots execute `hvc #0x2F` (`0xD400_05E2`) to report unexpected faults cleanly.
pub fn build_el1_vector_table() -> [u8; 2048] {
    let mut table = [0u8; 2048];
    let hvc_other: u32 = 0xD400_0002 | (u32::from(HVC_IMM_FAULT_OTHER) << 5);
    let hvc_syscall: u32 = 0xD400_0002 | (u32::from(HVC_IMM_SYSCALL) << 5);
    let eret: u32 = 0xD69F_03E0;

    // 16 vector entries spaced 0x80 bytes apart.
    for slot in 0..16usize {
        let off = slot * 0x80;
        if off == 0x400 {
            // Lower EL (EL0) AArch64 Synchronous exception:
            // Immediately trap to HVF host via `hvc #0x10`, then `eret` back to EL0!
            table[off..off + 4].copy_from_slice(&hvc_syscall.to_le_bytes());
            table[off + 4..off + 8].copy_from_slice(&eret.to_le_bytes());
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
    let stack_top = ram_size
        .checked_sub(2 * page_size)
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
    let qwords = 1 + arg_ptrs.len() + 1 + 1 + 2; // argc + argv + NULL + envp NULL + AT_NULL(0,0)
    if qwords % 2 == 1 {
        sp -= 8;
    }
    let mut push = |val: u64| -> Result<(), MemoryError> {
        sp -= 8;
        mem.write_u64(sp, val)
    };
    push(0)?;
    push(0)?; // AT_NULL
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
    })
}
