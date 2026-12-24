//! Minimal x86_64 Ring-0 hardware trap stub assembled via `core::arch::global_asm!`.
//!
//! ZERO guest kernel code runs inside KVM: this ~40-byte supervisor stub exists
//! solely to transition into Ring 3 via `sysretq` and reflect Ring-3 `syscall`
//! and CPU fault vectors immediately to the host Rust VMM via `KVM_EXIT_IO`.

core::arch::global_asm!(
    ".pushsection .rodata",
    ".balign 16",
    ".global hypercage_trampoline_start",
    "hypercage_trampoline_start:",
    // Initial Ring-0 -> Ring-3 transition: RCX = user RIP, R11 = user RFLAGS, RSP = user RSP.
    ".global hypercage_entry_to_ring3",
    "hypercage_entry_to_ring3:",
    "sysretq",
    // Exact Ring-0 -> Ring-3 transition via `iretq` (restores all 16 GPRs including RCX/R11 for rt_sigreturn).
    ".balign 8",
    ".global hypercage_iret_to_ring3",
    "hypercage_iret_to_ring3:",
    "iretq",
    // LSTAR target for Ring-3 `syscall`:
    // `out 0x10, al` causes KVM_EXIT_IO without clobbering any GPR or RFLAGS.
    // On KVM_RUN resume, CPU executes `sysretq` directly back to Ring 3.
    ".balign 8",
    ".global hypercage_syscall_handler",
    "hypercage_syscall_handler:",
    "out 0x10, al",
    "sysretq",
    // Supervisor IDT fault stubs so guest crashes report exact vector + CR2 cleanly.
    ".balign 8",
    ".global hypercage_fault_de",
    "hypercage_fault_de:",
    "out 0x20, al",
    "hlt",
    ".balign 8",
    ".global hypercage_fault_ud",
    "hypercage_fault_ud:",
    "out 0x26, al",
    "hlt",
    ".balign 8",
    ".global hypercage_fault_df",
    "hypercage_fault_df:",
    "out 0x28, al",
    "hlt",
    ".balign 8",
    ".global hypercage_fault_gp",
    "hypercage_fault_gp:",
    "out 0x2D, al",
    "hlt",
    ".balign 8",
    ".global hypercage_fault_pf",
    "hypercage_fault_pf:",
    "out 0x2E, al",
    "hlt",
    ".balign 8",
    ".global hypercage_fault_other",
    "hypercage_fault_other:",
    "out 0x2F, al",
    "hlt",
    ".global hypercage_trampoline_end",
    "hypercage_trampoline_end:",
    ".popsection",
);

pub const PORT_SYSCALL: u16 = 0x10;
pub const PORT_FAULT_DE: u16 = 0x20;
pub const PORT_FAULT_UD: u16 = 0x26;
pub const PORT_FAULT_DF: u16 = 0x28;
pub const PORT_FAULT_GP: u16 = 0x2D;
pub const PORT_FAULT_PF: u16 = 0x2E;
pub const PORT_FAULT_OTHER: u16 = 0x2F;

extern "C" {
    static hypercage_trampoline_start: u8;
    static hypercage_entry_to_ring3: u8;
    static hypercage_iret_to_ring3: u8;
    static hypercage_syscall_handler: u8;
    static hypercage_fault_de: u8;
    static hypercage_fault_ud: u8;
    static hypercage_fault_df: u8;
    static hypercage_fault_gp: u8;
    static hypercage_fault_pf: u8;
    static hypercage_fault_other: u8;
    static hypercage_trampoline_end: u8;
}

/// Offsets inside the Ring-0 trampoline page (`TRAMPOLINE_GPA`).
#[derive(Debug, Clone, Copy)]
pub struct TrampolineLayout {
    pub entry_to_ring3_off: u64,
    pub iret_to_ring3_off: u64,
    pub syscall_handler_off: u64,
    pub fault_de_off: u64,
    pub fault_ud_off: u64,
    pub fault_df_off: u64,
    pub fault_gp_off: u64,
    pub fault_pf_off: u64,
    pub fault_other_off: u64,
    pub size: usize,
}

/// Return the assembled Ring-0 trampoline machine bytes and symbol offsets.
pub fn trampoline_image() -> (&'static [u8], TrampolineLayout) {
    // SAFETY: All symbols are defined in `.rodata` by the `global_asm!` block above
    // in strictly increasing order (`start <= ... <= end`).
    unsafe {
        let start = &hypercage_trampoline_start as *const u8 as usize;
        let end = &hypercage_trampoline_end as *const u8 as usize;
        let size = end - start;
        let bytes = std::slice::from_raw_parts(&hypercage_trampoline_start as *const u8, size);
        let layout = TrampolineLayout {
            entry_to_ring3_off: (&hypercage_entry_to_ring3 as *const u8 as usize - start) as u64,
            iret_to_ring3_off: (&hypercage_iret_to_ring3 as *const u8 as usize - start) as u64,
            syscall_handler_off: (&hypercage_syscall_handler as *const u8 as usize - start) as u64,
            fault_de_off: (&hypercage_fault_de as *const u8 as usize - start) as u64,
            fault_ud_off: (&hypercage_fault_ud as *const u8 as usize - start) as u64,
            fault_df_off: (&hypercage_fault_df as *const u8 as usize - start) as u64,
            fault_gp_off: (&hypercage_fault_gp as *const u8 as usize - start) as u64,
            fault_pf_off: (&hypercage_fault_pf as *const u8 as usize - start) as u64,
            fault_other_off: (&hypercage_fault_other as *const u8 as usize - start) as u64,
            size,
        };
        (bytes, layout)
    }
}
