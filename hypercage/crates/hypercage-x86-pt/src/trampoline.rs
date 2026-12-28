#![forbid(unsafe_code)]

//! Pre-encoded x86_64 Ring-0 hardware trap trampoline (`#![forbid(unsafe_code)]`).
//!
//! ZERO guest kernel code runs inside KVM or x86_64 HVF: this 72-byte
//! supervisor stub transitions into Ring 3 via `sysretq`/`iretq` and reflects
//! Ring-3 `syscall` and CPU fault vectors immediately to the host Rust VMM via
//! port I/O exits (`PORT_SYSCALL = 0x10`, `PORT_FAULT_* = 0x20..0x2F`).

pub const PORT_SYSCALL: u16 = 0x10;
pub const PORT_FAULT_DE: u16 = 0x20;
pub const PORT_FAULT_BP: u16 = 0x23;
pub const PORT_FAULT_UD: u16 = 0x26;
pub const PORT_FAULT_DF: u16 = 0x28;
pub const PORT_FAULT_GP: u16 = 0x2D;
pub const PORT_FAULT_PF: u16 = 0x2E;
pub const PORT_FAULT_OTHER: u16 = 0x2F;

/// Offsets inside the Ring-0 trampoline page (`TRAMPOLINE_GPA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrampolineLayout {
    pub entry_to_ring3_off: u64,
    pub iret_to_ring3_off: u64,
    pub syscall_handler_off: u64,
    pub fault_de_off: u64,
    pub fault_bp_off: u64,
    pub fault_ud_off: u64,
    pub fault_df_off: u64,
    pub fault_gp_off: u64,
    pub fault_pf_off: u64,
    pub fault_other_off: u64,
    pub size: usize,
}

/// 8-byte aligned x86_64 machine-code slots:
/// - `0x00`: `sysretq` (`48 0F 07`)
/// - `0x08`: `iretq` (`48 CF`)
/// - `0x10`: `out 0x10, al; sysretq` (`E6 10 48 0F 07`)
/// - `0x18`: `out 0x20, al; hlt` (`E6 20 F4`) — `#DE`
/// - `0x20`: `out 0x26, al; hlt` (`E6 26 F4`) — `#UD`
/// - `0x28`: `out 0x28, al; hlt` (`E6 28 F4`) — `#DF`
/// - `0x30`: `out 0x2D, al; hlt` (`E6 2D F4`) — `#GP`
/// - `0x38`: `out 0x2E, al; hlt` (`E6 2E F4`) — `#PF`
/// - `0x40`: `out 0x2F, al; hlt` (`E6 2F F4`) — other fault vectors
/// - `0x48`: `out 0x23, al; hlt` (`E6 23 F4`) — `#BP` (`int3`, vector 3)
const TRAMPOLINE_BYTES: [u8; 80] = [
    // 0x00: entry_to_ring3: sysretq
    0x48, 0x0F, 0x07, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x08: iret_to_ring3: iretq
    0x48, 0xCF, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x10: syscall_handler: out 0x10, al; sysretq
    0xE6, 0x10, 0x48, 0x0F, 0x07, 0x90, 0x90, 0x90,
    // 0x18: fault_de: out 0x20, al; hlt
    0xE6, 0x20, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x20: fault_ud: out 0x26, al; hlt
    0xE6, 0x26, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x28: fault_df: out 0x28, al; hlt
    0xE6, 0x28, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x30: fault_gp: out 0x2D, al; hlt
    0xE6, 0x2D, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x38: fault_pf: out 0x2E, al; hlt
    0xE6, 0x2E, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x40: fault_other: out 0x2F, al; hlt
    0xE6, 0x2F, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
    // 0x48: fault_bp: out 0x23, al; hlt
    0xE6, 0x23, 0xF4, 0x90, 0x90, 0x90, 0x90, 0x90,
];

/// Return the pre-encoded Ring-0 trampoline machine bytes and slot offsets.
pub const fn trampoline_image() -> (&'static [u8], TrampolineLayout) {
    (
        &TRAMPOLINE_BYTES,
        TrampolineLayout {
            entry_to_ring3_off: 0x00,
            iret_to_ring3_off: 0x08,
            syscall_handler_off: 0x10,
            fault_de_off: 0x18,
            fault_bp_off: 0x48,
            fault_ud_off: 0x20,
            fault_df_off: 0x28,
            fault_gp_off: 0x30,
            fault_pf_off: 0x38,
            fault_other_off: 0x40,
            size: TRAMPOLINE_BYTES.len(),
        },
    )
}
