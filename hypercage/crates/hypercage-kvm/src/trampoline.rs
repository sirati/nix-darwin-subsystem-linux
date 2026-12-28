#![forbid(unsafe_code)]

//! Pure-safe re-export of the pre-encoded x86_64 Ring-0 trap trampoline from
//! Tier 2 [`hypercage_x86_pt`].

pub use hypercage_x86_pt::trampoline::{
    trampoline_image, TrampolineLayout, PORT_FAULT_BP, PORT_FAULT_DE, PORT_FAULT_DF,
    PORT_FAULT_GP, PORT_FAULT_OTHER, PORT_FAULT_PF, PORT_FAULT_UD, PORT_SYSCALL,
};
