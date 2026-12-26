#![forbid(unsafe_code)]

//! Safe, zero-dependency Linux x86_64 ABI definitions, ELF64 parser,
//! guest memory abstraction, and co-permission dropping trait.

pub mod elf;
pub mod errno;
pub mod hypervisor;
pub mod memory;
pub mod ratchet;
pub mod structs;
pub mod syscall;
pub mod vdso;

pub use elf::{Elf64Header, Elf64ProgramHeader, ElfError, ParsedElf};
pub use hypervisor::{
    Aarch64Regs, Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs,
};
pub use memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
pub use ratchet::{
    FsPathRule, NoopPrivilegeRatchet, OuterSeccompTightening, PrivilegeRatchet, RatchetEvent,
    RatchetSnapshot,
};
pub use structs::{
    CapUserData, CapUserHeader, GuestRegs, LandlockPathBeneathAttr, LandlockRulesetAttr,
    LinuxEpollEvent, LinuxFlock, LinuxIovec, LinuxItimerspec, LinuxPollFd, LinuxRlimit,
    LinuxSigAction, LinuxSigInfo, LinuxSignalfdSiginfo, LinuxStat, LinuxStatfs, LinuxTimespec,
    LinuxUcontextX86_64, LinuxUtsname,
};
pub use vdso::{build_vdso_image, lookup_vdso_symbol, VdsoImage, VvarData};

/// Safe host OS advisory file-locking hook allowing `#![forbid(unsafe_code)]`
/// `hypercage-kernel` to delegate POSIX byte-range locks (`F_GETLK`/`F_SETLK`/
/// `F_SETLKW`/`F_OFD_*`) and `flock(2)` to the real host kernel inode lock table
/// so forked HyperCage processes synchronize cleanly (e.g. multi-process SQLite WAL).
pub trait HostFileLockBackend: Send + Sync {
    fn fcntl_lock(
        &self,
        file: &std::fs::File,
        cmd: u64,
        req: LinuxFlock,
    ) -> Result<Option<LinuxFlock>, i32>;

    fn flock(&self, file: &std::fs::File, operation: u32) -> Result<(), i32>;

    /// Nonblocking `poll(2)` readiness probe for host file descriptors whose
    /// readiness is dynamic (e.g. host named pipes / FIFOs created via `mkfifo`).
    fn poll_file(&self, _file: &std::fs::File, default_events: u32) -> u32 {
        default_events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{PROT_EXEC, PROT_READ, PROT_WRITE};

    #[test]
    fn wx_violation_rejected() {
        assert_eq!(
            PagePerms::from_linux_prot(PROT_READ | PROT_WRITE | PROT_EXEC),
            Err(MemoryError::WxViolation)
        );
        assert_eq!(
            PagePerms::from_linux_prot(PROT_READ | PROT_EXEC),
            Ok(PagePerms::USER_RX)
        );
    }

    #[test]
    fn minimal_elf_roundtrip_parse() {
        let code = [0x0F, 0x05];
        let elf = elf::build_minimal_elf64(&code, 0x0040_0000);
        let parsed = ParsedElf::parse(&elf).expect("minimal ELF should parse");
        assert_eq!(parsed.header.e_entry, 0x0040_0000);
        assert_eq!(parsed.load_segments().count(), 1);
        assert!(parsed.interp.is_none());
    }

    #[test]
    fn vdso_elf64_symbols_parse_and_resolve() {
        let vdso = build_vdso_image();
        let parsed = ParsedElf::parse(&vdso.bytes).expect("vDSO should be a valid ELF64");
        assert!(parsed.is_pie());
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "__vdso_clock_gettime"),
            Some(vdso.clock_gettime_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "clock_gettime"),
            Some(vdso.clock_gettime_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "__vdso_gettimeofday"),
            Some(vdso.gettimeofday_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "gettimeofday"),
            Some(vdso.gettimeofday_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "__vdso_time"),
            Some(vdso.time_off)
        );
        assert_eq!(lookup_vdso_symbol(&vdso.bytes, "time"), Some(vdso.time_off));
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "__vdso_getcpu"),
            Some(vdso.getcpu_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "getcpu"),
            Some(vdso.getcpu_off)
        );
        assert_eq!(lookup_vdso_symbol(&vdso.bytes, "nonexistent"), None);
    }
}
