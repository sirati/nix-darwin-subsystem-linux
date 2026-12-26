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
pub use vdso::{build_vdso_image, lookup_vdso_symbol, vdso_image, VdsoImage, VvarData};

/// Return payload of `HostFileLockBackend::unix_recvmsg_ancillary`:
/// `(bytes_read_or_trunc_len, truncated, received_files, optional_scm_credentials)`.
pub type UnixRecvAncillary = (usize, bool, Vec<std::fs::File>, Option<(i32, u32, u32)>);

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

    /// Nonblocking `poll(2)` readiness probe on an arbitrary host raw FD (e.g. OS pipes,
    /// connected host `AF_UNIX` portal sockets).
    fn poll_raw_fd(&self, _raw_fd: i32, default_events: u32) -> u32 {
        default_events
    }

    /// Record a `(host_pid, guest_pid)` mapping in the cross-fork shared PID table so
    /// `F_GETLK` translates host PIDs back to guest PIDs across parent/child/sibling VMs.
    fn register_pid_mapping(&self, _host_pid: i32, _guest_pid: i32) {}

    /// Send data and optional host file descriptors (`SCM_RIGHTS`) over a connected host
    /// `AF_UNIX` socket FD.
    fn unix_sendmsg_fds(
        &self,
        _sock_fd: i32,
        _data: &[u8],
        _raw_fds: &[i32],
        _flags: u32,
    ) -> Result<usize, i32> {
        Err(errno::ENOSYS)
    }

    /// Receive data and optional host file descriptors (`SCM_RIGHTS`) from a connected host
    /// `AF_UNIX` socket FD. Returns `(bytes_read_or_trunc_len, truncated, received_files)`.
    fn unix_recvmsg_fds(
        &self,
        _sock_fd: i32,
        _buf: &mut [u8],
        _flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>), i32> {
        Err(errno::ENOSYS)
    }

    /// Enable or disable `SO_PASSCRED` on a connected host `AF_UNIX` socket FD.
    fn unix_set_passcred(&self, _sock_fd: i32, _enabled: bool) -> Result<(), i32> {
        Ok(())
    }

    /// Receive data, optional `SCM_RIGHTS` FDs, and optional `SCM_CREDENTIALS`
    /// `(pid, uid, gid)` from a connected host `AF_UNIX` socket FD.
    fn unix_recvmsg_ancillary(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<UnixRecvAncillary, i32> {
        let (n, trunc, files) = self.unix_recvmsg_fds(sock_fd, buf, flags)?;
        Ok((n, trunc, files, None))
    }

    /// Create an anonymous host kernel `memfd` (`MFD_CLOEXEC`) backed by RAM without
    /// touching any host filesystem path, so `memfd_create` and `MAP_SHARED` work even
    /// under `--sandbox --ro-root --seccomp-vmm` and can be passed over host `AF_UNIX`
    /// portals (`SCM_RIGHTS`, e.g. Wayland `wl_shm.create_pool`).
    fn create_memfd(&self, _name: &str) -> Option<std::fs::File> {
        None
    }

    /// Query `SO_PEERCRED` (`(guest_pid, uid, gid)`) on a host `AF_UNIX` socket,
    /// translating the host peer PID via the cross-fork PID map when present.
    fn unix_get_peercred(&self, _sock_fd: i32) -> Option<(i32, u32, u32)> {
        None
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
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "__vdso_getpid"),
            Some(vdso.getpid_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "getpid"),
            Some(vdso.getpid_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "__vdso_gettid"),
            Some(vdso.gettid_off)
        );
        assert_eq!(
            lookup_vdso_symbol(&vdso.bytes, "gettid"),
            Some(vdso.gettid_off)
        );
        assert_eq!(lookup_vdso_symbol(&vdso.bytes, "nonexistent"), None);
    }
}
