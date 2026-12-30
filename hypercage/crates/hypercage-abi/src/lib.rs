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

pub use hypercage_safety;

pub use elf::{Elf64Header, Elf64ProgramHeader, ElfError, ParsedElf};
pub use hypervisor::{
    Aarch64Regs, Aarch64SimdRegs, Arch, GuestArch, HypervisorBackend, HypervisorExit,
    HypervisorVcpu, VcpuRegs,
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
    LinuxUcontextAarch64, LinuxUcontextX86_64, LinuxUtsname,
};
pub use vdso::{
    aarch64_vdso_image_16k, aarch64_vdso_image_4k, build_vdso_image, lookup_vdso_symbol,
    vdso_image, Aarch64VdsoImage, VdsoImage, VvarData,
};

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

    /// Host `lseek(2)` for `SEEK_DATA` (3) / `SEEK_HOLE` (4) on a regular host file.
    /// Returns `None` if unsupported by this backend (falling back to software hole tracking).
    fn lseek_data_hole(
        &self,
        _file: &std::fs::File,
        _offset: i64,
        _whence: i32,
    ) -> Option<Result<u64, i32>> {
        None
    }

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
    /// Wait up to `timeout_ms` for `events` on `raw_fd` (`>0` ready, `0` timeout, `<0` EINTR/err).
    fn poll_raw_fd_timeout(&self, _raw_fd: i32, _events: u32, _timeout_ms: i32) -> i32 {
        0
    }

    /// Query unread queued bytes on the write end of a host `AF_UNIX` `SOCK_STREAM` socket
    /// backing a guest pipe (`TIOCOUTQ`), so cross-process pipe capacity enforcement works
    /// without consuming host `pipe-user-pages-soft` quota.
    fn unix_outq_bytes(&self, _raw_fd: i32) -> Option<usize> {
        None
    }

    /// Tune host OS socket buffer sizes for an OS-backed pipe pair (`r_fd`, `w_fd`).
    fn tune_pipe_fds(&self, _r_fd: i32, _w_fd: i32, _size: usize) {}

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

    /// Create a native non-blocking `AF_UNIX` `SOCK_SEQPACKET` socketpair on hosts that
    /// support it (Linux), so cross-process `SCM_RIGHTS` and `SO_PASSCRED` work natively.
    fn unix_socketpair_seqpacket(&self) -> Result<(std::fs::File, std::fs::File), i32> {
        Err(errno::ENOSYS)
    }

    /// Inspect a received host FD (`SCM_RIGHTS`), returning `(so_type, f_getfl_flags)`.
    fn inspect_fd_kind(&self, _raw_fd: i32) -> (Option<i32>, i32) {
        (None, 0)
    }

    /// Hold any internal lock-backend caches across a multi-threaded host `fork()`
    /// so forked children never inherit locked Rust mutexes/rwlocks.
    fn with_fork_quiesce(&self, f: &mut dyn FnMut()) {
        f();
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

    #[test]
    fn multi_arch_abi_stat_epoll_ucontext_and_syscall_table() {
        // 1. LinuxStat: 144B x86_64 vs 128B AArch64 asm-generic layout.
        let st = LinuxStat {
            st_dev: 0x11,
            st_ino: 0x2222,
            st_nlink: 3,
            st_mode: 0o100644,
            st_uid: 1000,
            st_gid: 1001,
            pad0: 0,
            st_rdev: 0x33,
            st_size: 4096,
            st_blksize: 4096,
            st_blocks: 8,
            st_atime: 100,
            st_atime_nsec: 1,
            st_mtime: 200,
            st_mtime_nsec: 2,
            st_ctime: 300,
            st_ctime_nsec: 3,
        };
        let mut buf = [0u8; 144];
        assert_eq!(st.encode_for_arch(GuestArch::X86_64, &mut buf), 144);
        assert_eq!(u32::from_le_bytes(buf[24..28].try_into().unwrap()), 0o100644);
        assert_eq!(st.encode_for_arch(GuestArch::Aarch64, &mut buf), 128);
        assert_eq!(u32::from_le_bytes(buf[16..20].try_into().unwrap()), 0o100644);
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), 3);
        assert_eq!(i64::from_le_bytes(buf[48..56].try_into().unwrap()), 4096);
        assert_eq!(i32::from_le_bytes(buf[56..60].try_into().unwrap()), 4096);
        assert_eq!(i64::from_le_bytes(buf[64..72].try_into().unwrap()), 8);

        // 2. LinuxEpollEvent: 12B packed x86_64 vs 16B aligned AArch64.
        let ev = LinuxEpollEvent {
            events: 0x0001,
            data: 0xDEAD_BEEF_CAFE_BABE,
        };
        let mut ev_buf = [0u8; 16];
        assert_eq!(ev.encode_for_arch(GuestArch::X86_64, &mut ev_buf), 12);
        assert_eq!(
            LinuxEpollEvent::from_slice_for_arch(GuestArch::X86_64, &ev_buf[..12]),
            Some(ev)
        );
        assert_eq!(ev.encode_for_arch(GuestArch::Aarch64, &mut ev_buf), 16);
        assert_eq!(u32::from_le_bytes(ev_buf[4..8].try_into().unwrap()), 0);
        assert_eq!(
            LinuxEpollEvent::from_slice_for_arch(GuestArch::Aarch64, &ev_buf[..16]),
            Some(ev)
        );

        // 3. LinuxUcontextAarch64 + NEON Q0..Q31 roundtrip.
        let mut uctx = LinuxUcontextAarch64 {
            regs: Aarch64Regs {
                x: [0; 31],
                sp: 0x7FFF_0000,
                pc: 0x0040_1234,
                pstate: 0x6000_0000,
                tpidr_el0: 0x5555_0000,
            },
            simd: Aarch64SimdRegs {
                vregs: [0; 32],
                fpsr: 0x12,
                fpcr: 0x34,
            },
            fault_address: 0xDEAD_0000,
            oldmask: 0x8002,
        };
        uctx.regs.x[0] = 42;
        uctx.regs.x[30] = 0x0040_9999;
        uctx.simd.vregs[0] = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210;
        uctx.simd.vregs[31] = 0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444;
        let raw_uctx = uctx.to_bytes();
        let decoded = LinuxUcontextAarch64::from_bytes(&raw_uctx, 0x5555_0000);
        assert_eq!(decoded, uctx);

        // 4. AArch64 asm-generic syscall mapping + utsname machine.
        assert_eq!(syscall::aarch64_nr_to_canonical(5), Some(syscall::SYS_SETXATTR));
        assert_eq!(syscall::aarch64_nr_to_canonical(38), Some(syscall::SYS_RENAMEAT));
        assert_eq!(syscall::aarch64_nr_to_canonical(268), Some(syscall::SYS_SETNS));
        assert_eq!(syscall::aarch64_nr_to_canonical(425), Some(syscall::SYS_IO_URING_SETUP));
        let uts_arm = LinuxUtsname::with_uts_for_arch("box", "(none)", GuestArch::Aarch64);
        assert!(uts_arm.machine.starts_with(b"aarch64\0"));
    }
}
