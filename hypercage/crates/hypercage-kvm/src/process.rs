#![forbid(unsafe_code)]

//! Pure-safe adapter wiring [`hypercage_sys::process`] into HyperCage's
//! `HostFileLockBackend` trait and re-exporting audited POSIX process/pipe
//! primitives with zero `unsafe` in `hypercage-kvm`.

use std::os::unix::fs::FileExt;

use hypercage_abi::syscall::{
    F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLKW, F_UNLCK,
};
use hypercage_abi::{HostFileLockBackend, LinuxFlock};

pub use hypercage_sys::process::{
    exit_child_process_now, fork_child_process, host_clock_monotonic, host_clock_realtime,
    reap_host_pids_nonblocking, wait_any_child, ChildSignalReceiver, ChildStatusReader,
    ChildStatusWriter, ForkOutcome, ParentSignalSender,
};

/// Real Linux/Unix host advisory file-locking, poll, cross-fork PID-map, and
/// `AF_UNIX` `SCM_RIGHTS`/`SO_PEERCRED` backend backed by Tier 1 `hypercage-sys`.
#[derive(Debug)]
pub struct LinuxHostFileLockBackend {
    /// Inherited `memfd` storing append-only 8-byte `(host_pid: i32, guest_pid: i32)`
    /// records so `F_GETLK` and `SO_PEERCRED` translate host PIDs to guest PIDs across forks.
    pid_map_file: Option<std::fs::File>,
}

impl Default for LinuxHostFileLockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxHostFileLockBackend {
    pub fn new() -> Self {
        Self {
            pid_map_file: hypercage_sys::create_memfd("hypercage_pidmap"),
        }
    }

    fn translate_host_pid(&self, host_pid: i32) -> i32 {
        if host_pid <= 0 {
            return host_pid;
        }
        let Some(ref file) = self.pid_map_file else {
            return host_pid;
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0).min(65536) as usize;
        if len < 8 {
            return host_pid;
        }
        let mut buf = vec![0u8; len];
        let Ok(n) = file.read_at(&mut buf, 0) else {
            return host_pid;
        };
        let mut mapped = host_pid;
        for chunk in buf[..n].chunks_exact(8) {
            let hp = i32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let gp = i32::from_le_bytes(chunk[4..8].try_into().unwrap());
            if hp == host_pid {
                mapped = gp;
            }
        }
        mapped
    }
}

impl HostFileLockBackend for LinuxHostFileLockBackend {
    fn register_pid_mapping(&self, host_pid: i32, guest_pid: i32) {
        let Some(ref file) = self.pid_map_file else {
            return;
        };
        let mut rec = [0u8; 8];
        rec[0..4].copy_from_slice(&host_pid.to_le_bytes());
        rec[4..8].copy_from_slice(&guest_pid.to_le_bytes());
        let off = file.metadata().map(|m| m.len()).unwrap_or(0);
        if off < 65528 {
            let _ = file.write_all_at(&rec, off);
        }
    }

    fn create_memfd(&self, name: &str) -> Option<std::fs::File> {
        hypercage_sys::create_memfd(name)
    }

    fn fcntl_lock(
        &self,
        file: &std::fs::File,
        cmd: u64,
        req: LinuxFlock,
    ) -> Result<Option<LinuxFlock>, i32> {
        let is_ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        let is_get = matches!(cmd, F_GETLK | F_OFD_GETLK);
        let is_wait = matches!(cmd, F_SETLKW | F_OFD_SETLKW);
        let raw_req = hypercage_sys::RawPosixFlock {
            l_type: req.l_type,
            l_whence: req.l_whence,
            l_start: req.l_start,
            l_len: req.l_len,
            l_pid: if is_ofd { 0 } else { req.l_pid },
        };
        let res = hypercage_sys::fcntl_lock_raw(file, cmd, is_get, is_wait, raw_req)?;
        Ok(res.map(|raw| {
            let translated_pid = if !is_ofd && raw.l_type != F_UNLCK && raw.l_pid > 0 {
                self.translate_host_pid(raw.l_pid)
            } else {
                raw.l_pid
            };
            LinuxFlock {
                l_type: raw.l_type,
                l_whence: raw.l_whence,
                l_start: raw.l_start,
                l_len: raw.l_len,
                l_pid: translated_pid,
            }
        }))
    }

    fn flock(&self, file: &std::fs::File, operation: u32) -> Result<(), i32> {
        hypercage_sys::flock_file(file, operation)
    }

    fn poll_file(&self, file: &std::fs::File, default_events: u32) -> u32 {
        use std::os::unix::io::AsRawFd;
        hypercage_sys::poll_raw_fd(file.as_raw_fd(), default_events)
    }

    fn poll_raw_fd(&self, raw_fd: i32, default_events: u32) -> u32 {
        hypercage_sys::poll_raw_fd(raw_fd, default_events)
    }

    fn unix_outq_bytes(&self, raw_fd: i32) -> Option<usize> {
        hypercage_sys::unix_socket_outq_bytes(raw_fd)
    }

    fn tune_pipe_fds(&self, r_fd: i32, w_fd: i32, size: usize) {
        hypercage_sys::set_unix_socket_buf_size(r_fd, size);
        if w_fd != r_fd {
            hypercage_sys::set_unix_socket_buf_size(w_fd, size);
        }
    }

    fn unix_sendmsg_fds(
        &self,
        sock_fd: i32,
        data: &[u8],
        raw_fds: &[i32],
        flags: u32,
    ) -> Result<usize, i32> {
        hypercage_sys::unix_sendmsg_fds(sock_fd, data, raw_fds, flags)
    }

    fn unix_recvmsg_fds(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>), i32> {
        let (n, trunc, files, _cred) =
            hypercage_sys::unix_recvmsg_ancillary(sock_fd, buf, flags)?;
        Ok((n, trunc, files))
    }

    fn unix_set_passcred(&self, sock_fd: i32, enabled: bool) -> Result<(), i32> {
        hypercage_sys::unix_set_passcred(sock_fd, enabled)
    }

    fn unix_recvmsg_ancillary(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>, Option<(i32, u32, u32)>), i32> {
        let (n, trunc, files, cred) = hypercage_sys::unix_recvmsg_ancillary(sock_fd, buf, flags)?;
        let translated_cred =
            cred.map(|(host_pid, uid, gid)| (self.translate_host_pid(host_pid), uid, gid));
        Ok((n, trunc, files, translated_cred))
    }

    fn unix_get_peercred(&self, sock_fd: i32) -> Option<(i32, u32, u32)> {
        let (host_pid, uid, gid) = hypercage_sys::unix_get_peercred(sock_fd)?;
        let guest_pid = self.translate_host_pid(host_pid);
        Some((guest_pid, uid, gid))
    }

    fn unix_socketpair_seqpacket(&self) -> Result<(std::fs::File, std::fs::File), i32> {
        hypercage_sys::unix_socketpair_seqpacket()
    }

    fn inspect_fd_kind(&self, raw_fd: i32) -> (Option<i32>, i32) {
        hypercage_sys::inspect_fd_kind(raw_fd)
    }
}
