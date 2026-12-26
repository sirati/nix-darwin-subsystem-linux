//! Audited POSIX host process `fork()` + async-teardown child status pipes.
//!
//! Each forked HyperCage child runs in its own host process (so co-permission
//! dropping is strictly isolated per child) and reports `(guest_pid, wstatus)`
//! to the parent over a pipe **before** closing `vm_fd` (so `kvm_destroy_vm()` /
//! `synchronize_srcu()` completes asynchronously without stalling `wait4`).

use std::io::Write;
use std::os::unix::io::AsRawFd;

use hypercage_abi::syscall::{F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLKW};
use hypercage_abi::{HostFileLockBackend, LinuxFlock};

use crate::kvm_sys::{
    _exit, clock_gettime, close, fcntl, flock, fork, last_errno, pipe2, poll, read, waitpid, write,
    PollFd, RawFlock, RawTimespec, CLOCK_MONOTONIC, CLOCK_REALTIME, O_CLOEXEC, O_NONBLOCK,
    POLLERR, POLLHUP, POLLIN, WNOHANG,
};

/// Read end of a parent-child exit-notification pipe, paired with a nonblocking
/// signal-delivery pipe for cross-process `kill(child_pid, sig)` and `pidfd_send_signal`.
pub struct ChildStatusReader {
    fd: i32,
    sig_write_fd: i32,
    pub guest_pid: i32,
    pub host_pid: i32,
}

impl ChildStatusReader {
    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    /// Deliver POSIX signal `signum` to this forked HyperCage child process over the
    /// nonblocking parent->child signal pipe (works even under `--seccomp-vmm`!).
    pub fn send_signal(&self, signum: u32) -> Result<(), i32> {
        if self.sig_write_fd < 0 {
            return Err(hypercage_abi::errno::ESRCH);
        }
        let pkt = signum.to_le_bytes();
        // SAFETY: `self.sig_write_fd` is a valid nonblocking pipe write end and `pkt` is 4 bytes.
        let n = unsafe { write(self.sig_write_fd, pkt.as_ptr(), pkt.len()) };
        if n == 4 {
            Ok(())
        } else if n < 0 {
            let err = last_errno();
            if err == hypercage_abi::errno::EPIPE {
                Err(hypercage_abi::errno::ESRCH)
            } else if err == hypercage_abi::errno::EAGAIN {
                Ok(())
            } else {
                Err(err)
            }
        } else {
            Ok(())
        }
    }

    /// Blocking wait for `(guest_pid, wstatus)` from this child.
    pub fn wait_status(&mut self) -> Result<(i32, i32), i32> {
        read_status_packet(self.fd)
    }

    /// Non-blocking poll for `(guest_pid, wstatus)` (`WNOHANG`).
    pub fn try_read_status(&mut self) -> Result<Option<(i32, i32)>, i32> {
        let mut pfd = PollFd {
            fd: self.fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` struct.
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, 0) };
        if rc < 0 {
            return Err(last_errno());
        }
        if rc == 0 {
            return Ok(None);
        }
        read_status_packet(self.fd).map(Some)
    }
}

impl Drop for ChildStatusReader {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this reader.
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
        if self.sig_write_fd >= 0 {
            // SAFETY: `self.sig_write_fd` is exclusively owned by this reader.
            unsafe {
                close(self.sig_write_fd);
            }
            self.sig_write_fd = -1;
        }
    }
}

/// Child-side read end of the parent->child signal delivery pipe.
pub struct ChildSignalReceiver {
    fd: i32,
}

impl ChildSignalReceiver {
    /// Block up to `timeout_ms` waiting for a parent-delivered signal, returning
    /// `Ok(Some(signum))`, `Ok(None)` on timeout, or `Err(())` when parent closed the pipe.
    pub fn poll_signal(&self, timeout_ms: i32) -> Result<Option<u32>, ()> {
        if self.fd < 0 {
            return Err(());
        }
        let mut pfd = PollFd {
            fd: self.fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid `PollFd` entry.
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
        if rc < 0 {
            if last_errno() == hypercage_abi::errno::EINTR {
                return Ok(None);
            }
            return Err(());
        }
        if rc == 0 {
            return Ok(None);
        }
        if (pfd.revents & POLLIN) != 0 {
            let mut pkt = [0u8; 4];
            let mut got = 0usize;
            while got < pkt.len() {
                // SAFETY: `self.fd` is valid and `pkt[got..]` is writable.
                let n = unsafe { read(self.fd, pkt.as_mut_ptr().add(got), pkt.len() - got) };
                if n < 0 {
                    let err = last_errno();
                    if err == hypercage_abi::errno::EINTR {
                        continue;
                    }
                    if err == hypercage_abi::errno::EAGAIN {
                        return Ok(None);
                    }
                    return Err(());
                }
                if n == 0 {
                    return Err(());
                }
                got += n as usize;
            }
            return Ok(Some(u32::from_le_bytes(pkt)));
        }
        if (pfd.revents & (POLLHUP | POLLERR)) != 0 {
            return Err(());
        }
        Ok(None)
    }
}

impl Drop for ChildSignalReceiver {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this receiver.
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Write end of a parent-child exit-notification pipe (held by forked child).
pub struct ChildStatusWriter {
    fd: i32,
}

impl ChildStatusWriter {
    /// Notify parent immediately with `(guest_pid, wstatus)` and close the pipe
    /// **before** tearing down the child's KVM VM (`kvm_destroy_vm()` runs async!).
    pub fn notify_exit_and_close(mut self, guest_pid: i32, wstatus: i32) {
        let mut pkt = [0u8; 8];
        pkt[0..4].copy_from_slice(&guest_pid.to_le_bytes());
        pkt[4..8].copy_from_slice(&wstatus.to_le_bytes());
        let mut written = 0usize;
        while written < pkt.len() {
            // SAFETY: `self.fd` is an open pipe write end and `pkt[written..]` is valid.
            let n = unsafe {
                write(
                    self.fd,
                    pkt.as_ptr().add(written),
                    pkt.len() - written,
                )
            };
            if n <= 0 {
                break;
            }
            written += n as usize;
        }
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned and closed exactly once here.
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

impl Drop for ChildStatusWriter {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this writer.
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

fn read_status_packet(fd: i32) -> Result<(i32, i32), i32> {
    let mut pkt = [0u8; 8];
    let mut got = 0usize;
    while got < pkt.len() {
        // SAFETY: `fd` is a valid pipe read end and `pkt[got..]` is writable.
        let n = unsafe { read(fd, pkt.as_mut_ptr().add(got), pkt.len() - got) };
        if n < 0 {
            let err = last_errno();
            if err == hypercage_abi::errno::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            // Child died unexpectedly before writing status -> synthesize SIGKILL (9).
            return Ok((0, 9));
        }
        got += n as usize;
    }
    let gpid = i32::from_le_bytes(pkt[0..4].try_into().unwrap());
    let wstatus = i32::from_le_bytes(pkt[4..8].try_into().unwrap());
    Ok((gpid, wstatus))
}

/// Result of `fork_child_process`.
pub enum ForkOutcome {
    Parent(ChildStatusReader),
    Child(ChildStatusWriter, ChildSignalReceiver),
}

/// Fork a new isolated host process for a HyperCage child VM, returning a
/// zero-wait exit-notification pipe and a parent->child signal delivery pipe.
pub fn fork_child_process(guest_child_pid: i32) -> Result<ForkOutcome, i32> {
    // Flush stdio before fork so buffered bytes are never duplicated across processes.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element `i32` array passed to `pipe2`.
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
    if rc < 0 {
        return Err(last_errno());
    }
    let read_fd = fds[0];
    let write_fd = fds[1];

    let mut sig_fds = [-1i32; 2];
    // SAFETY: `sig_fds` is a valid 2-element `i32` array passed to `pipe2`.
    let rc_sig = unsafe { pipe2(sig_fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) };
    if rc_sig < 0 {
        let err = last_errno();
        // SAFETY: Close status pipe ends before returning error.
        unsafe {
            close(read_fd);
            close(write_fd);
        }
        return Err(err);
    }
    let sig_read_fd = sig_fds[0];
    let sig_write_fd = sig_fds[1];

    // SAFETY: `fork()` creates a new host process; the caller immediately discards
    // the parent's `KvmVm` in the child and creates a fresh KVM VM, then terminates
    // via `exit_child_process_now(_exit)` without unwinding into parent frames.
    let pid = unsafe { fork() };
    if pid < 0 {
        let err = last_errno();
        // SAFETY: All pipe ends were created above and are closed on fork failure.
        unsafe {
            close(read_fd);
            close(write_fd);
            close(sig_read_fd);
            close(sig_write_fd);
        }
        return Err(err);
    }

    if pid == 0 {
        // Child process: close parent ends, return child ends.
        // SAFETY: `read_fd` and `sig_write_fd` are valid and unused in child.
        unsafe {
            close(read_fd);
            close(sig_write_fd);
        }
        Ok(ForkOutcome::Child(
            ChildStatusWriter { fd: write_fd },
            ChildSignalReceiver { fd: sig_read_fd },
        ))
    } else {
        // Parent process: close child ends, return parent ends.
        // SAFETY: `write_fd` and `sig_read_fd` are valid and unused in parent.
        unsafe {
            close(write_fd);
            close(sig_read_fd);
        }
        Ok(ForkOutcome::Parent(ChildStatusReader {
            fd: read_fd,
            sig_write_fd,
            guest_pid: guest_child_pid,
            host_pid: pid,
        }))
    }
}

/// Wait for any child in `children` to report its exit status (or return `Ok(None)`
/// immediately if `nonblocking` is true and no child has exited yet).
/// Returns `(index_in_slice, guest_pid, wstatus)`.
pub fn wait_any_child(
    children: &mut [ChildStatusReader],
    nonblocking: bool,
) -> Result<Option<(usize, i32, i32)>, i32> {
    if children.is_empty() {
        return Err(hypercage_abi::errno::ECHILD);
    }
    let mut pfds: Vec<PollFd> = children
        .iter()
        .map(|c| PollFd {
            fd: c.fd,
            events: POLLIN,
            revents: 0,
        })
        .collect();
    let timeout = if nonblocking { 0 } else { -1 };
    loop {
        // SAFETY: `pfds` is a valid contiguous slice of `PollFd` entries.
        let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as u64, timeout) };
        if rc < 0 {
            let err = last_errno();
            if err == hypercage_abi::errno::EINTR {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        for (idx, pfd) in pfds.iter().enumerate() {
            if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                let (gpid, wstatus) = read_status_packet(children[idx].fd)?;
                let actual_gpid = if gpid == 0 {
                    children[idx].guest_pid
                } else {
                    gpid
                };
                return Ok(Some((idx, actual_gpid, wstatus)));
            }
        }
    }
}

/// Opportunistically reap ONLY the specific host child PIDs spawned by this
/// HyperCage VM (`WNOHANG`), never interfering with unrelated child processes
/// belonging to other threads in the same process.
pub fn reap_host_pids_nonblocking(host_pids: &mut Vec<i32>) {
    host_pids.retain(|&pid| {
        if pid <= 0 {
            return false;
        }
        let mut status = 0i32;
        // SAFETY: `waitpid(pid, &mut status, WNOHANG)` is non-blocking and targets only `pid`.
        let rc = unsafe { waitpid(pid, &mut status as *mut i32, WNOHANG) };
        if rc > 0 {
            false
        } else if rc < 0 {
            last_errno() != hypercage_abi::errno::ECHILD
        } else {
            true
        }
    });
}

/// Terminate a forked child host process immediately without running parent destructors
/// or unwinding into the parent test runner.
pub fn exit_child_process_now(status: i32) -> ! {
    // SAFETY: `_exit` terminates only the current forked child process cleanly.
    unsafe { _exit(status) }
}

/// Read host `CLOCK_MONOTONIC` as `(tv_sec, tv_nsec)`.
pub fn host_clock_monotonic() -> (i64, i64) {
    let mut ts = RawTimespec::default();
    // SAFETY: `ts` is a valid `struct timespec` output buffer.
    unsafe {
        clock_gettime(CLOCK_MONOTONIC, &mut ts as *mut RawTimespec);
    }
    (ts.tv_sec, ts.tv_nsec)
}

/// Read host `CLOCK_REALTIME` as `(tv_sec, tv_nsec)`.
pub fn host_clock_realtime() -> (i64, i64) {
    let mut ts = RawTimespec::default();
    // SAFETY: `ts` is a valid `struct timespec` output buffer.
    unsafe {
        clock_gettime(CLOCK_REALTIME, &mut ts as *mut RawTimespec);
    }
    (ts.tv_sec, ts.tv_nsec)
}

/// Real Linux host advisory file-locking backend delegating POSIX byte-range
/// locks (`F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_OFD_*`) and `flock(2)` directly
/// to the host kernel inode lock table so forked HyperCage processes synchronize
/// cleanly (e.g. concurrent multi-process SQLite WAL).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxHostFileLockBackend;

impl HostFileLockBackend for LinuxHostFileLockBackend {
    fn fcntl_lock(
        &self,
        file: &std::fs::File,
        cmd: u64,
        req: LinuxFlock,
    ) -> Result<Option<LinuxFlock>, i32> {
        let fd = file.as_raw_fd();
        let is_ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        let is_get = matches!(cmd, F_GETLK | F_OFD_GETLK);
        let is_wait = matches!(cmd, F_SETLKW | F_OFD_SETLKW);
        let mut raw = RawFlock {
            l_type: req.l_type,
            l_whence: req.l_whence,
            l_start: req.l_start,
            l_len: req.l_len,
            l_pid: if is_ofd { 0 } else { req.l_pid },
        };
        loop {
            // SAFETY: `fd` is a valid open host file descriptor owned by `file`,
            // and `raw` matches Linux x86_64 `struct flock` (32 bytes).
            let rc = unsafe { fcntl(fd, cmd as i32, &mut raw as *mut RawFlock) };
            if rc == 0 {
                return if is_get {
                    Ok(Some(LinuxFlock {
                        l_type: raw.l_type,
                        l_whence: raw.l_whence,
                        l_start: raw.l_start,
                        l_len: raw.l_len,
                        l_pid: raw.l_pid,
                    }))
                } else {
                    Ok(None)
                };
            }
            let err = last_errno();
            if is_wait && err == hypercage_abi::errno::EINTR {
                continue;
            }
            return Err(err);
        }
    }

    fn flock(&self, file: &std::fs::File, operation: u32) -> Result<(), i32> {
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: `fd` is a valid open host file descriptor owned by `file`.
            let rc = unsafe { flock(fd, operation as i32) };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == hypercage_abi::errno::EINTR {
                continue;
            }
            return Err(err);
        }
    }

    fn poll_file(&self, file: &std::fs::File, default_events: u32) -> u32 {
        let mut pfd = PollFd {
            fd: file.as_raw_fd(),
            events: (default_events & 0xFFFF) as i16,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `PollFd` with a valid open `fd`.
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, 0) };
        if rc > 0 {
            u32::from(pfd.revents as u16)
        } else {
            0
        }
    }
}
