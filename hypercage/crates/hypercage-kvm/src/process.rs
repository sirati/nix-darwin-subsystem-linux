//! Audited POSIX host process `fork()` + async-teardown child status pipes.
//!
//! Each forked HyperCage child runs in its own host process (so co-permission
//! dropping is strictly isolated per child) and reports `(guest_pid, wstatus)`
//! to the parent over a pipe **before** closing `vm_fd` (so `kvm_destroy_vm()` /
//! `synchronize_srcu()` completes asynchronously without stalling `wait4`).

use std::io::Write;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, FromRawFd};

use hypercage_abi::syscall::{
    F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLKW, F_UNLCK,
};
use hypercage_abi::{HostFileLockBackend, LinuxFlock};

use crate::kvm_sys::{
    _exit, clock_gettime, close, fcntl, flock, fork, getsockopt, last_errno, pipe2, poll, read,
    recvmsg, sendmsg, setsockopt, syscall, waitpid, write, IoVec, MsgHdr, PollFd, RawFlock,
    RawTimespec, CLOCK_MONOTONIC, CLOCK_REALTIME, MFD_CLOEXEC, MSG_CMSG_CLOEXEC, MSG_DONTWAIT,
    MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, O_CLOEXEC, O_NONBLOCK, POLLERR, POLLHUP, POLLIN,
    SCM_CREDENTIALS, SCM_RIGHTS, SOL_SOCKET, SO_PASSCRED, SO_PEERCRED, SYS_MEMFD_CREATE, WNOHANG,
};

/// Read end of a parent-child exit-notification pipe, paired with a nonblocking
/// signal-delivery pipe for cross-process `kill(child_pid, sig)` and `pidfd_send_signal`,
/// plus a nonblocking child->parent signal-delivery pipe for `kill(ppid, sig)` / `rt_sigqueueinfo`.
pub struct ChildStatusReader {
    fd: i32,
    sig_write_fd: i32,
    parent_sig_read_fd: i32,
    pub guest_pid: i32,
    pub host_pid: i32,
}

impl ChildStatusReader {
    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    /// Non-blocking drain of one signal sent by this child toward its parent
    /// (`(signum, si_code, si_pid, Option<si_value>)`).
    pub fn try_read_parent_signal(&self) -> Option<(u32, i32, i32, Option<u64>)> {
        if self.parent_sig_read_fd < 0 {
            return None;
        }
        let mut pkt = [0u8; 24];
        // SAFETY: `self.parent_sig_read_fd` is a valid nonblocking pipe read end and `pkt` is 24 bytes.
        let n = unsafe { read(self.parent_sig_read_fd, pkt.as_mut_ptr(), pkt.len()) };
        if n != 24 {
            return None;
        }
        let signum = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
        let si_code = i32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let si_pid = i32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let has_val = u32::from_le_bytes(pkt[12..16].try_into().unwrap());
        let si_val = u64::from_le_bytes(pkt[16..24].try_into().unwrap());
        Some((
            signum,
            si_code,
            si_pid,
            if has_val != 0 { Some(si_val) } else { None },
        ))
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
        if self.parent_sig_read_fd >= 0 {
            // SAFETY: `self.parent_sig_read_fd` is exclusively owned by this reader.
            unsafe {
                close(self.parent_sig_read_fd);
            }
            self.parent_sig_read_fd = -1;
        }
    }
}

/// Child-side write end of the child->parent signal delivery pipe.
pub struct ParentSignalSender {
    fd: i32,
}

impl ParentSignalSender {
    /// Deliver POSIX signal `signum` (with optional `siginfo` code/value) to the parent VM.
    pub fn send_signal(
        &self,
        signum: u32,
        si_code: i32,
        si_pid: i32,
        si_value: Option<u64>,
    ) -> Result<(), i32> {
        if self.fd < 0 {
            return Err(hypercage_abi::errno::ESRCH);
        }
        if signum == 0 {
            // Probe parent pipe liveness without sending a packet.
            let mut pfd = PollFd {
                fd: self.fd,
                events: 0,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid single `PollFd`.
            let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, 0) };
            if rc > 0 && (pfd.revents & (POLLERR | POLLHUP)) != 0 {
                return Err(hypercage_abi::errno::ESRCH);
            }
            return Ok(());
        }
        let mut pkt = [0u8; 24];
        pkt[0..4].copy_from_slice(&signum.to_le_bytes());
        pkt[4..8].copy_from_slice(&si_code.to_le_bytes());
        pkt[8..12].copy_from_slice(&si_pid.to_le_bytes());
        pkt[12..16].copy_from_slice(&(u32::from(si_value.is_some())).to_le_bytes());
        pkt[16..24].copy_from_slice(&si_value.unwrap_or(0).to_le_bytes());
        // SAFETY: `self.fd` is a valid nonblocking pipe write end and `pkt` is 24 bytes.
        let n = unsafe { write(self.fd, pkt.as_ptr(), pkt.len()) };
        if n == 24 {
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
}

impl Drop for ParentSignalSender {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this sender.
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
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
    Child(ChildStatusWriter, ChildSignalReceiver, ParentSignalSender),
}

/// Fork a new isolated host process for a HyperCage child VM, returning a
/// zero-wait exit-notification pipe and bidirectional parent<->child signal pipes.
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

    let mut psig_fds = [-1i32; 2];
    // SAFETY: `psig_fds` is a valid 2-element `i32` array passed to `pipe2`.
    let rc_psig = unsafe { pipe2(psig_fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) };
    if rc_psig < 0 {
        let err = last_errno();
        // SAFETY: Close prior pipe ends before returning error.
        unsafe {
            close(read_fd);
            close(write_fd);
            close(sig_read_fd);
            close(sig_write_fd);
        }
        return Err(err);
    }
    let psig_read_fd = psig_fds[0];
    let psig_write_fd = psig_fds[1];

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
            close(psig_read_fd);
            close(psig_write_fd);
        }
        return Err(err);
    }

    if pid == 0 {
        // Child process: close parent ends, return child ends.
        // SAFETY: `read_fd`, `sig_write_fd`, and `psig_read_fd` are valid and unused in child.
        unsafe {
            close(read_fd);
            close(sig_write_fd);
            close(psig_read_fd);
        }
        Ok(ForkOutcome::Child(
            ChildStatusWriter { fd: write_fd },
            ChildSignalReceiver { fd: sig_read_fd },
            ParentSignalSender { fd: psig_write_fd },
        ))
    } else {
        // Parent process: close child ends, return parent ends.
        // SAFETY: `write_fd`, `sig_read_fd`, and `psig_write_fd` are valid and unused in parent.
        unsafe {
            close(write_fd);
            close(sig_read_fd);
            close(psig_write_fd);
        }
        Ok(ForkOutcome::Parent(ChildStatusReader {
            fd: read_fd,
            sig_write_fd,
            parent_sig_read_fd: psig_read_fd,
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

/// Real Linux host advisory file-locking, poll, cross-fork PID-map, and host
/// `AF_UNIX` `SCM_RIGHTS` backend delegating POSIX byte-range locks (`F_GETLK`/
/// `F_SETLK`/`F_SETLKW`/`F_OFD_*`), `flock(2)`, `poll(2)`, and host portal
/// socket FD-passing to the real host kernel.
#[derive(Debug)]
pub struct LinuxHostFileLockBackend {
    /// Inherited `memfd` storing append-only 8-byte `(host_pid: i32, guest_pid: i32)`
    /// records so `F_GETLK` translates host PIDs to guest PIDs across all forked VMs.
    pid_map_file: Option<std::fs::File>,
}

impl Default for LinuxHostFileLockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxHostFileLockBackend {
    pub fn new() -> Self {
        let name = b"hypercage_pidmap\0";
        // SAFETY: `name` is NUL-terminated and `MFD_CLOEXEC` is a valid flag.
        let fd = unsafe {
            syscall(
                SYS_MEMFD_CREATE,
                name.as_ptr() as usize,
                MFD_CLOEXEC as usize,
            )
        };
        let pid_map_file = if fd >= 0 {
            // SAFETY: `fd` is a freshly created owned memfd descriptor.
            Some(unsafe { std::fs::File::from_raw_fd(fd as i32) })
        } else {
            None
        };
        Self { pid_map_file }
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
        let mut cname = Vec::with_capacity(name.len().min(200) + 1);
        for &b in name.as_bytes().iter().take(200) {
            if b != 0 {
                cname.push(b);
            }
        }
        if cname.is_empty() {
            cname.extend_from_slice(b"hypercage_memfd");
        }
        cname.push(0);
        // SAFETY: `cname` is NUL-terminated and `MFD_CLOEXEC` is a valid scalar flag.
        let fd = unsafe {
            syscall(
                SYS_MEMFD_CREATE,
                cname.as_ptr() as usize,
                MFD_CLOEXEC as usize,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is a freshly created owned kernel memfd descriptor.
            Some(unsafe { std::fs::File::from_raw_fd(fd as i32) })
        } else {
            None
        }
    }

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
                    let translated_pid = if !is_ofd && raw.l_type != F_UNLCK && raw.l_pid > 0 {
                        self.translate_host_pid(raw.l_pid)
                    } else {
                        raw.l_pid
                    };
                    Ok(Some(LinuxFlock {
                        l_type: raw.l_type,
                        l_whence: raw.l_whence,
                        l_start: raw.l_start,
                        l_len: raw.l_len,
                        l_pid: translated_pid,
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
        self.poll_raw_fd(file.as_raw_fd(), default_events)
    }

    fn poll_raw_fd(&self, raw_fd: i32, default_events: u32) -> u32 {
        if raw_fd < 0 {
            return 0;
        }
        let mut pfd = PollFd {
            fd: raw_fd,
            events: (default_events & 0xFFFF) as i16,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `PollFd` with an open `raw_fd`.
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, 0) };
        if rc > 0 {
            u32::from(pfd.revents as u16)
        } else {
            0
        }
    }

    fn unix_sendmsg_fds(
        &self,
        sock_fd: i32,
        data: &[u8],
        raw_fds: &[i32],
        flags: u32,
    ) -> Result<usize, i32> {
        let mut dummy = [0u8; 1];
        let mut iov = if data.is_empty() {
            IoVec {
                iov_base: dummy.as_mut_ptr(),
                iov_len: 0,
            }
        } else {
            IoVec {
                iov_base: data.as_ptr() as *mut u8,
                iov_len: data.len(),
            }
        };
        let mut cbuf = Vec::new();
        let (ctl_ptr, ctl_len) = if raw_fds.is_empty() {
            (std::ptr::null_mut(), 0usize)
        } else {
            let data_bytes = raw_fds.len() * 4;
            let cmsg_len = 16 + data_bytes;
            let cmsg_space = (cmsg_len + 7) & !7;
            cbuf.resize(cmsg_space, 0u8);
            cbuf[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
            cbuf[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
            cbuf[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
            for (i, &fd) in raw_fds.iter().enumerate() {
                cbuf[16 + i * 4..20 + i * 4].copy_from_slice(&fd.to_le_bytes());
            }
            (cbuf.as_mut_ptr(), cmsg_space)
        };
        let msg = MsgHdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: &mut iov as *mut IoVec,
            msg_iovlen: 1,
            msg_control: ctl_ptr,
            msg_controllen: ctl_len,
            msg_flags: 0,
            _pad1: 0,
        };
        let mut host_flags = MSG_NOSIGNAL;
        if (flags & (MSG_DONTWAIT as u32)) != 0 {
            host_flags |= MSG_DONTWAIT;
        }
        // SAFETY: `msg`, `iov`, and `cbuf` remain valid for the duration of `sendmsg`.
        let rc = unsafe { sendmsg(sock_fd, &msg as *const MsgHdr, host_flags) };
        if rc >= 0 {
            Ok(rc as usize)
        } else {
            Err(last_errno())
        }
    }

    fn unix_recvmsg_fds(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>), i32> {
        let (n, trunc, files, _cred) = self.unix_recvmsg_ancillary(sock_fd, buf, flags)?;
        Ok((n, trunc, files))
    }

    fn unix_set_passcred(&self, sock_fd: i32, enabled: bool) -> Result<(), i32> {
        let val: i32 = if enabled { 1 } else { 0 };
        // SAFETY: `val` is a valid 4-byte `int` option value for `SO_PASSCRED`.
        let rc = unsafe {
            setsockopt(
                sock_fd,
                SOL_SOCKET,
                SO_PASSCRED,
                &val as *const i32 as *const u8,
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }

    fn unix_recvmsg_ancillary(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>, Option<(i32, u32, u32)>), i32> {
        let mut dummy = [0u8; 1];
        let mut iov = if buf.is_empty() {
            IoVec {
                iov_base: dummy.as_mut_ptr(),
                iov_len: 0,
            }
        } else {
            IoVec {
                iov_base: buf.as_mut_ptr(),
                iov_len: buf.len(),
            }
        };
        let mut cbuf = [0u8; 512];
        let mut msg = MsgHdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: &mut iov as *mut IoVec,
            msg_iovlen: 1,
            msg_control: cbuf.as_mut_ptr(),
            msg_controllen: cbuf.len(),
            msg_flags: 0,
            _pad1: 0,
        };
        let mut host_flags = MSG_CMSG_CLOEXEC;
        if (flags & (MSG_DONTWAIT as u32)) != 0 {
            host_flags |= MSG_DONTWAIT;
        }
        if (flags & (MSG_PEEK as u32)) != 0 {
            host_flags |= MSG_PEEK;
        }
        if (flags & (MSG_TRUNC as u32)) != 0 {
            host_flags |= MSG_TRUNC;
        }
        // SAFETY: `msg`, `iov`, and `cbuf` are valid writable buffers for `recvmsg`.
        let rc = unsafe { recvmsg(sock_fd, &mut msg as *mut MsgHdr, host_flags) };
        if rc < 0 {
            return Err(last_errno());
        }
        let mut files = Vec::new();
        let mut cred: Option<(i32, u32, u32)> = None;
        let ctl_len = msg.msg_controllen.min(cbuf.len());
        let mut pos = 0usize;
        while pos + 16 <= ctl_len {
            let cmsg_len = u64::from_le_bytes(cbuf[pos..pos + 8].try_into().unwrap()) as usize;
            let cmsg_level = i32::from_le_bytes(cbuf[pos + 8..pos + 12].try_into().unwrap());
            let cmsg_type = i32::from_le_bytes(cbuf[pos + 12..pos + 16].try_into().unwrap());
            if cmsg_len < 16 || pos + cmsg_len > ctl_len {
                break;
            }
            if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
                for chunk in cbuf[pos + 16..pos + cmsg_len].chunks_exact(4) {
                    let fd = i32::from_le_bytes(chunk.try_into().unwrap());
                    if fd >= 0 {
                        // SAFETY: `fd` was newly allocated in this process by kernel `SCM_RIGHTS`.
                        files.push(unsafe { std::fs::File::from_raw_fd(fd) });
                    }
                }
            } else if cmsg_level == SOL_SOCKET && cmsg_type == SCM_CREDENTIALS && cmsg_len >= 28 {
                let pid = i32::from_le_bytes(cbuf[pos + 16..pos + 20].try_into().unwrap());
                let uid = u32::from_le_bytes(cbuf[pos + 20..pos + 24].try_into().unwrap());
                let gid = u32::from_le_bytes(cbuf[pos + 24..pos + 28].try_into().unwrap());
                cred = Some((pid, uid, gid));
            }
            let step = (cmsg_len + 7) & !7;
            if step == 0 {
                break;
            }
            pos = pos.saturating_add(step);
        }
        let truncated = (msg.msg_flags & MSG_TRUNC) != 0;
        Ok((rc as usize, truncated, files, cred))
    }

    fn unix_get_peercred(&self, sock_fd: i32) -> Option<(i32, u32, u32)> {
        let mut raw = [0u8; 12];
        let mut len = raw.len() as u32;
        // SAFETY: `raw` is a 12-byte writable buffer for `struct ucred` and `len` is valid.
        let rc = unsafe {
            getsockopt(
                sock_fd,
                SOL_SOCKET,
                SO_PEERCRED,
                raw.as_mut_ptr(),
                &mut len as *mut u32,
            )
        };
        if rc != 0 || len < 12 {
            return None;
        }
        let host_pid = i32::from_le_bytes(raw[0..4].try_into().unwrap());
        let uid = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let gid = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if host_pid <= 0 {
            return None;
        }
        let guest_pid = self.translate_host_pid(host_pid);
        Some((guest_pid, uid, gid))
    }
}
