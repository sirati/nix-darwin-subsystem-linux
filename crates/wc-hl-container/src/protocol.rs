//! Framed binary RPC protocol between Hyper Linux (`hl` / `wc-hyperlinux`) and
//! the native Rust container manager daemon (`wc-hl-manager`).
//!
//! Uses a simple length-prefixed frame over a `0600` AF_UNIX stream socket with
//! peer-UID authentication (`getpeereid` / `SO_PEERCRED`), plus `SCM_RIGHTS`
//! when transferring cross-box `eventfd` descriptors or `cgroup.events` wake
//! pipes. No cryptography.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

use crate::cgroup::{VfsDirEntry, VfsEntryKind, VfsStat};
use crate::host_exec::HostExecRlimits;

pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
pub const MAX_FDS_PER_MSG: usize = 64;

// Request opcodes
pub const OP_REGISTER: u16 = 1;
pub const OP_EXIT: u16 = 2;
pub const OP_EXEC: u16 = 3;
pub const OP_UNSHARE: u16 = 4;
pub const OP_SET_SUBREAPER: u16 = 5;
pub const OP_GET_SUBREAPER: u16 = 6;
pub const OP_WAIT_CHILD: u16 = 7;
pub const OP_RESOLVE_PID: u16 = 8;
pub const OP_SETHOSTNAME: u16 = 9;
pub const OP_MOUNT: u16 = 10;
pub const OP_UMOUNT: u16 = 11;
pub const OP_LIST_BINDS: u16 = 12;
pub const OP_SET_CRED: u16 = 13;
pub const OP_GET_PEER_CRED: u16 = 14;
pub const OP_CGROUP_MKDIR: u16 = 20;
pub const OP_CGROUP_RMDIR: u16 = 21;
pub const OP_CGROUP_STAT: u16 = 22;
pub const OP_CGROUP_READDIR: u16 = 23;
pub const OP_CGROUP_READ: u16 = 24;
pub const OP_CGROUP_WRITE: u16 = 25;
pub const OP_CGROUP_WATCH: u16 = 26;
pub const OP_PROC_READ: u16 = 30;
pub const OP_PROC_WRITE: u16 = 31;
pub const OP_PROC_READLINK: u16 = 32;
pub const OP_PROC_READDIR: u16 = 33;
pub const OP_SECCOMP_META: u16 = 34;
pub const OP_EVENTFD_CREATE: u16 = 40;
pub const OP_EVENTFD_LOOKUP: u16 = 41;
pub const OP_BINDER_OPEN: u16 = 50;
pub const OP_BINDER_CLOSE: u16 = 51;
pub const OP_BINDER_SET_MAX_THREADS: u16 = 52;
pub const OP_BINDER_SET_CONTEXT_MGR: u16 = 53;
pub const OP_BINDER_TRANSACT: u16 = 54;
pub const OP_BINDER_REPLY: u16 = 55;
pub const OP_BINDER_RECV: u16 = 56;
pub const OP_BINDER_LOOPER: u16 = 57;
pub const OP_BINDER_REQUEST_DEATH: u16 = 58;
pub const OP_BINDER_CLEAR_DEATH: u16 = 59;
pub const OP_HOST_EXEC_SET_CONFIG: u16 = 60;
pub const OP_HOST_EXEC_DROP_CAP: u16 = 61;
pub const OP_HOST_EXEC_EVAL: u16 = 62;
pub const OP_HOST_EXEC_REGISTER_CHILD: u16 = 63;
pub const OP_MACOS_LAUNCH_APP: u16 = 64;
pub const OP_MACOS_LIST_LAUNCHED: u16 = 65;
pub const OP_BINDER_OPEN_V2: u16 = 70;
pub const OP_BINDER_CLOSE_V2: u16 = 71;
pub const OP_BINDER_SET_MAX_THREADS_V2: u16 = 72;
pub const OP_BINDER_SET_CONTEXT_MGR_V2: u16 = 73;
pub const OP_BINDER_TRANSACT_V2: u16 = 74;
pub const OP_BINDER_REPLY_V2: u16 = 75;
pub const OP_BINDER_RECV_V2: u16 = 76;
pub const OP_DRM_OPEN: u16 = 80;
pub const OP_DRM_ATTACH: u16 = 81;
pub const OP_DRM_CLOSE: u16 = 82;
pub const OP_DRM_IOCTL: u16 = 83;
pub const OP_DRM_READ_EVENTS: u16 = 84;
pub const OP_DRM_POLL_FD: u16 = 85;
pub const OP_DRM_DUMB_MMAP: u16 = 86;
pub const OP_EVDEV_OPEN: u16 = 87;
pub const OP_EVDEV_ATTACH: u16 = 88;
pub const OP_EVDEV_CLOSE: u16 = 89;
pub const OP_EVDEV_IOCTL: u16 = 90;
pub const OP_EVDEV_READ: u16 = 91;
pub const OP_EVDEV_POLL: u16 = 92;
pub const OP_UEVENT_SUBSCRIBE: u16 = 93;
pub const OP_DRM_TRANSFER_REF: u16 = 94;
pub const OP_EVDEV_TRANSFER_REF: u16 = 95;
pub const OP_ROUTE_SUBSCRIBE: u16 = 96;
pub const OP_ROUTE_BROADCAST: u16 = 97;
pub const OP_EVDEV_INJECT: u16 = 98;
pub const OP_PING: u16 = 99;

pub const EVDEV_INJECT_KEY: u8 = 1;
pub const EVDEV_INJECT_ABS_MOTION: u8 = 2;
pub const EVDEV_INJECT_BUTTON: u8 = 3;

pub struct Encoder {
    buf: Vec<u8>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.u8(1);
                self.u64(val);
            }
            None => self.u8(0),
        }
    }

    pub fn host_exec_rlimits(&mut self, limits: &HostExecRlimits) {
        self.opt_u64(limits.max_open_files);
        self.opt_u64(limits.max_address_space);
        self.opt_u64(limits.max_processes);
        self.opt_u64(limits.max_cpu_seconds);
        self.opt_u64(limits.max_file_size);
        self.opt_u64(limits.max_core_size);
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub fn str_list(&mut self, list: &[String]) {
        self.u32(list.len() as u32);
        for item in list {
            self.str(item);
        }
    }

    pub fn stat(&mut self, st: &VfsStat) {
        self.u64(st.ino);
        self.u8(match st.kind {
            VfsEntryKind::Dir => 1,
            VfsEntryKind::File => 2,
        });
        self.u32(st.mode);
        self.u64(st.size);
        self.u64(st.nlink);
    }

    pub fn dir_entries(&mut self, entries: &[VfsDirEntry]) {
        self.u32(entries.len() as u32);
        for e in entries {
            self.str(&e.name);
            self.u64(e.ino);
            self.u8(match e.kind {
                VfsEntryKind::Dir => 1,
                VfsEntryKind::File => 2,
            });
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn has_remaining(&self) -> bool {
        self.pos < self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(-libc::EINVAL);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, i32> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, i32> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn i32(&mut self) -> Result<i32, i32> {
        Ok(i32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn u32(&mut self) -> Result<u32, i32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn u64(&mut self) -> Result<u64, i32> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn opt_u64(&mut self) -> Result<Option<u64>, i32> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(-libc::EINVAL),
        }
    }

    pub fn host_exec_rlimits(&mut self) -> Result<HostExecRlimits, i32> {
        Ok(HostExecRlimits {
            max_open_files: self.opt_u64()?,
            max_address_space: self.opt_u64()?,
            max_processes: self.opt_u64()?,
            max_cpu_seconds: self.opt_u64()?,
            max_file_size: self.opt_u64()?,
            max_core_size: self.opt_u64()?,
        })
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], i32> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn str(&mut self) -> Result<String, i32> {
        let b = self.bytes()?;
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|_| -libc::EINVAL)
    }

    pub fn str_list(&mut self) -> Result<Vec<String>, i32> {
        let n = self.u32()? as usize;
        if n > 4096 {
            return Err(-libc::EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.str()?);
        }
        Ok(out)
    }

    pub fn stat(&mut self) -> Result<VfsStat, i32> {
        let ino = self.u64()?;
        let kind = match self.u8()? {
            1 => VfsEntryKind::Dir,
            2 => VfsEntryKind::File,
            _ => return Err(-libc::EINVAL),
        };
        let mode = self.u32()?;
        let size = self.u64()?;
        let nlink = self.u64()?;
        Ok(VfsStat {
            ino,
            kind,
            mode,
            size,
            nlink,
        })
    }

    pub fn dir_entries(&mut self) -> Result<Vec<VfsDirEntry>, i32> {
        let n = self.u32()? as usize;
        if n > 65536 {
            return Err(-libc::EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let name = self.str()?;
            let ino = self.u64()?;
            let kind = match self.u8()? {
                1 => VfsEntryKind::Dir,
                2 => VfsEntryKind::File,
                _ => return Err(-libc::EINVAL),
            };
            out.push(VfsDirEntry { name, ino, kind });
        }
        Ok(out)
    }
}

/// Best-effort tuning for the netlink emulation socketpairs. Darwin needs
/// larger buffers for bursts of hotplugs and suppresses SIGPIPE per socket.
pub(crate) fn tune_datagram(socket: &impl AsRawFd, writer: bool) {
    let set = |option, value: libc::c_int| {
        // SAFETY: all options below take a c_int, borrowed only during setsockopt.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const value).cast(),
                size_of_val(&value) as libc::socklen_t,
            );
        }
    };
    if writer {
        set(libc::SO_SNDBUF, 65536);
        #[cfg(target_os = "macos")]
        set(libc::SO_NOSIGPIPE, 1);
    } else {
        set(libc::SO_RCVBUF, 65536);
    }
}

// Keep raw descriptor borrows local to a synchronous syscall. The public
// wire API accepts descriptor numbers owned by the caller.
fn with_fd<T>(fd: i32, call: impl FnOnce(BorrowedFd<'_>) -> io::Result<T>) -> io::Result<T> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: the caller keeps the socket open through this call. The
    // higher-ranked callback cannot return a borrow of the descriptor.
    call(unsafe { BorrowedFd::borrow_raw(fd) })
}

/// Send one length-prefixed frame with optional SCM_RIGHTS descriptors.
pub fn send_frame(sock: i32, payload: &[u8], fds: &[i32]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_LEN || fds.len() > MAX_FDS_PER_MSG {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    with_fd(sock, |socket| {
        if fds.iter().any(|&fd| fd < 0) {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // SAFETY: the sender holds the rights through sendmsg. No borrow escapes.
        let rights: Vec<_> = fds
            .iter()
            .map(|&fd| unsafe { BorrowedFd::borrow_raw(fd) })
            .collect();
        let header = (payload.len() as u32).to_le_bytes();
        let mut off = 0;
        while off < header.len() {
            let chunk_rights = if off == 0 { rights.as_slice() } else { &[] };
            let n = wc_unix_ipc::send_with_fds(socket, &header[off..], chunk_rights)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            off += n;
        }
        let mut rest = payload;
        while !rest.is_empty() {
            let n = wc_unix_ipc::send_with_fds(socket, rest, &[])?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[n..];
        }
        Ok(())
    })
}

/// Receive one length-prefixed frame and the rights attached to its header.
pub fn recv_frame(sock: i32) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    with_fd(sock, |socket| {
        let mut hdr = [0; 4];
        let mut fds = Vec::new();
        let mut off = 0;
        while off < hdr.len() {
            let (n, rights) =
                wc_unix_ipc::recv_with_fds(socket, &mut hdr[off..], MAX_FDS_PER_MSG - fds.len())?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            fds.extend(rights);
            off += n;
        }
        let len = u32::from_le_bytes(hdr) as usize;
        if len > MAX_FRAME_LEN {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        let mut payload = vec![0; len];
        let mut pos = 0;
        while pos < len {
            let (n, _) = wc_unix_ipc::recv_with_fds(socket, &mut payload[pos..], 0)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame",
                ));
            }
            pos += n;
        }
        Ok((payload, fds))
    })
}

pub fn peer_uid(sock: i32) -> io::Result<u32> {
    with_fd(sock, |socket| Ok(wc_unix_ipc::get_peer_cred(socket)?.uid))
}

pub fn dup_raw_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    fd.try_clone()
}

pub fn raw_fds(fds: &[OwnedFd]) -> Vec<i32> {
    fds.iter().map(AsRawFd::as_raw_fd).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn split_header_preserves_rights_and_frame_boundary() -> io::Result<()> {
        let (mut tx, rx) = UnixStream::pair()?;
        let (first, mut left) = UnixStream::pair()?;
        let (second, mut right) = UnixStream::pair()?;
        let header = 3u32.to_le_bytes();
        wc_unix_ipc::send_with_fds(tx.as_fd(), &header[..2], &[first.as_fd()])?;
        wc_unix_ipc::send_with_fds(tx.as_fd(), &header[2..], &[second.as_fd()])?;
        tx.write_all(b"abc")?;
        send_frame(tx.as_raw_fd(), b"", &[])?;
        let (payload, rights) = recv_frame(rx.as_raw_fd())?;
        assert_eq!(payload, b"abc");
        assert_eq!(rights.len(), 2);
        for (index, fd) in rights.into_iter().enumerate() {
            UnixStream::from(fd).write_all(&[index as u8])?;
        }
        let mut bytes = [0; 2];
        left.read_exact(&mut bytes[..1])?;
        right.read_exact(&mut bytes[1..])?;
        assert_eq!(bytes, [0, 1]);
        let (payload, rights) = recv_frame(rx.as_raw_fd())?;
        assert!(payload.is_empty() && rights.is_empty());
        Ok(())
    }

    #[test]
    fn send_frame_handles_backpressure_and_large_payload_with_rights() -> io::Result<()> {
        let (tx, rx) = UnixStream::pair()?;
        let (sent_fd, mut peer) = UnixStream::pair()?;
        let large = vec![0xA5u8; 256 * 1024];
        let expected = large.clone();

        let tx_fd = tx.as_raw_fd();
        let sent_raw = sent_fd.as_raw_fd();
        let sender = std::thread::spawn(move || -> io::Result<()> {
            let res = send_frame(tx_fd, &large, &[sent_raw]);
            drop(sent_fd);
            drop(tx);
            res
        });

        let (payload, rights) = recv_frame(rx.as_raw_fd())?;
        sender.join().unwrap()?;
        assert_eq!(payload, expected);
        assert_eq!(rights.len(), 1);
        UnixStream::from(rights.into_iter().next().unwrap()).write_all(b"Z")?;
        let mut b = [0u8; 1];
        peer.read_exact(&mut b)?;
        assert_eq!(&b, b"Z");
        Ok(())
    }
}
