//! Framed binary RPC protocol between Hyper Linux (`hl` / `wc-hyperlinux`) and
//! the native Rust container manager daemon (`wc-hl-manager`).
//!
//! Uses a simple length-prefixed frame over a `0600` AF_UNIX stream socket with
//! peer-UID authentication (`getpeereid` / `SO_PEERCRED`), plus `SCM_RIGHTS`
//! when transferring cross-box `eventfd` descriptors or `cgroup.events` wake
//! pipes. No cryptography.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::cgroup::{VfsDirEntry, VfsEntryKind, VfsStat};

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
pub const OP_PING: u16 = 99;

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
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn i32(&mut self) -> Result<i32, i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u32(&mut self) -> Result<u32, i32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, i32> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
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

/// Send one length-prefixed frame with optional `SCM_RIGHTS` file descriptors.
pub fn send_frame(sock: i32, payload: &[u8], fds: &[i32]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_LEN || fds.len() > MAX_FDS_PER_MSG {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let header = (payload.len() as u32).to_le_bytes();
    send_with_fds(sock, &header, fds)?;
    let mut off = 0usize;
    while off < payload.len() {
        let n = unsafe {
            libc::send(
                sock,
                payload[off..].as_ptr().cast(),
                payload.len() - off,
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "peer closed"));
        }
        off += n as usize;
    }
    Ok(())
}

fn send_with_fds(sock: i32, data: &[u8], fds: &[i32]) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cbuf = [0u64; 128];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        let fd_bytes = std::mem::size_of_val(fds);
        let space = unsafe { libc::CMSG_SPACE(fd_bytes as _) } as usize;
        assert!(space <= std::mem::size_of_val(&cbuf));
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as _) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fd_bytes,
            );
        }
    }
    loop {
        let n = unsafe { libc::sendmsg(sock, &msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if (n as usize) != data.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short header send"));
        }
        return Ok(());
    }
}

/// Receive one length-prefixed frame and any attached `SCM_RIGHTS` fds.
pub fn recv_frame(sock: i32) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut hdr = [0u8; 4];
    let mut fds = Vec::new();
    let mut off = 0usize;
    while off < 4 {
        let mut iov = libc::iovec {
            iov_base: hdr[off..].as_mut_ptr().cast(),
            iov_len: 4 - off,
        };
        let mut cbuf = [0u64; 128];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        off += n as usize;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                {
                    let base_len = libc::CMSG_LEN(0) as usize;
                    let total_len = (*cmsg).cmsg_len as usize;
                    if total_len > base_len {
                        let count = (total_len - base_len) / std::mem::size_of::<i32>();
                        let ptr = libc::CMSG_DATA(cmsg).cast::<i32>();
                        for i in 0..count {
                            let fd = std::ptr::read_unaligned(ptr.add(i));
                            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
                            if fd_flags >= 0 {
                                libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                            }
                            fds.push(OwnedFd::from_raw_fd(fd));
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
    }

    let len = u32::from_le_bytes(hdr) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
    }
    let mut payload = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        let n = unsafe { libc::recv(sock, payload[pos..].as_mut_ptr().cast(), len - pos, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated frame"));
        }
        pos += n as usize;
    }
    Ok((payload, fds))
}

/// Return the peer UID on a connected `AF_UNIX` stream socket using OS kernel
/// credentials (`getpeereid` on macOS, `SO_PEERCRED` on Linux).
pub fn peer_uid(sock: i32) -> io::Result<u32> {
    #[cfg(target_os = "macos")]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if unsafe { libc::getpeereid(sock, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
}

pub fn dup_raw_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    fd.try_clone()
}

pub fn raw_fds(fds: &[OwnedFd]) -> Vec<i32> {
    fds.iter().map(AsRawFd::as_raw_fd).collect()
}
