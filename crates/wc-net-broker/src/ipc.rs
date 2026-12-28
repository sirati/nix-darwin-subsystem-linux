use std::{
    io::{self, Read, Write},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    ptr,
};
use wc_net_core::protocol::*;
fn retry_i32(mut f: impl FnMut() -> libc::c_int) -> io::Result<libc::c_int> {
    loop {
        let rc = f();
        if rc >= 0 {
            return Ok(rc);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
fn retry_isize(mut f: impl FnMut() -> libc::ssize_t) -> io::Result<usize> {
    loop {
        let rc = f();
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: fd is live and F_SETFD takes an int.
    retry_i32(|| unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: caller transfers a newly created or received descriptor.
    let out = unsafe { OwnedFd::from_raw_fd(fd) };
    set_cloexec(fd)?;
    Ok(out)
}
pub(crate) fn socket(domain: i32, kind: i32, proto: i32) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: socket returns a new close-on-exec descriptor on success.
        let fd = retry_i32(|| unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, proto) })?;
        // SAFETY: successful socket call transfers one fresh descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: socket returns a new descriptor on success.
        let fd = retry_i32(|| unsafe { libc::socket(domain, kind, proto) })?;
        owned(fd)
    }
}
pub fn control() -> io::Result<UnixStream> {
    // SAFETY: duplicate stdin atomically with FD_CLOEXEC into a separately owned descriptor.
    let fd = retry_i32(|| unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 0) })?;
    // SAFETY: successful F_DUPFD_CLOEXEC transfers one fresh descriptor.
    let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    stream.peer_addr()?;
    Ok(stream)
}
pub fn send(mut s: &UnixStream, f: &Frame, fd: Option<RawFd>) -> io::Result<()> {
    let mut b = f.encode().map_err(io::Error::from_raw_os_error)?;
    let Some(fd) = fd else { return s.write_all(&b) };
    let mut control = [0usize; 8];
    let mut vec = libc::iovec {
        iov_base: b.as_mut_ptr().cast(),
        iov_len: b.len(),
    };
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    // SAFETY: aligned control storage fits one SCM_RIGHTS cmsg. All buffers
    // and the borrowed descriptor remain live through sendmsg.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut vec;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE(4) fits within control ([usize; 8]).
    let control_len = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as _) } as usize;
    msg.msg_controllen = control_len as _;
    // SAFETY: msg_control is aligned and sized by CMSG_SPACE for one RawFd.
    unsafe {
        let h = libc::CMSG_FIRSTHDR(&msg);
        (*h).cmsg_level = libc::SOL_SOCKET;
        (*h).cmsg_type = libc::SCM_RIGHTS;
        (*h).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
        ptr::write_unaligned(libc::CMSG_DATA(h).cast(), fd);
    }
    // SAFETY: sendmsg reads the live iovec and control buffers.
    let n = retry_isize(|| unsafe { libc::sendmsg(s.as_raw_fd(), &msg, flags) })?;
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    s.write_all(&b[n..])
}
pub fn recv(mut s: &UnixStream) -> io::Result<(Frame, Option<OwnedFd>)> {
    let mut b = vec![0u8; 24];
    let mut vec = libc::iovec {
        iov_base: b.as_mut_ptr().cast(),
        iov_len: 24,
    };
    let mut control = [0usize; 8];
    let control_len = size_of_val(&control);
    let mut files: Vec<OwnedFd> = vec![];
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    // SAFETY: zero initializes optional pointers and lengths to null and zero.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut vec;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    let n = retry_isize(|| {
        msg.msg_controllen = control_len as _;
        // SAFETY: both output buffers are writable for their advertised lengths.
        unsafe { libc::recvmsg(s.as_raw_fd(), &mut msg, flags) }
    })?;
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut truncated = msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0;
    let end = msg.msg_control.addr() + (msg.msg_controllen as usize).min(control_len);
    // SAFETY: kernel fills bounded msghdr storage. Validate remaining bytes
    // and cmsg_len before reading any payload, and adopt every delivered fd
    // before checking errors so none can leak.
    unsafe {
        let mut h = libc::CMSG_FIRSTHDR(&msg);
        while !h.is_null() {
            let remaining = end.saturating_sub(h.addr());
            let header_len = libc::CMSG_LEN(0) as usize;
            if remaining < header_len {
                truncated = true;
                break;
            }
            let declared = (*h).cmsg_len as usize;
            if declared < header_len {
                truncated = true;
                break;
            }
            let kind = (*h).cmsg_type;
            #[cfg(target_os = "linux")]
            let pidfd = kind == 0x04; // SCM_PIDFD
            #[cfg(not(target_os = "linux"))]
            let pidfd = false;
            if (*h).cmsg_level == libc::SOL_SOCKET && (kind == libc::SCM_RIGHTS || pidfd) {
                let bytes = declared.min(remaining) - header_len;
                if !bytes.is_multiple_of(size_of::<RawFd>()) {
                    truncated = true;
                }
                let src = libc::CMSG_DATA(h).cast::<RawFd>();
                for j in 0..bytes / size_of::<RawFd>() {
                    let raw = ptr::read_unaligned(src.add(j));
                    if raw < 0 {
                        truncated = true;
                        continue;
                    }
                    let fd = OwnedFd::from_raw_fd(raw);
                    if !pidfd {
                        files.push(fd);
                    }
                }
            }
            if declared > remaining {
                truncated = true;
                break;
            }
            h = libc::CMSG_NXTHDR(&msg, h);
        }
    }
    if truncated || files.len() > 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(not(target_os = "linux"))]
    for fd in &files {
        set_cloexec(fd.as_raw_fd())?;
    }
    s.read_exact(&mut b[n..])?;
    let len = num(&b[12..]).map_err(|_| io::ErrorKind::InvalidData)? as usize;
    if len > MAX_FRAME - 24 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    b.resize(24 + len, 0);
    s.read_exact(&mut b[24..])?;
    Ok((
        Frame::decode(&b).map_err(|_| io::ErrorKind::InvalidData)?,
        files.pop(),
    ))
}
#[cfg(target_os = "macos")]
pub fn sandbox(profile: &str) -> io::Result<()> {
    use std::ffi::CString;
    #[link(name = "sandbox")]
    unsafe extern "C" {
        fn sandbox_init_with_parameters(
            p: *const libc::c_char,
            flags: u64,
            params: *const *const libc::c_char,
            err: *mut *mut libc::c_char,
        ) -> i32;
        fn sandbox_free_error(err: *mut libc::c_char);
    }
    let p = CString::new(profile)?;
    let mut err = ptr::null_mut();
    // SAFETY: NUL terminated profile and parameter array, error is owned by sandbox.
    unsafe {
        let rc = sandbox_init_with_parameters(p.as_ptr(), 0, [ptr::null()].as_ptr(), &mut err);
        if !err.is_null() {
            sandbox_free_error(err)
        }
        if rc != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
pub fn sandbox(_: &str) -> io::Result<()> {
    Ok(())
}

pub struct Events {
    #[cfg(target_os = "macos")]
    queue: OwnedFd,
}
impl Events {
    pub fn new() -> io::Result<Self> {
        Ok(Self{
#[cfg(target_os="macos")]
// SAFETY: kqueue creates a fresh descriptor.
queue:owned(unsafe{libc::kqueue()})?
})
    }
    #[cfg(target_os = "macos")]
    pub fn wait(&self, fds: &[RawFd]) -> io::Result<Vec<RawFd>> {
        let changes: Vec<_> = fds
            .iter()
            .map(|&fd| libc::kevent {
                ident: fd as _,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE,
                fflags: 0,
                data: 0,
                udata: ptr::null_mut(),
            })
            .collect();
        // SAFETY: kevent is all integers and zero-initializable.
        let mut out: [libc::kevent; 64] = unsafe { mem::zeroed() };
        // SAFETY: kevent reads the supplied changes and writes at most 64 events.
        let n = retry_i32(|| unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as _,
                out.as_mut_ptr(),
                64,
                ptr::null(),
            )
        })? as usize;
        let mut ready = Vec::with_capacity(n);
        for e in &out[..n] {
            if e.flags & libc::EV_ERROR != 0 && e.data != 0 {
                return Err(io::Error::from_raw_os_error(e.data as i32));
            }
            ready.push(e.ident as RawFd);
        }
        Ok(ready)
    }
    #[cfg(not(target_os = "macos"))]
    pub fn wait(&self, fds: &[RawFd]) -> io::Result<Vec<RawFd>> {
        let mut v: Vec<_> = fds
            .iter()
            .map(|&fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let len: libc::nfds_t = v
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: poll receives exactly len initialized pollfd records.
        retry_i32(|| unsafe { libc::poll(v.as_mut_ptr(), len, -1) })?;
        Ok(v.iter()
            .filter(|p| p.revents != 0)
            .take(64)
            .map(|p| p.fd)
            .collect())
    }
}
