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
fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: caller transfers a newly created or received descriptor.
    let out = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fd is live and F_SETFD takes an int.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(out)
}
pub(crate) fn socket(domain: i32, kind: i32, proto: i32) -> io::Result<OwnedFd> {
    // SAFETY: socket returns a new descriptor on success.
    owned(unsafe { libc::socket(domain, kind, proto) })
}
pub fn control() -> io::Result<UnixStream> {
    // SAFETY: duplicate stdin into a separately owned descriptor.
    let stream = UnixStream::from(owned(unsafe { libc::dup(0) })?);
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
    // SAFETY: aligned control storage fits one SCM_RIGHTS cmsg. All buffers
    // and the borrowed descriptor remain live through sendmsg.
    let n = unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut vec;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let h = libc::CMSG_FIRSTHDR(&msg);
        (*h).cmsg_level = libc::SOL_SOCKET;
        (*h).cmsg_type = libc::SCM_RIGHTS;
        (*h).cmsg_len = libc::CMSG_LEN(4) as _;
        ptr::write_unaligned(libc::CMSG_DATA(h).cast(), fd);
        libc::sendmsg(s.as_raw_fd(), &msg, 0)
    };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    s.write_all(&b[n as usize..])
}
pub fn recv(mut s: &UnixStream) -> io::Result<(Frame, Option<OwnedFd>)> {
    let mut b = vec![0u8; 24];
    let mut vec = libc::iovec {
        iov_base: b.as_mut_ptr().cast(),
        iov_len: 24,
    };
    let mut control = [0usize; 8];
    let mut files = vec![];
    // SAFETY: kernel fills bounded msghdr storage. CMSG traversal uses the
    // returned length. Take ownership of every received fd, including extras.
    let n = unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut vec;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let n = libc::recvmsg(s.as_raw_fd(), &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut h = libc::CMSG_FIRSTHDR(&msg);
        while !h.is_null() {
            if (*h).cmsg_level == libc::SOL_SOCKET && (*h).cmsg_type == libc::SCM_RIGHTS {
                let count = ((*h).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                for j in 0..count {
                    files.push(owned(ptr::read_unaligned(
                        libc::CMSG_DATA(h).cast::<i32>().add(j),
                    ))?)
                }
            }
            h = libc::CMSG_NXTHDR(&msg, h)
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 || files.len() > 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        n as usize
    };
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
        // SAFETY: kevent reads the supplied changes and writes at most 64 events.
        unsafe {
            let mut out: [libc::kevent; 64] = mem::zeroed();
            let n = libc::kevent(
                self.queue.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as _,
                out.as_mut_ptr(),
                64,
                ptr::null(),
            );
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(out[..n as usize].iter().map(|e| e.ident as RawFd).collect())
        }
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
        // SAFETY: poll receives exactly v.len() initialized pollfd records.
        if unsafe { libc::poll(v.as_mut_ptr(), v.len() as _, -1) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(v.iter()
            .filter(|p| p.revents != 0)
            .take(64)
            .map(|p| p.fd)
            .collect())
    }
}
