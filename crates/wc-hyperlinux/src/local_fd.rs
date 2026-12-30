//! Native descriptor bootstrap for the headless acceptance test. No graphics or
//! audio payload uses this socket. Only the kernel's descriptor reference moves.
// Darwin libc uses u32 cmsg lengths; Linux uses usize. Keep explicit ABI casts.
#![allow(clippy::unnecessary_cast)]
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

pub fn send(sock: &UnixStream, fd: BorrowedFd<'_>) -> io::Result<()> {
    send_tag(sock, 0xfd, fd)
}

pub fn send_tag(sock: &UnixStream, tag: u8, fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut byte = tag;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 8];
    // SAFETY: zero is a valid empty msghdr; all buffers outlive sendmsg.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` is a pure size calculation for one `i32` fd payload.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as _) } as usize;
    if space > std::mem::size_of_val(&control) {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    msg.msg_controllen = space as _;
    // SAFETY: `msg.msg_control` points to aligned `control` storage large enough
    // for one `SCM_RIGHTS` control message; `fd` is a valid borrowed descriptor.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as _) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<i32>(), fd.as_raw_fd());
        #[cfg(target_os = "macos")]
        {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;
        loop {
            let rc = libc::sendmsg(sock.as_raw_fd(), &msg, flags);
            if rc == 1 {
                break;
            }
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short sendmsg while transferring descriptor",
            ));
        }
    }
    Ok(())
}

pub fn receive(sock: &UnixStream) -> io::Result<OwnedFd> {
    let (tag, fd) = receive_tag(sock)?;
    if tag != 0xfd {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid descriptor tag",
        ));
    }
    Ok(fd)
}

pub fn receive_tag(sock: &UnixStream) -> io::Result<(u8, OwnedFd)> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 8];
    // SAFETY: all supplied buffers are aligned and writable for their lengths.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let n = loop {
        // SAFETY: `sock` is a valid UnixStream fd and `msg` points to writable stack buffers.
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    let mut fds = Vec::new();
    let ctrl_base = control.as_ptr().cast::<u8>() as usize;
    let ctrl_len = (msg.msg_controllen as usize).min(std::mem::size_of_val(&control));
    let ctrl_end = ctrl_base.saturating_add(ctrl_len);
    // SAFETY: `recvmsg` succeeded and populated `control`; we walk valid cmsg
    // headers via `CMSG_FIRSTHDR`/`CMSG_NXTHDR`, strictly clamping every header
    // and payload span to `[ctrl_base, ctrl_end]` so `MSG_CTRUNC` can never
    // read past `control` or adopt unrelated stack integers as file descriptors.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let cmsg_base = cmsg as usize;
            let hdr_end = cmsg_base.saturating_add(std::mem::size_of::<libc::cmsghdr>());
            if cmsg_base < ctrl_base || hdr_end > ctrl_end {
                break;
            }
            let header = libc::CMSG_LEN(0) as usize;
            let cmsg_len = (*cmsg).cmsg_len as usize;
            if cmsg_len >= header
                && (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            {
                let data_ptr = libc::CMSG_DATA(cmsg) as usize;
                let cmsg_end = cmsg_base.saturating_add(cmsg_len).min(ctrl_end);
                if data_ptr >= cmsg_base && cmsg_end > data_ptr {
                    let count = (cmsg_end - data_ptr) / std::mem::size_of::<i32>();
                    for i in 0..count {
                        let fd =
                            std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<i32>().add(i));
                        if fd >= 0 {
                            fds.push(OwnedFd::from_raw_fd(fd));
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if n != 1 || msg.msg_flags & libc::MSG_CTRUNC != 0 || fds.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one descriptor bootstrap",
        ));
    }
    let fd = fds.pop().ok_or(io::ErrorKind::InvalidData)?;
    // SAFETY: `fd` is a valid owned descriptor returned by `recvmsg`.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((byte, fd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn send_receive_roundtrip_and_rejects_bad_tag_and_eof() {
        let (a, b) = UnixStream::pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        send(&a, file.as_fd()).unwrap();
        let got = receive(&b).unwrap();
        // SAFETY: `got` is a valid open fd returned by `receive`.
        let flags = unsafe { libc::fcntl(got.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && (flags & libc::FD_CLOEXEC) != 0);

        send_tag(&a, 0x42, file.as_fd()).unwrap();
        assert_eq!(receive(&b).unwrap_err().kind(), io::ErrorKind::InvalidData);

        drop(a);
        assert_eq!(receive(&b).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn receive_rejects_multiple_fds_and_ctrunc_without_closing_unrelated_fds() {
        let (a, b) = UnixStream::pair().unwrap();
        let canary = std::fs::File::open("/dev/null").unwrap();
        let canary_raw = canary.as_raw_fd();

        // Send 20 duplicated fds in one SCM_RIGHTS message (> 64-byte control buffer
        // in `receive_tag`, forcing MSG_CTRUNC on the receiver).
        let raw_fds = [canary_raw; 20];
        let mut byte = 0xfdu8;
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let payload_bytes = std::mem::size_of_val(&raw_fds);
        // SAFETY: `CMSG_SPACE` is a pure size calculation.
        let space = unsafe { libc::CMSG_SPACE(payload_bytes as _) } as usize;
        let mut control = vec![0usize; space.div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: zeroed msghdr with valid stack iov and heap control buffer.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `control` is sized to `CMSG_SPACE(payload_bytes)` and `raw_fds` are open.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(payload_bytes as _) as _;
            std::ptr::copy_nonoverlapping(
                raw_fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                payload_bytes,
            );
            assert_eq!(libc::sendmsg(a.as_raw_fd(), &msg, 0), 1);
        }

        assert_eq!(receive(&b).unwrap_err().kind(), io::ErrorKind::InvalidData);

        // Verify `canary` was not accidentally closed by an OOB stack read.
        // SAFETY: `canary` is still owned by this test.
        assert!(unsafe { libc::fcntl(canary_raw, libc::F_GETFD) } >= 0);
        drop(canary);
    }
}
