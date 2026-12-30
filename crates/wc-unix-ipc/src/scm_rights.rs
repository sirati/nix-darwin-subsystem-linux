//! Descriptor passing. Stream callers must account for short payload transfers.
use std::io;
use std::mem::{MaybeUninit, zeroed};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

// Linux SCM_MAX_FD. Bound control allocations independently of caller input.
const MAX_RIGHTS: usize = 253;

fn control(count: usize) -> (Vec<MaybeUninit<libc::cmsghdr>>, usize) {
    let bytes = (count * size_of::<RawFd>()) as u32;
    // SAFETY: count is bounded by MAX_RIGHTS, including room for padding.
    let len = unsafe { libc::CMSG_SPACE(bytes) } as usize;
    (
        vec![MaybeUninit::zeroed(); len.div_ceil(size_of::<libc::cmsghdr>())],
        len,
    )
}

/// Send up to 253 descriptors with at least one payload byte. On a short
/// write, retry only the remaining bytes without resending the descriptors.
pub fn send_with_fds(
    sock: BorrowedFd<'_>,
    data: &[u8],
    fds: &[BorrowedFd<'_>],
) -> io::Result<usize> {
    if fds.len() > MAX_RIGHTS || (!fds.is_empty() && data.is_empty()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: zero is a valid empty msghdr, including null optional pointers.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut storage;
    if !fds.is_empty() {
        let len;
        (storage, len) = control(fds.len());
        msg.msg_control = storage.as_mut_ptr().cast();
        msg.msg_controllen = len as _;
        // SAFETY: storage is header-aligned and CMSG_SPACE covers this header
        // and every fd. Payload writes do not assume any additional alignment.
        unsafe {
            let hdr = libc::CMSG_FIRSTHDR(&msg);
            if hdr.is_null() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            (*hdr).cmsg_level = libc::SOL_SOCKET;
            (*hdr).cmsg_type = libc::SCM_RIGHTS;
            (*hdr).cmsg_len = libc::CMSG_LEN((fds.len() * size_of::<RawFd>()) as _) as _;
            let dst = libc::CMSG_DATA(hdr).cast::<RawFd>();
            for (i, fd) in fds.iter().enumerate() {
                dst.add(i).write_unaligned(fd.as_raw_fd());
            }
        }
    }
    #[cfg(target_os = "linux")]
    let send_flags = libc::MSG_NOSIGNAL;
    #[cfg(target_os = "macos")]
    let send_flags = 0;
    loop {
        // SAFETY: sendmsg only reads the live payload, iovec and control buffer.
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, send_flags) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Reject truncated messages and excess rights after adopting all delivered fds.
/// On macOS serialize with fork/exec if atomic close-on-exec is required.
pub fn recv_with_fds(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
    max_fds: usize,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    if buf.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    #[cfg(target_os = "linux")]
    let capacity = max_fds.min(MAX_RIGHTS);
    // Leave room for a full message on Darwin even with a small caller limit.
    // Avoid relying on disposal of rights omitted by a short control buffer.
    #[cfg(target_os = "macos")]
    let capacity = MAX_RIGHTS;
    let (mut storage, len) = control(capacity);
    // SAFETY: zero initializes optional pointers and lengths to null and zero.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = storage.as_mut_ptr().cast();
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags = 0;
    let mut rights = Vec::with_capacity(len / size_of::<RawFd>());
    let n = loop {
        msg.msg_controllen = len as _;
        // SAFETY: both output buffers are writable for their advertised lengths.
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, flags) };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };
    let mut truncated = msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0;
    let ctrl_len = msg.msg_controllen as usize;
    if ctrl_len > len || (ctrl_len > 0 && msg.msg_control.is_null()) {
        truncated = true;
    }
    let end = if msg.msg_control.is_null() {
        0
    } else {
        msg.msg_control.addr().saturating_add(ctrl_len.min(len))
    };
    // SAFETY: recvmsg supplies kernel-formed headers within the aligned buffer.
    // Only SOL_SOCKET rights (and Linux pidfds) contain freshly installed fds.
    // Adopt each exactly once, including rights fitting in alignment padding.
    unsafe {
        let mut hdr = libc::CMSG_FIRSTHDR(&msg);
        while !hdr.is_null() {
            let remaining = end.saturating_sub(hdr.addr());
            let header_len = libc::CMSG_LEN(0) as usize;
            if remaining < header_len {
                truncated = true;
                break;
            }
            let declared = (*hdr).cmsg_len as usize;
            if declared < header_len {
                truncated = true;
                break;
            }
            let kind = (*hdr).cmsg_type;
            #[cfg(target_os = "linux")]
            let pidfd = kind == 0x04; // SCM_PIDFD, absent from libc 0.2.189
            #[cfg(target_os = "macos")]
            let pidfd = false;
            if (*hdr).cmsg_level == libc::SOL_SOCKET && (kind == libc::SCM_RIGHTS || pidfd) {
                let bytes = declared.min(remaining) - header_len;
                if !bytes.is_multiple_of(size_of::<RawFd>()) {
                    truncated = true;
                }
                let src = libc::CMSG_DATA(hdr).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    let raw = ptr::read_unaligned(src.add(i));
                    if raw < 0 {
                        truncated = true;
                        continue;
                    }
                    let fd = OwnedFd::from_raw_fd(raw);
                    if !pidfd {
                        rights.push(fd);
                    }
                }
            }
            if declared > remaining {
                truncated = true;
                break;
            }
            hdr = libc::CMSG_NXTHDR(&msg, hdr);
        }
    }
    if truncated || rights.len() > max_fds {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(target_os = "macos")]
    for fd in &rights {
        crate::poll::set_cloexec(fd.as_raw_fd())?;
    }
    Ok((n, rights))
}
