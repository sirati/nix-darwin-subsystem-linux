use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

#[cfg(target_os = "linux")]
pub fn get_peer_cred(sock: BorrowedFd<'_>) -> io::Result<PeerCred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of_val(&cred) as libc::socklen_t;
    // SAFETY: SO_PEERCRED writes at most len bytes into a live ucred.
    crate::retry(|| unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    })?;
    if len as usize != size_of_val(&cred) || cred.uid == u32::MAX || cred.gid == u32::MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(PeerCred {
        uid: cred.uid,
        gid: cred.gid,
        pid: (cred.pid > 0).then_some(cred.pid),
    })
}

#[cfg(target_os = "macos")]
pub fn get_peer_cred(sock: BorrowedFd<'_>) -> io::Result<PeerCred> {
    let (mut uid, mut gid, mut pid) = (0, 0, 0i32);
    // SAFETY: both output pointers refer to distinct writable IDs.
    crate::retry(|| unsafe { libc::getpeereid(sock.as_raw_fd(), &mut uid, &mut gid) })?;
    let mut len = size_of_val(&pid) as libc::socklen_t;
    // SAFETY: LOCAL_PEERPID writes a pid_t into the supplied i32.
    let known = crate::retry(|| unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &mut len,
        )
    })
    .is_ok();
    Ok(PeerCred {
        uid,
        gid,
        pid: (known && len as usize == size_of_val(&pid) && pid > 0).then_some(pid),
    })
}

pub fn verify_same_uid(sock: BorrowedFd<'_>) -> io::Result<()> {
    if get_peer_cred(sock)?.uid != crate::current_euid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
