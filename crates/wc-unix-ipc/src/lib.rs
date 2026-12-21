#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg(any(target_os = "linux", target_os = "macos"))]
//! Unix IPC and process primitives for safe callers.

pub mod i18n;
pub mod peer_cred;
pub mod poll;
pub mod sandbox;
pub mod scm_rights;
pub mod sys;
pub mod wake_pipe;

pub use peer_cred::*;
pub use poll::*;
pub use sandbox::*;
pub use scm_rights::*;
pub use sys::*;
pub use wake_pipe::*;

use std::io;

fn retry(mut call: impl FnMut() -> libc::c_int) -> io::Result<libc::c_int> {
    loop {
        let n = call();
        if n >= 0 {
            return Ok(n);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
    use std::os::unix::fs::{FileExt, PermissionsExt};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    fn assert_cloexec(fd: BorrowedFd<'_>) {
        // SAFETY: F_GETFD queries the live descriptor without additional arguments.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn rights_preserve_order_and_cloexec() -> io::Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let (left, mut a) = UnixStream::pair()?;
        let (right, mut b) = UnixStream::pair()?;
        assert_eq!(
            send_with_fds(sender.as_fd(), b"hi", &[left.as_fd(), right.as_fd()])?,
            2
        );
        drop((left, right));
        let mut buf = [0; 16];
        let (n, fds) = recv_with_fds(receiver.as_fd(), &mut buf, 2)?;
        assert_eq!(&buf[..n], b"hi");
        assert_eq!(fds.len(), 2);
        for (i, fd) in fds.into_iter().enumerate() {
            assert_cloexec(fd.as_fd());
            UnixStream::from(fd).write_all(&[i as u8])?;
        }
        let mut values = [0; 2];
        a.read_exact(&mut values[..1])?;
        b.read_exact(&mut values[1..])?;
        assert_eq!(values, [0, 1]);
        Ok(())
    }

    fn rejected_rights(count: usize, limit: usize) -> io::Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let (sent, mut peer) = UnixStream::pair()?;
        send_with_fds(sender.as_fd(), b"x", &vec![sent.as_fd(); count])?;
        drop(sent);
        let err = recv_with_fds(receiver.as_fd(), &mut [0], limit).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // EOF requires every copy to be closed. A leak yields WouldBlock.
        peer.set_nonblocking(true)?;
        assert_eq!(peer.read(&mut [0])?, 0);
        Ok(())
    }

    #[test]
    fn truncated_control_closes_all_rights() -> io::Result<()> {
        rejected_rights(16, 1)
    }

    #[test]
    fn excess_right_in_padding_is_closed() -> io::Result<()> {
        rejected_rights(2, 1)
    }

    #[test]
    fn zero_rights_limit() -> io::Result<()> {
        rejected_rights(1, 0)?;
        let (a, b) = UnixStream::pair()?;
        assert_eq!(send_with_fds(a.as_fd(), b"x", &[])?, 1);
        let (n, rights) = recv_with_fds(b.as_fd(), &mut [0], 0)?;
        assert_eq!(n, 1);
        assert!(rights.is_empty());
        Ok(())
    }

    #[test]
    fn truncated_datagram_closes_rights() -> io::Result<()> {
        let (a, b) = UnixDatagram::pair()?;
        let (sent, mut peer) = UnixStream::pair()?;
        send_with_fds(a.as_fd(), b"xx", &[sent.as_fd()])?;
        drop(sent);
        assert_eq!(
            recv_with_fds(b.as_fd(), &mut [0], 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        peer.set_nonblocking(true)?;
        assert_eq!(peer.read(&mut [0])?, 0);
        Ok(())
    }

    #[test]
    fn peer_identity() -> io::Result<()> {
        let (a, _b) = UnixStream::pair()?;
        let cred = get_peer_cred(a.as_fd())?;
        assert_eq!(cred.uid, current_euid());
        // SAFETY: getegid has no arguments or preconditions.
        assert_eq!(cred.gid, unsafe { libc::getegid() });
        #[cfg(target_os = "linux")]
        assert_eq!(cred.pid, Some(std::process::id() as i32));
        verify_same_uid(a.as_fd())?;
        assert!(verify_same_uid(File::open("/dev/null")?.as_fd()).is_err());
        Ok(())
    }

    #[test]
    fn pipe_poll_and_drain() -> io::Result<()> {
        let pipe = WakePipe::new()?;
        assert_cloexec(pipe.read_fd());
        let mut entries = [PollEntry::new(pipe.read_fd(), libc::POLLIN)];
        pipe.drain()?;
        assert_eq!(poll_fds(&mut entries, 0)?, 0);
        pipe.wake()?;
        pipe.wake()?;
        assert_eq!(poll_fds(&mut entries, 1000)?, 1);
        assert_ne!(entries[0].revents & libc::POLLIN, 0);
        pipe.drain()?;
        assert_eq!(poll_fds(&mut entries, 0)?, 0);
        assert_eq!(entries[0].revents, 0);
        Ok(())
    }

    #[test]
    fn batched_readiness() -> io::Result<()> {
        let a = WakePipe::new()?;
        let b = WakePipe::new()?;
        let queue = EventQueue::new()?;
        queue.add_readable(a.read_fd(), u64::MAX)?;
        queue.add_readable(b.read_fd(), 7)?;
        let mut tokens = [0; 2];
        assert_eq!(queue.wait(&mut tokens, 0)?, 0);
        a.wake()?;
        b.wake()?;
        assert_eq!(queue.wait(&mut tokens, 1000)?, 2);
        tokens.sort();
        assert_eq!(tokens, [7, u64::MAX]);
        Ok(())
    }

    #[test]
    fn private_socket() -> io::Result<()> {
        let path =
            std::env::temp_dir().join(format!("wc-{}-{}", std::process::id(), monotonic_nanos()?));
        let listener = bind_unix_socket_0600(&path)?;
        assert_cloexec(listener.as_fd());
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        assert!(bind_unix_socket_0600(&path).is_err());
        let _client = UnixStream::connect(&path)?;
        let (server, _) = listener.accept()?;
        fs::remove_file(path)?;
        verify_same_uid(server.as_fd())
    }

    #[test]
    fn private_storage() -> io::Result<()> {
        let file = File::from(create_private_shm("test", 4096)?);
        assert_cloexec(file.as_fd());
        assert_eq!(file.metadata()?.len(), 4096);
        let copy = dup_cloexec(file.as_fd())?;
        assert_cloexec(copy.as_fd());
        file.write_all_at(b"abc", 10)?;
        let mut data = [0; 3];
        File::from(copy).read_exact_at(&mut data, 10)?;
        assert_eq!(&data, b"abc");
        assert!(create_private_shm("bad\0name", 1).is_err());
        assert!(create_private_shm("too-large", usize::MAX).is_err());
        Ok(())
    }
}
