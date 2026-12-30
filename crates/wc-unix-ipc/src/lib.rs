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
use std::ops::Deref;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

/// Reference-counted [`UnixStream`] wrapper supporting concurrent reads and
/// writes without duplicating the underlying file descriptor via
/// [`UnixStream::try_clone`].
#[derive(Debug, Clone)]
pub struct SharedStream(pub Arc<UnixStream>);

impl SharedStream {
    pub fn new(stream: UnixStream) -> Self {
        Self(Arc::new(stream))
    }

    pub fn into_inner(self) -> Result<UnixStream, Self> {
        Arc::try_unwrap(self.0).map_err(Self)
    }
}

impl From<UnixStream> for SharedStream {
    fn from(stream: UnixStream) -> Self {
        Self::new(stream)
    }
}

impl From<Arc<UnixStream>> for SharedStream {
    fn from(stream: Arc<UnixStream>) -> Self {
        Self(stream)
    }
}

impl Deref for SharedStream {
    type Target = UnixStream;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl io::Read for SharedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }

    fn read_vectored(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        (&*self.0).read_vectored(bufs)
    }
}

impl io::Read for &SharedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }

    fn read_vectored(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        (&*self.0).read_vectored(bufs)
    }
}

impl io::Write for SharedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        (&*self.0).write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

impl io::Write for &SharedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        (&*self.0).write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

impl AsRawFd for SharedStream {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsFd for SharedStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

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

    #[test]
    fn rejects_invalid_ipc_inputs() -> io::Result<()> {
        let (a, b) = UnixStream::pair()?;
        // Empty payload with fds must be rejected.
        assert_eq!(
            send_with_fds(a.as_fd(), b"", &[b.as_fd()])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        // More than MAX_RIGHTS (253) fds must be rejected.
        let too_many = vec![b.as_fd(); 254];
        assert_eq!(
            send_with_fds(a.as_fd(), b"x", &too_many)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        // Empty receive buffer must be rejected.
        assert_eq!(
            recv_with_fds(b.as_fd(), &mut [], 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // Invalid socket paths (empty, NUL, too long) must be rejected.
        assert_eq!(
            bind_unix_socket_0600(std::path::Path::new(""))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            bind_unix_socket_0600(std::path::Path::new("/tmp/bad\0sock"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let long_path = format!("/tmp/{}", "a".repeat(256));
        assert_eq!(
            bind_unix_socket_0600(std::path::Path::new(&long_path))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }

    #[test]
    fn shared_stream_concurrent_rw_without_fd_duplication() -> io::Result<()> {
        let (a, b) = UnixStream::pair()?;
        let shared = SharedStream::new(a);
        let base_fd = shared.as_raw_fd();
        let mut reader = shared.clone();
        let mut writer = shared.clone();
        assert_eq!(reader.as_raw_fd(), base_fd);
        assert_eq!(writer.as_raw_fd(), base_fd);
        assert_eq!(reader.as_fd().as_raw_fd(), base_fd);
        assert_eq!(writer.as_fd().as_raw_fd(), base_fd);

        let mut peer_read = SharedStream::from(b);
        let mut peer_write = peer_read.clone();
        assert_eq!(peer_read.as_raw_fd(), peer_write.as_raw_fd());

        // `into_inner` fails while clones are alive.
        let shared = shared.into_inner().unwrap_err();
        assert_eq!(shared.as_raw_fd(), base_fd);

        let payload_ab: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let payload_ba: Vec<u8> = (0..64 * 1024).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let expected_ab = payload_ab.clone();
        let expected_ba = payload_ba.clone();
        let len_ab = expected_ab.len();
        let len_ba = expected_ba.len();

        let t_reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
            let mut got = vec![0u8; len_ba];
            reader.read_exact(&mut got)?;
            Ok(got)
        });
        let t_peer_reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
            let mut got = vec![0u8; len_ab];
            peer_read.read_exact(&mut got)?;
            Ok(got)
        });
        let t_peer_writer = std::thread::spawn(move || -> io::Result<()> {
            peer_write.write_all(&payload_ba)?;
            peer_write.flush()
        });

        writer.write_all(&payload_ab)?;
        writer.flush()?;

        t_peer_writer.join().unwrap()?;
        assert_eq!(t_reader.join().unwrap()?, expected_ba);
        assert_eq!(t_peer_reader.join().unwrap()?, expected_ab);

        // Dropping writer leaves `shared` as the sole owner so `into_inner` succeeds.
        drop(writer);
        let recovered = shared.into_inner().unwrap();
        assert_eq!(recovered.as_raw_fd(), base_fd);
        Ok(())
    }

    #[test]
    fn raise_nofile_limit_in_child_process() -> io::Result<()> {
        const CHILD_ENV: &str = "WC_UNIX_IPC_RLIMIT_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            let mut orig = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: orig is a writable rlimit struct.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut orig) }, 0);
            let orig_max: u64 = orig.rlim_max;

            // Lower soft limit to 256 while keeping hard limit intact.
            let lowered = libc::rlimit {
                rlim_cur: 256u64.min(orig_max),
                rlim_max: orig.rlim_max,
            };
            // SAFETY: lowered.rlim_cur <= lowered.rlim_max.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);

            let raised = raise_nofile_limit(65_536)?;
            let expected_floor = 4096u64.min(orig_max);
            assert!(
                raised >= expected_floor,
                "expected raised limit >= {expected_floor}, got {raised} (orig_max={orig_max})"
            );
            let mut after = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: after is a writable rlimit struct.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) }, 0);
            assert_eq!(after.rlim_cur, raised);

            // Calling again with the same target is idempotent.
            assert_eq!(raise_nofile_limit(65_536)?, raised);

            // Calling with a smaller desired limit must never lower rlim_cur.
            assert_eq!(raise_nofile_limit(1024)?, raised);
            // SAFETY: after is a writable rlimit struct.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) }, 0);
            assert_eq!(after.rlim_cur, raised);

            // Lower hard limit to 512 and soft to 256; raise must clamp to 512 without failing.
            let tight_max = 512u64.min(orig_max);
            let tight = libc::rlimit {
                rlim_cur: 256u64.min(tight_max),
                rlim_max: tight_max,
            };
            // SAFETY: tight.rlim_cur <= tight.rlim_max <= orig.rlim_max.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight) }, 0);
            assert_eq!(raise_nofile_limit(65_536)?, tight_max);
            // Calling again when cur == max must remain Ok(tight_max).
            assert_eq!(raise_nofile_limit(65_536)?, tight_max);
            return Ok(());
        }

        let exe = std::env::current_exe()?;
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("tests::raise_nofile_limit_in_child_process")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()?;
        assert!(
            output.status.success(),
            "child rlimit test failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
