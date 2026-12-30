#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Offline/native peer for the ARM64 hl mapping acceptance test.
//! Only one-byte notifications use the socket. Test data stays in the backing.
#[cfg(unix)]
mod unix {
    use std::ffi::OsString;
    use std::fs::{OpenOptions, Permissions};
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, AsRawFd, RawFd};
    use std::os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    };
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering, fence};
    use std::time::{Duration, Instant};
    use wc_hyperlinux::Backing;

    const SHARED_PUB_OFFSET: usize = 4096;
    const MIN_GUEST_BACKING_SIZE: u64 = (SHARED_PUB_OFFSET + std::mem::size_of::<u32>()) as u64;
    const IO_TIMEOUT: Duration = Duration::from_secs(60);

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static WAKE_WR_FD: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_term_signal(_sig: libc::c_int) {
        STOP_REQUESTED.store(true, Ordering::Release);
        let fd = WAKE_WR_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let b = 1u8;
            // SAFETY: `write` is async-signal-safe; `fd` is a valid non-blocking pipe write end.
            unsafe {
                libc::write(fd, (&b as *const u8).cast(), 1);
            }
        }
    }

    struct TermWake {
        fds: [RawFd; 2],
    }

    impl TermWake {
        fn install() -> std::io::Result<Self> {
            let mut fds = [-1 as RawFd; 2];
            // SAFETY: `fds` is a valid 2-element output array for `pipe`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in fds {
                // SAFETY: `fd` is a live pipe descriptor just created above.
                let clo = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
                // SAFETY: `fd` is a live pipe descriptor just created above.
                let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                let nb = if fl >= 0 {
                    // SAFETY: `fd` is a live pipe descriptor; setting `O_NONBLOCK` is safe.
                    unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) }
                } else {
                    -1
                };
                if clo < 0 || fl < 0 || nb < 0 {
                    let err = std::io::Error::last_os_error();
                    for cfd in fds {
                        // SAFETY: closing newly created pipe descriptors on error cleanup.
                        unsafe { libc::close(cfd) };
                    }
                    return Err(err);
                }
            }
            STOP_REQUESTED.store(false, Ordering::Release);
            WAKE_WR_FD.store(fds[1], Ordering::Release);
            // SAFETY: signal handler only updates an `AtomicBool` and writes 1 byte to a non-blocking pipe.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = on_term_signal as *const () as libc::sighandler_t;
                sa.sa_flags = 0;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
                libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            }
            Ok(Self { fds })
        }

        fn read_fd(&self) -> RawFd {
            self.fds[0]
        }
    }

    impl Drop for TermWake {
        fn drop(&mut self) {
            WAKE_WR_FD.store(-1, Ordering::Release);
            for fd in self.fds {
                if fd >= 0 {
                    // SAFETY: each descriptor is uniquely owned by `TermWake` and closed once.
                    unsafe { libc::close(fd) };
                }
            }
        }
    }

    struct CleanupPath(OsString);

    impl Drop for CleanupPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn validate_guest_backing_fd(fd: i32) -> std::io::Result<u64> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fstat` initializes `st` on success and only borrows `fd`.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fstat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "received guest fd is not a regular file",
            ));
        }
        if st.st_size < MIN_GUEST_BACKING_SIZE as libc::off_t {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "received guest backing shorter than shared publication offset",
            ));
        }
        Ok(st.st_size as u64)
    }

    #[cfg(target_os = "linux")]
    fn has_shrink_seal(fd: RawFd) -> bool {
        // SAFETY: `F_GET_SEALS` only inspects kernel seals on `fd`.
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        seals >= 0 && (seals & libc::F_SEAL_SHRINK) != 0
    }

    #[cfg(not(target_os = "linux"))]
    fn has_shrink_seal(_fd: RawFd) -> bool {
        false
    }

    /// Read the 32-bit publication word at `SHARED_PUB_OFFSET` without risking
    /// `SIGBUS` when an unsealed regular guest backing file is truncated.
    fn read_pub_word(guest_fd: RawFd, sealed_mapping: Option<&Backing>) -> std::io::Result<u32> {
        if let Some(backing) = sealed_mapping {
            let info = backing.info();
            // SAFETY: `sealed_mapping` is backed by a `F_SEAL_SHRINK` memfd verified
            // to be at least `MIN_GUEST_BACKING_SIZE` bytes long.
            let word = unsafe {
                &*((info.base as *mut u8).add(info.data_offset as usize + SHARED_PUB_OFFSET)
                    as *const AtomicU32)
            };
            return Ok(word.load(Ordering::Acquire));
        }
        let _ = validate_guest_backing_fd(guest_fd)?;
        let mut buf = [0u8; 4];
        let mut got = 0usize;
        while got < buf.len() {
            // SAFETY: `buf[got..]` is writable for `buf.len() - got` bytes.
            let rc = unsafe {
                libc::pread(
                    guest_fd,
                    buf[got..].as_mut_ptr().cast(),
                    buf.len() - got,
                    (SHARED_PUB_OFFSET + got) as libc::off_t,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "guest backing truncated before publication offset",
                ));
            }
            got += rc as usize;
        }
        fence(Ordering::Acquire);
        Ok(u32::from_ne_bytes(buf))
    }

    /// Write the 32-bit publication word at `SHARED_PUB_OFFSET` safely without
    /// risking `SIGBUS` if an unsealed guest backing file was shrunk.
    fn write_pub_word(
        guest_fd: RawFd,
        sealed_mapping: Option<&Backing>,
        value: u32,
    ) -> std::io::Result<()> {
        if let Some(backing) = sealed_mapping {
            let info = backing.info();
            // SAFETY: `sealed_mapping` is backed by a `F_SEAL_SHRINK` memfd verified
            // to be at least `MIN_GUEST_BACKING_SIZE` bytes long.
            let word = unsafe {
                &*((info.base as *mut u8).add(info.data_offset as usize + SHARED_PUB_OFFSET)
                    as *const AtomicU32)
            };
            word.store(value, Ordering::Release);
            return Ok(());
        }
        let _ = validate_guest_backing_fd(guest_fd)?;
        fence(Ordering::Release);
        let buf = value.to_ne_bytes();
        let mut written = 0usize;
        while written < buf.len() {
            // SAFETY: `buf[written..]` is readable for `buf.len() - written` bytes.
            let rc = unsafe {
                libc::pwrite(
                    guest_fd,
                    buf[written..].as_ptr().cast(),
                    buf.len() - written,
                    (SHARED_PUB_OFFSET + written) as libc::off_t,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short pwrite to guest backing",
                ));
            }
            written += rc as usize;
        }
        Ok(())
    }

    /// Poll `fd` for `events` alongside `wake_fd`. Returns `Ok(true)` when `fd`
    /// is ready, `Ok(false)` when `SIGTERM`/`SIGINT` requested clean shutdown.
    fn poll_ready_or_stop(
        fd: RawFd,
        events: libc::c_short,
        wake_fd: RawFd,
        deadline: Option<Instant>,
    ) -> std::io::Result<bool> {
        loop {
            if STOP_REQUESTED.load(Ordering::Acquire) {
                return Ok(false);
            }
            let timeout_ms = match deadline {
                None => -1,
                Some(dl) => {
                    let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "peer socket I/O timed out",
                        ));
                    };
                    if rem.is_zero() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "peer socket I/O timed out",
                        ));
                    }
                    rem.as_millis().min(libc::c_int::MAX as u128).max(1) as libc::c_int
                }
            };
            let mut pfds = [
                libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` contains 2 initialized `pollfd` structs.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if STOP_REQUESTED.load(Ordering::Acquire) || (pfds[1].revents & libc::POLLIN) != 0 {
                return Ok(false);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "peer socket I/O timed out",
                ));
            }
            if pfds[0].revents != 0 {
                return Ok(true);
            }
        }
    }

    fn read_bell_or_stop(socket: &mut UnixStream, wake_fd: RawFd) -> std::io::Result<bool> {
        let deadline = Instant::now() + IO_TIMEOUT;
        let mut bell = [0u8; 1];
        loop {
            if !poll_ready_or_stop(socket.as_raw_fd(), libc::POLLIN, wake_fd, Some(deadline))? {
                return Ok(false);
            }
            match socket.read(&mut bell) {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => return Ok(true),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn write_bell_or_stop(socket: &mut UnixStream, wake_fd: RawFd) -> std::io::Result<bool> {
        let deadline = Instant::now() + IO_TIMEOUT;
        let bell = [1u8; 1];
        loop {
            if !poll_ready_or_stop(socket.as_raw_fd(), libc::POLLOUT, wake_fd, Some(deadline))? {
                return Ok(false);
            }
            match socket.write(&bell) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(_) => return Ok(true),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn verify_peer_euid(fd: i32) -> std::io::Result<()> {
        // SAFETY: `geteuid` takes no pointers and cannot fail.
        let expected_uid = unsafe { libc::geteuid() };
        #[cfg(target_os = "macos")]
        {
            let (mut uid, mut gid) = (0, 0);
            // SAFETY: `fd` is a connected Unix socket and `uid`/`gid` are writable.
            let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
            if rc != 0 || uid != expected_uid {
                return Err(std::io::Error::from_raw_os_error(libc::EACCES));
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut cred = libc::ucred {
                pid: 0,
                uid: libc::uid_t::MAX,
                gid: libc::gid_t::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: `fd` is a connected Unix socket and `cred`/`len` are writable.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0
                || len as usize != std::mem::size_of::<libc::ucred>()
                || cred.uid != expected_uid
            {
                return Err(std::io::Error::from_raw_os_error(libc::EACCES));
            }
        }
        Ok(())
    }

    pub fn run() -> std::io::Result<()> {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() != 3 {
            eprintln!("usage: wc-hl-shared-peer BACKING SOCKET");
            std::process::exit(2);
        }
        let term = TermWake::install()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY)
            .open(&args[1])?;
        let _cleanup_backing = CleanupPath(args[1].clone());
        file.set_len(65536)?;
        let _original_mapping = Backing::map(file.as_fd(), 0, 65536, true)?;
        let listener = UnixListener::bind(&args[2])?;
        let _cleanup_socket = CleanupPath(args[2].clone());
        std::fs::set_permissions(&args[2], Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        println!("ready");
        let _ = std::io::stdout().flush();

        let mut socket = loop {
            if !poll_ready_or_stop(listener.as_raw_fd(), libc::POLLIN, term.read_fd(), None)? {
                return Ok(());
            }
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        };
        verify_peer_euid(socket.as_raw_fd())?;
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        wc_hyperlinux::local_fd::send(&socket, file.as_fd())?;
        if !poll_ready_or_stop(
            socket.as_raw_fd(),
            libc::POLLIN,
            term.read_fd(),
            Some(Instant::now() + IO_TIMEOUT),
        )? {
            return Ok(());
        }
        let guest_fd = wc_hyperlinux::local_fd::receive(&socket)?;
        let guest_size = validate_guest_backing_fd(guest_fd.as_raw_fd())?;
        let map_len = (guest_size as usize).min(65536);
        let received = Backing::map(guest_fd.as_fd(), 0, map_len, true)?;
        // Exercise the mapping imported from the guest's actual SCM_RIGHTS fd.
        let info = received.info();
        if info.len < MIN_GUEST_BACKING_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "received mapping shorter than shared publication offset",
            ));
        }
        // Only dereference the mmap directly when the kernel guarantees it
        // cannot shrink (`F_SEAL_SHRINK`). For unsealed regular files, use safe
        // `pread`/`pwrite` against the same unified page cache so `ftruncate(0)`
        // returns an error instead of killing the peer with `SIGBUS`.
        let sealed_mapping = has_shrink_seal(guest_fd.as_raw_fd()).then_some(&received);
        socket.set_nonblocking(true)?;

        // Kernel-local connection. The socket path's directory is private to
        // the test user; no TCP route or guest application settings are used.
        for (expected, reply_val, err_msg) in [
            (
                0x57434c31u32,
                0x57434c32u32,
                "guest publication missing from shared backing",
            ),
            (
                0x57434c33u32,
                0x57434c34u32,
                "fork child publication missing",
            ),
            (
                0x57434c35u32,
                0x57434c36u32,
                "exec client publication missing",
            ),
        ] {
            if !read_bell_or_stop(&mut socket, term.read_fd())? {
                return Ok(());
            }
            if read_pub_word(guest_fd.as_raw_fd(), sealed_mapping)? != expected {
                return Err(std::io::Error::other(err_msg));
            }
            write_pub_word(guest_fd.as_raw_fd(), sealed_mapping, reply_val)?;
            if !write_bell_or_stop(&mut socket, term.read_fd())? {
                return Ok(());
            }
        }
        Ok(())
    }
}
#[cfg(unix)]
fn main() -> std::io::Result<()> {
    unix::run()
}
#[cfg(not(unix))]
fn main() {
    eprintln!("Hyper Linux requires a Unix host");
    std::process::exit(2);
}
