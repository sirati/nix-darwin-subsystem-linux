use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;

pub fn current_euid() -> u32 {
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { libc::geteuid() }
}

pub fn monotonic_nanos() -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: CLOCK_MONOTONIC is supported and ts is writable.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let secs = u64::try_from(ts.tv_sec).map_err(|_| io::ErrorKind::InvalidData)?;
    let nanos = u64::try_from(ts.tv_nsec).map_err(|_| io::ErrorKind::InvalidData)?;
    secs.checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nanos))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Anonymous, close-on-exec storage. The name is diagnostic only on Linux.
pub fn create_private_shm(name: &str, len: usize) -> io::Result<OwnedFd> {
    let name = CString::new(name)?;
    let len = i64::try_from(len).map_err(|_| io::ErrorKind::InvalidInput)?;
    #[cfg(target_os = "linux")]
    let file = {
        // SAFETY: name is a live NUL-terminated string.
        let raw = crate::retry(|| unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) })?;
        // SAFETY: successful memfd_create transfers a new descriptor.
        unsafe { File::from_raw_fd(raw) }
    };
    #[cfg(target_os = "macos")]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        drop(name);
        let mut random = 0u128;
        // SAFETY: random provides exactly the requested writable bytes.
        unsafe { libc::arc4random_buf((&raw mut random).cast(), size_of::<u128>()) };
        let path = format!("/tmp/wc-shm-{random:032x}");
        let file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        fs::remove_file(path)?;
        file
    };
    file.set_len(len as u64)?;
    Ok(file.into())
}

/// Bind in a caller-controlled directory. Set permissions before listening
/// so even a permissive process umask cannot admit early connections.
pub fn bind_unix_socket_0600(path: &Path) -> io::Result<UnixListener> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un consists of integer fields and a byte array.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    addr.sun_family = libc::AF_UNIX as _;
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = size_of_val(&addr) as u8;
    }
    for (out, &b) in addr.sun_path.iter_mut().zip(bytes) {
        *out = b as _;
    }
    #[cfg(target_os = "linux")]
    let flags = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags = libc::SOCK_STREAM;
    // SAFETY: socket takes only integer arguments.
    let raw = crate::retry(|| unsafe { libc::socket(libc::AF_UNIX, flags, 0) })?;
    // SAFETY: successful socket creation transfers one fresh descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "macos")]
    crate::poll::set_cloexec(raw)?;
    #[cfg(target_os = "linux")]
    // SAFETY: on Linux, fchmod before bind sets the socket inode's initial
    // permissions atomically so even a permissive umask never exposes it.
    crate::retry(|| unsafe { libc::fchmod(socket.as_raw_fd(), 0o600) })?;
    // SAFETY: addr is initialized with a terminated path and the correct size.
    crate::retry(|| unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const addr).cast(),
            size_of_val(&addr) as _,
        )
    })?;
    let is_socket = || {
        use std::os::unix::fs::FileTypeExt;
        fs::symlink_metadata(path).map(|m| m.file_type().is_socket())
    };
    let result = is_socket().and_then(|ok| {
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bound socket path was replaced",
            ));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        // SAFETY: the live descriptor is a bound stream socket.
        crate::retry(|| unsafe { libc::listen(raw, libc::SOMAXCONN) })
    });
    if let Err(e) = result {
        if is_socket().unwrap_or(false) {
            let _ = fs::remove_file(path);
        }
        return Err(e);
    }
    Ok(socket.into())
}
