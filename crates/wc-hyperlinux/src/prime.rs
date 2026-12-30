//! Bounded native PRIME capability registration. The compositor retains the
//! original file and immutable header; frame pages never cross this socket.
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;
use dwsl_drm::token_wire::Token;

use crate::ffi_check;

const MAX_TOKEN_LEN: usize = 448;

fn validate(bytes: &[u8]) -> io::Result<Token> {
    let token = Token::decode(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    if bytes.len() > MAX_TOKEN_LEN || token.encode() != bytes {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(token)
}

fn verify_peer_euid(fd: i32) -> io::Result<()> {
    // SAFETY: `geteuid` takes no pointers and cannot fail.
    let expected_uid = unsafe { libc::geteuid() };
    #[cfg(target_os = "macos")]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: `fd` is a connected Unix socket and `uid`/`gid` are writable.
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 || uid != expected_uid {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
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
        // SAFETY: `fd` is a connected Unix socket and `cred`/`len` are valid writable storage.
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
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
    }
    Ok(())
}

/// # Safety
/// Bytes point to a readable metadata buffer of the supplied bounded length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_token_validate(bytes: *const u8, len: u64) -> i32 {
    let Ok(len_usize) = usize::try_from(len) else {
        return -libc::EINVAL;
    };
    // SAFETY: caller guarantees `bytes` is readable for `len_usize` bytes when non-zero;
    // `slice_in` verifies non-null, alignment, and `<= MAX_TOKEN_LEN`.
    let slice = match unsafe { ffi_check::slice_in(bytes, len_usize, MAX_TOKEN_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    catch_unwind(AssertUnwindSafe(|| validate(slice))).map_or(-libc::EIO, |r| {
        r.map_or_else(|e| -e.raw_os_error().unwrap_or(libc::EIO), |_| 0)
    })
}

/// # Safety
/// `fd` is live, `bytes` is readable for `len` bytes, and `out` points to one
/// aligned writable opaque slot disjoint from `bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_prime_register(
    fd: i32,
    bytes: *const u8,
    len: u64,
    out: *mut *mut c_void,
) -> i32 {
    let Ok(len_usize) = usize::try_from(len) else {
        return -libc::EINVAL;
    };
    if let Err(e) = ffi_check::non_overlapping(bytes, len_usize, out.cast_const(), 1) {
        return e;
    }
    // SAFETY: `non_overlapping` proved `bytes` does not alias `out`;
    // `out_mut` checks non-null and alignment, and caller guarantees writable storage.
    let out_slot = match unsafe { ffi_check::out_mut(out) } {
        Ok(slot) => slot,
        Err(e) => return e,
    };
    *out_slot = std::ptr::null_mut();

    // SAFETY: `non_overlapping` proved `bytes` does not alias `out_slot`, and
    // `slice_in` checks non-null, alignment, and `<= MAX_TOKEN_LEN`.
    let bytes = match unsafe { ffi_check::slice_in(bytes, len_usize, MAX_TOKEN_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    // SAFETY: `borrow_fd` rejects `fd < 0` with `-EBADF` before borrowing;
    // caller guarantees a non-negative `fd` stays open for this call.
    let fd = match unsafe { ffi_check::borrow_fd(fd) } {
        Ok(f) => f,
        Err(e) => return e,
    };

    let result = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
        let token = validate(bytes)?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is a valid borrowed descriptor and `st` is writable.
        if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fstat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        // SAFETY: `geteuid` takes no pointers and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if st.st_uid != euid
            || !crate::is_mappable_file_stat(&st)
            || st.st_size < 0
            || (st.st_size as u64) < token.size
        {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let path = std::env::var_os("WC_HL_PRIME")
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        #[cfg(target_os = "macos")]
        {
            let one: libc::c_int = 1;
            // SAFETY: `stream` is a live connected Unix socket and `one` is readable.
            let _ = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }
        verify_peer_euid(stream.as_raw_fd())?;
        let mut request = [0u8; 452];
        request[..4].copy_from_slice(&(len as u32).to_le_bytes());
        request[4..4 + bytes.len()].copy_from_slice(bytes);
        crate::local_fd::send_tag(&stream, request[0], fd)?;
        stream.write_all(&request[1..])?;
        let mut ack = [1u8];
        stream.read_exact(&mut ack)?;
        if ack[0] != 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // Opaque owner is independently cloneable for descriptor and mapping
        // lifetimes. The last owner closes the registration connection.
        *out_slot = Box::into_raw(Box::new(Arc::new(stream))).cast();
        Ok(())
    }));
    result.map_or(-libc::EIO, |r| {
        r.map_or_else(|e| -e.raw_os_error().unwrap_or(libc::EIO), |_| 0)
    })
}

/// # Safety
/// Handle is null or points to a live registration owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_prime_clone(handle: *const c_void) -> *mut c_void {
    // SAFETY: caller guarantees non-null `handle` points to a live `Arc<UnixStream>`;
    // `in_ref` checks non-null and alignment.
    let Ok(owner) = (unsafe { ffi_check::in_ref(handle.cast::<Arc<UnixStream>>()) }) else {
        return std::ptr::null_mut();
    };
    catch_unwind(AssertUnwindSafe(|| {
        Box::into_raw(Box::new(owner.clone())).cast()
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// Handle is null or is one uniquely owned registration reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_prime_release(handle: *mut c_void) {
    let ptr = handle.cast::<Arc<UnixStream>>();
    if !ptr.is_null() && ptr.is_aligned() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `ptr` is non-null, aligned, and caller transfers unique Box ownership.
            drop(unsafe { Box::from_raw(ptr) });
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prime_register_rejects_negative_fd_and_invalid_pointers() {
        let token = Token {
            size: 4096,
            nonce: [7u8; 16],
            name: "/sv-prime-test".into(),
            record: String::new(),
        };
        let encoded = token.encode();

        // Negative fd must return -EBADF without triggering BorrowedFd niche UB,
        // and must initialize `*out` to NULL.
        let mut out: *mut c_void = std::ptr::dangling_mut();
        // SAFETY: `encoded` is readable, `out` is aligned and writable, and `-1` is
        // rejected before `BorrowedFd::borrow_raw`.
        let rc = unsafe {
            wc_hl_prime_register(-1, encoded.as_ptr(), encoded.len() as u64, &mut out)
        };
        assert_eq!(rc, -libc::EBADF);
        assert!(out.is_null());

        // Null `out` -> -EINVAL.
        assert_eq!(
            // SAFETY: null `out` is rejected before dereference.
            unsafe {
                wc_hl_prime_register(0, encoded.as_ptr(), encoded.len() as u64, std::ptr::null_mut())
            },
            -libc::EINVAL
        );

        // Misaligned `out` -> -EINVAL.
        let mut raw = [0u8; 16];
        let misaligned_out = raw.as_mut_ptr().wrapping_add(1).cast::<*mut c_void>();
        assert_eq!(
            // SAFETY: misaligned `out` is rejected before dereference.
            unsafe {
                wc_hl_prime_register(0, encoded.as_ptr(), encoded.len() as u64, misaligned_out)
            },
            -libc::EINVAL
        );

        // Oversized `len` -> -EINVAL without clobbering `*out2` on overlap; valid
        // non-overlapping `out2` is cleared before rejecting oversized `len`.
        let mut out2: *mut c_void = std::ptr::dangling_mut();
        assert_eq!(
            // SAFETY: oversized `len` is rejected before reading past `encoded`.
            unsafe { wc_hl_prime_register(0, encoded.as_ptr(), 449, &mut out2) },
            -libc::EINVAL
        );
        assert!(out2.is_null());

        // Overlapping `bytes` and `out` -> -EINVAL and must NOT clobber `overlap`!
        let sentinel: *mut c_void = std::ptr::without_provenance_mut(0x1234_5678);
        let mut overlap: *mut c_void = sentinel;
        let overlap_bytes = (&overlap as *const *mut c_void).cast::<u8>();
        assert_eq!(
            // SAFETY: overlap is rejected before creating aliasing references or mutating `*out`.
            unsafe {
                wc_hl_prime_register(
                    0,
                    overlap_bytes,
                    std::mem::size_of::<*mut c_void>() as u64,
                    &mut overlap,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(overlap, sentinel);

        // Token validation guards.
        assert_eq!(
            // SAFETY: valid encoded token.
            unsafe { wc_hl_token_validate(encoded.as_ptr(), encoded.len() as u64) },
            0
        );
        assert_eq!(
            // SAFETY: null pointer with non-zero length is rejected.
            unsafe { wc_hl_token_validate(std::ptr::null(), 8) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: oversized length is rejected.
            unsafe { wc_hl_token_validate(encoded.as_ptr(), 449) },
            -libc::EINVAL
        );

        // Clone / release null & misaligned guards.
        let misaligned_handle = std::ptr::without_provenance_mut::<c_void>(1);
        // SAFETY: null and misaligned handles are rejected before dereference.
        assert!(unsafe { wc_hl_prime_clone(std::ptr::null()) }.is_null());
        // SAFETY: misaligned handle is rejected before dereference.
        assert!(unsafe { wc_hl_prime_clone(misaligned_handle) }.is_null());
        // SAFETY: null and misaligned handles are ignored.
        unsafe {
            wc_hl_prime_release(std::ptr::null_mut());
            wc_hl_prime_release(misaligned_handle);
        }
    }

    #[test]
    fn verify_peer_euid_accepts_same_user_socket_and_rejects_bad_fd() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(verify_peer_euid(a.as_raw_fd()).is_ok());
        assert_eq!(
            verify_peer_euid(-1).unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
    }
}
