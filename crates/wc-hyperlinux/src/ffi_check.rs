//! Centralized C-ABI safety checks for all `wc_hl_*` FFI entrypoints.
//!
//! Every raw file descriptor, pointer, slice, and C string crossing the FFI
//! boundary is validated here before constructing Rust references, slices, or
//! `BorrowedFd` values.

use std::ffi::{c_char, c_int};
use std::os::fd::BorrowedFd;

/// Maximum length (in bytes, excluding NUL) accepted for path-like C strings.
pub const MAX_PATH_LEN: usize = 4096;

/// Maximum length (in bytes, excluding NUL) accepted for general C strings
/// (e.g., mount options, argv entries, identifiers).
pub const MAX_STR_LEN: usize = 65_536;

/// Maximum byte length accepted for general FFI I/O and read/write buffers.
pub const MAX_IO_BUF_LEN: usize = 16 * 1024 * 1024;

/// Maximum element count accepted for general FFI array/list buffers.
pub const MAX_LIST_CAP: usize = 65_536;

/// Borrow a raw C file descriptor for the duration of an FFI call.
///
/// Rejects negative descriptors (`fd < 0`, including `-1`) with `-libc::EBADF`
/// before calling [`BorrowedFd::borrow_raw`], avoiding niche UB.
///
/// # Safety
/// If `fd >= 0`, it must refer to an open file descriptor that remains valid
/// for the returned lifetime `'a`.
pub unsafe fn borrow_fd<'a>(fd: c_int) -> Result<BorrowedFd<'a>, c_int> {
    if fd < 0 {
        return Err(-libc::EBADF);
    }
    // SAFETY: `fd >= 0` was verified above, and the caller guarantees that `fd`
    // is an open descriptor that remains valid for `'a`.
    Ok(unsafe { BorrowedFd::borrow_raw(fd) })
}

/// Validate and borrow a C input array as a shared Rust slice.
///
/// Returns `Ok(&[])` when `len == 0` (even if `ptr` is null). Otherwise checks
/// that `ptr` is non-null, properly aligned for `T`, `len <= max_len`, and
/// `len * size_of::<T>() <= isize::MAX as usize`.
///
/// # Safety
/// When `len > 0`, `ptr` must point to `len` initialized, readable `T` values
/// that are not mutated for `'a`.
pub unsafe fn slice_in<'a, T>(
    ptr: *const T,
    len: usize,
    max_len: usize,
) -> Result<&'a [T], c_int> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || !ptr.is_aligned() || len > max_len {
        return Err(-libc::EINVAL);
    }
    let bytes = match len.checked_mul(std::mem::size_of::<T>()) {
        Some(bytes) if bytes <= isize::MAX as usize => bytes,
        _ => return Err(-libc::EINVAL),
    };
    if (ptr as usize).checked_add(bytes).is_none() {
        return Err(-libc::EINVAL);
    }
    // SAFETY: `len > 0`, `ptr` is non-null and aligned for `T`, total byte
    // length fits in `isize::MAX` without wrapping address space, and caller
    // guarantees `len` initialized readable elements for `'a`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Validate and borrow a C output array as a mutable Rust slice.
///
/// Returns `Ok(&mut [])` when `len == 0` (even if `ptr` is null). Otherwise
/// checks that `ptr` is non-null, properly aligned for `T`, `len <= max_len`,
/// and `len * size_of::<T>() <= isize::MAX as usize`.
///
/// # Safety
/// When `len > 0`, `ptr` must point to `len` writable, non-aliasing `T` slots
/// exclusively accessible for `'a`.
pub unsafe fn slice_out<'a, T>(
    ptr: *mut T,
    len: usize,
    max_len: usize,
) -> Result<&'a mut [T], c_int> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() || !ptr.is_aligned() || len > max_len {
        return Err(-libc::EINVAL);
    }
    let bytes = match len.checked_mul(std::mem::size_of::<T>()) {
        Some(bytes) if bytes <= isize::MAX as usize => bytes,
        _ => return Err(-libc::EINVAL),
    };
    if (ptr as usize).checked_add(bytes).is_none() {
        return Err(-libc::EINVAL);
    }
    // SAFETY: `len > 0`, `ptr` is non-null and aligned for `T`, total byte
    // length fits in `isize::MAX` without wrapping address space, and caller
    // guarantees exclusive writable access to `len` elements for `'a`.
    Ok(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
}

/// Verify that two memory ranges `[a, a + alen * size_of::<T>())` and
/// `[b, b + blen * size_of::<U>())` do not overlap and neither overflows
/// address space.
///
/// Empty ranges (`alen == 0` or `blen == 0`) do not overlap any range.
pub fn non_overlapping<T, U>(
    a: *const T,
    alen: usize,
    b: *const U,
    blen: usize,
) -> Result<(), c_int> {
    if alen == 0 || blen == 0 {
        return Ok(());
    }
    let abytes = alen
        .checked_mul(std::mem::size_of::<T>())
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(-libc::EINVAL)?;
    let bbytes = blen
        .checked_mul(std::mem::size_of::<U>())
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(-libc::EINVAL)?;
    if abytes == 0 || bbytes == 0 {
        return Ok(());
    }
    if a.is_null() || b.is_null() {
        return Err(-libc::EINVAL);
    }
    let a_start = a as usize;
    let b_start = b as usize;
    let a_end = a_start.checked_add(abytes).ok_or(-libc::EINVAL)?;
    let b_end = b_start.checked_add(bbytes).ok_or(-libc::EINVAL)?;
    if a_start < b_end && b_start < a_end {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

/// Compute a validated `(start_addr, byte_len)` range for use with
/// [`non_overlapping_ranges`].
///
/// Returns `Ok((0, 0))` when `len == 0` (even if `ptr` is null).
pub fn byte_range<T>(ptr: *const T, len: usize) -> Result<(usize, usize), c_int> {
    if len == 0 {
        return Ok((0, 0));
    }
    if ptr.is_null() {
        return Err(-libc::EINVAL);
    }
    let bytes = len
        .checked_mul(std::mem::size_of::<T>())
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(-libc::EINVAL)?;
    let start = ptr as usize;
    start.checked_add(bytes).ok_or(-libc::EINVAL)?;
    Ok((start, bytes))
}

/// Compute a validated `(start_addr, byte_len)` range for an optional single
/// pointer (`len = 1` if non-null, `0` if null).
pub fn opt_ptr_range<T>(ptr: *const T) -> Result<(usize, usize), c_int> {
    if ptr.is_null() {
        Ok((0, 0))
    } else {
        byte_range(ptr, 1)
    }
}

/// Verify that every pair of non-empty `(start_addr, byte_len)` ranges is
/// disjoint and does not overflow address space.
pub fn non_overlapping_ranges(ranges: &[(usize, usize)]) -> Result<(), c_int> {
    for (i, &(a_start, a_len)) in ranges.iter().enumerate() {
        if a_len == 0 {
            continue;
        }
        let a_end = a_start.checked_add(a_len).ok_or(-libc::EINVAL)?;
        for &(b_start, b_len) in &ranges[i + 1..] {
            if b_len == 0 {
                continue;
            }
            let b_end = b_start.checked_add(b_len).ok_or(-libc::EINVAL)?;
            if a_start < b_end && b_start < a_end {
                return Err(-libc::EINVAL);
            }
        }
    }
    Ok(())
}

/// Validate and borrow a required NUL-terminated UTF-8 C string bounded by
/// `max_len` bytes (excluding the NUL terminator).
///
/// Rejects null pointers, strings longer than `max_len` (via bounded
/// `strnlen`), and invalid UTF-8 with `-libc::EINVAL`.
///
/// # Safety
/// `ptr` must be null or point to readable bytes up to the first NUL terminator
/// or `max_len + 1` bytes, remaining unmodified for `'a`.
pub unsafe fn cstr_in<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, c_int> {
    if ptr.is_null() {
        return Err(-libc::EINVAL);
    }
    let avail = usize::MAX - (ptr as usize);
    let scan_limit = max_len.min((isize::MAX as usize) - 1).min(avail);
    let scan_bytes = scan_limit.saturating_add(1);
    // SAFETY: `ptr` is non-null; `strnlen` scans at most `scan_bytes` bytes
    // (bounded to stay within the address space) and stops at the first NUL.
    let len = unsafe { libc::strnlen(ptr, scan_bytes) };
    if len > scan_limit || len == scan_bytes {
        return Err(-libc::EINVAL);
    }
    // SAFETY: `ptr` is non-null and we just observed `len <= scan_limit < isize::MAX`
    // valid readable bytes before the NUL terminator without address wraparound.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|_| -libc::EINVAL)
}

/// Validate and borrow an optional NUL-terminated UTF-8 C string bounded by
/// `max_len` bytes (excluding the NUL terminator).
///
/// Returns `Ok(None)` when `ptr` is null.
///
/// # Safety
/// When non-null, `ptr` must satisfy the safety requirements of [`cstr_in`].
pub unsafe fn opt_cstr_in<'a>(
    ptr: *const c_char,
    max_len: usize,
) -> Result<Option<&'a str>, c_int> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: `ptr` is non-null and caller upholds `cstr_in` preconditions.
    Ok(Some(unsafe { cstr_in(ptr, max_len)? }))
}

/// Validate and borrow a required C output pointer as `&mut T`.
///
/// Rejects null or misaligned pointers with `-libc::EINVAL`.
///
/// # Safety
/// `ptr` must point to writable, exclusively accessible storage for `T` for `'a`.
pub unsafe fn out_mut<'a, T>(ptr: *mut T) -> Result<&'a mut T, c_int> {
    if ptr.is_null()
        || !ptr.is_aligned()
        || (ptr as usize).checked_add(std::mem::size_of::<T>()).is_none()
    {
        return Err(-libc::EINVAL);
    }
    // SAFETY: `ptr` is non-null, aligned for `T`, and does not wrap address space;
    // caller guarantees valid exclusive writable storage for `'a`.
    Ok(unsafe { &mut *ptr })
}

/// Validate and borrow an optional C output pointer as `Option<&mut T>`.
///
/// Returns `Ok(None)` when `ptr` is null, `Err(-libc::EINVAL)` when `ptr` is
/// non-null and misaligned, and `Ok(Some(&mut T))` otherwise.
///
/// # Safety
/// When non-null, `ptr` must satisfy the safety requirements of [`out_mut`].
pub unsafe fn opt_out_mut<'a, T>(ptr: *mut T) -> Result<Option<&'a mut T>, c_int> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: `ptr` is non-null; alignment is checked by `out_mut` and caller
    // guarantees valid exclusive writable storage for `'a`.
    Ok(Some(unsafe { out_mut(ptr)? }))
}

/// Validate and borrow a required C input/handle pointer as `&T`.
///
/// Rejects null or misaligned pointers with `-libc::EINVAL`.
///
/// # Safety
/// `ptr` must point to a valid, initialized `T` that is not mutated for `'a`.
pub unsafe fn in_ref<'a, T>(ptr: *const T) -> Result<&'a T, c_int> {
    // SAFETY: caller upholds `in_ref_with_err` preconditions.
    unsafe { in_ref_with_err(ptr, -libc::EINVAL) }
}

/// Validate and borrow a required C input/handle pointer as `&T`, returning
/// `err` (e.g., `-libc::EBADF`) when null or misaligned.
///
/// # Safety
/// `ptr` must point to a valid, initialized `T` that is not mutated for `'a`.
pub unsafe fn in_ref_with_err<'a, T>(ptr: *const T, err: c_int) -> Result<&'a T, c_int> {
    if ptr.is_null()
        || !ptr.is_aligned()
        || (ptr as usize).checked_add(std::mem::size_of::<T>()).is_none()
    {
        return Err(err);
    }
    // SAFETY: `ptr` is non-null, aligned for `T`, and does not wrap address space;
    // caller guarantees valid readable storage for `'a`.
    Ok(unsafe { &*ptr })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    #[test]
    fn borrow_fd_rejects_negative_and_accepts_valid() {
        // SAFETY: negative fds are rejected before `BorrowedFd::borrow_raw`.
        assert_eq!(unsafe { borrow_fd(-1) }.unwrap_err(), -libc::EBADF);
        // SAFETY: negative fds are rejected before `BorrowedFd::borrow_raw`.
        assert_eq!(unsafe { borrow_fd(-42) }.unwrap_err(), -libc::EBADF);
        // SAFETY: negative fds are rejected before `BorrowedFd::borrow_raw`.
        assert_eq!(unsafe { borrow_fd(i32::MIN) }.unwrap_err(), -libc::EBADF);

        let file = std::fs::File::open("/dev/null").unwrap();
        let raw = file.as_raw_fd();
        // SAFETY: `file` stays open for the duration of the borrow.
        let borrowed = unsafe { borrow_fd(raw) }.unwrap();
        assert_eq!(borrowed.as_raw_fd(), raw);
    }

    #[test]
    fn slice_in_validates_null_alignment_bounds_and_overflow() {
        // Empty length succeeds even for null or misaligned pointers.
        // SAFETY: zero-length slice does not dereference pointer.
        assert_eq!(unsafe { slice_in::<u64>(std::ptr::null(), 0, 16) }, Ok(&[][..]));
        let misaligned_u64 = std::ptr::without_provenance::<u64>(1);
        // SAFETY: zero-length slice does not dereference pointer.
        assert_eq!(unsafe { slice_in(misaligned_u64, 0, 16) }, Ok(&[][..]));

        // Null pointer with non-zero length -> -EINVAL.
        assert_eq!(
            // SAFETY: null pointer is rejected before dereference.
            unsafe { slice_in::<u64>(std::ptr::null(), 1, 16) },
            Err(-libc::EINVAL)
        );

        // Misaligned pointer with non-zero length -> -EINVAL.
        let backing = [0u64; 4];
        let unaligned = (backing.as_ptr().cast::<u8>()).wrapping_add(1).cast::<u64>();
        // SAFETY: misaligned pointer is rejected before dereference.
        assert_eq!(unsafe { slice_in(unaligned, 1, 16) }, Err(-libc::EINVAL));

        // Oversized length (`len > max_len`) -> -EINVAL.
        assert_eq!(
            // SAFETY: oversized length is rejected before dereference.
            unsafe { slice_in(backing.as_ptr(), 5, 4) },
            Err(-libc::EINVAL)
        );

        // Byte-size overflow (`len * size_of::<T>()` overflows or exceeds `isize::MAX`) -> -EINVAL.
        assert_eq!(
            // SAFETY: overflowing length is rejected before dereference.
            unsafe { slice_in(backing.as_ptr(), usize::MAX, usize::MAX) },
            Err(-libc::EINVAL)
        );
        let over_isize = (isize::MAX as usize / std::mem::size_of::<u64>()) + 1;
        assert_eq!(
            // SAFETY: > isize::MAX byte length is rejected before dereference.
            unsafe { slice_in(backing.as_ptr(), over_isize, usize::MAX) },
            Err(-libc::EINVAL)
        );

        // Valid input slice.
        let data = [10u32, 20, 30];
        // SAFETY: `data` has 3 aligned readable u32 elements.
        assert_eq!(unsafe { slice_in(data.as_ptr(), 3, 8) }, Ok(&data[..]));
    }

    #[test]
    fn slice_out_validates_null_alignment_bounds_and_overflow() {
        assert_eq!(
            // SAFETY: zero-length slice does not dereference pointer.
            unsafe { slice_out::<u32>(std::ptr::null_mut(), 0, 16) },
            Ok(&mut [][..])
        );
        assert_eq!(
            // SAFETY: null pointer is rejected before dereference.
            unsafe { slice_out::<u32>(std::ptr::null_mut(), 1, 16) },
            Err(-libc::EINVAL)
        );

        let mut backing = [0u64; 4];
        let unaligned = (backing.as_mut_ptr().cast::<u8>())
            .wrapping_add(3)
            .cast::<u64>();
        // SAFETY: misaligned pointer is rejected before dereference.
        assert_eq!(unsafe { slice_out(unaligned, 1, 16) }, Err(-libc::EINVAL));

        assert_eq!(
            // SAFETY: oversized length is rejected before dereference.
            unsafe { slice_out(backing.as_mut_ptr(), 5, 4) },
            Err(-libc::EINVAL)
        );

        assert_eq!(
            // SAFETY: overflowing length is rejected before dereference.
            unsafe { slice_out(backing.as_mut_ptr(), usize::MAX, usize::MAX) },
            Err(-libc::EINVAL)
        );

        // Valid mutable slice.
        // SAFETY: `backing` has 4 aligned writable u64 elements.
        let s = unsafe { slice_out(backing.as_mut_ptr(), 4, 8) }.unwrap();
        s[2] = 0xdead_beef;
        assert_eq!(backing[2], 0xdead_beef);
    }

    #[test]
    fn non_overlapping_rejects_overlap_and_accepts_disjoint() {
        let mut buf = [0u64; 4];
        let base = buf.as_mut_ptr().cast::<u8>();

        // Same buffer -> overlap.
        assert_eq!(
            non_overlapping(buf.as_ptr(), 2, buf.as_ptr(), 2),
            Err(-libc::EINVAL)
        );
        // Partial cross-type overlap (`u64` bytes 0..8 vs `u8` bytes 4..12).
        assert_eq!(
            non_overlapping(buf.as_ptr(), 1, base.wrapping_add(4), 8),
            Err(-libc::EINVAL)
        );
        // Adjacent buffers (`u64` bytes 0..8 vs `u8` bytes 8..16) -> disjoint.
        assert_eq!(
            non_overlapping(buf.as_ptr(), 1, base.wrapping_add(8), 8),
            Ok(())
        );
        // Empty range never overlaps.
        assert_eq!(non_overlapping(buf.as_ptr(), 0, buf.as_ptr(), 4), Ok(()));
        assert_eq!(non_overlapping(buf.as_ptr(), 4, buf.as_ptr(), 0), Ok(()));
        // Address overflow -> -EINVAL.
        let top = std::ptr::without_provenance::<u8>(usize::MAX - 2);
        assert_eq!(non_overlapping(top, 8, base, 4), Err(-libc::EINVAL));
        // Null pointer with non-zero length -> -EINVAL.
        assert_eq!(
            non_overlapping(std::ptr::null::<u8>(), 4, base, 4),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            non_overlapping(base, 4, std::ptr::null::<u8>(), 4),
            Err(-libc::EINVAL)
        );

        // Address-space wraparound in slice_in, slice_out, out_mut, in_ref -> -EINVAL.
        let wrap_u64 = std::ptr::without_provenance::<u64>(usize::MAX - 7);
        let wrap_u64_mut = std::ptr::without_provenance_mut::<u64>(usize::MAX - 7);
        // SAFETY: wrapping pointers are rejected before dereference.
        assert_eq!(unsafe { slice_in(wrap_u64, 2, 16) }, Err(-libc::EINVAL));
        // SAFETY: wrapping pointers are rejected before dereference.
        assert_eq!(unsafe { slice_out(wrap_u64_mut, 2, 16) }, Err(-libc::EINVAL));
        let wrap_u128 = std::ptr::without_provenance::<u128>(usize::MAX - 15);
        let wrap_u128_mut = std::ptr::without_provenance_mut::<u128>(usize::MAX - 15);
        // SAFETY: wrapping pointers are rejected before dereference.
        assert_eq!(unsafe { in_ref(wrap_u128) }, Err(-libc::EINVAL));
        // SAFETY: wrapping pointers are rejected before dereference.
        assert_eq!(unsafe { out_mut(wrap_u128_mut) }, Err(-libc::EINVAL));

        // Multi-range check catches overlap in later pairs and accepts disjoint set.
        let r0 = byte_range(base, 8).unwrap();
        let r1 = byte_range(base.wrapping_add(8), 8).unwrap();
        let r2 = byte_range(base.wrapping_add(16), 8).unwrap();
        let r_overlap = byte_range(base.wrapping_add(12), 8).unwrap();
        assert_eq!(non_overlapping_ranges(&[r0, r1, r2]), Ok(()));
        assert_eq!(
            non_overlapping_ranges(&[r0, r1, r_overlap]),
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn cstr_in_validates_null_bound_unterminated_and_utf8() {
        // SAFETY: null pointer is rejected before dereference.
        assert_eq!(unsafe { cstr_in(std::ptr::null(), 64) }, Err(-libc::EINVAL));
        // SAFETY: null pointer returns Ok(None).
        assert_eq!(unsafe { opt_cstr_in(std::ptr::null(), 64) }, Ok(None));

        let ok = CString::new("hello").unwrap();
        // Exact boundary and empty string.
        // SAFETY: valid NUL-terminated CString.
        assert_eq!(unsafe { cstr_in(ok.as_ptr(), 5) }, Ok("hello"));
        // SAFETY: valid NUL-terminated CString.
        assert_eq!(unsafe { opt_cstr_in(ok.as_ptr(), 5) }, Ok(Some("hello")));
        // Oversized string (`5 > 4`).
        // SAFETY: valid NUL-terminated CString, scan stops at 5 bytes.
        assert_eq!(unsafe { cstr_in(ok.as_ptr(), 4) }, Err(-libc::EINVAL));

        let empty = CString::new("").unwrap();
        // SAFETY: valid NUL-terminated empty string.
        assert_eq!(unsafe { cstr_in(empty.as_ptr(), 0) }, Ok(""));

        // Unterminated buffer (no NUL within scan bound `max_len + 1`).
        let unterminated = [b'A' as c_char; 16];
        assert_eq!(
            // SAFETY: buffer has 16 readable bytes, scan reads at most 9 bytes (`max_len + 1`).
            unsafe { cstr_in(unterminated.as_ptr(), 8) },
            Err(-libc::EINVAL)
        );

        // Invalid UTF-8 bytes with NUL terminator.
        let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        assert_eq!(
            // SAFETY: NUL-terminated 3-byte buffer.
            unsafe { cstr_in(bad_utf8.as_ptr().cast::<c_char>(), 8) },
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn out_mut_opt_out_mut_and_in_ref_check_null_and_alignment() {
        assert_eq!(
            // SAFETY: null pointer is rejected before dereference.
            unsafe { out_mut::<u64>(std::ptr::null_mut()) },
            Err(-libc::EINVAL)
        );
        // SAFETY: null pointer returns Ok(None).
        assert_eq!(unsafe { opt_out_mut::<u64>(std::ptr::null_mut()) }, Ok(None));
        assert_eq!(
            // SAFETY: null pointer is rejected before dereference.
            unsafe { in_ref::<u64>(std::ptr::null()) },
            Err(-libc::EINVAL)
        );
        assert_eq!(
            // SAFETY: null pointer is rejected with custom errno.
            unsafe { in_ref_with_err::<u64>(std::ptr::null(), -libc::EBADF) },
            Err(-libc::EBADF)
        );

        let mut storage = [0u64; 2];
        let unaligned_mut = (storage.as_mut_ptr().cast::<u8>())
            .wrapping_add(1)
            .cast::<u64>();
        // SAFETY: misaligned pointer is rejected before dereference.
        assert_eq!(unsafe { out_mut(unaligned_mut) }, Err(-libc::EINVAL));
        // SAFETY: misaligned pointer is rejected before dereference.
        assert_eq!(unsafe { opt_out_mut(unaligned_mut) }, Err(-libc::EINVAL));
        assert_eq!(
            // SAFETY: misaligned pointer is rejected before dereference.
            unsafe { in_ref(unaligned_mut.cast_const()) },
            Err(-libc::EINVAL)
        );
        assert_eq!(
            // SAFETY: misaligned pointer is rejected with custom errno.
            unsafe { in_ref_with_err(unaligned_mut.cast_const(), -libc::EBADF) },
            Err(-libc::EBADF)
        );

        // SAFETY: aligned valid pointer to `storage[0]`.
        let slot = unsafe { out_mut(&mut storage[0]) }.unwrap();
        *slot = 42;
        // SAFETY: aligned valid pointer to `storage[0]`.
        assert_eq!(unsafe { in_ref(&storage[0]) }, Ok(&42));
        assert_eq!(
            // SAFETY: aligned valid pointer to `storage[0]`.
            unsafe { opt_out_mut(&mut storage[0]) }.map(|o| o.map(|v| *v)),
            Ok(Some(42))
        );
    }
}
