use std::io;

/// Applies an irreversible process sandbox on macOS. Linux stub for tests only.
#[cfg(target_os = "linux")]
pub fn apply_seatbelt_profile(_profile: &str, _params: &[(&str, &str)]) -> io::Result<()> {
    Ok(())
}

/// Applies an irreversible process sandbox. Allocates, so do not call between
/// fork and exec in a multithreaded process.
#[cfg(target_os = "macos")]
pub fn apply_seatbelt_profile(profile: &str, params: &[(&str, &str)]) -> io::Result<()> {
    use std::ffi::{CStr, CString, c_char};
    unsafe extern "C" {
        fn sandbox_init_with_parameters(
            profile: *const c_char,
            flags: u64,
            parameters: *const *const c_char,
            error: *mut *mut c_char,
        ) -> i32;
        fn sandbox_free_error(error: *mut c_char);
    }
    let profile = CString::new(profile)?;
    let strings = params
        .iter()
        .flat_map(|&(key, value)| [key, value])
        .map(CString::new)
        .collect::<Result<Vec<_>, _>>()?;
    let mut pointers: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
    pointers.push(std::ptr::null());
    let mut error = std::ptr::null_mut();
    // SAFETY: all C strings and the null-terminated key/value list outlive
    // the synchronous call. The diagnostic out-pointer is writable.
    let rc =
        unsafe { sandbox_init_with_parameters(profile.as_ptr(), 0, pointers.as_ptr(), &mut error) };
    let mut result = if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    if !error.is_null() {
        // SAFETY: Seatbelt returned a NUL-terminated diagnostic owned by us.
        unsafe {
            if rc != 0 {
                result = Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    CStr::from_ptr(error).to_string_lossy().into_owned(),
                ));
            }
            sandbox_free_error(error);
        }
    }
    result
}

/// Lower process-wide hard and soft limits. Earlier changes persist on error.
pub fn apply_rlimits(nofile: Option<u64>, core_zero: bool, fsize_zero: bool) -> io::Result<()> {
    for (resource, limit) in [
        (libc::RLIMIT_NOFILE, nofile),
        (libc::RLIMIT_CORE, core_zero.then_some(0)),
        (libc::RLIMIT_FSIZE, fsize_zero.then_some(0)),
    ] {
        let Some(limit) = limit else { continue };
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: current is a writable rlimit for the selected resource.
        crate::retry(|| unsafe { libc::getrlimit(resource, &mut current) })?;
        let limit = libc::rlim_t::try_from(limit).map_err(|_| io::ErrorKind::InvalidInput)?;
        current.rlim_max = current.rlim_max.min(limit);
        current.rlim_cur = current.rlim_cur.min(current.rlim_max);
        // SAFETY: current is initialized and remains live throughout setrlimit.
        crate::retry(|| unsafe { libc::setrlimit(resource, &current) })?;
    }
    Ok(())
}

/// Query macOS `kern.maxfilesperproc`, if available.
#[cfg(target_os = "macos")]
fn macos_maxfilesperproc() -> Option<u64> {
    let mut val: libc::c_int = 0;
    let mut size = size_of_val(&val);
    // SAFETY: `kern.maxfilesperproc` is a static NUL-terminated sysctl name,
    // `val` is writable for `size` bytes, and `newp` is null for a read-only query.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut val).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && size == size_of_val(&val) && val > 0 {
        u64::try_from(val).ok()
    } else {
        None
    }
}

/// Raise the soft `RLIMIT_NOFILE` limit up to `desired`, clamping strictly to
/// `rlim_max` (and `kern.maxfilesperproc` on macOS) and never lowering an
/// already-higher `rlim_cur`.
///
/// Steps down through `[desired, 65_536, 10_240, 8_192, 4_096]` when `setrlimit`
/// returns `EINVAL` (for example XNU's `OPEN_MAX = 10_240` ceiling). Returns
/// the resulting soft `RLIMIT_NOFILE` limit.
pub fn raise_nofile_limit(desired: u64) -> io::Result<u64> {
    const FALLBACKS: [u64; 4] = [65_536, 10_240, 8_192, 4_096];

    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: current is a writable rlimit for RLIMIT_NOFILE.
    crate::retry(|| unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) })?;

    let cur: u64 = current.rlim_cur;
    let max_rlim: u64 = current.rlim_max;
    #[cfg(target_os = "macos")]
    let cap = macos_maxfilesperproc().map_or(max_rlim, |max_proc| max_rlim.min(max_proc));
    #[cfg(not(target_os = "macos"))]
    let cap = max_rlim;

    let top = desired.min(cap);
    if top <= cur {
        return Ok(cur);
    }

    let mut candidates = [0u64; 5];
    let mut count = 0usize;
    for raw in [top, FALLBACKS[0], FALLBACKS[1], FALLBACKS[2], FALLBACKS[3]] {
        let cand = raw.min(top);
        if cand <= cur {
            break;
        }
        if count > 0 && candidates[count - 1] == cand {
            continue;
        }
        candidates[count] = cand;
        count += 1;
    }

    let mut last_einval: Option<io::Error> = None;
    for &cand in &candidates[..count] {
        let rlim_cur = libc::rlim_t::try_from(cand).map_err(|_| io::ErrorKind::InvalidInput)?;
        let next = libc::rlimit {
            rlim_cur,
            rlim_max: current.rlim_max,
        };
        // SAFETY: next is initialized with rlim_cur <= rlim_max and remains live
        // throughout setrlimit.
        match crate::retry(|| unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) }) {
            Ok(_) => {
                let mut updated = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: updated is a writable rlimit for RLIMIT_NOFILE.
                if crate::retry(|| unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut updated) })
                    .is_ok()
                {
                    return Ok(updated.rlim_cur);
                }
                return Ok(cand);
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
                last_einval = Some(err);
            }
            Err(err) => return Err(err),
        }
    }

    #[cfg(target_os = "macos")]
    if cur >= 10_240 && last_einval.is_some() {
        return Ok(cur);
    }

    Err(last_einval.unwrap_or_else(|| io::Error::from(io::ErrorKind::InvalidInput)))
}
