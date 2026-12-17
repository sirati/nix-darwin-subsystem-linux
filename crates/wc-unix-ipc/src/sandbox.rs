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
