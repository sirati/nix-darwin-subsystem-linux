#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! HyperLinux virtual DRM, KMS and buffer exchange.
#![cfg(unix)]
pub mod cuse;
pub mod drm;
pub mod kms;
pub mod native_prime;
pub mod relay_api;
pub mod token_wire;
#[cfg(target_os = "linux")]
pub mod token;
#[cfg(all(test, target_os = "linux"))]
mod relay;

// Callers validate the enclosing record length before reading fixed-width fields.
fn field<const N: usize>(record: &[u8], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&record[offset..offset + N]);
    bytes
}

/// Default target soft `RLIMIT_NOFILE` for `sv-drm` daemons.
pub const DEFAULT_NOFILE_TARGET: u64 = 65_536;

#[cfg(unix)]
#[inline]
#[allow(clippy::unnecessary_cast)]
fn rlim_to_u64(v: libc::rlim_t) -> u64 {
    v as u64
}

#[cfg(unix)]
#[inline]
#[allow(clippy::useless_conversion)]
fn u64_to_rlim(v: u64) -> libc::rlim_t {
    v.try_into().unwrap_or(libc::rlim_t::MAX)
}

/// Raise the soft `RLIMIT_NOFILE` limit up to `desired`, clamped by `rlim_max`
/// and (on macOS) `kern.maxfilesperproc` with a stepped fallback through
/// `OPEN_MAX`. Never lowers an already-higher soft limit.
#[cfg(unix)]
pub fn raise_nofile_limit(desired: u64) -> std::io::Result<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid writable `libc::rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let cur = rlim_to_u64(lim.rlim_cur);
    if cur >= desired {
        return Ok(cur);
    }
    let cap = if lim.rlim_max == libc::RLIM_INFINITY {
        desired
    } else {
        desired.min(rlim_to_u64(lim.rlim_max))
    };
    if cap <= cur {
        return Ok(cur);
    }
    #[cfg(target_os = "macos")]
    {
        let mut cap = cap;
        let mut max_proc: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&max_proc);
        // SAFETY: valid NUL-terminated sysctl name and writable out buffer.
        if unsafe {
            libc::sysctlbyname(
                c"kern.maxfilesperproc".as_ptr(),
                (&mut max_proc as *mut libc::c_int).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } == 0
            && max_proc > 0
        {
            cap = cap.min(max_proc as u64);
        }
        if cap <= cur {
            return Ok(cur);
        }
        let mut last_err = None;
        for candidate in [cap, 65_536, 10_240, 8_192, 4_096] {
            if candidate > cap || candidate <= cur {
                continue;
            }
            lim.rlim_cur = u64_to_rlim(candidate);
            // SAFETY: `lim` holds valid `RLIMIT_NOFILE` bounds.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } == 0 {
                return Ok(candidate);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                last_err = Some(err);
                continue;
            }
            return Err(err);
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(cur),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        lim.rlim_cur = u64_to_rlim(cap);
        // SAFETY: `lim` holds valid `RLIMIT_NOFILE` bounds (`cap <= rlim_max`).
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(cap)
    }
}

#[cfg(all(test, unix))]
mod rlimit_tests {
    use super::{raise_nofile_limit, rlim_to_u64, u64_to_rlim};

    fn current_nofile() -> (u64, u64) {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            // SAFETY: valid writable `rlimit`.
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) },
            0
        );
        (rlim_to_u64(lim.rlim_cur), rlim_to_u64(lim.rlim_max))
    }

    #[test]
    fn raise_nofile_limit_never_lowers_and_raises_lowered_soft_limit_in_child() {
        let (orig_cur, orig_max) = current_nofile();
        // Calling with a smaller desired target must never lower `rlim_cur`.
        let kept = raise_nofile_limit(64).unwrap();
        assert_eq!(kept, orig_cur);
        assert_eq!(current_nofile().0, orig_cur);

        // Verify raising a lowered soft limit (256 -> >=4096 when hard permits)
        // in an isolated child process so we do not perturb sibling tests.
        let mut pipe = [0i32; 2];
        // SAFETY: valid 2-int pipe array.
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        // SAFETY: child only updates its own RLIMIT_NOFILE, runs raise_nofile_limit,
        // writes the resulting u64, and calls `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: child closes read end, lowers soft limit, raises via helper, writes result.
            unsafe {
                libc::close(pipe[0]);
                let mut lim = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
                    libc::_exit(2);
                }
                let lowered = 256u64.min(rlim_to_u64(lim.rlim_max));
                lim.rlim_cur = u64_to_rlim(lowered);
                if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                    libc::_exit(3);
                }
                let got = match raise_nofile_limit(65_536) {
                    Ok(v) => v,
                    Err(_) => libc::_exit(4),
                };
                let bytes = got.to_ne_bytes();
                let n = libc::write(pipe[1], bytes.as_ptr().cast(), bytes.len());
                libc::close(pipe[1]);
                libc::_exit(if n == bytes.len() as isize { 0 } else { 5 });
            }
        }
        // SAFETY: parent closes write end, reads u64 result, waits for child.
        unsafe { libc::close(pipe[1]) };
        let mut buf = [0u8; 8];
        let mut off = 0;
        while off < buf.len() {
            // SAFETY: bounded read into `buf`.
            let n = unsafe { libc::read(pipe[0], buf[off..].as_mut_ptr().cast(), buf.len() - off) };
            assert!(n > 0, "child pipe read failed");
            off += n as usize;
        }
        // SAFETY: closing read end and reaping child.
        unsafe { libc::close(pipe[0]) };
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child failed with status {status}"
        );
        let raised = u64::from_ne_bytes(buf);
        let expected_min = if orig_max == rlim_to_u64(libc::RLIM_INFINITY) {
            4096
        } else {
            4096u64.min(orig_max)
        };
        assert!(
            raised >= expected_min,
            "expected raised RLIMIT_NOFILE >= {expected_min}, got {raised} (hard={orig_max})"
        );
    }
}
