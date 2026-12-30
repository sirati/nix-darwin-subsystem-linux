//! PATH translation ABI. All counts are element counts. Output lengths exclude NUL.
use crate::{
    WcHlHostBindMount,
    container::{validate_c_string_out_args, write_c_string_out},
    ffi_check::*,
};
use std::{ffi::c_char, io, panic, path::Path};
use wc_hl_container::{
    binfmt::mirror::{HlSpec, Mirror, reverse_path},
    host_exec::HostBindMount,
};

#[repr(C)]
pub struct WcHlBinfmtDir {
    pub guest_dir: *const c_char,
    /// NULL preserves this component verbatim.
    pub host_dir: *const c_char,
}
fn errno(e: io::Error) -> i32 {
    -e.raw_os_error().unwrap_or(match e.kind() {
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => libc::EINVAL,
        io::ErrorKind::NotFound => libc::ENOENT,
        _ => libc::EIO,
    })
}
fn guard(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    match panic::catch_unwind(panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => e,
        Err(_) => -libc::EIO,
    }
}
/// NULL mounts with count zero means unrestricted. A non-null empty list denies all.
/// # Safety
/// Inputs and nested strings must remain readable for the call. Arrays contain the
/// indicated counts. Output and length must be writable and disjoint from inputs.
/// Pass NULL and zero for a size query. hl_argv excludes argv[0] and the payload.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_binfmt_translate_path(
    mirror_root: *const c_char,
    trampoline_bin: *const c_char,
    hl_bin: *const c_char,
    hl_argv: *const *const c_char,
    hl_argc: usize,
    dirs: *const WcHlBinfmtDir,
    dir_count: usize,
    mounts: *const WcHlHostBindMount,
    mount_count: usize,
    buf: *mut c_char,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    guard(|| {
        validate_c_string_out_args(buf, cap, out_len)?;
        // SAFETY: caller provides readable strings and counted arrays. Helpers check
        // nullability, alignment, byte limits and UTF-8 before returning views.
        let (root, trampoline, spec, pairs, binds) = unsafe {
            let root = cstr_in(mirror_root, MAX_PATH_LEN)?;
            let trampoline = cstr_in(trampoline_bin, MAX_PATH_LEN)?;
            let bin = cstr_in(hl_bin, MAX_PATH_LEN)?.to_owned();
            let mut args = Vec::new();
            for &arg in slice_in(hl_argv, hl_argc, MAX_LIST_CAP)? {
                args.push(cstr_in(arg, MAX_STR_LEN)?.to_owned())
            }
            let mut pairs = Vec::new();
            for d in slice_in(dirs, dir_count, MAX_LIST_CAP)? {
                pairs.push((
                    cstr_in(d.guest_dir, MAX_PATH_LEN)?,
                    opt_cstr_in(d.host_dir, MAX_PATH_LEN)?.map(Path::new),
                ));
            }
            let mut binds = Vec::new();
            for m in slice_in(mounts, mount_count, MAX_LIST_CAP)? {
                let host = cstr_in(m.host_path, MAX_PATH_LEN)?;
                binds.push(HostBindMount {
                    host_path: host.into(),
                    container_path: opt_cstr_in(m.container_path, MAX_PATH_LEN)?
                        .unwrap_or(host)
                        .into(),
                    read_only: m.read_only != 0,
                    no_exec: m.no_exec != 0,
                });
            }
            (
                root,
                trampoline,
                HlSpec { bin, args },
                pairs,
                (!mounts.is_null()).then_some(binds),
            )
        };
        let mut mirror = Mirror::new(Path::new(root), trampoline, spec, binds).map_err(errno)?;
        let result = mirror.translate_path(&pairs).map_err(errno)?;
        // SAFETY: caller supplies exclusive output storage. Helper checks bounds and overlap.
        unsafe { write_c_string_out(&result, buf, cap, out_len) }
    })
}
/// # Safety
/// Both strings must remain readable. Outputs must be writable and disjoint from
/// inputs. Pass NULL and zero for a size query.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_binfmt_reverse_path(
    mirror_root: *const c_char,
    path_env: *const c_char,
    buf: *mut c_char,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    guard(|| {
        validate_c_string_out_args(buf, cap, out_len)?;
        // SAFETY: caller supplies readable C strings. Both scans are bounded.
        let (root, path) = unsafe {
            (
                cstr_in(mirror_root, MAX_PATH_LEN)?,
                cstr_in(path_env, MAX_STR_LEN)?,
            )
        };
        let result = reverse_path(Path::new(root), path).map_err(errno)?;
        // SAFETY: caller supplies exclusive output storage. Helper checks bounds and overlap.
        unsafe { write_c_string_out(&result, buf, cap, out_len) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::{CStr, CString},
        fs,
        ptr::{null, null_mut},
    };
    #[test]
    fn path_abi_roundtrip() {
        let base = std::env::temp_dir().join(format!("wc-binfmt-ffi-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let host = base.join("bin");
        fs::create_dir(&host).unwrap();
        let root = CString::new(base.join("root").to_str().unwrap()).unwrap();
        let bin = CString::new(host.to_str().unwrap()).unwrap();
        let dirs = [
            WcHlBinfmtDir {
                guest_dir: c"/tools".as_ptr(),
                host_dir: bin.as_ptr(),
            },
            WcHlBinfmtDir {
                guest_dir: c"/mac".as_ptr(),
                host_dir: null(),
            },
        ];
        let argv = [c"--isolated".as_ptr()];
        let translate = |out: &mut [c_char], len: &mut usize, mounts: &[WcHlHostBindMount]| {
            // SAFETY: strings and arrays live through the call and outputs are disjoint.
            unsafe {
                wc_hl_binfmt_translate_path(
                    root.as_ptr(),
                    c"/tramp".as_ptr(),
                    c"/hl".as_ptr(),
                    argv.as_ptr(),
                    argv.len(),
                    dirs.as_ptr(),
                    dirs.len(),
                    if mounts.is_empty() {
                        null()
                    } else {
                        mounts.as_ptr()
                    },
                    mounts.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    len,
                )
            }
        };
        let mut len = 0;
        let mut out = [0; 512];
        let deny = WcHlHostBindMount {
            host_path: bin.as_ptr(),
            container_path: null(),
            read_only: 0,
            no_exec: 1,
            _pad: [0; 6],
        };
        assert_eq!(translate(&mut out, &mut len, &[deny]), -libc::EACCES);
        assert_eq!(translate(&mut out[..2], &mut len, &[]), -libc::ERANGE);
        assert_eq!(translate(&mut out, &mut len, &[]), 0);
        let mut back = [0; 128];
        // SAFETY: successful translation provided a terminated string. Both outputs are exclusive.
        unsafe {
            assert_eq!(CStr::from_ptr(out.as_ptr()).to_bytes().len(), len);
            assert_eq!(
                wc_hl_binfmt_reverse_path(root.as_ptr(), out.as_ptr(), null_mut(), 0, &mut len),
                0
            );
            assert_eq!(len, 11);
            assert_eq!(
                wc_hl_binfmt_reverse_path(
                    root.as_ptr(),
                    out.as_ptr(),
                    back.as_mut_ptr(),
                    back.len(),
                    &mut len
                ),
                0
            );
            assert_eq!(CStr::from_ptr(back.as_ptr()), c"/tools:/mac");
        }
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn rejects_null_and_oversized_inputs() {
        let mut len = 0;
        // SAFETY: intentionally invalid null and count inputs are rejected before dereference.
        unsafe {
            assert_eq!(
                wc_hl_binfmt_reverse_path(null(), null(), null_mut(), 0, &mut len),
                -libc::EINVAL
            );
            assert_eq!(
                wc_hl_binfmt_translate_path(
                    c"/root".as_ptr(),
                    c"/tramp".as_ptr(),
                    c"/hl".as_ptr(),
                    null(),
                    usize::MAX,
                    null(),
                    0,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut len
                ),
                -libc::EINVAL
            );
        }
    }
}
