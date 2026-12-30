#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Native host backing for Hyper Linux. Linux ELF libraries stay in the guest.
//! No guest payload is copied, and no worker or helper process is started.
#![cfg(unix)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

use std::ffi::c_void;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::ptr::NonNull;
use std::{io, panic};
use wc_hl_container::host_exec::{
    HostBindMount, HostExecDecision, HostExecPolicy, HostExecRequest, check_host_exec_policy,
    evaluate_host_exec,
};
pub mod binfmt_ffi;
pub mod container;
pub mod drm;
pub mod ffi_check;
pub mod local_fd;
pub mod prime;

/// One independently owned MAP_SHARED view. Closing or replacing the guest fd
/// cannot revoke this mapping. A fork child imports a duplicated fd, never a pointer.
pub struct Backing {
    fd: OwnedFd,
    base: NonNull<c_void>,
    mapped_len: usize,
    delta: usize,
    offset: u64,
    len: usize,
}

/// Returns true for regular files, and on macOS also for anonymous POSIX
/// shared memory (`shm_open` / `DTYPE_PSXSHM`), whose `fstat()` reports
/// `st_mode & S_IFMT == 0`, `st_dev == 0`, and `st_ino == 0`.
pub(crate) fn is_mappable_file_stat(st: &libc::stat) -> bool {
    let fmt = st.st_mode & libc::S_IFMT;
    if fmt == libc::S_IFREG {
        return true;
    }
    #[cfg(target_os = "macos")]
    if fmt == 0 && st.st_dev == 0 && st.st_ino == 0 {
        return true;
    }
    false
}

impl Backing {
    pub fn map(fd: BorrowedFd<'_>, offset: u64, len: usize, writable: bool) -> io::Result<Self> {
        if len == 0 || offset & 4095 != 0 || offset > i64::MAX as u64 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: sysconf has no pointer arguments or ownership effects.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page < 4096 || !(page as usize).is_power_of_two() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let page = page as usize;
        let delta = (offset % page as u64) as usize;
        let mapped_len = delta
            .checked_add(len)
            .and_then(|n| n.checked_add(page - 1))
            .map(|n| n & !(page - 1))
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        let file_offset = offset - delta as u64;
        let _mapped_end = file_offset
            .checked_add(mapped_len as u64)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        let end = offset
            .checked_add(len as u64)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        let fd = fd.try_clone_to_owned()?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat initializes the supplied writable stat object.
        if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstat succeeded.
        let st = unsafe { st.assume_init() };
        // Mapping devices requires a different, audited import contract.
        // Reject 0-byte files or views whose starting offset is already at/past
        // EOF so mapping never creates a view that deterministically SIGBUSes on
        // the first byte, while still allowing a partial final page to extend to
        // page granularity like Linux.
        let _ = end;
        if !is_mappable_file_stat(&st) || st.st_size <= 0 || offset >= st.st_size as u64 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let prot = libc::PROT_READ | if writable { libc::PROT_WRITE } else { 0 };
        // SAFETY: fd is retained and is a regular file; no fixed address is requested.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapped_len,
                prot,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                file_offset as libc::off_t,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(mapping) = NonNull::new(base) else {
            // SAFETY: mmap succeeded at address zero. Release the entire unused mapping.
            unsafe {
                libc::munmap(base, mapped_len);
            }
            return Err(io::ErrorKind::InvalidData.into());
        };
        Ok(Self {
            fd,
            base: mapping,
            mapped_len,
            delta,
            offset,
            len,
        })
    }

    pub fn info(&self) -> Mapping {
        Mapping {
            base: self.base.as_ptr(),
            mapped_len: self.mapped_len as u64,
            data_offset: self.delta as u64,
            len: self.len as u64,
            file_offset: self.offset,
        }
    }

    pub fn export_fd(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }
}

impl Drop for Backing {
    fn drop(&mut self) {
        // SAFETY: this exact view belongs to this Backing and no other object unmaps it.
        unsafe {
            libc::munmap(self.base.as_ptr(), self.mapped_len);
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Mapping {
    pub base: *mut c_void,
    pub mapped_len: u64,
    pub data_offset: u64,
    pub len: u64,
    pub file_offset: u64,
}

// All exported calls catch panics. Handles and output pointers are caller-owned
// references as specified in include/wc_hyperlinux.h; Rust owns allocation/free.
fn boundary(f: impl FnOnce() -> io::Result<()>) -> i32 {
    match panic::catch_unwind(panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => -e.raw_os_error().unwrap_or(libc::EIO),
        Err(_) => -libc::EIO,
    }
}

/// # Safety
/// `out` and `info` must be aligned, writable, and non-overlapping. `fd` must
/// remain valid during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_backing_map(
    fd: i32,
    offset: u64,
    len: u64,
    writable: i32,
    out: *mut *mut Backing,
    info: *mut Mapping,
) -> i32 {
    if let Err(e) = ffi_check::non_overlapping(out.cast_const(), 1, info.cast_const(), 1) {
        return e;
    }
    // SAFETY: `non_overlapping` proved `out` and `info` are disjoint; `out_mut`
    // checks non-null and alignment, and caller guarantees writable storage.
    let (out_slot, info_slot) = match (unsafe { ffi_check::out_mut(out) }, unsafe {
        ffi_check::out_mut(info)
    }) {
        (Ok(o), Ok(i)) => (o, i),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    *out_slot = std::ptr::null_mut();
    boundary(|| {
        let len =
            usize::try_from(len).map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        // SAFETY: `borrow_fd` rejects `fd < 0` with `-EBADF`; caller guarantees
        // a non-negative `fd` stays open for this call (`Backing::map` clones it).
        let borrowed = unsafe { ffi_check::borrow_fd(fd) }
            .map_err(|e| io::Error::from_raw_os_error(-e))?;
        let b = Box::new(Backing::map(borrowed, offset, len, writable != 0)?);
        *info_slot = b.info();
        *out_slot = Box::into_raw(b);
        Ok(())
    })
}

/// # Safety
/// Handle must be live and exclusively released exactly once, after HVF unmap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_backing_release(handle: *mut Backing) {
    let _ = panic::catch_unwind(|| {
        if !handle.is_null() && handle.is_aligned() {
            // SAFETY: non-null aligned handle; caller transfers the one Box ownership back to Rust.
            drop(unsafe { Box::from_raw(handle) });
        }
    });
}

/// # Safety
/// Handle must be live; output receives an independently owned CLOEXEC fd.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_backing_export_fd(handle: *const Backing, out: *mut i32) -> i32 {
    use std::os::fd::IntoRawFd;
    if let Err(e) = ffi_check::non_overlapping(handle, 1, out.cast_const(), 1) {
        return e;
    }
    // SAFETY: `non_overlapping` proved `handle` and `out` are disjoint; `in_ref`
    // and `out_mut` check non-null and alignment, and caller guarantees valid storage.
    let (backing, out_slot) = match (unsafe { ffi_check::in_ref(handle) }, unsafe {
        ffi_check::out_mut(out)
    }) {
        (Ok(b), Ok(o)) => (b, o),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    boundary(|| {
        *out_slot = backing.export_fd()?.into_raw_fd();
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// macOS native Mach-O host-exec confinement C FFI
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlHostBindMount {
    pub host_path: *const libc::c_char,
    pub container_path: *const libc::c_char,
    pub read_only: u8,
    pub no_exec: u8,
    pub _pad: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlHostExecSpec {
    pub policy: u32,
    pub restriction_flags: u32,
    pub caps: u64,
    pub target_binary: *const libc::c_char,
    pub mounts: *const WcHlHostBindMount,
    pub mounts_count: usize,
    pub unix_sockets: *const *const libc::c_char,
    pub unix_sockets_count: usize,
    pub mach_prefixes: *const *const libc::c_char,
    pub mach_prefixes_count: usize,
}

unsafe fn spec_to_request(spec: *const WcHlHostExecSpec) -> Result<HostExecRequest, i32> {
    // SAFETY: caller guarantees `spec` is valid for the call; `in_ref` checks
    // non-null and alignment.
    let s = unsafe { ffi_check::in_ref(spec)? };
    let policy = HostExecPolicy::from_u32(s.policy)?;
    // SAFETY: caller guarantees non-null `target_binary` is a valid C string;
    // `opt_cstr_in` bounds the scan to `MAX_PATH_LEN`.
    let target_binary = unsafe { ffi_check::opt_cstr_in(s.target_binary, ffi_check::MAX_PATH_LEN)? }
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    let mut req = HostExecRequest::from_flags(policy, s.restriction_flags, s.caps, target_binary);

    // SAFETY: caller guarantees `s.mounts` points to `s.mounts_count` readable entries;
    // `slice_in` verifies non-null, alignment, and bounded length.
    let mounts = unsafe { ffi_check::slice_in(s.mounts, s.mounts_count, ffi_check::MAX_LIST_CAP)? };
    req.bind_mounts.reserve(mounts.len());
    for m in mounts {
        // SAFETY: caller guarantees `m.host_path` is a valid C string.
        let host_path =
            unsafe { ffi_check::cstr_in(m.host_path, ffi_check::MAX_PATH_LEN)? }.to_string();
        // SAFETY: caller guarantees `m.container_path` is null or a valid C string.
        let container_path =
            match unsafe { ffi_check::opt_cstr_in(m.container_path, ffi_check::MAX_PATH_LEN)? } {
                Some(p) => p.to_string(),
                None => host_path.clone(),
            };
        req.bind_mounts.push(HostBindMount {
            host_path,
            container_path,
            read_only: m.read_only != 0,
            no_exec: m.no_exec != 0,
        });
    }

    // SAFETY: caller guarantees `s.unix_sockets` points to `s.unix_sockets_count`
    // valid C string pointers; `slice_in` verifies non-null, alignment, and bounds.
    let sockets = unsafe {
        ffi_check::slice_in(
            s.unix_sockets,
            s.unix_sockets_count,
            ffi_check::MAX_LIST_CAP,
        )?
    };
    req.allowed_unix_sockets.reserve(sockets.len());
    for &ptr in sockets {
        // SAFETY: caller guarantees each socket entry is a valid C string.
        req.allowed_unix_sockets
            .push(unsafe { ffi_check::cstr_in(ptr, ffi_check::MAX_PATH_LEN)? }.to_string());
    }

    // SAFETY: caller guarantees `s.mach_prefixes` points to `s.mach_prefixes_count`
    // valid C string pointers; `slice_in` verifies non-null, alignment, and bounds.
    let mach_prefixes = unsafe {
        ffi_check::slice_in(
            s.mach_prefixes,
            s.mach_prefixes_count,
            ffi_check::MAX_LIST_CAP,
        )?
    };
    req.allowed_mach_service_prefixes
        .reserve(mach_prefixes.len());
    for &ptr in mach_prefixes {
        // SAFETY: caller guarantees each mach prefix entry is a valid C string.
        req.allowed_mach_service_prefixes
            .push(unsafe { ffi_check::cstr_in(ptr, ffi_check::MAX_STR_LEN)? }.to_string());
    }

    Ok(req)
}

/// Evaluate the macOS host-exec policy gate for `spec`.
///
/// Returns:
/// - `1` (`WC_HL_HOST_EXEC_SANDBOXED`): permitted only with Seatbelt profile
///   (fetch via `wc_hl_host_exec_sbpl` and apply in pre-exec Mach-O child path)
/// - `2` (`WC_HL_HOST_EXEC_UNRESTRICTED`): permitted without Seatbelt profile
/// - `-EPERM`: refused by policy or dropped `WC_HL_CAP_MACOS_EXEC`
/// - `-EINVAL`: invalid `spec`
///
/// # Safety
/// `spec` and any non-empty array pointers inside it must be valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_host_exec_check(spec: *const WcHlHostExecSpec) -> i32 {
    match panic::catch_unwind(panic::AssertUnwindSafe(|| {
        // SAFETY: caller guarantees `spec` and referenced pointers are readable for the call.
        let req = unsafe { spec_to_request(spec) }?;
        let policy = check_host_exec_policy(&req)?;
        Ok::<i32, i32>(policy as i32)
    })) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => e,
        Err(_) => -libc::EIO,
    }
}

/// Evaluate the macOS host-exec policy gate and generate a NUL-terminated
/// Seatbelt SBPL profile into `buf`.
///
/// - Returns `-EPERM` if refused by policy or dropped `WC_HL_CAP_MACOS_EXEC`.
/// - For `WC_HL_HOST_EXEC_UNRESTRICTED`, writes `*out_len = 0` (and empty C
///   string if `buf != NULL && cap > 0`) and returns `0`.
/// - For `WC_HL_HOST_EXEC_SANDBOXED`:
///   - If `buf == NULL && cap == 0`, writes the required byte length (excluding
///     NUL) into `*out_len` and returns `0`.
///   - If `cap <= sbpl.len()`, writes the required length into `*out_len` and
///     returns `-ERANGE` (never returns a truncated Seatbelt profile).
///   - Otherwise writes NUL-terminated SBPL into `buf`, sets `*out_len`, and
///     returns `0`.
///
/// # Safety
/// `spec` and any referenced arrays/strings must be readable; `out_len` must be
/// writable; `buf` must have `cap` writable bytes when non-NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_host_exec_sbpl(
    spec: *const WcHlHostExecSpec,
    buf: *mut libc::c_char,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    match panic::catch_unwind(panic::AssertUnwindSafe(|| {
        container::validate_c_string_out_args(buf, cap, out_len)?;
        // SAFETY: caller guarantees `spec` and referenced pointers are readable for the call.
        let req = unsafe { spec_to_request(spec) }?;
        match evaluate_host_exec(&req)? {
            HostExecDecision::AllowUnrestricted => {
                // SAFETY: caller guarantees `buf` (when non-null) and `out_len` are writable.
                unsafe { container::write_c_string_out("", buf, cap, out_len) }
            }
            HostExecDecision::AllowSandboxed { sbpl, .. } => {
                // SAFETY: caller guarantees `buf` (when non-null) and `out_len` are writable.
                unsafe { container::write_c_string_out(&sbpl, buf, cap, out_len) }
            }
        }
    })) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => e,
        Err(_) => -libc::EIO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::fs::OpenOptions;
    use std::os::fd::AsFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn independent_shared_views_survive_descriptor_close_and_unlink() {
        let path = std::env::temp_dir().join(format!("wc-hl-{}", std::process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.set_len(65536).unwrap();
        let a = Backing::map(file.as_fd(), 4096, 8192, true).unwrap();
        let inherited = a.export_fd().unwrap();
        let b = Backing::map(inherited.as_fd(), 4096, 8192, true).unwrap();
        drop(file);
        drop(inherited);
        std::fs::remove_file(path).unwrap();
        fn at(b: &Backing) -> &AtomicU32 {
            // SAFETY: `b` owns an aligned 8192-byte shared mapping; offset 0 is 4-byte aligned.
            unsafe {
                &*((b.info().base as *mut u8).add(b.info().data_offset as usize)
                    as *const AtomicU32)
            }
        }
        at(&a).store(0x1234, Ordering::Release);
        assert_eq!(at(&b).load(Ordering::Acquire), 0x1234);
        drop(a);
        at(&b).store(0xabcd, Ordering::Release);
        assert_eq!(at(&b).load(Ordering::Acquire), 0xabcd);
    }

    #[test]
    fn ffi_rejects_invalid_extents_and_initializes_failed_handle() {
        let mut handle = std::ptr::dangling_mut::<Backing>();
        let mut info = Mapping {
            base: std::ptr::null_mut(),
            mapped_len: 0,
            data_offset: 0,
            len: 0,
            file_offset: 0,
        };
        assert_eq!(
            // SAFETY: `handle` and `info` are valid disjoint writable out pointers; `-1` is rejected.
            unsafe { wc_hl_backing_map(-1, 0, 4096, 1, &mut handle, &mut info) },
            -libc::EBADF
        );
        assert!(handle.is_null());
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(Backing::map(file.as_fd(), 0, 4096, true).is_err());
        assert!(Backing::map(file.as_fd(), u64::MAX, 4096, true).is_err());
    }

    #[test]
    fn view_may_extend_past_eof_like_linux() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("wc-hl-eof-{}", std::process::id()));
        let mut file = OpenOptions::new().read(true).write(true).create_new(true)
            .mode(0o600).open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file.write_all(b"8 bytes!").unwrap();
        let view = Backing::map(file.as_fd(), 0, 4096, true).unwrap();
        let info = view.info();
        // SAFETY: `view` keeps the 4096-byte shared mapping alive for the slice's lifetime.
        let bytes = unsafe {
            std::slice::from_raw_parts((info.base as *const u8).add(info.data_offset as usize), 4096)
        };
        assert_eq!(&bytes[..8], b"8 bytes!");
        assert!(bytes[8..].iter().all(|b| *b == 0));
    }

    #[test]
    fn backing_map_rejects_zero_byte_and_past_eof_offset() {
        let path = std::env::temp_dir().join(format!("wc-hl-zero-{}", std::process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            Backing::map(file.as_fd(), 0, 4096, true)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EINVAL)
        );
        file.set_len(4096).unwrap();
        assert_eq!(
            Backing::map(file.as_fd(), 4096, 4096, true)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EINVAL)
        );
    }

    #[test]
    fn ffi_host_exec_policy_and_sbpl_roundtrip() {
        use std::ffi::CString;
        use wc_hl_container::host_exec::{
            RESTRICT_NET_ISOLATED, RESTRICT_NON_INITIAL_NS, RESTRICT_SECCOMP_ACTIVE,
            RESTRICT_SECCOMP_NO_EXEC, RESTRICT_SECCOMP_NO_FORK, WC_HL_CAP_MACOS_EXEC,
        };

        let target = CString::new("/opt/tools/bin/helper").unwrap();
        let rw_host = CString::new("/srv/box/work").unwrap();
        let rw_ctr = CString::new("/work").unwrap();
        let ro_host = CString::new("/srv/box/work/readonly (1)").unwrap();
        let ro_ctr = CString::new("/work/readonly").unwrap();
        let sock = CString::new("/tmp/wc/wayland-0").unwrap();
        let mach = CString::new("org.waycompose.").unwrap();

        let mounts = [
            WcHlHostBindMount {
                host_path: rw_host.as_ptr(),
                container_path: rw_ctr.as_ptr(),
                read_only: 0,
                no_exec: 0,
                _pad: [0; 6],
            },
            WcHlHostBindMount {
                host_path: ro_host.as_ptr(),
                container_path: ro_ctr.as_ptr(),
                read_only: 1,
                no_exec: 1,
                _pad: [0; 6],
            },
        ];
        let sockets = [sock.as_ptr()];
        let mach_prefixes = [mach.as_ptr()];

        // 1. Denied when restricted -> -EPERM
        let mut spec = WcHlHostExecSpec {
            policy: HostExecPolicy::Denied as u32,
            restriction_flags: RESTRICT_NON_INITIAL_NS | RESTRICT_SECCOMP_ACTIVE,
            caps: WC_HL_CAP_MACOS_EXEC,
            target_binary: target.as_ptr(),
            mounts: mounts.as_ptr(),
            mounts_count: mounts.len(),
            unix_sockets: sockets.as_ptr(),
            unix_sockets_count: sockets.len(),
            mach_prefixes: mach_prefixes.as_ptr(),
            mach_prefixes_count: mach_prefixes.len(),
        };
        // SAFETY: `spec` and all referenced arrays/C strings are live for the call.
        assert_eq!(unsafe { wc_hl_host_exec_check(&spec) }, -libc::EPERM);
        let mut out_len = 999usize;
        assert_eq!(
            // SAFETY: `spec` is valid and `out_len` is writable; null `buf` with `cap == 0` queries size.
            unsafe { wc_hl_host_exec_sbpl(&spec, std::ptr::null_mut(), 0, &mut out_len) },
            -libc::EPERM
        );

        // 2. Sandboxed with dropped cap -> -EPERM
        spec.policy = HostExecPolicy::Sandboxed as u32;
        spec.caps = 0;
        // SAFETY: `spec` and referenced pointers are valid.
        assert_eq!(unsafe { wc_hl_host_exec_check(&spec) }, -libc::EPERM);

        // 3. Sandboxed with cap held -> size query, ERANGE check, full NUL-terminated SBPL
        spec.caps = WC_HL_CAP_MACOS_EXEC;
        spec.restriction_flags =
            RESTRICT_NON_INITIAL_NS | RESTRICT_SECCOMP_NO_FORK | RESTRICT_SECCOMP_NO_EXEC;
        assert_eq!(
            // SAFETY: `spec` and referenced pointers are valid.
            unsafe { wc_hl_host_exec_check(&spec) },
            HostExecPolicy::Sandboxed as i32
        );
        out_len = 0;
        assert_eq!(
            // SAFETY: `spec` is valid and `out_len` is writable.
            unsafe { wc_hl_host_exec_sbpl(&spec, std::ptr::null_mut(), 0, &mut out_len) },
            0
        );
        assert!(out_len > 64);

        // Buffer too small (exact len without room for NUL) -> -ERANGE
        let mut small = vec![0 as libc::c_char; out_len];
        let mut needed = 0usize;
        assert_eq!(
            // SAFETY: `small` and `needed` are valid disjoint writable buffers.
            unsafe { wc_hl_host_exec_sbpl(&spec, small.as_mut_ptr(), small.len(), &mut needed) },
            -libc::ERANGE
        );
        assert_eq!(needed, out_len);

        // Full buffer -> NUL-terminated SBPL matching restrictions
        let mut full = vec![0 as libc::c_char; out_len + 1];
        let mut written = 0usize;
        assert_eq!(
            // SAFETY: `full` and `written` are valid disjoint writable buffers.
            unsafe { wc_hl_host_exec_sbpl(&spec, full.as_mut_ptr(), full.len(), &mut written) },
            0
        );
        assert_eq!(written, out_len);
        // SAFETY: `wc_hl_host_exec_sbpl` wrote a NUL-terminated UTF-8 string into `full`.
        let sbpl = unsafe { CStr::from_ptr(full.as_ptr()) }.to_str().unwrap();
        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
        assert!(sbpl.contains("(deny process-fork)"));
        assert!(sbpl.contains("(allow process-exec (literal \"/opt/tools/bin/helper\"))"));
        assert!(!sbpl.contains("(allow process-exec (subpath \"/srv/box/work\"))"));
        assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/srv/box/work\"))"));
        assert!(sbpl.contains("(deny file-write* (subpath \"/srv/box/work/readonly (1)\"))"));
        assert!(sbpl.contains("path-literal \"/tmp/wc/wayland-0\""));
        assert!(sbpl.contains("global-name-prefix \"org.waycompose.\""));

        // 4. Network-isolated removes AF_UNIX socket allow
        spec.restriction_flags |= RESTRICT_NET_ISOLATED;
        let mut net_len = 0usize;
        assert_eq!(
            // SAFETY: `spec` is valid and `net_len` is writable.
            unsafe { wc_hl_host_exec_sbpl(&spec, std::ptr::null_mut(), 0, &mut net_len) },
            0
        );
        let mut net_buf = vec![0 as libc::c_char; net_len + 1];
        assert_eq!(
            // SAFETY: `net_buf` and `net_len` are valid disjoint writable buffers.
            unsafe {
                wc_hl_host_exec_sbpl(&spec, net_buf.as_mut_ptr(), net_buf.len(), &mut net_len)
            },
            0
        );
        // SAFETY: `wc_hl_host_exec_sbpl` wrote a NUL-terminated UTF-8 string into `net_buf`.
        let net_sbpl = unsafe { CStr::from_ptr(net_buf.as_ptr()) }.to_str().unwrap();
        assert!(!net_sbpl.contains("unix-socket"));

        // 5. Unrestricted -> allows without SBPL (out_len == 0)
        spec.policy = HostExecPolicy::Unrestricted as u32;
        assert_eq!(
            // SAFETY: `spec` is valid.
            unsafe { wc_hl_host_exec_check(&spec) },
            HostExecPolicy::Unrestricted as i32
        );
        let mut ulen = 99usize;
        let mut ubuf = [b'X' as libc::c_char; 8];
        assert_eq!(
            // SAFETY: `ubuf` and `ulen` are valid disjoint writable buffers.
            unsafe { wc_hl_host_exec_sbpl(&spec, ubuf.as_mut_ptr(), ubuf.len(), &mut ulen) },
            0
        );
        assert_eq!(ulen, 0);
        assert_eq!(ubuf[0], 0);

        // 6. Invalid policy & NULL spec -> -EINVAL
        // SAFETY: null `spec` is rejected before dereference.
        assert_eq!(unsafe { wc_hl_host_exec_check(std::ptr::null()) }, -libc::EINVAL);
        spec.policy = 77;
        // SAFETY: `spec` is valid; invalid policy enum value returns -EINVAL.
        assert_eq!(unsafe { wc_hl_host_exec_check(&spec) }, -libc::EINVAL);
    }

    #[test]
    fn ffi_container_daemon_host_exec_and_native_child_roundtrip() {
        use std::ffi::CString;
        use std::time::{SystemTime, UNIX_EPOCH};
        use wc_hl_container::client::ContainerClient;
        use wc_hl_container::daemon::ContainerDaemon;
        use wc_hl_container::host_exec::HostExecConfig;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!(
            "wc-hl-ffi-host-exec-{}-{nanos}.sock",
            std::process::id()
        ));
        let daemon = ContainerDaemon::spawn("ffi-test".into(), sock_path.clone()).unwrap();

        // Configure daemon policy via a separate admin client
        let mut admin = ContainerClient::connect(&sock_path).unwrap();
        let c_sock = CString::new(sock_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_sock` is a valid NUL-terminated CString.
        assert_eq!(unsafe { container::wc_hl_container_connect(c_sock.as_ptr()) }, 1);

        let comm = CString::new("init").unwrap();
        let exe = CString::new("/sbin/init").unwrap();
        // SAFETY: `comm` and `exe` are valid NUL-terminated CStrings.
        let vpid = unsafe {
            container::wc_hl_container_register(4242, 0, 0, comm.as_ptr(), exe.as_ptr())
        };
        assert_eq!(vpid, 1);

        let target = CString::new("/usr/bin/true").unwrap();
        // Default Denied -> -EPERM
        assert_eq!(
            // SAFETY: `target` is a valid NUL-terminated CString.
            unsafe { container::wc_hl_container_host_exec_check(vpid, target.as_ptr()) },
            -libc::EPERM
        );

        // Enable Sandboxed policy on daemon
        admin
            .set_host_exec_config(&HostExecConfig {
                policy: HostExecPolicy::Sandboxed,
                allow_host_exec: true,
                bind_mounts: vec![HostBindMount {
                    host_path: "/srv/shared".into(),
                    container_path: "/shared".into(),
                    read_only: true,
                    no_exec: false,
                }],
                network_isolated: true,
                allowed_unix_sockets: vec![],
                allowed_mach_service_prefixes: vec![],
                ..Default::default()
            })
            .unwrap();

        assert_eq!(
            // SAFETY: `target` is a valid NUL-terminated CString.
            unsafe { container::wc_hl_container_host_exec_check(vpid, target.as_ptr()) },
            HostExecPolicy::Sandboxed as i32
        );
        let mut len = 0usize;
        assert_eq!(
            // SAFETY: `target` is a valid CString and `len` is writable.
            unsafe {
                container::wc_hl_container_host_exec_sbpl(
                    vpid,
                    target.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    &mut len,
                )
            },
            0
        );
        let mut buf = vec![0 as libc::c_char; len + 1];
        assert_eq!(
            // SAFETY: `buf` and `len` are valid disjoint writable buffers.
            unsafe {
                container::wc_hl_container_host_exec_sbpl(
                    vpid,
                    target.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut len,
                )
            },
            0
        );
        // SAFETY: `wc_hl_container_host_exec_sbpl` wrote a NUL-terminated UTF-8 string into `buf`.
        let sbpl = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap();
        assert!(sbpl.contains("(allow file-read* (subpath \"/srv/shared\"))"));
        assert!(sbpl.contains("(deny file-write* (subpath \"/srv/shared\"))"));

        // Register native Mach-O child and verify cgroup.kill collects its host PID
        let child_comm = CString::new("macos-helper").unwrap();
        // SAFETY: `child_comm` and `target` are valid NUL-terminated CStrings.
        let child_vpid = unsafe {
            container::wc_hl_container_register_native_child(
                vpid,
                7777,
                child_comm.as_ptr(),
                target.as_ptr(),
            )
        };
        assert!(child_vpid > 1);
        assert_eq!(container::wc_hl_container_resolve_pid(child_vpid), 7777);

        // Drop capability on vpid -> subsequent check returns -EPERM
        assert_eq!(container::wc_hl_container_host_exec_drop_cap(vpid), 0);
        assert_eq!(
            // SAFETY: `target` is a valid NUL-terminated CString.
            unsafe { container::wc_hl_container_host_exec_check(vpid, target.as_ptr()) },
            -libc::EPERM
        );

        container::wc_hl_container_disconnect();
        drop(admin);
        daemon.stop();
    }
}
