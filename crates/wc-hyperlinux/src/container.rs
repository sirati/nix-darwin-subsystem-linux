//! Panic-safe C ABI passthrough from Hyper Linux (`hl`) into `wc-hl-container`:
//! - Seccomp classic BPF validation & evaluation (`wc_hl_bpf_*`)
//! - Container manager daemon RPC (`wc_hl_container_*`, `wc_hl_cgroup_*`,
//!   `wc_hl_proc_*`)
//! - Cross-box `eventfd` (`wc_hl_eventfd_*`)

use std::os::fd::{AsRawFd, IntoRawFd};
use std::panic;
use std::path::Path;
#[cfg(not(test))]
use std::sync::{Mutex, OnceLock};

use wc_hl_container::binder::{BinderDomain, BinderLooperOp, MAX_BINDER_OFFSETS};
use wc_hl_container::cgroup::VfsEntryKind;
use wc_hl_container::client::ContainerClient;
use wc_hl_container::drm::probe_transfer_fd;
use wc_hl_container::evdev::EvdevKind;
use wc_hl_container::eventfd::CrossEventFd;
use wc_hl_container::host_exec::{HostExecDecision, HostExecPolicy};
use wc_hl_container::protocol::{MAX_FDS_PER_MSG, MAX_FRAME_LEN};
use wc_hl_container::seccomp::{self, SECCOMP_MAX_INSNS, SeccompData, SockFilter};

use crate::ffi_check;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlBindEntry {
    pub guest_path: [libc::c_char; 4096],
    pub host_path: [libc::c_char; 4096],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlDirEntry {
    pub ino: u64,
    pub is_dir: u8,
    pub name: [libc::c_char; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlBinderRecv {
    pub is_reply: u8,
    pub sender_vpid: i32,
    pub sender_uid: u32,
    pub target_ptr: u64,
    pub cookie: u64,
    pub code: u32,
    pub flags: u32,
    pub payload_len: usize,
    pub offsets_count: usize,
    pub fds_count: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WcHlBinderRefEvent {
    pub binder_ptr: u64,
    pub cookie: u64,
    pub strong: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WcHlBinderRecvV2 {
    pub kind: u8,
    pub is_reply: u8,
    pub has_more: u8,
    pub spawn_looper: u8,
    pub sender_vpid: i32,
    pub sender_uid: u32,
    pub code: u32,
    pub flags: u32,
    pub _pad: u32,
    pub target_ptr: u64,
    pub cookie: u64,
    pub death_cookie: u64,
    pub payload_len: usize,
    pub offsets_count: usize,
    pub sg_len: usize,
    pub fds_count: usize,
    pub ref_events_count: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlVfsStat {
    pub ino: u64,
    pub is_dir: i32,
    pub mode: u32,
    pub size: u64,
    pub nlink: u64,
}

fn guard_i32(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    match panic::catch_unwind(panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => e,
        Err(_) => -libc::EIO,
    }
}

// ---------------------------------------------------------------------------
// Seccomp BPF passthrough (replaces C hl_seccomp_bpf.c)
// ---------------------------------------------------------------------------

/// # Safety
/// `insns` must point to `len` readable `SockFilter` structs when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_bpf_validate(insns: *const SockFilter, len: usize) -> i32 {
    if len == 0 {
        return -1;
    }
    // SAFETY: caller guarantees `insns` points to `len` readable `SockFilter`s;
    // `slice_in` validates non-null, alignment, and `<= SECCOMP_MAX_INSNS`.
    let Ok(slice) = (unsafe { ffi_check::slice_in(insns, len, SECCOMP_MAX_INSNS) }) else {
        return -1;
    };
    panic::catch_unwind(|| match seccomp::validate(slice) {
        Ok(()) => 0,
        Err(_) => -1,
    })
    .unwrap_or(-1)
}

/// # Safety
/// `insns` must be a previously validated BPF program of `len` instructions and
/// `data` must point to a readable `SeccompData`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_bpf_run(
    insns: *const SockFilter,
    len: usize,
    data: *const SeccompData,
) -> u32 {
    if len == 0 {
        return 0;
    }
    // SAFETY: caller guarantees `insns` points to `len` readable `SockFilter`s
    // and `data` points to a readable `SeccompData`; helpers check null/alignment/bounds.
    let (Ok(slice), Ok(d)) = (
        unsafe { ffi_check::slice_in(insns, len, SECCOMP_MAX_INSNS) },
        unsafe { ffi_check::in_ref(data) },
    ) else {
        return 0;
    };
    panic::catch_unwind(|| seccomp::run(slice, d)).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_seccomp_action_avail(action: u32) -> i32 {
    if seccomp::action_available(action) {
        0
    } else {
        -95 /* EOPNOTSUPP */
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_seccomp_normalize(val: u32) -> u32 {
    seccomp::normalize_action(val)
}

// ---------------------------------------------------------------------------
// Process-wide container manager connection (one daemon per isolated container)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
static CLIENT: OnceLock<Mutex<Option<ContainerClient>>> = OnceLock::new();

#[cfg(not(test))]
fn client_cell() -> &'static Mutex<Option<ContainerClient>> {
    CLIENT.get_or_init(|| Mutex::new(None))
}

#[cfg(test)]
thread_local! {
    static TEST_CLIENT: std::cell::RefCell<Option<ContainerClient>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn is_connected() -> bool {
    #[cfg(not(test))]
    {
        client_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
    #[cfg(test)]
    {
        TEST_CLIENT.with(|c| c.borrow().is_some())
    }
}

pub(crate) fn with_client<T>(f: impl FnOnce(&mut ContainerClient) -> Result<T, i32>) -> Result<T, i32> {
    #[cfg(not(test))]
    {
        let mut guard = client_cell().lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = guard.as_mut() else {
            return Err(-libc::ENOTCONN);
        };
        f(c)
    }
    #[cfg(test)]
    {
        TEST_CLIENT.with(|cell| {
            let mut guard = cell.borrow_mut();
            let Some(c) = guard.as_mut() else {
                return Err(-libc::ENOTCONN);
            };
            f(c)
        })
    }
}

/// Connect this `hl` process to the container manager daemon. If `socket_path`
/// is NULL, reads `HL_CONTAINER_SOCKET` from the environment; returns 0 if
/// unset (standalone mode) or 1 when connected.
///
/// # Safety
/// `socket_path` must be NULL or a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_connect(socket_path: *const libc::c_char) -> i32 {
    guard_i32(|| {
        // SAFETY: caller passes null or a valid NUL-terminated path string.
        let path_str = match unsafe { ffi_check::opt_cstr_in(socket_path, ffi_check::MAX_PATH_LEN)? }
        {
            Some(s) => s.to_string(),
            None => match std::env::var("HL_CONTAINER_SOCKET") {
                Ok(v) if !v.is_empty() => v,
                _ => return Ok(0),
            },
        };
        let client = ContainerClient::connect(Path::new(&path_str))
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::ECONNREFUSED))?;
        #[cfg(not(test))]
        {
            let mut guard = client_cell().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(client);
        }
        #[cfg(test)]
        {
            TEST_CLIENT.with(|cell| {
                *cell.borrow_mut() = Some(client);
            });
        }
        Ok(1)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_is_connected() -> i32 {
    panic::catch_unwind(|| i32::from(is_connected())).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_disconnect() {
    let _ = panic::catch_unwind(|| {
        #[cfg(not(test))]
        {
            let mut guard = client_cell().lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        #[cfg(test)]
        {
            TEST_CLIENT.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    });
}

/// # Safety
/// `comm` and `exe` must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_register(
    host_pid: i32,
    parent_vpid: i32,
    clone_flags: u64,
    comm: *const libc::c_char,
    exe: *const libc::c_char,
) -> i32 {
    if host_pid <= 0 {
        return -libc::EINVAL;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `comm` and `exe` are valid NUL-terminated C strings.
        let comm = unsafe { ffi_check::cstr_in(comm, ffi_check::MAX_STR_LEN)? };
        // SAFETY: caller guarantees `exe` is a valid NUL-terminated C string.
        let exe = unsafe { ffi_check::cstr_in(exe, ffi_check::MAX_PATH_LEN)? };
        let parent = if parent_vpid > 0 {
            Some(parent_vpid)
        } else {
            None
        };
        with_client(|c| c.register_process(host_pid, parent, clone_flags, comm, exe, &[]))
    })
}

/// # Safety
/// `comm` and `exe` must be valid C strings; when `argc > 0`, `argv` must point
/// to `argc` valid C string pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_update_exec(
    vpid: i32,
    comm: *const libc::c_char,
    exe: *const libc::c_char,
    argv: *const *const libc::c_char,
    argc: usize,
) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `comm` is a valid NUL-terminated C string.
        let comm = unsafe { ffi_check::cstr_in(comm, ffi_check::MAX_STR_LEN)? };
        // SAFETY: caller guarantees `exe` is a valid NUL-terminated C string.
        let exe = unsafe { ffi_check::cstr_in(exe, ffi_check::MAX_PATH_LEN)? };
        let count = argc.min(256);
        // SAFETY: caller guarantees `argv` points to `count` aligned pointers when `count > 0`.
        let slice = unsafe { ffi_check::slice_in(argv, count, 256)? };
        let mut cmdline = Vec::with_capacity(slice.len());
        for &ptr in slice {
            // SAFETY: each non-null entry in `argv` is a caller-provided C string.
            if let Ok(Some(s)) = unsafe { ffi_check::opt_cstr_in(ptr, ffi_check::MAX_STR_LEN) } {
                cmdline.push(s.to_string());
            }
        }
        with_client(|c| c.update_exec(vpid, comm, exe, &cmdline))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_exit(vpid: i32, wait_status: i32) -> i32 {
    guard_i32(|| with_client(|c| c.process_exit(vpid, wait_status)))
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_unshare(vpid: i32, flags: u64) -> i32 {
    guard_i32(|| {
        with_client(|c| c.unshare(vpid, flags))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_set_subreaper(vpid: i32, enable: i32) -> i32 {
    guard_i32(|| {
        with_client(|c| c.set_subreaper(vpid, enable != 0))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_get_subreaper(vpid: i32) -> i32 {
    guard_i32(|| with_client(|c| c.get_subreaper(vpid).map(i32::from)))
}

/// # Safety
/// `out_pid` and `out_status` must be valid aligned, disjoint writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_wait_child(
    caller_vpid: i32,
    target_vpid: i32,
    out_pid: *mut i32,
    out_status: *mut i32,
) -> i32 {
    if let Err(e) = ffi_check::non_overlapping(out_pid.cast_const(), 1, out_status.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved `out_pid` and `out_status` are disjoint;
    // `out_mut` checks non-null and alignment.
    let (pid_slot, status_slot) = match (unsafe { ffi_check::out_mut(out_pid) }, unsafe {
        ffi_check::out_mut(out_status)
    }) {
        (Ok(p), Ok(s)) => (p, s),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    guard_i32(|| match with_client(|c| c.wait_child(caller_vpid, target_vpid))? {
        Some((pid, status)) => {
            *pid_slot = pid;
            *status_slot = status;
            Ok(1)
        }
        None => {
            *pid_slot = 0;
            *status_slot = 0;
            Ok(0)
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_resolve_pid(vpid: i32) -> i32 {
    guard_i32(|| with_client(|c| c.resolve_host_pid(vpid)))
}

/// Non-disclosing PID-namespace liveness check (`OP_PID_EXISTS`).
/// Returns `0` if `vpid` is alive and visible to this process's PID namespace,
/// or a negative host errno (`-ESRCH`, `-ENOTCONN`, etc.). Never discloses host PID.
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_pid_exists(vpid: i32) -> i32 {
    guard_i32(|| {
        with_client(|c| c.pid_exists(vpid))?;
        Ok(0)
    })
}

/// # Safety
/// `source`, `target`, `fstype`, and `options` must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_mount(
    vpid: i32,
    source: *const libc::c_char,
    target: *const libc::c_char,
    fstype: *const libc::c_char,
    options: *const libc::c_char,
) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `source` is a valid C string.
        let source = unsafe { ffi_check::cstr_in(source, ffi_check::MAX_PATH_LEN)? };
        // SAFETY: caller guarantees `target` is a valid C string.
        let target = unsafe { ffi_check::cstr_in(target, ffi_check::MAX_PATH_LEN)? };
        // SAFETY: caller guarantees `fstype` is a valid C string.
        let fstype = unsafe { ffi_check::cstr_in(fstype, ffi_check::MAX_STR_LEN)? };
        // SAFETY: caller guarantees `options` is null or a valid C string.
        let options = unsafe { ffi_check::opt_cstr_in(options, ffi_check::MAX_STR_LEN)? }
            .unwrap_or("");
        with_client(|c| c.mount(vpid, source, target, fstype, options))?;
        Ok(0)
    })
}

/// # Safety
/// `target` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_umount(vpid: i32, target: *const libc::c_char) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `target` is a valid C string.
        let target = unsafe { ffi_check::cstr_in(target, ffi_check::MAX_PATH_LEN)? };
        with_client(|c| c.umount(vpid, target))?;
        Ok(0)
    })
}

/// # Safety
/// `out_count` must be aligned and writable; `entries_out` must hold `cap`
/// aligned entries disjoint from `out_count` when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_list_binds(
    vpid: i32,
    entries_out: *mut WcHlBindEntry,
    cap: usize,
    out_count: *mut usize,
) -> i32 {
    if let Err(e) =
        ffi_check::non_overlapping(entries_out.cast_const(), cap, out_count.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved `entries_out` and `out_count` are disjoint;
    // helpers check non-null, alignment, and bounded `cap`.
    let (count_slot, entries_slice) = match (unsafe { ffi_check::out_mut(out_count) }, unsafe {
        ffi_check::slice_out(entries_out, cap, ffi_check::MAX_LIST_CAP)
    }) {
        (Ok(c), Ok(s)) => (c, s),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    guard_i32(|| {
        let binds = with_client(|c| c.list_binds(vpid))?;
        for (dst, (guest, host)) in entries_slice.iter_mut().zip(binds.iter()) {
            let mut item = WcHlBindEntry {
                guest_path: [0; 4096],
                host_path: [0; 4096],
            };
            let gbytes = guest.as_bytes();
            let glen = gbytes.len().min(4095);
            for (j, &b) in gbytes[..glen].iter().enumerate() {
                item.guest_path[j] = b as libc::c_char;
            }
            let hbytes = host.as_bytes();
            let hlen = hbytes.len().min(4095);
            for (j, &b) in hbytes[..hlen].iter().enumerate() {
                item.host_path[j] = b as libc::c_char;
            }
            *dst = item;
        }
        *count_slot = binds.len();
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_set_cred(
    vpid: i32,
    ruid: u32,
    euid: u32,
    suid: u32,
    rgid: u32,
    egid: u32,
    sgid: u32,
) -> i32 {
    guard_i32(|| {
        with_client(|c| c.set_cred(vpid, ruid, euid, suid, rgid, egid, sgid))?;
        Ok(0)
    })
}

/// # Safety
/// `out_vpid`, `out_uid`, and `out_gid` must be aligned, disjoint writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_get_peer_cred(
    host_pid: i32,
    out_vpid: *mut i32,
    out_uid: *mut u32,
    out_gid: *mut u32,
) -> i32 {
    if host_pid <= 0 {
        return -libc::EINVAL;
    }
    let ranges = match (
        ffi_check::byte_range(out_vpid.cast_const(), 1),
        ffi_check::byte_range(out_uid.cast_const(), 1),
        ffi_check::byte_range(out_gid.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all three outputs are disjoint;
    // `out_mut` checks non-null and alignment.
    let (vpid_slot, uid_slot, gid_slot) = match (
        unsafe { ffi_check::out_mut(out_vpid) },
        unsafe { ffi_check::out_mut(out_uid) },
        unsafe { ffi_check::out_mut(out_gid) },
    ) {
        (Ok(v), Ok(u), Ok(g)) => (v, u, g),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    guard_i32(|| {
        let (vpid, uid, gid) = with_client(|c| c.get_peer_cred(host_pid))?;
        *vpid_slot = vpid;
        *uid_slot = uid;
        *gid_slot = gid;
        Ok(0)
    })
}

// ---------------------------------------------------------------------------
// Cgroupfs v2 VFS passthrough
// ---------------------------------------------------------------------------

/// # Safety
/// `rel_path` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_mkdir(rel_path: *const libc::c_char) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        with_client(|c| c.cgroup_mkdir(p))?;
        Ok(0)
    })
}

/// # Safety
/// `rel_path` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_rmdir(rel_path: *const libc::c_char) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        with_client(|c| c.cgroup_rmdir(p))?;
        Ok(0)
    })
}

/// # Safety
/// `rel_path` must be a valid C string and `out_stat` aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_stat(
    rel_path: *const libc::c_char,
    out_stat: *mut WcHlVfsStat,
) -> i32 {
    if out_stat.is_null() || !out_stat.is_aligned() {
        return -libc::EINVAL;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        ffi_check::non_overlapping(
            rel_path.cast::<u8>(),
            p.len() + 1,
            out_stat.cast_const(),
            1,
        )?;
        let st = with_client(|c| c.cgroup_stat(p))?;
        // SAFETY: `non_overlapping` proved `out_stat` is disjoint from `rel_path`,
        // and `out_mut` checks non-null and alignment.
        let stat_slot = unsafe { ffi_check::out_mut(out_stat)? };
        *stat_slot = WcHlVfsStat {
            ino: st.ino,
            is_dir: i32::from(st.kind == VfsEntryKind::Dir),
            mode: st.mode,
            size: st.size,
            nlink: st.nlink,
        };
        Ok(0)
    })
}

fn validate_copy_out_args(buf: *mut u8, cap: usize, out_len: *mut usize) -> Result<(), i32> {
    if out_len.is_null()
        || !out_len.is_aligned()
        || (out_len as usize)
            .checked_add(std::mem::size_of::<usize>())
            .is_none()
    {
        return Err(-libc::EINVAL);
    }
    if cap > 0 {
        if buf.is_null()
            || !buf.is_aligned()
            || cap > ffi_check::MAX_IO_BUF_LEN
            || (buf as usize).checked_add(cap).is_none()
        {
            return Err(-libc::EINVAL);
        }
        ffi_check::non_overlapping(buf.cast_const(), cap, out_len.cast_const(), 1)?;
    }
    Ok(())
}

/// # Safety
/// `out_len` must be aligned and writable; `buf` must have `cap` writable bytes
/// disjoint from `out_len` when `cap > 0`.
unsafe fn copy_out(
    data: &[u8],
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> Result<i32, i32> {
    validate_copy_out_args(buf, cap, out_len)?;
    // SAFETY: `validate_copy_out_args` proved `buf` and `out_len` are valid and disjoint;
    // helpers check non-null, alignment, and bounded `cap`.
    let len_slot = unsafe { ffi_check::out_mut(out_len)? };
    // SAFETY: `validate_copy_out_args` proved `buf` is disjoint from `len_slot`.
    let out_buf = unsafe { ffi_check::slice_out(buf, cap, ffi_check::MAX_IO_BUF_LEN)? };
    let n = data.len().min(out_buf.len());
    out_buf[..n].copy_from_slice(&data[..n]);
    *len_slot = data.len();
    Ok(0)
}

/// # Safety
/// `rel_path` must be a valid C string; `buf` must have `cap` writable bytes;
/// `out_len` must be aligned, writable, and disjoint from `buf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_read(
    rel_path: *const libc::c_char,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    if let Err(e) = validate_copy_out_args(buf, cap, out_len) {
        return e;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        let data = with_client(|c| c.cgroup_read(p))?;
        // SAFETY: caller guarantees `buf` and `out_len` are valid writable outputs.
        unsafe { copy_out(&data, buf, cap, out_len) }
    })
}

/// # Safety
/// `rel_path` must be a valid C string; `data` must have `len` readable bytes;
/// `kill_pids_out` and `out_kill_count` (when non-null) must be aligned,
/// writable, and disjoint from `data` and each other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_write(
    caller_vpid: i32,
    rel_path: *const libc::c_char,
    data: *const u8,
    len: usize,
    kill_pids_out: *mut i32,
    kill_cap: usize,
    out_kill_count: *mut usize,
) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        let ranges = [
            ffi_check::byte_range(rel_path.cast::<u8>(), p.len() + 1)?,
            ffi_check::byte_range(data, len)?,
            ffi_check::byte_range(kill_pids_out.cast_const(), kill_cap)?,
            ffi_check::opt_ptr_range(out_kill_count.cast_const())?,
        ];
        ffi_check::non_overlapping_ranges(&ranges)?;
        // SAFETY: `non_overlapping_ranges` proved input and output buffers are disjoint;
        // helpers validate non-null, alignment, and bounds.
        let slice = unsafe { ffi_check::slice_in(data, len, ffi_check::MAX_IO_BUF_LEN)? };
        // SAFETY: disjoint from `slice` and `kill_pids_out`; alignment checked.
        let count_slot = unsafe { ffi_check::opt_out_mut(out_kill_count)? };
        // SAFETY: disjoint from `slice` and `count_slot`; null/alignment/bounds checked.
        let kill_slice =
            unsafe { ffi_check::slice_out(kill_pids_out, kill_cap, ffi_check::MAX_LIST_CAP)? };
        let kills: Vec<i32> = with_client(|c| c.cgroup_write(caller_vpid, p, slice))?
            .into_iter()
            .filter(|&pid| pid > 0)
            .collect();
        if let Some(slot) = count_slot {
            *slot = kills.len();
        }
        let n = kills.len().min(kill_slice.len());
        kill_slice[..n].copy_from_slice(&kills[..n]);
        Ok(0)
    })
}

/// # Safety
/// `rel_path` must be a valid C string; `entries_out` must hold `cap` aligned
/// items disjoint from `out_count`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_readdir(
    rel_path: *const libc::c_char,
    entries_out: *mut WcHlDirEntry,
    cap: usize,
    out_count: *mut usize,
) -> i32 {
    if out_count.is_null()
        || !out_count.is_aligned()
        || (cap > 0 && (entries_out.is_null() || !entries_out.is_aligned()))
    {
        return -libc::EINVAL;
    }
    if let Err(e) =
        ffi_check::non_overlapping(entries_out.cast_const(), cap, out_count.cast_const(), 1)
    {
        return e;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        let ranges = [
            ffi_check::byte_range(rel_path.cast::<u8>(), p.len() + 1)?,
            ffi_check::byte_range(entries_out.cast_const(), cap)?,
            ffi_check::byte_range(out_count.cast_const(), 1)?,
        ];
        ffi_check::non_overlapping_ranges(&ranges)?;
        // SAFETY: `non_overlapping_ranges` proved `entries_out` and `out_count` are disjoint
        // from `rel_path` and each other; helpers check non-null, alignment, and bounded `cap`.
        let count_slot = unsafe { ffi_check::out_mut(out_count)? };
        // SAFETY: disjoint from `count_slot` and `p`; null/alignment/bounds checked.
        let entries_slice =
            unsafe { ffi_check::slice_out(entries_out, cap, ffi_check::MAX_LIST_CAP)? };
        let entries = with_client(|c| c.cgroup_readdir(p))?;
        for (dst, e) in entries_slice.iter_mut().zip(entries.iter()) {
            let mut item = WcHlDirEntry {
                ino: e.ino,
                is_dir: u8::from(e.kind == VfsEntryKind::Dir),
                name: [0; 256],
            };
            let bytes = e.name.as_bytes();
            let copy_len = bytes.len().min(255);
            for (j, &b) in bytes[..copy_len].iter().enumerate() {
                item.name[j] = b as libc::c_char;
            }
            *dst = item;
        }
        *count_slot = entries.len();
        Ok(0)
    })
}

/// # Safety
/// `rel_path` must be a valid C string and `out_fd` aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_cgroup_watch(
    rel_path: *const libc::c_char,
    out_fd: *mut i32,
) -> i32 {
    if out_fd.is_null() || !out_fd.is_aligned() {
        return -libc::EINVAL;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `rel_path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(rel_path, ffi_check::MAX_PATH_LEN)? };
        ffi_check::non_overlapping(rel_path.cast::<u8>(), p.len() + 1, out_fd.cast_const(), 1)?;
        // SAFETY: `non_overlapping` proved `out_fd` is disjoint from `rel_path`.
        let fd_slot = unsafe { ffi_check::out_mut(out_fd)? };
        *fd_slot = -1;
        let fd = with_client(|c| c.cgroup_watch(p))?;
        *fd_slot = fd.into_raw_fd();
        Ok(0)
    })
}

// ---------------------------------------------------------------------------
// Cross-process /proc passthrough
// ---------------------------------------------------------------------------

/// # Safety
/// `path` must be a valid C string; `buf` must have `cap` writable bytes;
/// `out_len` must be aligned, writable, and disjoint from `buf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_proc_read(
    caller_vpid: i32,
    path: *const libc::c_char,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    if let Err(e) = validate_copy_out_args(buf, cap, out_len) {
        return e;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(path, ffi_check::MAX_PATH_LEN)? };
        let data = with_client(|c| c.proc_read(caller_vpid, p))?;
        // SAFETY: caller guarantees `buf` and `out_len` are valid writable outputs.
        unsafe { copy_out(&data, buf, cap, out_len) }
    })
}

/// # Safety
/// `path` must be a valid C string; `data` must have `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_proc_write(
    caller_vpid: i32,
    path: *const libc::c_char,
    data: *const u8,
    len: usize,
) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(path, ffi_check::MAX_PATH_LEN)? };
        // SAFETY: caller guarantees `data` has `len` readable bytes when `len > 0`.
        let slice = unsafe { ffi_check::slice_in(data, len, ffi_check::MAX_IO_BUF_LEN)? };
        with_client(|c| c.proc_write(caller_vpid, p, slice))?;
        Ok(0)
    })
}

/// # Safety
/// `path` must be a valid C string; `buf` must have `cap` writable bytes;
/// `out_len` must be aligned, writable, and disjoint from `buf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_proc_readlink(
    caller_vpid: i32,
    path: *const libc::c_char,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    if let Err(e) = validate_copy_out_args(buf, cap, out_len) {
        return e;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(path, ffi_check::MAX_PATH_LEN)? };
        let target = with_client(|c| c.proc_readlink(caller_vpid, p))?;
        // SAFETY: caller guarantees `buf` and `out_len` are valid writable outputs.
        unsafe { copy_out(target.as_bytes(), buf, cap, out_len) }
    })
}

/// # Safety
/// `path` must be a valid C string; `entries_out` must hold `cap` aligned items
/// disjoint from `out_count` when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_proc_readdir(
    path: *const libc::c_char,
    entries_out: *mut WcHlDirEntry,
    cap: usize,
    out_count: *mut usize,
) -> i32 {
    if out_count.is_null()
        || !out_count.is_aligned()
        || (cap > 0 && (entries_out.is_null() || !entries_out.is_aligned()))
    {
        return -libc::EINVAL;
    }
    if let Err(e) =
        ffi_check::non_overlapping(entries_out.cast_const(), cap, out_count.cast_const(), 1)
    {
        return e;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `path` is a valid C string.
        let p = unsafe { ffi_check::cstr_in(path, ffi_check::MAX_PATH_LEN)? };
        let ranges = [
            ffi_check::byte_range(path.cast::<u8>(), p.len() + 1)?,
            ffi_check::byte_range(entries_out.cast_const(), cap)?,
            ffi_check::byte_range(out_count.cast_const(), 1)?,
        ];
        ffi_check::non_overlapping_ranges(&ranges)?;
        // SAFETY: `non_overlapping_ranges` proved outputs are disjoint from `path`
        // and each other; helpers check non-null, alignment, and bounded `cap`.
        let count_slot = unsafe { ffi_check::out_mut(out_count)? };
        // SAFETY: disjoint from `count_slot` and `p`; null/alignment/bounds checked.
        let entries_slice =
            unsafe { ffi_check::slice_out(entries_out, cap, ffi_check::MAX_LIST_CAP)? };
        let entries = with_client(|c| c.proc_readdir(p))?;
        for (dst, e) in entries_slice.iter_mut().zip(entries.iter()) {
            let mut item = WcHlDirEntry {
                ino: e.ino,
                is_dir: u8::from(e.kind == VfsEntryKind::Dir),
                name: [0; 256],
            };
            let bytes = e.name.as_bytes();
            let copy_len = bytes.len().min(255);
            for (j, &b) in bytes[..copy_len].iter().enumerate() {
                item.name[j] = b as libc::c_char;
            }
            *dst = item;
        }
        *count_slot = entries.len();
        Ok(0)
    })
}

// ---------------------------------------------------------------------------
// Cross-box eventfd passthrough (for PipeWire / D-Bus)
// ---------------------------------------------------------------------------

/// # Safety
/// `out_handle`, `out_poll_fd`, and non-null `out_id` must be aligned,
/// writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_create(
    initval: u64,
    flags: u32,
    out_handle: *mut *mut CrossEventFd,
    out_poll_fd: *mut i32,
    out_id: *mut u64,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_handle.cast_const(), 1),
        ffi_check::byte_range(out_poll_fd.cast_const(), 1),
        ffi_check::opt_ptr_range(out_id.cast_const()),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved outputs are disjoint; helpers check
    // non-null and alignment.
    let (handle_slot, poll_slot, id_slot) = match (
        unsafe { ffi_check::out_mut(out_handle) },
        unsafe { ffi_check::out_mut(out_poll_fd) },
        unsafe { ffi_check::opt_out_mut(out_id) },
    ) {
        (Ok(h), Ok(p), Ok(i)) => (h, p, i),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    *handle_slot = std::ptr::null_mut();
    *poll_slot = -1;
    guard_i32(|| {
        // Always create CrossEventFd locally inside `hl` with zero RPCs to
        // `wc-hl-manager`. A unique non-zero ID is stamped into the backing
        // page so direct 3-FD SCM_RIGHTS and Binder transfers self-identify.
        let efd = CrossEventFd::new_local(initval, flags)
            .map_err(|ioe| -ioe.raw_os_error().unwrap_or(libc::ENOMEM))?;
        let id = efd.id();
        let poll_fd = efd.poll_fd();
        let boxed = Box::new(efd);
        *poll_slot = poll_fd;
        *handle_slot = Box::into_raw(boxed);
        if let Some(slot) = id_slot {
            *slot = id;
        }
        Ok(0)
    })
}

/// Retired central lookup entry point (returns `-ENOSYS`).
///
/// # Safety
/// `out_handle` and `out_poll_fd` must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_lookup(
    _id: u64,
    out_handle: *mut *mut CrossEventFd,
    out_poll_fd: *mut i32,
) -> i32 {
    if let Err(e) =
        ffi_check::non_overlapping(out_handle.cast_const(), 1, out_poll_fd.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved outputs are disjoint; `out_mut` checks null/alignment.
    let (handle_slot, poll_slot) = match (unsafe { ffi_check::out_mut(out_handle) }, unsafe {
        ffi_check::out_mut(out_poll_fd)
    }) {
        (Ok(h), Ok(p)) => (h, p),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    *handle_slot = std::ptr::null_mut();
    *poll_slot = -1;
    -libc::ENOSYS
}

/// # Safety
/// `handle` must be a live `CrossEventFd` and `out_val` aligned, writable, and
/// disjoint from `handle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_read(
    handle: *const CrossEventFd,
    nonblock: i32,
    out_val: *mut u64,
) -> i32 {
    if let Err(e) = ffi_check::non_overlapping(handle, 1, out_val.cast_const(), 1) {
        return e;
    }
    // SAFETY: `non_overlapping` proved `handle` and `out_val` are disjoint;
    // `in_ref`/`out_mut` check null and alignment.
    let (efd, val_slot) = match (unsafe { ffi_check::in_ref(handle) }, unsafe {
        ffi_check::out_mut(out_val)
    }) {
        (Ok(h), Ok(v)) => (h, v),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    guard_i32(|| {
        let val = if nonblock != 0 {
            efd.try_read()?
        } else {
            efd.read_blocking()?
        };
        *val_slot = val;
        Ok(0)
    })
}

/// # Safety
/// `handle` must be a live `CrossEventFd`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_write(handle: *const CrossEventFd, val: u64) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref` checks null/alignment.
    let efd = match unsafe { ffi_check::in_ref(handle) } {
        Ok(h) => h,
        Err(e) => return e,
    };
    guard_i32(|| {
        efd.write(val)?;
        Ok(0)
    })
}

/// # Safety
/// `handle` must be a live `CrossEventFd`. Returns a duplicated CLOEXEC
/// backing fd suitable for `SCM_RIGHTS` transfer, or a negative errno.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_export_fd(handle: *const CrossEventFd) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref` checks null/alignment.
    let efd = match unsafe { ffi_check::in_ref(handle) } {
        Ok(h) => h,
        Err(e) => return e,
    };
    guard_i32(|| {
        if efd.id() == 0 {
            return Err(-libc::EOPNOTSUPP);
        }
        let dup = efd
            .clone_backing_fd()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        Ok(dup.into_raw_fd())
    })
}

/// Export all three CLOEXEC host descriptors `[backing_fd, read_fd, write_fd]`
/// for direct peer-to-peer `SCM_RIGHTS` or Binder transfer. Returns `0` on
/// success or negative host errno.
///
/// # Safety
/// `handle` must be a live `CrossEventFd` and `out_fds` must be aligned,
/// writable for 3 `i32` elements, and disjoint from `handle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_export_fds(
    handle: *const CrossEventFd,
    out_fds: *mut i32,
) -> i32 {
    if let Err(e) = ffi_check::non_overlapping(handle, 1, out_fds.cast_const(), 3) {
        return e;
    }
    // SAFETY: `non_overlapping` proved disjointness; `in_ref` and `slice_out` validate alignment/null.
    let (efd, slots) = match (unsafe { ffi_check::in_ref(handle) }, unsafe {
        ffi_check::slice_out(out_fds, 3, 3)
    }) {
        (Ok(h), Ok(s)) => (h, s),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    slots[0] = -1;
    slots[1] = -1;
    slots[2] = -1;
    guard_i32(|| {
        if efd.id() == 0 {
            return Err(-libc::EOPNOTSUPP);
        }
        let (b_fd, r_fd, w_fd) = efd
            .try_clone_fds()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        slots[0] = b_fd.into_raw_fd();
        slots[1] = r_fd.into_raw_fd();
        slots[2] = w_fd.into_raw_fd();
        Ok(0)
    })
}

/// Probe whether `raw_fd` is a `CrossEventFd` backing file (`EVENTFD_MAGIC` +
/// non-zero ID). Returns `1` if matched, `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_eventfd_probe_backing_fd(raw_fd: i32) -> i32 {
    if raw_fd < 0 {
        return 0;
    }
    i32::from(CrossEventFd::probe_backing_fd(raw_fd).is_some())
}

/// Adopt a peer-to-peer `CrossEventFd` from `[backing_fd, read_fd, write_fd]`
/// locally with zero `wc-hl-manager` RPCs. Duplicates all three descriptors
/// internally (caller retains ownership of the passed descriptors).
/// Returns `1` on match (writing `*out_handle` and `*out_poll_fd`), `0` if
/// `backing_fd` is not a `CrossEventFd` backing file, or negative host errno.
///
/// # Safety
/// `out_handle` and `out_poll_fd` must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_adopt_fds(
    backing_fd: i32,
    read_fd: i32,
    write_fd: i32,
    out_handle: *mut *mut CrossEventFd,
    out_poll_fd: *mut i32,
) -> i32 {
    if let Err(e) =
        ffi_check::non_overlapping(out_handle.cast_const(), 1, out_poll_fd.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved outputs are disjoint; `out_mut` checks null/alignment.
    let (handle_slot, poll_slot) = match (unsafe { ffi_check::out_mut(out_handle) }, unsafe {
        ffi_check::out_mut(out_poll_fd)
    }) {
        (Ok(h), Ok(p)) => (h, p),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    *handle_slot = std::ptr::null_mut();
    *poll_slot = -1;
    // SAFETY: `borrow_fd` rejects negative descriptors with `-EBADF`.
    let (b_ref, r_ref, w_ref) = match (
        unsafe { ffi_check::borrow_fd(backing_fd) },
        unsafe { ffi_check::borrow_fd(read_fd) },
        unsafe { ffi_check::borrow_fd(write_fd) },
    ) {
        (Ok(b), Ok(r), Ok(w)) => (b, r, w),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    guard_i32(|| {
        if CrossEventFd::probe_backing_fd(b_ref.as_raw_fd()).is_none() {
            return Ok(0);
        }
        let b_dup = b_ref
            .try_clone_to_owned()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let r_dup = r_ref
            .try_clone_to_owned()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let w_dup = w_ref
            .try_clone_to_owned()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let efd = CrossEventFd::from_fds(b_dup, r_dup, w_dup)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EINVAL))?;
        let poll_fd = efd.poll_fd();
        let boxed = Box::new(efd);
        *poll_slot = poll_fd;
        *handle_slot = Box::into_raw(boxed);
        Ok(1)
    })
}

/// Legacy 1-FD adoption entry point (retired in favor of peer-to-peer 3-FD
/// [`wc_hl_eventfd_adopt_fds`]). Returns `0` for non-eventfds, `-ENOSYS` if
/// given a `CrossEventFd` backing fd without its pipe ends.
///
/// # Safety
/// `out_handle` and `out_poll_fd` must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_adopt_fd(
    host_fd: i32,
    out_handle: *mut *mut CrossEventFd,
    out_poll_fd: *mut i32,
) -> i32 {
    if let Err(e) =
        ffi_check::non_overlapping(out_handle.cast_const(), 1, out_poll_fd.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved outputs are disjoint; `out_mut` checks null/alignment.
    let (handle_slot, poll_slot) = match (unsafe { ffi_check::out_mut(out_handle) }, unsafe {
        ffi_check::out_mut(out_poll_fd)
    }) {
        (Ok(h), Ok(p)) => (h, p),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    *handle_slot = std::ptr::null_mut();
    *poll_slot = -1;
    // SAFETY: `borrow_fd` rejects negative descriptors with `-EBADF`.
    let borrowed = match unsafe { ffi_check::borrow_fd(host_fd) } {
        Ok(f) => f,
        Err(e) => return e,
    };
    guard_i32(|| {
        if CrossEventFd::probe_backing_fd(borrowed.as_raw_fd()).is_none() {
            return Ok(0);
        }
        Err(-libc::ENOSYS)
    })
}

/// # Safety
/// `handle` must be exclusively owned and released at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_eventfd_release(handle: *mut CrossEventFd) {
    let _ = panic::catch_unwind(|| {
        if !handle.is_null() && handle.is_aligned() {
            // SAFETY: non-null aligned handle; caller transfers unique Box ownership.
            drop(unsafe { Box::from_raw(handle) });
        }
    });
}

// ---------------------------------------------------------------------------
// Android Binder IPC passthrough (for ARM64 Lepton / Waydroid)
// ---------------------------------------------------------------------------

/// # Safety
/// `out_wake_fd` must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_binder_open(
    domain: u8,
    vpid: i32,
    out_wake_fd: *mut i32,
) -> i32 {
    // SAFETY: caller guarantees `out_wake_fd` is writable; `out_mut` checks null/alignment.
    let wake_slot = match unsafe { ffi_check::out_mut(out_wake_fd) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    *wake_slot = -1;
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        let fd = with_client(|c| c.binder_open(dom, vpid))?;
        *wake_slot = fd.into_raw_fd();
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_close(domain: u8, vpid: i32) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_close(dom, vpid))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_set_max_threads(domain: u8, vpid: i32, max_threads: u32) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_set_max_threads(dom, vpid, max_threads))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_set_context_mgr(domain: u8, vpid: i32) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_set_context_mgr(dom, vpid))?;
        Ok(0)
    })
}

/// # Safety
/// Pointers must be aligned and valid for their respective counts.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_transact(
    domain: u8,
    sender_vpid: i32,
    sender_uid: u32,
    target_handle: u32,
    code: u32,
    flags: u32,
    payload: *const u8,
    payload_len: usize,
    offsets: *const u64,
    offsets_count: usize,
    send_fds: *const i32,
    send_fds_count: usize,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        // SAFETY: caller guarantees `payload` has `payload_len` readable bytes when non-zero.
        let pl = unsafe { ffi_check::slice_in(payload, payload_len, MAX_FRAME_LEN)? };
        // SAFETY: caller guarantees `offsets` has `offsets_count` readable `u64`s when non-zero.
        let offs = unsafe { ffi_check::slice_in(offsets, offsets_count, MAX_BINDER_OFFSETS)? };
        // SAFETY: caller guarantees `send_fds` has `send_fds_count` readable `i32`s when non-zero.
        let fds = unsafe { ffi_check::slice_in(send_fds, send_fds_count, MAX_FDS_PER_MSG)? };
        if fds.iter().any(|&fd| fd < 0) {
            return Err(-libc::EBADF);
        }
        with_client(|c| {
            c.binder_transact(dom, sender_vpid, sender_uid, target_handle, code, flags, pl, offs, fds)
        })
    })
}

/// # Safety
/// Pointers must be aligned and valid for their respective counts.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_reply(
    domain: u8,
    sender_vpid: i32,
    sender_uid: u32,
    code: u32,
    flags: u32,
    payload: *const u8,
    payload_len: usize,
    offsets: *const u64,
    offsets_count: usize,
    send_fds: *const i32,
    send_fds_count: usize,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        // SAFETY: caller guarantees `payload` has `payload_len` readable bytes when non-zero.
        let pl = unsafe { ffi_check::slice_in(payload, payload_len, MAX_FRAME_LEN)? };
        // SAFETY: caller guarantees `offsets` has `offsets_count` readable `u64`s when non-zero.
        let offs = unsafe { ffi_check::slice_in(offsets, offsets_count, MAX_BINDER_OFFSETS)? };
        // SAFETY: caller guarantees `send_fds` has `send_fds_count` readable `i32`s when non-zero.
        let fds = unsafe { ffi_check::slice_in(send_fds, send_fds_count, MAX_FDS_PER_MSG)? };
        if fds.iter().any(|&fd| fd < 0) {
            return Err(-libc::EBADF);
        }
        with_client(|c| {
            c.binder_reply(dom, sender_vpid, sender_uid, code, flags, pl, offs, fds)
        })
    })
}

/// Pop one pending Binder message. Returns `1` if a message was copied, `0` if
/// inbox is empty, or negative errno.
///
/// # Safety
/// Output buffers must be aligned, non-overlapping, and writable for their
/// given capacities.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_recv(
    domain: u8,
    vpid: i32,
    out_meta: *mut WcHlBinderRecv,
    payload_buf: *mut u8,
    payload_cap: usize,
    offsets_buf: *mut u64,
    offsets_cap: usize,
    fds_buf: *mut i32,
    fds_cap: usize,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_meta.cast_const(), 1),
        ffi_check::byte_range(payload_buf.cast_const(), payload_cap),
        ffi_check::byte_range(offsets_buf.cast_const(), offsets_cap),
        ffi_check::byte_range(fds_buf.cast_const(), fds_cap),
    ) {
        (Ok(r0), Ok(r1), Ok(r2), Ok(r3)) => [r0, r1, r2, r3],
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all four output regions are disjoint;
    // helpers validate non-null, alignment, and bounded capacities.
    let (meta_slot, pl_out, offs_out, fds_out) = match (
        unsafe { ffi_check::out_mut(out_meta) },
        unsafe { ffi_check::slice_out(payload_buf, payload_cap, MAX_FRAME_LEN) },
        unsafe { ffi_check::slice_out(offsets_buf, offsets_cap, MAX_BINDER_OFFSETS) },
        unsafe { ffi_check::slice_out(fds_buf, fds_cap, MAX_FDS_PER_MSG) },
    ) {
        (Ok(m), Ok(p), Ok(o), Ok(f)) => (m, p, o, f),
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        let Some(msg) = with_client(|c| c.binder_recv(dom, vpid))? else {
            return Ok(0);
        };
        let plen = msg.payload.len().min(pl_out.len());
        pl_out[..plen].copy_from_slice(&msg.payload[..plen]);
        let olen = msg.offsets.len().min(offs_out.len());
        offs_out[..olen].copy_from_slice(&msg.offsets[..olen]);
        let flen = msg.fds.len().min(fds_out.len());
        for (dst, fd) in fds_out.iter_mut().zip(msg.fds.into_iter().take(flen)) {
            *dst = fd.into_raw_fd();
        }
        *meta_slot = WcHlBinderRecv {
            is_reply: u8::from(msg.is_reply),
            sender_vpid: msg.sender_vpid,
            sender_uid: msg.sender_uid,
            target_ptr: msg.target_ptr,
            cookie: msg.cookie,
            code: msg.code,
            flags: msg.flags,
            payload_len: plen,
            offsets_count: olen,
            fds_count: flen,
        };
        Ok(1)
    })
}

// ---------------------------------------------------------------------------
// Android 13 / HIDL Binder v2 passthrough (per-open client_id, vtid, sg_buf,
// up to 64 fds, 1 MB+ parcels, looper pool / BR_SPAWN_LOOPER, death & refs)
// ---------------------------------------------------------------------------

/// # Safety
/// `out_client_id` and `out_wake_fd` must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_binder_open_v2(
    domain: u8,
    vpid: i32,
    out_client_id: *mut u64,
    out_wake_fd: *mut i32,
) -> i32 {
    if let Err(e) =
        ffi_check::non_overlapping(out_client_id.cast_const(), 1, out_wake_fd.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved outputs are disjoint; `out_mut` checks null/alignment.
    let (cid_slot, wake_slot) = match (unsafe { ffi_check::out_mut(out_client_id) }, unsafe {
        ffi_check::out_mut(out_wake_fd)
    }) {
        (Ok(c), Ok(w)) => (c, w),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    *cid_slot = 0;
    *wake_slot = -1;
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        let (client_id, fd) = with_client(|c| c.binder_open_v2(dom, vpid))?;
        *cid_slot = client_id;
        *wake_slot = fd.into_raw_fd();
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_close_v2(domain: u8, client_id: u64) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_close_v2(dom, client_id))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_set_max_threads_v2(
    domain: u8,
    client_id: u64,
    vpid: i32,
    max_threads: u32,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_set_max_threads_v2(dom, client_id, vpid, max_threads))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_set_context_mgr_v2(
    domain: u8,
    client_id: u64,
    vpid: i32,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_set_context_mgr_v2(dom, client_id, vpid))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_looper(
    domain: u8,
    client_id: u64,
    vpid: i32,
    vtid: i32,
    op: u8,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        let lop = BinderLooperOp::from_u8(op)?;
        with_client(|c| c.binder_looper(dom, client_id, vpid, vtid, lop))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_request_death(
    domain: u8,
    client_id: u64,
    vpid: i32,
    handle: u32,
    cookie: u64,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_request_death(dom, client_id, vpid, handle, cookie))?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_clear_death(
    domain: u8,
    client_id: u64,
    vpid: i32,
    handle: u32,
    cookie: u64,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_clear_death(dom, client_id, vpid, handle, cookie))?;
        Ok(0)
    })
}

/// # Safety
/// Pointers must be aligned and valid for their respective counts.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_transact_v2(
    domain: u8,
    client_id: u64,
    sender_vpid: i32,
    sender_vtid: i32,
    sender_uid: u32,
    target_handle: u32,
    code: u32,
    flags: u32,
    payload: *const u8,
    payload_len: usize,
    offsets: *const u64,
    offsets_count: usize,
    sg_buf: *const u8,
    sg_len: usize,
    send_fds: *const i32,
    send_fds_count: usize,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        // SAFETY: caller guarantees `payload` has `payload_len` readable bytes when non-zero.
        let pl = unsafe { ffi_check::slice_in(payload, payload_len, MAX_FRAME_LEN)? };
        // SAFETY: caller guarantees `offsets` has `offsets_count` readable `u64`s when non-zero.
        let offs = unsafe { ffi_check::slice_in(offsets, offsets_count, MAX_BINDER_OFFSETS)? };
        // SAFETY: caller guarantees `sg_buf` has `sg_len` readable bytes when non-zero.
        let sg = unsafe { ffi_check::slice_in(sg_buf, sg_len, MAX_FRAME_LEN)? };
        // SAFETY: caller guarantees `send_fds` has `send_fds_count` readable `i32`s when non-zero.
        let fds = unsafe { ffi_check::slice_in(send_fds, send_fds_count, MAX_FDS_PER_MSG)? };
        if fds.iter().any(|&fd| fd < 0) {
            return Err(-libc::EBADF);
        }
        with_client(|c| {
            c.binder_transact_v2(
                dom,
                client_id,
                sender_vpid,
                sender_vtid,
                sender_uid,
                target_handle,
                code,
                flags,
                pl,
                offs,
                sg,
                fds,
            )
        })
    })
}

/// # Safety
/// Pointers must be aligned and valid for their respective counts.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_reply_v2(
    domain: u8,
    client_id: u64,
    sender_vpid: i32,
    sender_vtid: i32,
    sender_uid: u32,
    code: u32,
    flags: u32,
    payload: *const u8,
    payload_len: usize,
    offsets: *const u64,
    offsets_count: usize,
    sg_buf: *const u8,
    sg_len: usize,
    send_fds: *const i32,
    send_fds_count: usize,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        // SAFETY: caller guarantees `payload` has `payload_len` readable bytes when non-zero.
        let pl = unsafe { ffi_check::slice_in(payload, payload_len, MAX_FRAME_LEN)? };
        // SAFETY: caller guarantees `offsets` has `offsets_count` readable `u64`s when non-zero.
        let offs = unsafe { ffi_check::slice_in(offsets, offsets_count, MAX_BINDER_OFFSETS)? };
        // SAFETY: caller guarantees `sg_buf` has `sg_len` readable bytes when non-zero.
        let sg = unsafe { ffi_check::slice_in(sg_buf, sg_len, MAX_FRAME_LEN)? };
        // SAFETY: caller guarantees `send_fds` has `send_fds_count` readable `i32`s when non-zero.
        let fds = unsafe { ffi_check::slice_in(send_fds, send_fds_count, MAX_FDS_PER_MSG)? };
        if fds.iter().any(|&fd| fd < 0) {
            return Err(-libc::EBADF);
        }
        with_client(|c| {
            c.binder_reply_v2(
                dom,
                client_id,
                sender_vpid,
                sender_vtid,
                sender_uid,
                code,
                flags,
                pl,
                offs,
                sg,
                fds,
            )
        })
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn binder_recv_v2_inner(
    domain: u8,
    client_id: u64,
    vpid: i32,
    vtid: i32,
    out_meta: *mut WcHlBinderRecvV2,
    out_async_token: *mut u64,
    payload_buf: *mut u8,
    payload_cap: usize,
    offsets_buf: *mut u64,
    offsets_cap: usize,
    sg_buf: *mut u8,
    sg_cap: usize,
    fds_buf: *mut i32,
    fds_cap: usize,
    ref_events_buf: *mut WcHlBinderRefEvent,
    ref_events_cap: usize,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_meta.cast_const(), 1),
        ffi_check::opt_ptr_range(out_async_token.cast_const()),
        ffi_check::byte_range(payload_buf.cast_const(), payload_cap),
        ffi_check::byte_range(offsets_buf.cast_const(), offsets_cap),
        ffi_check::byte_range(sg_buf.cast_const(), sg_cap),
        ffi_check::byte_range(fds_buf.cast_const(), fds_cap),
        ffi_check::byte_range(ref_events_buf.cast_const(), ref_events_cap),
    ) {
        (Ok(r0), Ok(r1), Ok(r2), Ok(r3), Ok(r4), Ok(r5), Ok(r6)) => [r0, r1, r2, r3, r4, r5, r6],
        (Err(e), _, _, _, _, _, _)
        | (_, Err(e), _, _, _, _, _)
        | (_, _, Err(e), _, _, _, _)
        | (_, _, _, Err(e), _, _, _)
        | (_, _, _, _, Err(e), _, _)
        | (_, _, _, _, _, Err(e), _)
        | (_, _, _, _, _, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all output regions are disjoint;
    // helpers validate non-null, alignment, and bounded capacities.
    let (meta_slot, mut token_slot, pl_out, offs_out, sg_out, fds_out, refs_out) = match (
        unsafe { ffi_check::out_mut(out_meta) },
        unsafe { ffi_check::opt_out_mut(out_async_token) },
        unsafe { ffi_check::slice_out(payload_buf, payload_cap, MAX_FRAME_LEN) },
        unsafe { ffi_check::slice_out(offsets_buf, offsets_cap, MAX_BINDER_OFFSETS) },
        unsafe { ffi_check::slice_out(sg_buf, sg_cap, MAX_FRAME_LEN) },
        unsafe { ffi_check::slice_out(fds_buf, fds_cap, MAX_FDS_PER_MSG) },
        unsafe { ffi_check::slice_out(ref_events_buf, ref_events_cap, ffi_check::MAX_LIST_CAP) },
    ) {
        (Ok(m), Ok(t), Ok(p), Ok(o), Ok(s), Ok(f), Ok(r)) => (m, t, p, o, s, f, r),
        (Err(e), _, _, _, _, _, _)
        | (_, Err(e), _, _, _, _, _)
        | (_, _, Err(e), _, _, _, _)
        | (_, _, _, Err(e), _, _, _)
        | (_, _, _, _, Err(e), _, _)
        | (_, _, _, _, _, Err(e), _)
        | (_, _, _, _, _, _, Err(e)) => return e,
    };
    if let Some(slot) = token_slot.as_deref_mut() {
        *slot = 0;
    }
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        let Some(msg) = with_client(|c| c.binder_recv_v2(dom, client_id, vpid, vtid))? else {
            return Ok(0);
        };
        let plen = msg.payload.len().min(pl_out.len());
        pl_out[..plen].copy_from_slice(&msg.payload[..plen]);
        let olen = msg.offsets.len().min(offs_out.len());
        offs_out[..olen].copy_from_slice(&msg.offsets[..olen]);
        let slen = msg.sg_buf.len().min(sg_out.len());
        sg_out[..slen].copy_from_slice(&msg.sg_buf[..slen]);
        let flen = msg.fds.len().min(fds_out.len());
        for (dst, fd) in fds_out.iter_mut().zip(msg.fds.into_iter().take(flen)) {
            *dst = fd.into_raw_fd();
        }
        let rlen = msg.ref_events.len().min(refs_out.len());
        for (dst, ev) in refs_out.iter_mut().zip(msg.ref_events.iter().take(rlen)) {
            *dst = WcHlBinderRefEvent {
                binder_ptr: ev.binder_ptr,
                cookie: ev.cookie,
                strong: u8::from(ev.strong),
                _pad: [0; 7],
            };
        }
        if let Some(slot) = token_slot.as_deref_mut() {
            *slot = msg.async_token;
        }
        *meta_slot = WcHlBinderRecvV2 {
            kind: msg.kind as u8,
            is_reply: u8::from(msg.is_reply),
            has_more: u8::from(msg.has_more),
            spawn_looper: u8::from(msg.spawn_looper),
            sender_vpid: msg.sender_vpid,
            sender_uid: msg.sender_uid,
            code: msg.code,
            flags: msg.flags,
            _pad: 0,
            target_ptr: msg.target_ptr,
            cookie: msg.cookie,
            death_cookie: msg.death_cookie,
            payload_len: plen,
            offsets_count: olen,
            sg_len: slen,
            fds_count: flen,
            ref_events_count: rlen,
        };
        Ok(1)
    })
}

/// Pop one pending Binder message for `(client_id, vtid)`. Returns `1` if a
/// message was copied, `0` if empty, or negative errno.
///
/// # Safety
/// Output buffers must be aligned, non-overlapping, and writable for their
/// given capacities.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_recv_v2(
    domain: u8,
    client_id: u64,
    vpid: i32,
    vtid: i32,
    out_meta: *mut WcHlBinderRecvV2,
    payload_buf: *mut u8,
    payload_cap: usize,
    offsets_buf: *mut u64,
    offsets_cap: usize,
    sg_buf: *mut u8,
    sg_cap: usize,
    fds_buf: *mut i32,
    fds_cap: usize,
    ref_events_buf: *mut WcHlBinderRefEvent,
    ref_events_cap: usize,
) -> i32 {
    // SAFETY: caller guarantees output buffers match `binder_recv_v2_inner` preconditions.
    unsafe {
        binder_recv_v2_inner(
            domain,
            client_id,
            vpid,
            vtid,
            out_meta,
            std::ptr::null_mut(),
            payload_buf,
            payload_cap,
            offsets_buf,
            offsets_cap,
            sg_buf,
            sg_cap,
            fds_buf,
            fds_cap,
            ref_events_buf,
            ref_events_cap,
        )
    }
}

/// Pop one pending Binder message for `(client_id, vtid)` and write its
/// per-node `TF_ONE_WAY` serialization token to `out_async_token` (0 for
/// non-async messages). Keeps `wc_hl_binder_msg_v2` ABI unchanged.
///
/// # Safety
/// Output buffers must be aligned, non-overlapping, and writable for their
/// given capacities.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wc_hl_binder_recv_v2_ex(
    domain: u8,
    client_id: u64,
    vpid: i32,
    vtid: i32,
    out_meta: *mut WcHlBinderRecvV2,
    out_async_token: *mut u64,
    payload_buf: *mut u8,
    payload_cap: usize,
    offsets_buf: *mut u64,
    offsets_cap: usize,
    sg_buf: *mut u8,
    sg_cap: usize,
    fds_buf: *mut i32,
    fds_cap: usize,
    ref_events_buf: *mut WcHlBinderRefEvent,
    ref_events_cap: usize,
) -> i32 {
    // SAFETY: caller guarantees output buffers match `binder_recv_v2_inner` preconditions.
    unsafe {
        binder_recv_v2_inner(
            domain,
            client_id,
            vpid,
            vtid,
            out_meta,
            out_async_token,
            payload_buf,
            payload_cap,
            offsets_buf,
            offsets_cap,
            sg_buf,
            sg_cap,
            fds_buf,
            fds_cap,
            ref_events_buf,
            ref_events_cap,
        )
    }
}

/// Notify `wc-hl-manager` that the active `TF_ONE_WAY` transaction identified
/// by `async_token` has finished (`BC_FREE_BUFFER` or delivery abort), releasing
/// the next serialized oneway transaction queued on that Binder node.
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_async_done(
    domain: u8,
    client_id: u64,
    async_token: u64,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_async_done(dom, client_id, async_token))?;
        Ok(0)
    })
}

/// Apply strong/weak handle reference count deltas (`BC_INCREFS`, `BC_ACQUIRE`,
/// `BC_RELEASE`, `BC_DECREFS`) so handles and dead nodes are reclaimed cleanly.
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_handle_ref(
    domain: u8,
    client_id: u64,
    vpid: i32,
    handle: u32,
    strong_delta: i32,
    weak_delta: i32,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| {
            c.binder_handle_ref(dom, client_id, vpid, handle, strong_delta, weak_delta)
        })?;
        Ok(0)
    })
}

/// Abort the top in-flight synchronous transaction on `(client_id, vtid)` when
/// guest delivery fails irrecoverably, returning `BR_FAILED_REPLY` to the caller.
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_binder_abort_txn(
    domain: u8,
    client_id: u64,
    vpid: i32,
    vtid: i32,
) -> i32 {
    guard_i32(|| {
        let dom = BinderDomain::from_u8(domain)?;
        with_client(|c| c.binder_abort_txn(dom, client_id, vpid, vtid))?;
        Ok(0)
    })
}

// ---------------------------------------------------------------------------
// Container-manager-backed native macOS Mach-O host-exec helpers
// ---------------------------------------------------------------------------

pub(crate) fn validate_c_string_out_args(
    buf: *mut libc::c_char,
    cap: usize,
    out_len: *mut usize,
) -> Result<(), i32> {
    if out_len.is_null()
        || !out_len.is_aligned()
        || (out_len as usize)
            .checked_add(std::mem::size_of::<usize>())
            .is_none()
    {
        return Err(-libc::EINVAL);
    }
    if buf.is_null() {
        return if cap == 0 {
            Ok(())
        } else {
            Err(-libc::EINVAL)
        };
    }
    if cap > ffi_check::MAX_IO_BUF_LEN
        || !buf.is_aligned()
        || (buf as usize).checked_add(cap).is_none()
    {
        return Err(-libc::EINVAL);
    }
    ffi_check::non_overlapping(buf.cast_const(), cap, out_len.cast_const(), 1)
}

/// # Safety
/// `out_len` must be aligned and writable; when `buf` is non-null it must have
/// `cap` writable bytes disjoint from `out_len`.
pub(crate) unsafe fn write_c_string_out(
    text: &str,
    buf: *mut libc::c_char,
    cap: usize,
    out_len: *mut usize,
) -> Result<i32, i32> {
    let bytes = text.as_bytes();
    if bytes.contains(&0) {
        return Err(-libc::EINVAL);
    }
    validate_c_string_out_args(buf, cap, out_len)?;
    // SAFETY: `validate_c_string_out_args` proved `out_len` and `buf` are valid and disjoint;
    // `out_mut` checks non-null and alignment.
    let len_slot = unsafe { ffi_check::out_mut(out_len)? };
    if buf.is_null() {
        *len_slot = bytes.len();
        return Ok(0);
    }
    // SAFETY: `validate_c_string_out_args` proved `buf` is disjoint from `len_slot`;
    // `slice_out` validates alignment and bounded `cap`.
    let out_buf = unsafe { ffi_check::slice_out(buf, cap, ffi_check::MAX_IO_BUF_LEN)? };
    *len_slot = bytes.len();
    if out_buf.len() <= bytes.len() {
        return Err(-libc::ERANGE);
    }
    for (dst, &b) in out_buf.iter_mut().zip(bytes.iter()) {
        *dst = b as libc::c_char;
    }
    out_buf[bytes.len()] = 0;
    Ok(0)
}

/// Evaluate host-exec policy for `vpid` against the connected container manager.
/// Returns `1` (`Sandboxed`), `2` (`Unrestricted`), or negative errno (`-EPERM`, `-ESRCH`, `-ENOTCONN`).
///
/// # Safety
/// `target_binary` must be NULL or a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_host_exec_check(
    vpid: i32,
    target_binary: *const libc::c_char,
) -> i32 {
    guard_i32(|| {
        // SAFETY: caller guarantees `target_binary` is null or a valid C string.
        let target = unsafe { ffi_check::opt_cstr_in(target_binary, ffi_check::MAX_PATH_LEN)? };
        match with_client(|c| c.evaluate_host_exec(vpid, target))? {
            HostExecDecision::AllowSandboxed { .. } => Ok(HostExecPolicy::Sandboxed as i32),
            HostExecDecision::AllowUnrestricted => Ok(HostExecPolicy::Unrestricted as i32),
        }
    })
}

/// Evaluate host-exec policy for `vpid` against the connected container manager
/// and write the NUL-terminated Seatbelt SBPL profile into `buf`.
///
/// # Safety
/// `target_binary` must be NULL or a valid C string; `out_len` must be aligned
/// and writable; `buf` must have `cap` writable bytes disjoint from `out_len`
/// when non-NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_host_exec_sbpl(
    vpid: i32,
    target_binary: *const libc::c_char,
    buf: *mut libc::c_char,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    if let Err(e) = validate_c_string_out_args(buf, cap, out_len) {
        return e;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `target_binary` is null or a valid C string.
        let target = unsafe { ffi_check::opt_cstr_in(target_binary, ffi_check::MAX_PATH_LEN)? };
        match with_client(|c| c.evaluate_host_exec(vpid, target))? {
            // SAFETY: caller guarantees `buf` and `out_len` are valid writable outputs.
            HostExecDecision::AllowUnrestricted => unsafe {
                write_c_string_out("", buf, cap, out_len)
            },
            // SAFETY: caller guarantees `buf` and `out_len` are valid writable outputs.
            HostExecDecision::AllowSandboxed { sbpl, .. } => unsafe {
                write_c_string_out(&sbpl, buf, cap, out_len)
            },
        }
    })
}

/// Irreversibly drop `WC_HL_CAP_MACOS_EXEC` on `vpid` in the container manager.
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_container_host_exec_drop_cap(vpid: i32) -> i32 {
    guard_i32(|| {
        with_client(|c| c.drop_host_exec_cap(vpid))?;
        Ok(0)
    })
}

/// Register a newly forked native macOS Mach-O child with `wc-hl-manager` so it
/// inherits `parent_vpid`'s cgroup and is terminated by `cgroup.kill`.
///
/// # Safety
/// `comm` and `exe` must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_container_register_native_child(
    parent_vpid: i32,
    child_host_pid: i32,
    comm: *const libc::c_char,
    exe: *const libc::c_char,
) -> i32 {
    if child_host_pid <= 0 {
        return -libc::EINVAL;
    }
    guard_i32(|| {
        // SAFETY: caller guarantees `comm` is a valid C string.
        let comm = unsafe { ffi_check::cstr_in(comm, ffi_check::MAX_STR_LEN)? };
        // SAFETY: caller guarantees `exe` is a valid C string.
        let exe = unsafe { ffi_check::cstr_in(exe, ffi_check::MAX_PATH_LEN)? };
        with_client(|c| c.register_native_child(parent_vpid, child_host_pid, comm, exe))
    })
}

// ---------------------------------------------------------------------------
// Virtual KMS Phase 3: DevTransferHeader probe, evdev (/dev/input/event0..1),
// and NETLINK_KOBJECT_UEVENT hotplug subscription
// ---------------------------------------------------------------------------

/// Probe an arbitrary host fd received over `SCM_RIGHTS` for a
/// `DevTransferHeader` token (`DEV_TRANSFER_MAGIC`).
///
/// Returns `1` if `raw_fd` is a valid device transfer token (writing non-null
/// out pointers), or `0` otherwise.
///
/// # Safety
/// Any non-null output pointer must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_dev_probe_transfer_fd(
    raw_fd: i32,
    out_kind: *mut u8,
    out_major: *mut u32,
    out_minor: *mut u32,
    out_handle_id: *mut u64,
) -> i32 {
    let ranges = match (
        ffi_check::opt_ptr_range(out_kind.cast_const()),
        ffi_check::opt_ptr_range(out_major.cast_const()),
        ffi_check::opt_ptr_range(out_minor.cast_const()),
        ffi_check::opt_ptr_range(out_handle_id.cast_const()),
    ) {
        (Ok(r0), Ok(r1), Ok(r2), Ok(r3)) => [r0, r1, r2, r3],
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all non-null outputs are disjoint;
    // `opt_out_mut` validates alignment.
    let (kind_slot, major_slot, minor_slot, handle_slot) = match (
        unsafe { ffi_check::opt_out_mut(out_kind) },
        unsafe { ffi_check::opt_out_mut(out_major) },
        unsafe { ffi_check::opt_out_mut(out_minor) },
        unsafe { ffi_check::opt_out_mut(out_handle_id) },
    ) {
        (Ok(k), Ok(ma), Ok(mi), Ok(h)) => (k, ma, mi, h),
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    guard_i32(|| {
        // SAFETY: `borrow_fd` rejects negative descriptors before probing.
        let Ok(borrowed) = (unsafe { ffi_check::borrow_fd(raw_fd) }) else {
            return Ok(0);
        };
        match probe_transfer_fd(borrowed.as_raw_fd()) {
            Some(hdr) => {
                if let Some(slot) = kind_slot {
                    *slot = hdr.kind;
                }
                if let Some(slot) = major_slot {
                    *slot = hdr.dev_major;
                }
                if let Some(slot) = minor_slot {
                    *slot = hdr.dev_minor;
                }
                if let Some(slot) = handle_slot {
                    *slot = hdr.handle_id;
                }
                Ok(1)
            }
            None => Ok(0),
        }
    })
}

/// Open a virtual evdev handle (`kind`: `0 = keyboard/event0`, `1 = pointer/event1`)
/// in `wc-hl-manager`.
///
/// # Safety
/// `out_id`, `out_wake_fd`, and `out_transfer_fd` must be aligned, writable,
/// and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_evdev_open(
    kind: u8,
    out_id: *mut u64,
    out_wake_fd: *mut i32,
    out_transfer_fd: *mut i32,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_id.cast_const(), 1),
        ffi_check::byte_range(out_wake_fd.cast_const(), 1),
        ffi_check::byte_range(out_transfer_fd.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all outputs are disjoint; `out_mut` checks null/alignment.
    let (id_slot, wake_slot, xfer_slot) = match (
        unsafe { ffi_check::out_mut(out_id) },
        unsafe { ffi_check::out_mut(out_wake_fd) },
        unsafe { ffi_check::out_mut(out_transfer_fd) },
    ) {
        (Ok(i), Ok(w), Ok(x)) => (i, w, x),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    *id_slot = 0;
    *wake_slot = -1;
    *xfer_slot = -1;
    guard_i32(|| {
        let ev_kind = EvdevKind::from_u8(kind)?;
        let (id, wake_fd, transfer_fd) = with_client(|c| c.evdev_open(ev_kind))?;
        *id_slot = id;
        *wake_slot = wake_fd.into_raw_fd();
        *xfer_slot = transfer_fd.into_raw_fd();
        Ok(0)
    })
}

/// Attach to an existing virtual evdev handle `id` proving possession of
/// `transfer_fd` received via `SCM_RIGHTS`. Locally duplicates `transfer_fd`
/// (`FD_CLOEXEC`) into `*out_transfer_fd` so subsequent re-transfers keep
/// working without retaining `transfer_fd` inside `wc-hl-manager`.
///
/// # Safety
/// `out_kind`, `out_wake_fd`, and `out_transfer_fd` must be aligned, writable,
/// and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_evdev_attach_fd(
    id: u64,
    transfer_fd: i32,
    out_kind: *mut u8,
    out_wake_fd: *mut i32,
    out_transfer_fd: *mut i32,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_kind.cast_const(), 1),
        ffi_check::byte_range(out_wake_fd.cast_const(), 1),
        ffi_check::byte_range(out_transfer_fd.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all outputs are disjoint; `out_mut` checks null/alignment.
    let (kind_slot, wake_slot, xfer_slot) = match (
        unsafe { ffi_check::out_mut(out_kind) },
        unsafe { ffi_check::out_mut(out_wake_fd) },
        unsafe { ffi_check::out_mut(out_transfer_fd) },
    ) {
        (Ok(k), Ok(w), Ok(x)) => (k, w, x),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    *kind_slot = 0;
    *wake_slot = -1;
    *xfer_slot = -1;
    // SAFETY: `borrow_fd` rejects negative descriptors with `-EBADF`.
    let borrowed = match unsafe { ffi_check::borrow_fd(transfer_fd) } {
        Ok(f) => f,
        Err(e) => return e,
    };
    guard_i32(|| {
        // Duplicate `transfer_fd` locally BEFORE incrementing broker refcount so
        // EMFILE never leaks a daemon ref and callers retain a live transfer_fd
        // for future re-transfers (Trap #7/#8).
        let local_xfer = borrowed
            .try_clone_to_owned()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let (kind, wake_fd) =
            with_client(|c| c.evdev_attach_with_fd(id, borrowed.as_raw_fd()))?;
        *kind_slot = kind as u8;
        *wake_slot = wake_fd.into_raw_fd();
        *xfer_slot = local_xfer.into_raw_fd();
        Ok(0)
    })
}

/// Attach to an existing virtual evdev handle `id` (same-connection only; cross-
/// connection callers must use [`wc_hl_evdev_attach_fd`] with `transfer_fd`).
///
/// # Safety
/// `out_kind`, `out_wake_fd`, and `out_transfer_fd` must be aligned, writable,
/// and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_evdev_attach(
    id: u64,
    out_kind: *mut u8,
    out_wake_fd: *mut i32,
    out_transfer_fd: *mut i32,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_kind.cast_const(), 1),
        ffi_check::byte_range(out_wake_fd.cast_const(), 1),
        ffi_check::byte_range(out_transfer_fd.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all outputs are disjoint; `out_mut` checks null/alignment.
    let (kind_slot, wake_slot, xfer_slot) = match (
        unsafe { ffi_check::out_mut(out_kind) },
        unsafe { ffi_check::out_mut(out_wake_fd) },
        unsafe { ffi_check::out_mut(out_transfer_fd) },
    ) {
        (Ok(k), Ok(w), Ok(x)) => (k, w, x),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    *kind_slot = 0;
    *wake_slot = -1;
    *xfer_slot = -1;
    guard_i32(|| {
        let (kind, wake_fd) = with_client(|c| c.evdev_attach(id))?;
        *kind_slot = kind as u8;
        *wake_slot = wake_fd.into_raw_fd();
        *xfer_slot = -1;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_evdev_close(id: u64) -> i32 {
    guard_i32(|| {
        with_client(|c| c.evdev_close(id))?;
        Ok(0)
    })
}

/// Adjust the daemon-side in-flight `SCM_RIGHTS` transfer reference count for a
/// virtual evdev handle (`delta = +1` before sending `transfer_fd`,
/// `delta = -1` if `sendmsg` fails).
#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_evdev_transfer_ref(id: u64, delta: i32) -> i32 {
    if delta != 1 && delta != -1 {
        return -libc::EINVAL;
    }
    guard_i32(|| {
        with_client(|c| c.evdev_transfer_ref(id, delta))?;
        Ok(0)
    })
}

/// Dispatch one `EVIOC*` ioctl on virtual evdev handle `id`.
/// Returns the ioctl return value (`>= 0`) or negative host errno.
///
/// # Safety
/// `in_data` must be readable for `in_len` bytes when `in_len > 0`;
/// `out_data` must be writable for `out_cap` bytes when `out_cap > 0`;
/// `out_len` may be null or aligned/writable. All non-empty regions must be
/// disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_evdev_ioctl(
    id: u64,
    cmd: u32,
    in_data: *const u8,
    in_len: usize,
    out_data: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(in_data, in_len),
        ffi_check::byte_range(out_data.cast_const(), out_cap),
        ffi_check::opt_ptr_range(out_len.cast_const()),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved input and output regions are disjoint;
    // helpers validate non-null, alignment, and bounded lengths.
    let (in_slice, out_slice, mut len_slot) = match (
        unsafe { ffi_check::slice_in(in_data, in_len, ffi_check::MAX_IO_BUF_LEN) },
        unsafe { ffi_check::slice_out(out_data, out_cap, ffi_check::MAX_IO_BUF_LEN) },
        unsafe { ffi_check::opt_out_mut(out_len) },
    ) {
        (Ok(i), Ok(o), Ok(l)) => (i, o, l),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Some(slot) = len_slot.as_deref_mut() {
        *slot = 0;
    }
    guard_i32(|| {
        let cap_u32 = out_slice.len().min(u32::MAX as usize) as u32;
        let (result, out_bytes) = with_client(|c| c.evdev_ioctl(id, cmd, in_slice, cap_u32))?;
        let copy_n = out_bytes.len().min(out_slice.len());
        out_slice[..copy_n].copy_from_slice(&out_bytes[..copy_n]);
        if let Some(slot) = len_slot {
            *slot = copy_n;
        }
        Ok(result)
    })
}

/// Read whole 24-byte `LinuxInputEvent` records from virtual evdev handle `id`.
///
/// # Safety
/// `buf` must be writable for `cap` bytes when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_evdev_read(id: u64, buf: *mut u8, cap: usize) -> i32 {
    // SAFETY: caller guarantees `buf` has `cap` writable bytes when `cap > 0`;
    // `slice_out` validates non-null, alignment, and bounded `cap`.
    let out_slice = match unsafe { ffi_check::slice_out(buf, cap, ffi_check::MAX_IO_BUF_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    guard_i32(|| {
        let max_bytes = out_slice.len().min(i32::MAX as usize) as u32;
        let bytes = with_client(|c| c.evdev_read(id, max_bytes))?;
        let n = bytes.len().min(out_slice.len());
        out_slice[..n].copy_from_slice(&bytes[..n]);
        Ok(n as i32)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_hl_evdev_poll(id: u64) -> u32 {
    panic::catch_unwind(|| with_client(|c| c.evdev_poll(id)).unwrap_or(0)).unwrap_or(0)
}

/// Subscribe to `NETLINK_KOBJECT_UEVENT` hotplug datagrams from `wc-hl-manager`.
///
/// # Safety
/// `out_fd` must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_uevent_subscribe(nl_groups: u32, out_fd: *mut i32) -> i32 {
    // SAFETY: caller guarantees `out_fd` is writable; `out_mut` checks null/alignment.
    let fd_slot = match unsafe { ffi_check::out_mut(out_fd) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    *fd_slot = -1;
    guard_i32(|| {
        let fd = with_client(|c| c.uevent_subscribe(nl_groups))?;
        *fd_slot = fd.into_raw_fd();
        Ok(0)
    })
}

/// Register or update a cross-process `NETLINK_ROUTE` multicast subscription in `wc-hl-manager`.
///
/// When `sub_id == 0`, `reply_fd` (the write end of the socket's local `AF_UNIX`
/// `SOCK_DGRAM` socketpair) is passed via `SCM_RIGHTS` so broadcasts land directly
/// on the socket's existing `host_fd`. When `sub_id != 0`, updates `nl_groups` in
/// place (and `nl_groups == 0` unsubscribes).
///
/// # Safety
/// `out_sub_id`, when non-null, must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_route_subscribe(
    sub_id: u64,
    nl_groups: u32,
    reply_fd: i32,
    out_sub_id: *mut u64,
) -> i32 {
    // SAFETY: caller guarantees non-null `out_sub_id` is writable; `opt_out_mut` checks alignment.
    let sub_slot = match unsafe { ffi_check::opt_out_mut(out_sub_id) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    guard_i32(|| {
        let fd_opt = if reply_fd >= 0 {
            // SAFETY: `reply_fd >= 0` was verified above; `borrow_fd` validates
            // the descriptor for the duration of this call.
            let borrowed = unsafe { ffi_check::borrow_fd(reply_fd)? };
            Some(borrowed.as_raw_fd())
        } else {
            None
        };
        let assigned = with_client(|c| c.route_subscribe(sub_id, nl_groups, fd_opt))?;
        if let Some(slot) = sub_slot {
            *slot = assigned;
        }
        Ok(0)
    })
}

/// Broadcast a raw `NETLINK_ROUTE` multicast datagram to matching subscribers across
/// all container processes via `wc-hl-manager`.
///
/// # Safety
/// `payload` must be readable for `payload_len` bytes when `payload_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_route_broadcast(
    group_bit: u32,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    if payload_len == 0 {
        return -libc::EINVAL;
    }
    // SAFETY: caller guarantees `payload` has `payload_len` readable bytes;
    // `slice_in` validates non-null, alignment, and `<= MAX_FRAME_LEN`.
    let slice = match unsafe { ffi_check::slice_in(payload, payload_len, MAX_FRAME_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    guard_i32(|| {
        let delivered = with_client(|c| c.route_broadcast(group_bit, slice))?;
        Ok(delivered.min(i32::MAX as u32) as i32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binder_v2_ffi_abi_layout_and_null_guards() {
        assert_eq!(std::mem::size_of::<WcHlBinderRefEvent>(), 24);
        assert_eq!(std::mem::size_of::<WcHlBinderRecvV2>(), 88);

        let mut cid = 0u64;
        let mut wfd = -1i32;
        assert_eq!(
            // SAFETY: null `out_client_id` is rejected before dereference.
            unsafe { wc_hl_binder_open_v2(0, 1, std::ptr::null_mut(), &mut wfd) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `out_wake_fd` is rejected before dereference.
            unsafe { wc_hl_binder_open_v2(0, 1, &mut cid, std::ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `out_meta` is rejected before dereference.
            unsafe {
                wc_hl_binder_recv_v2(
                    0,
                    1,
                    1,
                    1,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                )
            },
            -libc::EINVAL
        );
        let mut meta = WcHlBinderRecvV2::default();
        assert_eq!(
            // SAFETY: null `payload_buf` with non-zero `payload_cap` is rejected.
            unsafe {
                wc_hl_binder_recv_v2(
                    0,
                    1,
                    1,
                    1,
                    &mut meta,
                    std::ptr::null_mut(),
                    16,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(wc_hl_binder_looper(0, 1, 1, 1, 99), -libc::EINVAL);
        let bad_fds = [3, -1];
        assert_eq!(
            // SAFETY: `bad_fds` is readable for 2 elements; negative fd returns -EBADF.
            unsafe {
                wc_hl_binder_transact(
                    0,
                    1,
                    0,
                    0,
                    1,
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    bad_fds.as_ptr(),
                    bad_fds.len(),
                )
            },
            -libc::EBADF
        );
        assert_eq!(
            // SAFETY: `bad_fds` is readable for 2 elements; negative fd returns -EBADF.
            unsafe {
                wc_hl_binder_transact_v2(
                    0,
                    1,
                    1,
                    1,
                    0,
                    0,
                    1,
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    bad_fds.as_ptr(),
                    bad_fds.len(),
                )
            },
            -libc::EBADF
        );
    }

    #[test]
    fn cgroup_path_output_overlap_is_rejected() {
        let mut storage = [0u64; 8];
        let bytes = storage.as_mut_ptr().cast::<libc::c_char>();
        // SAFETY: `storage` holds 64 writable bytes; NUL-terminated path fits easily.
        unsafe {
            *bytes = b'a' as libc::c_char;
            *bytes.add(1) = 0;
            assert_eq!(
                wc_hl_cgroup_stat(bytes.cast_const(), storage.as_mut_ptr().cast::<WcHlVfsStat>()),
                -libc::EINVAL
            );
            assert_eq!(
                wc_hl_cgroup_watch(bytes.cast_const(), storage.as_mut_ptr().cast::<i32>()),
                -libc::EINVAL
            );
            assert_eq!(
                wc_hl_cgroup_write(
                    1,
                    bytes.cast_const(),
                    std::ptr::null(),
                    0,
                    storage.as_mut_ptr().cast::<i32>(),
                    1,
                    std::ptr::null_mut(),
                ),
                -libc::EINVAL
            );
        }
    }

    #[test]
    fn binds_and_peer_cred_ffi_null_guards() {
        let mut count = 0usize;
        assert_eq!(
            // SAFETY: null `out_count` is rejected before dereference.
            unsafe { wc_hl_container_list_binds(1, std::ptr::null_mut(), 0, std::ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `entries_out` with non-zero `cap` is rejected.
            unsafe { wc_hl_container_list_binds(1, std::ptr::null_mut(), 4, &mut count) },
            -libc::EINVAL
        );
        let mut vpid = 0i32;
        let mut uid = 0u32;
        let mut gid = 0u32;
        assert_eq!(
            // SAFETY: null `out_vpid` is rejected before dereference.
            unsafe { wc_hl_container_get_peer_cred(1, std::ptr::null_mut(), &mut uid, &mut gid) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `out_uid` is rejected before dereference.
            unsafe { wc_hl_container_get_peer_cred(1, &mut vpid, std::ptr::null_mut(), &mut gid) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `out_gid` is rejected before dereference.
            unsafe { wc_hl_container_get_peer_cred(1, &mut vpid, &mut uid, std::ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn non_positive_host_pid_is_rejected_at_ffi_boundary() {
        let mut vpid = 0i32;
        let mut uid = 0u32;
        let mut gid = 0u32;
        for bad_pid in [0, -1, -42, i32::MIN] {
            assert_eq!(
                // SAFETY: valid C strings; non-positive `host_pid` is rejected before RPC.
                unsafe {
                    wc_hl_container_register(bad_pid, 0, 0, c"init".as_ptr(), c"/sbin/init".as_ptr())
                },
                -libc::EINVAL
            );
            assert_eq!(
                // SAFETY: valid C strings; non-positive `child_host_pid` is rejected before RPC.
                unsafe {
                    wc_hl_container_register_native_child(
                        1,
                        bad_pid,
                        c"helper".as_ptr(),
                        c"/usr/bin/true".as_ptr(),
                    )
                },
                -libc::EINVAL
            );
            assert_eq!(
                // SAFETY: valid disjoint out pointers; non-positive `host_pid` is rejected before RPC.
                unsafe { wc_hl_container_get_peer_cred(bad_pid, &mut vpid, &mut uid, &mut gid) },
                -libc::EINVAL
            );
        }
    }

    #[test]
    fn write_c_string_out_rejects_embedded_nul_and_invalid_buf_without_clobbering_out_len() {
        let mut out_len = 0x5555usize;
        let mut buf = [0 as libc::c_char; 16];
        // Embedded NUL must be rejected without mutating `out_len`.
        assert_eq!(
            // SAFETY: `buf` and `out_len` are valid disjoint writable outputs.
            unsafe { write_c_string_out("abc\0def", buf.as_mut_ptr(), buf.len(), &mut out_len) },
            Err(-libc::EINVAL)
        );
        assert_eq!(out_len, 0x5555);

        // Null `buf` with non-zero `cap` must return -EINVAL without mutating `out_len`.
        assert_eq!(
            // SAFETY: null `buf` with non-zero `cap` is rejected before dereference.
            unsafe { write_c_string_out("abc", std::ptr::null_mut(), 8, &mut out_len) },
            Err(-libc::EINVAL)
        );
        assert_eq!(out_len, 0x5555);

        // Pre-RPC output validation rejects invalid pointers before hitting ENOTCONN.
        assert_eq!(
            // SAFETY: null `out_len` is rejected before dereference or RPC.
            unsafe {
                wc_hl_cgroup_read(c"cgroup.procs".as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut())
            },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `buf` with non-zero `cap` is rejected before dereference or RPC.
            unsafe {
                wc_hl_proc_read(1, c"/proc/1/stat".as_ptr(), std::ptr::null_mut(), 16, &mut out_len)
            },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null `out_len` is rejected before dereference or RPC.
            unsafe {
                wc_hl_proc_readlink(1, c"/proc/1/exe".as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut())
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn eventfd_adopt_fd_passes_backing_proof_for_unrelated_process() {
        use std::ffi::CString;
        use wc_hl_container::daemon::ContainerDaemon;

        let dir = std::env::temp_dir().join(format!(
            "wc-hl-ffi-efd-adopt-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("ffi-efd-adopt".into(), sock.clone()).unwrap();

        // Root daemon process (e.g. PipeWire) registers in container and creates
        // a local peer-to-peer CrossEventFd with zero manager RPCs.
        let mut pipewire = ContainerClient::connect(&sock).unwrap();
        let pw_vpid = pipewire
            .register_process(51_001, None, 0, "pipewire", "/usr/bin/pipewire", &[])
            .unwrap();
        assert_eq!(pw_vpid, 1);
        let mut pw_handle: *mut CrossEventFd = std::ptr::null_mut();
        let mut pw_poll = -1i32;
        let mut pw_id = 0u64;
        // SAFETY: disjoint writable output pointers.
        assert_eq!(
            unsafe { wc_hl_eventfd_create(42, 0, &mut pw_handle, &mut pw_poll, &mut pw_id) },
            0
        );
        assert!(!pw_handle.is_null() && pw_poll >= 0 && pw_id != 0);

        let mut exported = [-1i32; 3];
        // SAFETY: `pw_handle` is live and `exported` has room for 3 descriptors.
        assert_eq!(
            unsafe { wc_hl_eventfd_export_fds(pw_handle, exported.as_mut_ptr()) },
            0
        );
        assert!(exported.iter().all(|&fd| fd >= 0));
        assert_eq!(wc_hl_eventfd_probe_backing_fd(exported[0]), 1);
        assert_eq!(wc_hl_eventfd_probe_backing_fd(exported[1]), 0);

        // Unrelated unprivileged client connects via FFI (thread-local client) and drops to uid 1000.
        let c_sock = CString::new(sock.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated C path string.
        assert_eq!(unsafe { wc_hl_container_connect(c_sock.as_ptr()) }, 1);
        // SAFETY: valid C strings and positive host_pid.
        let client_vpid = unsafe {
            wc_hl_container_register(51_002, 0, 0, c"audio-app".as_ptr(), c"/usr/bin/app".as_ptr())
        };
        assert!(client_vpid > pw_vpid);
        assert_eq!(
            wc_hl_container_set_cred(client_vpid, 1000, 1000, 1000, 1000, 1000, 1000),
            0
        );

        // Unprivileged uid=1000 gets -EPERM on OP_RESOLVE_PID(1) but 0 on OP_PID_EXISTS(1)!
        assert_eq!(wc_hl_container_resolve_pid(pw_vpid), -libc::EPERM);
        assert_eq!(wc_hl_container_pid_exists(pw_vpid), 0);
        assert_eq!(wc_hl_container_pid_exists(999_999), -libc::ESRCH);

        // Adopting peer-to-peer 3-FD triplet succeeds locally without any manager RPC!
        let mut adopted: *mut CrossEventFd = std::ptr::null_mut();
        let mut poll_fd = -1i32;
        // SAFETY: disjoint valid output pointers and open exported triplet.
        let rc = unsafe {
            wc_hl_eventfd_adopt_fds(
                exported[0],
                exported[1],
                exported[2],
                &mut adopted,
                &mut poll_fd,
            )
        };
        assert_eq!(rc, 1);
        assert!(!adopted.is_null());
        assert!(poll_fd >= 0);

        let mut val = 0u64;
        // SAFETY: `adopted` was returned by `wc_hl_eventfd_adopt_fds` and `val` is writable.
        assert_eq!(unsafe { wc_hl_eventfd_read(adopted, 1, &mut val) }, 0);
        assert_eq!(val, 42);

        // Bidirectional write on adopted handle wakes original handle.
        // SAFETY: `adopted` and `pw_handle` are live.
        assert_eq!(unsafe { wc_hl_eventfd_write(adopted, 7) }, 0);
        assert_eq!(unsafe { wc_hl_eventfd_read(pw_handle, 1, &mut val) }, 0);
        assert_eq!(val, 7);

        // Legacy 1-FD adopt returns -ENOSYS on an eventfd backing fd, 0 on a plain file.
        let mut legacy_h: *mut CrossEventFd = std::ptr::null_mut();
        let mut legacy_p = -1i32;
        // SAFETY: disjoint outputs and live backing fd.
        assert_eq!(
            unsafe { wc_hl_eventfd_adopt_fd(exported[0], &mut legacy_h, &mut legacy_p) },
            -libc::ENOSYS
        );
        // SAFETY: close caller-owned exported triplet descriptors.
        for fd in exported {
            unsafe { libc::close(fd) };
        }

        // Non-eventfd regular file returns 0 cleanly.
        let plain_path = dir.join("plain.bin");
        std::fs::write(&plain_path, b"not-an-eventfd").unwrap();
        let plain = std::fs::File::open(&plain_path).unwrap();
        let mut plain_handle: *mut CrossEventFd = std::ptr::null_mut();
        let mut plain_poll = -1i32;
        // SAFETY: disjoint valid output pointers and open regular fd.
        let plain_rc = unsafe {
            wc_hl_eventfd_adopt_fd(plain.as_raw_fd(), &mut plain_handle, &mut plain_poll)
        };
        assert_eq!(plain_rc, 0);
        assert!(plain_handle.is_null());
        assert_eq!(plain_poll, -1);

        // SAFETY: releasing our unique handles once.
        unsafe { wc_hl_eventfd_release(adopted) };
        unsafe { wc_hl_eventfd_release(pw_handle) };
        wc_hl_container_disconnect();
        drop(pipewire);
        daemon.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn binder_v2_ex_async_done_handle_ref_and_abort_ffi_roundtrip() {
        use std::ffi::CString;
        use wc_hl_container::binder::{BINDER_TYPE_BINDER, FLAT_BINDER_OBJ_SIZE, TF_ONE_WAY};
        use wc_hl_container::daemon::ContainerDaemon;

        let dir = std::env::temp_dir().join(format!(
            "wc-hl-binder-ex-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("binder-ex-ffi".into(), sock.clone()).unwrap();

        let c_sock = CString::new(sock.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path.
        assert_eq!(unsafe { wc_hl_container_connect(c_sock.as_ptr()) }, 1);
        // SAFETY: valid C strings.
        let vpid = unsafe {
            wc_hl_container_register(52_001, 0, 0, c"servicemanager".as_ptr(), c"/system/bin/servicemanager".as_ptr())
        };
        assert!(vpid > 0);

        let mut cid = 0u64;
        let mut wake_fd = -1i32;
        // SAFETY: disjoint valid output slots.
        assert_eq!(unsafe { wc_hl_binder_open_v2(0, vpid, &mut cid, &mut wake_fd) }, 0);
        assert!(cid != 0 && wake_fd >= 0);
        assert_eq!(wc_hl_binder_set_context_mgr_v2(0, cid, vpid), 0);
        assert_eq!(wc_hl_binder_looper(0, cid, vpid, 1, 0), 0);
        assert_eq!(wc_hl_binder_looper(0, cid, vpid, 2, 0), 0);

        // Send 2 TF_ONE_WAY transactions to handle 0 (context manager).
        let payload1 = b"create";
        let payload2 = b"bind";
        // SAFETY: valid payload slices.
        assert!(
            unsafe {
                wc_hl_binder_transact_v2(
                    0,
                    cid,
                    vpid,
                    3,
                    0,
                    0,
                    11,
                    TF_ONE_WAY,
                    payload1.as_ptr(),
                    payload1.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                )
            } >= 0
        );
        assert!(
            unsafe {
                wc_hl_binder_transact_v2(
                    0,
                    cid,
                    vpid,
                    3,
                    0,
                    0,
                    12,
                    TF_ONE_WAY,
                    payload2.as_ptr(),
                    payload2.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                )
            } >= 0
        );

        let mut meta = WcHlBinderRecvV2::default();
        let mut tok = 0u64;
        let mut pl_buf = [0u8; 64];
        // SAFETY: disjoint valid output buffers.
        assert_eq!(
            unsafe {
                wc_hl_binder_recv_v2_ex(
                    0,
                    cid,
                    vpid,
                    1,
                    &mut meta,
                    &mut tok,
                    pl_buf.as_mut_ptr(),
                    pl_buf.len(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                )
            },
            1
        );
        assert_eq!(meta.code, 11);
        assert_ne!(tok, 0);

        // Looper 2 sees empty (0) until async_done fires!
        let mut tok2 = 999u64;
        // SAFETY: disjoint valid output buffers.
        assert_eq!(
            unsafe {
                wc_hl_binder_recv_v2_ex(
                    0,
                    cid,
                    vpid,
                    2,
                    &mut meta,
                    &mut tok2,
                    pl_buf.as_mut_ptr(),
                    pl_buf.len(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                )
            },
            0
        );
        assert_eq!(tok2, 0);

        // Complete async token -> looper 2 receives txn 12!
        assert_eq!(wc_hl_binder_async_done(0, cid, tok), 0);
        // SAFETY: disjoint valid output buffers.
        assert_eq!(
            unsafe {
                wc_hl_binder_recv_v2_ex(
                    0,
                    cid,
                    vpid,
                    2,
                    &mut meta,
                    &mut tok2,
                    pl_buf.as_mut_ptr(),
                    pl_buf.len(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                )
            },
            1
        );
        assert_eq!(meta.code, 12);
        assert_ne!(tok2, 0);
        assert_eq!(wc_hl_binder_async_done(0, cid, tok2), 0);

        // Handle ref and abort_txn FFI entrypoints succeed cleanly.
        assert_eq!(wc_hl_binder_handle_ref(0, cid, vpid, 0, -1, 0), 0);
        assert_eq!(wc_hl_binder_abort_txn(0, cid, vpid, 1), 0);
        // Overlapping meta & token rejected with -EINVAL.
        let overlap_tok = (&raw mut meta).cast::<u64>();
        // SAFETY: overlapping pointers are rejected before dereference.
        assert_eq!(
            unsafe {
                wc_hl_binder_recv_v2_ex(
                    0,
                    cid,
                    vpid,
                    1,
                    &mut meta,
                    overlap_tok,
                    pl_buf.as_mut_ptr(),
                    pl_buf.len(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    0,
                )
            },
            -libc::EINVAL
        );

        // Export dummy flat_binder_object size check to keep import used.
        assert_eq!(FLAT_BINDER_OBJ_SIZE, 24);
        assert_ne!(BINDER_TYPE_BINDER, 0);

        // SAFETY: closing wake_fd returned by wc_hl_binder_open_v2.
        unsafe { libc::close(wake_fd) };
        assert_eq!(wc_hl_binder_close_v2(0, cid), 0);
        wc_hl_container_disconnect();
        daemon.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
