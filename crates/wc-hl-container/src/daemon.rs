//! Native Rust container manager daemon (`wc-hl-manager`).
//!
//! One daemon instance per isolated container. Listens on a `0600` Unix domain
//! socket and checks `peer_uid == geteuid()` on every connection (no crypto).
//! Handles:
//! - Container process table, virtual PIDs, `PR_SET_CHILD_SUBREAPER`, orphan
//!   reparenting, zombie reaping, and automatic cleanup if a client `hl`
//!   process dies unexpectedly.
//! - Simulated cgroupfs v2 (`/sys/fs/cgroup`) with live `cgroup.events` wake
//!   pipes (passed via `SCM_RIGHTS`) so `systemd` gets `inotify`/`poll`
//!   notifications when cgroups become populated or empty.
//! - Simulated namespaces (user, PID, mount, UTS, IPC, net, cgroup) and `/proc`.
//! - Cross-box `eventfd` registry so `eventfd` fds passed over `SCM_RIGHTS`
//!   between separate `hl` processes work for PipeWire and D-Bus.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use dwsl_drm::drm::SharedDrm;
use dwsl_drm::kms::{DrmModeInfo, KmsCommitSink};

use crate::binder::{
    BinderBroker, BinderClientBudget, BinderDomain, BinderLooperOp, BinderQuotaOwner,
    MAX_BINDER_CLIENTS_PER_CONN, MAX_BINDER_OFFSETS,
};
use crate::cgroup::{CgroupEventChange, CgroupOwnerMeta, CgroupTree};
use crate::drm::{DrmBroker, DrmIoctlReply, drm_kind_from_u8, drm_kind_to_u8};
use crate::evdev::{EvdevBroker, EvdevKind};
use crate::host_exec::{
    HostBindMount, HostExecConfig, HostExecDecision, HostExecPolicy, HostExecRlimits,
    validate_absolute_host_path,
};
use crate::macos_apps::LaunchedMacApp;
use crate::ns::{ContainerState, VirtualCred};
use crate::protocol::{
    self, Decoder, Encoder, OP_BINDER_ABORT_TXN, OP_BINDER_ASYNC_DONE, OP_BINDER_CLEAR_DEATH,
    OP_BINDER_CLOSE, OP_BINDER_CLOSE_V2, OP_BINDER_HANDLE_REF, OP_BINDER_LOOPER, OP_BINDER_OPEN,
    OP_BINDER_OPEN_V2, OP_BINDER_RECV, OP_BINDER_RECV_V2, OP_BINDER_REPLY, OP_BINDER_REPLY_V2,
    OP_BINDER_REQUEST_DEATH, OP_BINDER_SET_CONTEXT_MGR, OP_BINDER_SET_CONTEXT_MGR_V2,
    OP_BINDER_SET_MAX_THREADS, OP_BINDER_SET_MAX_THREADS_V2, OP_BINDER_TRANSACT,
    OP_BINDER_TRANSACT_V2, OP_CGROUP_MKDIR, OP_CGROUP_READ, OP_CGROUP_READDIR,
    OP_CGROUP_RMDIR, OP_CGROUP_STAT, OP_CGROUP_WATCH, OP_CGROUP_WRITE, OP_DRM_ATTACH, OP_DRM_CLOSE,
    OP_DRM_DUMB_MMAP, OP_DRM_IOCTL, OP_DRM_OPEN, OP_DRM_POLL_FD, OP_DRM_READ_EVENTS,
    OP_DRM_TRANSFER_REF, OP_EVDEV_ATTACH, OP_EVDEV_CLOSE, OP_EVDEV_INJECT, OP_EVDEV_IOCTL,
    OP_EVDEV_OPEN, OP_EVDEV_POLL, OP_EVDEV_READ, OP_EVDEV_TRANSFER_REF, EVDEV_INJECT_ABS_MOTION,
    EVDEV_INJECT_BUTTON, EVDEV_INJECT_KEY,
    OP_EVENTFD_CREATE, OP_EVENTFD_LOOKUP, OP_EXEC, OP_EXIT, OP_GET_PEER_CRED, OP_GET_SUBREAPER,
    OP_HOST_EXEC_DROP_CAP, OP_HOST_EXEC_EVAL, OP_HOST_EXEC_REGISTER_CHILD, OP_HOST_EXEC_SET_CONFIG,
    OP_LIST_BINDS, OP_MACOS_LAUNCH_APP, OP_MACOS_LIST_LAUNCHED, OP_MOUNT, OP_PID_EXISTS, OP_PING,
    OP_PROC_READ, OP_PROC_READDIR, OP_PROC_READLINK, OP_PROC_WRITE, OP_REGISTER, OP_RESOLVE_PID,
    OP_ROUTE_BROADCAST, OP_ROUTE_SUBSCRIBE, OP_SECCOMP_META,
    OP_SET_CRED, OP_SETHOSTNAME, OP_SET_SUBREAPER, OP_UEVENT_SUBSCRIBE, OP_UMOUNT, OP_UNSHARE,
    OP_WAIT_CHILD,
};
use crate::route::RouteBroker;
use crate::uevent::UeventBroker;

/// Shared per-owner quota identity across container brokers (uevent, route,
/// cgroup watchers, DRM). Non-initial user namespaces are always normalized to
/// their top non-initial ancestor (`top_non_init_user_ns`) so nested
/// `CLONE_NEWUSER` children cannot multiply a container's quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuotaOwner {
    Privileged,
    UserNs(u64),
    InitKuid(u32),
}

struct CgroupWatcher {
    id: u64,
    cgroup_path: String,
    write_fd: OwnedFd,
    owner: QuotaOwner,
}

struct CgroupViewer {
    viewer_pid_ns: u64,
    viewer_user_ns: u64,
    viewer_cgroup_ns: u64,
    viewer_kuid: u32,
    viewer_cg: Option<String>,
    is_initial_view: bool,
}

const MAX_CGROUP_WATCHERS: usize = 1024;
const ROOT_RESERVED_CGROUP_WATCHERS: usize = 64;
const MAX_UNPRIV_CGROUP_WATCHERS_PER_OWNER: usize = 64;
const MAX_LAUNCHED_MACOS_APPS: usize = 4096;
#[cfg(any(target_os = "macos", test))]
const MAX_PENDING_REAP_JOBS: usize = 256;
pub const MAX_MANAGER_CONNS: usize = 4096;
const MAX_APP_LAUNCH_WORKERS: usize = 4;
const MAX_APP_LAUNCH_QUEUE: usize = 64;
const MAX_DRM_PER_CONN: usize = 64;
const MAX_EVDEV_PER_CONN: usize = 64;
const PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
fn peer_exe_path(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    std::fs::canonicalize(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn peer_exe_path(pid: i32) -> Option<PathBuf> {
    use std::ffi::c_void;
    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;
    unsafe extern "C" {
        fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    }
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for `PROC_PIDPATHINFO_MAXSIZE` bytes.
    let n = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            PROC_PIDPATHINFO_MAXSIZE,
        )
    };
    if n <= 0 {
        return None;
    }
    let s = std::str::from_utf8(&buf[..(n as usize).min(buf.len())]).ok()?;
    std::fs::canonicalize(s).ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer_exe_path(_pid: i32) -> Option<PathBuf> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn os_parent_pid(pid: i32) -> Option<i32> {
    if pid <= 1 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after_comm) = stat.rsplit_once(')')?;
    let ppid = after_comm.split_whitespace().nth(1)?.parse::<i32>().ok()?;
    (ppid > 0).then_some(ppid)
}

#[cfg(target_os = "macos")]
pub(crate) fn os_parent_pid(pid: i32) -> Option<i32> {
    use std::ffi::c_void;
    const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcBsdShortInfo {
        pbsi_pid: u32,
        pbsi_ppid: u32,
        pbsi_pgid: u32,
        pbsi_status: u32,
        pbsi_comm: [u8; 16],
        pbsi_flags: u32,
        pbsi_uid: u32,
        pbsi_gid: u32,
        pbsi_ruid: u32,
        pbsi_rgid: u32,
        pbsi_svuid: u32,
        pbsi_svgid: u32,
        pbsi_rfu: u32,
    }
    unsafe extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }
    if pid <= 1 {
        return None;
    }
    let mut info = ProcBsdShortInfo::default();
    let sz = std::mem::size_of::<ProcBsdShortInfo>() as libc::c_int;
    // SAFETY: `info` is writable for `sz` bytes.
    let rc = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut info as *mut ProcBsdShortInfo).cast(),
            sz,
        )
    };
    if rc < sz {
        return None;
    }
    let ppid = i32::try_from(info.pbsi_ppid).ok()?;
    (ppid > 0).then_some(ppid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn os_parent_pid(_pid: i32) -> Option<i32> {
    None
}

/// Probe whether `pid` is a currently running (non-zombie) OS process.
/// Returns `Some(Some(start_time))` on Linux (field 22 of `/proc/<pid>/stat` to
/// defeat PID recycling), `Some(None)` on macOS when alive and not `SZOMB`, or
/// `None` when dead/zombie/unreachable.
pub(crate) fn os_pid_live_token(pid: i32) -> Option<Option<u64>> {
    if pid <= 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, after_comm) = stat.rsplit_once(')')?;
        let mut fields = after_comm.split_whitespace();
        let state = fields.next()?;
        if matches!(state.as_bytes().first(), Some(b'Z' | b'X' | b'x')) {
            return None;
        }
        let start_time = fields.nth(18)?.parse::<u64>().ok()?;
        Some(Some(start_time))
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::c_void;
        const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;
        const SZOMB: u32 = 5;
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct ProcBsdShortInfo {
            pbsi_pid: u32,
            pbsi_ppid: u32,
            pbsi_pgid: u32,
            pbsi_status: u32,
            pbsi_comm: [u8; 16],
            pbsi_flags: u32,
            pbsi_uid: u32,
            pbsi_gid: u32,
            pbsi_ruid: u32,
            pbsi_rgid: u32,
            pbsi_svuid: u32,
            pbsi_svgid: u32,
            pbsi_rfu: u32,
        }
        unsafe extern "C" {
            fn proc_pidinfo(
                pid: libc::c_int,
                flavor: libc::c_int,
                arg: u64,
                buffer: *mut c_void,
                buffersize: libc::c_int,
            ) -> libc::c_int;
        }
        // SAFETY: `kill(pid, 0)` only probes existence without delivering a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::ESRCH {
                return None;
            }
        }
        let mut info = ProcBsdShortInfo::default();
        let sz = std::mem::size_of::<ProcBsdShortInfo>() as libc::c_int;
        // SAFETY: `info` is writable for `sz` bytes.
        let n = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDT_SHORTBSDINFO,
                0,
                (&mut info as *mut ProcBsdShortInfo).cast(),
                sz,
            )
        };
        if n < sz || info.pbsi_status == SZOMB {
            return None;
        }
        Some(None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

pub(crate) fn os_pid_matches_live_token(pid: i32, expected_start: Option<u64>) -> bool {
    let Some(actual_start) = os_pid_live_token(pid) else {
        return false;
    };
    match (expected_start, actual_start) {
        (Some(exp), Some(act)) => exp == act,
        _ => true,
    }
}

fn os_is_descendant_of(child_pid: i32, ancestor_pid: i32) -> bool {
    if child_pid <= 1 || ancestor_pid <= 0 || child_pid == ancestor_pid {
        return false;
    }
    let mut cur = child_pid;
    for _ in 0..64 {
        let Some(ppid) = os_parent_pid(cur) else {
            return false;
        };
        if ppid == ancestor_pid {
            return true;
        }
        if ppid <= 1 || ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

fn is_valid_route_netlink_frame(group_bit: u32, data: &[u8]) -> bool {
    use crate::route::{
        RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
    };
    const ALLOWED_GROUPS: u32 = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV6_ROUTE;
    if group_bit == 0 || (group_bit & !ALLOWED_GROUPS) != 0 {
        return false;
    }
    if data.len() < 16 || data.len() > 65536 {
        return false;
    }
    let nlmsg_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let nlmsg_type = u16::from_le_bytes([data[4], data[5]]);
    if nlmsg_len < 16 || nlmsg_len != data.len() {
        return false;
    }
    matches!(
        nlmsg_type,
        16 | 17 | 20 | 21 | 24 | 25 | 28 | 29 | 32 | 33
    )
}

fn is_trusted_host_helper(peer_pid: Option<i32>) -> bool {
    let Some(pid) = peer_pid.filter(|&p| p > 0) else {
        return false;
    };
    if pid == std::process::id() as i32 {
        return true;
    }
    let Some(expected) = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p.with_file_name("wc-macos-hw-dbus")).ok())
    else {
        return false;
    };
    peer_exe_path(pid).is_some_and(|actual| actual == expected)
}

fn is_macos_app_cgroup_path(norm: &str) -> bool {
    norm == "/user.slice" || norm.starts_with("/user.slice/")
}

/// Extract `<uid>` if `norm` is `/user.slice/user-<uid>.slice` or a descendant of it.
fn user_slice_uid_from_path(norm: &str) -> Option<u32> {
    let rest = norm.strip_prefix("/user.slice/user-")?;
    let seg = rest.split('/').next()?;
    let uid_str = seg.strip_suffix(".slice")?;
    if uid_str.is_empty() {
        return None;
    }
    uid_str.parse::<u32>().ok()
}

fn is_exact_user_slice_for_kuid(norm: &str, kuid: u32) -> bool {
    norm == format!("/user.slice/user-{kuid}.slice")
}

/// Returns true if `norm` is the exact delegated user slice boundary
/// `/user.slice/user-<uid>.slice` (not a descendant sub-cgroup beneath it).
fn is_exact_user_slice_boundary(norm: &str) -> bool {
    user_slice_uid_from_path(norm)
        .is_some_and(|uid| norm == format!("/user.slice/user-{uid}.slice"))
}

/// Files representing resource-limit or domain-control boundaries on a
/// delegated cgroup root: per Linux cgroup v2 delegation semantics, a
/// delegatee may create child sub-cgroups and move processes
/// (`cgroup.procs`/`cgroup.threads`/`cgroup.subtree_control`) on the
/// delegated boundary node itself, but only initial-userns root (or the
/// parent `user_ns` owner) may modify resource-limit boundary files on it.
fn is_delegated_boundary_limit_file(file: &str) -> bool {
    matches!(
        file,
        "pids.max"
            | "memory.max"
            | "memory.high"
            | "memory.low"
            | "memory.min"
            | "memory.swap.max"
            | "memory.oom.group"
            | "cpu.max"
            | "cpu.weight"
            | "io.max"
            | "io.weight"
            | "cgroup.max.depth"
            | "cgroup.max.descendants"
            | "cgroup.freeze"
            | "cgroup.kill"
    )
}

fn path_is_caller_scoped(norm: &str) -> bool {
    norm == "/proc/self"
        || norm.starts_with("/proc/self/")
        || norm == "/proc/thread-self"
        || norm.starts_with("/proc/thread-self/")
        || norm == "/proc/mounts"
        || norm == "/proc/sys/kernel/hostname"
        || norm == "/proc/sys/kernel/domainname"
}

fn cgroup_parent_dir(norm: &str) -> String {
    if norm == "/" {
        return "/".to_string();
    }
    match norm.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => norm[..idx].to_string(),
    }
}

fn split_cgroup_parent_file(norm: &str) -> Option<(String, &str)> {
    if norm == "/" {
        return None;
    }
    let idx = norm.rfind('/')?;
    let parent = if idx == 0 {
        "/".to_string()
    } else {
        norm[..idx].to_string()
    };
    Some((parent, &norm[idx + 1..]))
}

fn can_control_vpid(
    state: &ContainerState,
    caller_tgid: i32,
    target_vpid: i32,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    peer_pid: Option<i32>,
) -> bool {
    let target_tgid = state.thread_group_of(target_vpid).unwrap_or(target_vpid);
    if authorize_proc_op(state, target_tgid, conn_vpid, conn_registered_vpids, peer_pid).is_ok() {
        return true;
    }
    state.is_ancestor_or_same(caller_tgid, target_tgid)
}

// The guest cannot choose a host socket. Both desktop sessions put their
// bridge alongside the manager, even when the guest sees a different mount.
fn session_bridge(manager: &Path) -> PathBuf {
    manager.with_file_name(
        if manager
            .file_name()
            .is_some_and(|n| n == "wc-hl-gnome.mgr.sock")
        {
            "gnome-window-bridge.sock"
        } else {
            "kwin-window-bridge.sock"
        },
    )
}

/// Choose whether `/usr/bin/open` receives `args` as LaunchServices targets
/// (`--`) or as process CLI arguments (`--args`).
///
/// URIs (`mailto:`, `tel:`, `https:`, `file://`, etc.) and absolute paths
/// must be passed after `--` so macOS delivers them via `application:openURLs:`,
/// whereas CLI flags (`--new-window`) and relative/opaque args must use `--args`
/// so `/usr/bin/open` does not reject them as nonexistent files.
#[cfg(any(target_os = "macos", test))]
fn macos_open_args_separator(args: &[String]) -> &'static str {
    let is_open_target = args.iter().any(|a| {
        if a.starts_with('/') {
            return true;
        }
        if let Some((scheme, _)) = a.split_once(':')
            && !scheme.is_empty()
            && scheme.len() <= 64
        {
            let mut chars = scheme.chars();
            if chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            {
                return true;
            }
        }
        false
    });
    if is_open_target { "--" } else { "--args" }
}

enum ValidatedMacAppLaunch {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Direct {
        canon_bundle: PathBuf,
        canon_exec: PathBuf,
        effective_bundle_id: String,
    },
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    OpenOrDirect {
        canon_bundle: PathBuf,
        direct_exec: Option<PathBuf>,
        effective_bundle_id: String,
    },
}

fn is_unrestricted_app_path_allowed(
    canon_bundle: &Path,
    bind_mounts: &[HostBindMount],
) -> bool {
    const ALLOWED_PREFIXES: &[&str] = &[
        "/Applications",
        "/System/Applications",
        "/System/Library/CoreServices",
        "/System/Cryptexes/App/System/Applications",
        "/nix/store",
    ];
    let matches_prefix = |prefix: &Path| -> bool {
        if canon_bundle != prefix && canon_bundle.starts_with(prefix) {
            return true;
        }
        if let Ok(canon_prefix) = std::fs::canonicalize(prefix)
            && canon_bundle != canon_prefix
            && canon_bundle.starts_with(&canon_prefix)
        {
            return true;
        }
        false
    };
    if ALLOWED_PREFIXES
        .iter()
        .any(|p| matches_prefix(Path::new(p)))
    {
        return true;
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let user_apps = PathBuf::from(home).join("Applications");
        if matches_prefix(&user_apps) {
            return true;
        }
    }
    bind_mounts
        .iter()
        .any(|b| matches_prefix(Path::new(&b.host_path)))
}

fn validate_macos_app_bundle_and_exec(
    bundle_dir: &Path,
    bundle_id: String,
    decision: &HostExecDecision,
    bind_mounts: &[HostBindMount],
) -> Result<ValidatedMacAppLaunch, i32> {
    let canon_bundle = std::fs::canonicalize(bundle_dir)
        .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOENT))?;
    if !canon_bundle.is_dir() {
        return Err(-libc::ENOENT);
    }
    if canon_bundle.extension().and_then(|e| e.to_str()) != Some("app") {
        return Err(-libc::EPERM);
    }

    let plist_info = std::fs::read(canon_bundle.join("Contents").join("Info.plist"))
        .ok()
        .and_then(|bytes| crate::macos_apps::parse_info_plist(&bytes).ok());

    let effective_bundle_id = if bundle_id.is_empty() {
        plist_info
            .as_ref()
            .map(|i| i.bundle_id.clone())
            .unwrap_or_default()
    } else {
        bundle_id
    };

    let mut direct_exec: Option<PathBuf> = None;
    if let Some(exe) = plist_info.as_ref().and_then(|i| i.executable.as_deref()) {
        if exe.is_empty() || exe.as_bytes().contains(&0) {
            return Err(-libc::EINVAL);
        }
        let candidate = canon_bundle.join("Contents").join("MacOS").join(exe);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            let canon_exec = std::fs::canonicalize(&candidate).map_err(|_| -libc::EPERM)?;
            if !canon_exec.starts_with(&canon_bundle) {
                return Err(-libc::EPERM);
            }
            if std::fs::metadata(&canon_exec)
                .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            {
                direct_exec = Some(canon_exec);
            }
        }
    }

    match decision {
        HostExecDecision::AllowSandboxed { .. } => {
            let Some(canon_exec) = direct_exec else {
                // Fail closed under Sandboxed: never fall back to unsandboxed `/usr/bin/open`.
                return Err(-libc::EPERM);
            };
            Ok(ValidatedMacAppLaunch::Direct {
                canon_bundle,
                canon_exec,
                effective_bundle_id,
            })
        }
        HostExecDecision::AllowUnrestricted => {
            if !is_unrestricted_app_path_allowed(&canon_bundle, bind_mounts) {
                return Err(-libc::EPERM);
            }
            Ok(ValidatedMacAppLaunch::OpenOrDirect {
                canon_bundle,
                direct_exec,
                effective_bundle_id,
            })
        }
    }
}

#[cfg(any(target_os = "macos", test))]
struct MacOsReapJob {
    child: std::process::Child,
    open_label: Option<String>,
}

#[cfg(any(target_os = "macos", test))]
struct MacOsReaper {
    tx: std::sync::mpsc::SyncSender<MacOsReapJob>,
    active: Arc<AtomicUsize>,
}

#[cfg(any(target_os = "macos", test))]
fn macos_reaper() -> &'static MacOsReaper {
    use std::sync::OnceLock;
    static REAPER: OnceLock<MacOsReaper> = OnceLock::new();
    REAPER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<MacOsReapJob>(MAX_PENDING_REAP_JOBS);
        let active = Arc::new(AtomicUsize::new(0));
        let active_bg = Arc::clone(&active);
        let _ = thread::Builder::new()
            .name("wc-macos-reaper".into())
            .spawn(move || {
                let mut live: Vec<MacOsReapJob> = Vec::new();
                loop {
                    if live.is_empty() {
                        match rx.recv() {
                            Ok(job) => live.push(job),
                            Err(_) => break,
                        }
                    } else {
                        match rx.recv_timeout(Duration::from_millis(50)) {
                            Ok(job) => live.push(job),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    while let Ok(job) = rx.try_recv() {
                        live.push(job);
                    }
                    let mut idx = 0;
                    while idx < live.len() {
                        match live[idx].child.try_wait() {
                            Ok(Some(status)) => {
                                let finished = live.swap_remove(idx);
                                active_bg.fetch_sub(1, Ordering::AcqRel);
                                if let Some(label) = finished.open_label
                                    && !status.success()
                                {
                                    eprintln!(
                                        "wc-hl-manager: /usr/bin/open -a {label} exited with {status}"
                                    );
                                }
                            }
                            Ok(None) => idx += 1,
                            Err(e) => {
                                let finished = live.swap_remove(idx);
                                active_bg.fetch_sub(1, Ordering::AcqRel);
                                if let Some(label) = finished.open_label {
                                    eprintln!(
                                        "wc-hl-manager: wait on /usr/bin/open -a {label} failed: {e}"
                                    );
                                }
                            }
                        }
                    }
                }
            });
        MacOsReaper { tx, active }
    })
}

#[cfg(any(target_os = "macos", test))]
fn macos_reaper_active_count() -> usize {
    macos_reaper().active.load(Ordering::Acquire)
}

#[cfg(any(target_os = "macos", test))]
fn enqueue_macos_reap(child: std::process::Child, open_label: Option<String>) {
    let reaper = macos_reaper();
    reaper.active.fetch_add(1, Ordering::AcqRel);
    if let Err(std::sync::mpsc::TrySendError::Full(mut job) | std::sync::mpsc::TrySendError::Disconnected(mut job)) =
        reaper.tx.try_send(MacOsReapJob { child, open_label })
    {
        reaper.active.fetch_sub(1, Ordering::AcqRel);
        let _ = job.child.try_wait();
    }
}

fn bridge_request(socket: &Path, cmd: &str, key: &str, value: &str) -> io::Result<String> {
    use std::io::{BufRead, BufReader, Read, Write};
    if value.chars().any(char::is_control) || value.len() > 16384 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    let mut stream = UnixStream::connect(socket)?;
    let limit = Some(std::time::Duration::from_secs(5));
    stream.set_write_timeout(limit)?;
    stream.set_read_timeout(limit)?;
    writeln!(stream, "{{\"cmd\":\"{cmd}\",\"{key}\":\"{escaped}\"}}")?;
    let mut reply = String::new();
    BufReader::new(stream.take(4096)).read_line(&mut reply)?;
    if !reply.starts_with("{\"ok\":true,") && reply.trim() != "{\"ok\":true}" {
        return Err(io::Error::other(format!("bridge rejected {cmd}: {reply}")));
    }
    Ok(reply)
}

fn bridge_watch_bundle(socket: &Path, bundle_id: &str, drm_hole_punch: bool) -> io::Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    if bundle_id.chars().any(char::is_control) || bundle_id.len() > 16384 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let escaped = bundle_id.replace('\\', "\\\\").replace('"', "\\\"");
    let flag = if drm_hole_punch { "true" } else { "false" };
    for payload in [
        format!("{{\"cmd\":\"set_drm_hole_punch\",\"bundle_id\":\"{escaped}\",\"enabled\":{flag}}}"),
        format!("{{\"cmd\":\"watch_bundle\",\"bundle_id\":\"{escaped}\",\"drm_hole_punch\":{flag}}}"),
    ] {
        let mut stream = UnixStream::connect(socket)?;
        let limit = Some(std::time::Duration::from_secs(5));
        stream.set_write_timeout(limit)?;
        stream.set_read_timeout(limit)?;
        writeln!(stream, "{payload}")?;
        let mut reply = String::new();
        BufReader::new(stream.take(4096)).read_line(&mut reply)?;
        if !reply.starts_with("{\"ok\":true,") && reply.trim() != "{\"ok\":true}" {
            return Err(io::Error::other(format!("bridge rejected {payload}: {reply}")));
        }
    }
    Ok(())
}

/// Shared read-only process credential and namespace snapshot published by
/// `ContainerDaemon` for Binder and `FuseBrokerServer` authorization without
/// taking `DaemonInner`'s mutex on every hot-path FUSE/Binder RPC.
#[derive(Clone, Copy, Debug)]
pub struct ContainerProcInfo {
    pub vpid: i32,
    pub tgid: i32,
    pub host_pid: i32,
    pub user_ns: u64,
    pub top_non_init_user_ns: u64,
    pub pid_ns: u64,
    pub mnt_ns: u64,
    pub net_ns: u64,
    pub mnt_owner_user_ns: u64,
    pub kuid: u32,
    pub euid: u32,
    pub can_set_context_mgr: bool,
    pub is_initial_userns_root: bool,
    pub has_sys_admin_in_init: bool,
    pub has_net_admin_in_init: bool,
    pub has_sys_admin_in_mnt_ns: bool,
    pub has_cap_sys_admin: bool,
    pub has_cap_net_admin: bool,
    pub is_running: bool,
}

/// Tombstone recorded when a registered container process exits via `OP_EXIT`
/// (or closes its socket) while its OS process is still alive, preventing
/// live exited processes and their forked descendants from masquerading as
/// external host clients or escalating via `OP_REGISTER(parent_vpid=None)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitedHostPidInfo {
    pub is_initial_userns_root: bool,
    pub start_time: Option<u64>,
    pub seq: u64,
}

impl ExitedHostPidInfo {
    pub(crate) fn is_alive(self, pid: i32) -> bool {
        os_pid_matches_live_token(pid, self.start_time)
    }
}

/// Resolved container-tree classification for a peer OS PID on `net.rs`.
#[derive(Clone, Copy, Debug)]
pub enum NetPeerAuth {
    HostTrusted,
    LiveContainer(ContainerProcInfo),
    ExitedContainer,
    ContainerDescendant {
        info: Option<ContainerProcInfo>,
        is_initial_userns_root: bool,
    },
    ExternalHost,
}

#[derive(Default, Debug)]
pub struct ContainerProcAuth {
    pub initial_user_ns: u64,
    pub initial_pid_ns: u64,
    pub initial_mnt_ns: u64,
    pub initial_net_ns: u64,
    pub procs: BTreeMap<i32, ContainerProcInfo>,
    pub by_host_pid: BTreeMap<i32, ContainerProcInfo>,
    pub exited_host_pids: BTreeMap<i32, ExitedHostPidInfo>,
    pub exited_host_pids_saturated: bool,
    /// Sticky monotonic latch set only if a live exited container PID ever had
    /// to be dropped unrecorded from `exited_host_pids`. Unlike normal capacity
    /// pressure (`exited_host_pids_saturated`), this is NEVER cleared by partial
    /// or full pruning because an unrecorded live PID's liveness is unknown.
    pub exited_host_pids_overflowed_unrecorded: bool,
    pub thread_groups: BTreeMap<i32, i32>,
    pub user_ns_parents: BTreeMap<u64, u64>,
}

impl ContainerProcAuth {
    pub fn top_non_init_user_ns(&self, user_ns: u64) -> u64 {
        if user_ns == self.initial_user_ns {
            return self.initial_user_ns;
        }
        let mut cur = user_ns;
        for _ in 0..crate::ns::MAX_NAMESPACES {
            match self.user_ns_parents.get(&cur).copied() {
                Some(parent) if parent != self.initial_user_ns => cur = parent,
                _ => break,
            }
        }
        cur
    }

    pub fn is_user_ns_ancestor(&self, ancestor: u64, target: u64) -> bool {
        let mut cur = self.user_ns_parents.get(&target).copied();
        for _ in 0..crate::ns::MAX_NAMESPACES {
            let Some(id) = cur else {
                return false;
            };
            if id == ancestor {
                return true;
            }
            cur = self.user_ns_parents.get(&id).copied();
        }
        false
    }

    pub fn has_sys_admin_in_user_ns(
        &self,
        info: &ContainerProcInfo,
        target_owner_user_ns: u64,
    ) -> bool {
        info.is_running
            && info.has_cap_sys_admin
            && (info.user_ns == target_owner_user_ns
                || self.is_user_ns_ancestor(info.user_ns, target_owner_user_ns))
    }

    pub fn is_net_admin_in_user_ns(
        &self,
        info: &ContainerProcInfo,
        target_owner_user_ns: u64,
    ) -> bool {
        info.is_running
            && (info.has_cap_net_admin || info.has_cap_sys_admin)
            && (info.user_ns == target_owner_user_ns
                || self.is_user_ns_ancestor(info.user_ns, target_owner_user_ns))
    }

    pub fn has_live_procs_in_user_ns(&self, target_user_ns: u64) -> bool {
        self.procs
            .values()
            .chain(self.by_host_pid.values())
            .any(|p| {
                p.is_running
                    && (p.user_ns == target_user_ns
                        || self.is_user_ns_ancestor(target_user_ns, p.user_ns))
            })
    }

    pub fn prune_dead_exited_host_pids(&mut self) {
        self.exited_host_pids
            .retain(|&pid, &mut entry| entry.is_alive(pid));
        if self.exited_host_pids.len() < MAX_EXITED_HOST_PIDS {
            self.exited_host_pids_saturated = false;
        }
        // Never clear `self.exited_host_pids_overflowed_unrecorded`: an unrecorded
        // live container PID could still be alive outside the tracked table.
    }

    pub fn resolve_net_peer(&self, peer_pid: i32) -> NetPeerAuth {
        if peer_pid <= 0 {
            return NetPeerAuth::ExitedContainer;
        }
        if let Some(&info) = self.by_host_pid.get(&peer_pid)
            && info.is_running
        {
            return NetPeerAuth::LiveContainer(info);
        }
        if peer_pid == std::process::id() as i32 {
            return NetPeerAuth::HostTrusted;
        }
        if let Some(&exited) = self.exited_host_pids.get(&peer_pid)
            && exited.is_alive(peer_pid)
        {
            return NetPeerAuth::ExitedContainer;
        }
        if self.exited_host_pids_overflowed_unrecorded {
            return NetPeerAuth::ExitedContainer;
        }
        if self.exited_host_pids_saturated {
            let live_tombstones = self
                .exited_host_pids
                .iter()
                .filter(|&(&pid, &entry)| entry.is_alive(pid))
                .count();
            if live_tombstones >= MAX_EXITED_HOST_PIDS {
                return NetPeerAuth::ExitedContainer;
            }
        }
        let mut cur = peer_pid;
        let mut visited = BTreeSet::new();
        visited.insert(cur);
        for _ in 0..64 {
            let Some(ppid) = os_parent_pid(cur) else {
                break;
            };
            if ppid <= 1 || !visited.insert(ppid) {
                break;
            }
            if let Some(&info) = self.by_host_pid.get(&ppid)
                && info.is_running
            {
                return NetPeerAuth::ContainerDescendant {
                    info: Some(info),
                    is_initial_userns_root: info.is_initial_userns_root,
                };
            }
            if let Some(&exited) = self.exited_host_pids.get(&ppid)
                && exited.is_alive(ppid)
            {
                return NetPeerAuth::ContainerDescendant {
                    info: None,
                    is_initial_userns_root: exited.is_initial_userns_root,
                };
            }
            cur = ppid;
        }
        NetPeerAuth::ExternalHost
    }
}

/// True when `proc` is a legitimate Android Binder service manager
/// (`servicemanager`, `hwservicemanager`, `vndservicemanager`) running as
/// `AID_SYSTEM` (uid 1000) in the initial user namespace, originally spawned
/// directly by `init` (`vpid 1`) without orphan reparenting or post-exec
/// binary spoofing.
fn is_android_service_manager_proc(
    proc: &crate::ns::ProcessEntry,
    initial_user_ns: u64,
    euid: u32,
) -> bool {
    proc.state == crate::ns::ProcState::Running
        && proc.ns.user == initial_user_ns
        && euid == 1000
        && proc.born_from_init
        && proc.init_spawned_service_mgr_eligible
        && crate::ns::is_canonical_android_service_manager_exe(&proc.exe)
}

/// Per-domain Binder broker locks so `/dev/binder`, `/dev/hwbinder`, and
/// `/dev/vndbinder` never contend with each other or with `DaemonInner`
/// (`/proc`, cgroup, vpid, eventfd, host-exec queries).
struct BinderBrokers {
    binder: Mutex<BinderBroker>,
    hwbinder: Mutex<BinderBroker>,
    vndbinder: Mutex<BinderBroker>,
    proc_auth: Arc<RwLock<ContainerProcAuth>>,
}

impl BinderBrokers {
    fn new(proc_auth: Arc<RwLock<ContainerProcAuth>>) -> Self {
        let total_queued_fds = Arc::new(AtomicUsize::new(0));
        let client_budget = Arc::new(Mutex::new(BinderClientBudget::default()));
        Self {
            binder: Mutex::new(BinderBroker::with_budgets(
                Arc::clone(&total_queued_fds),
                Arc::clone(&client_budget),
            )),
            hwbinder: Mutex::new(BinderBroker::with_budgets(
                Arc::clone(&total_queued_fds),
                Arc::clone(&client_budget),
            )),
            vndbinder: Mutex::new(BinderBroker::with_budgets(total_queued_fds, client_budget)),
            proc_auth,
        }
    }

    fn proc_auth(&self) -> Arc<RwLock<ContainerProcAuth>> {
        Arc::clone(&self.proc_auth)
    }

    fn domain(&self, domain: BinderDomain) -> &Mutex<BinderBroker> {
        match domain {
            BinderDomain::Binder => &self.binder,
            BinderDomain::HwBinder => &self.hwbinder,
            BinderDomain::VndBinder => &self.vndbinder,
        }
    }

    fn close_all_for_vpid(&self, vpid: i32) {
        for domain in [
            BinderDomain::Binder,
            BinderDomain::HwBinder,
            BinderDomain::VndBinder,
        ] {
            self.domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_all_for_vpid(vpid);
        }
    }

    fn enable_android_media_stub(&self) {
        self.binder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enable_android_media_stub();
    }
}

const MAX_EXITED_HOST_PIDS: usize = 8192;
/// Hard bound on `running_non_thread_procs + exited_host_pids.len()` enforced at
/// `OP_REGISTER` time so every live registered process already reserves its
/// tombstone slot and moving a process on `OP_EXIT` can never overflow
/// `exited_host_pids`.
const MAX_TRACKED_PIDS: usize = MAX_EXITED_HOST_PIDS;
/// Slots reserved for initial-userns root / external host registrations so an
/// unprivileged fork-exit flood cannot starve host helpers.
const ROOT_RESERVED_PID_SLOTS: usize = 64;
/// Start rate-limited lazy tombstone pruning once tracked PIDs approach cap.
const TOMBSTONE_HIGH_WATER_MARGIN: usize = 64;
const TOMBSTONE_HIGH_WATER_PRUNE_INTERVAL: Duration = Duration::from_millis(250);
const TOMBSTONE_PERIODIC_PRUNE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContainerOrigin {
    LiveSelf { is_initial_userns_root: bool },
    ExitedSelf { is_initial_userns_root: bool },
    ContainerAncestor { is_initial_userns_root: bool },
    External,
}

struct DaemonInner {
    bridge_sock: PathBuf,
    state: ContainerState,
    vpid_owner_conn: BTreeMap<i32, u64>,
    verified_host_pids: BTreeSet<i32>,
    exited_host_pids: BTreeMap<i32, ExitedHostPidInfo>,
    next_exited_seq: u64,
    exited_host_pids_saturated: bool,
    exited_host_pids_overflowed_unrecorded: bool,
    last_tombstone_prune: Instant,
    #[cfg(test)]
    test_os_parents: Option<BTreeMap<i32, i32>>,
    #[cfg(test)]
    test_live_pids: Option<BTreeSet<i32>>,
    proc_auth: Arc<RwLock<ContainerProcAuth>>,
    watchers: Vec<CgroupWatcher>,
    next_watcher_id: u64,
    launched_macos_apps: Vec<LaunchedMacApp>,
    host_exec_controller_conn: Option<u64>,
    host_exec_locked: bool,
    #[cfg(not(target_os = "macos"))]
    next_mock_host_pid: i32,
}

impl DaemonInner {
    fn new(
        container_id: String,
        uid: u32,
        gid: u32,
        proc_auth: Arc<RwLock<ContainerProcAuth>>,
    ) -> Self {
        let daemon = Self {
            bridge_sock: PathBuf::new(),
            state: ContainerState::new(container_id, uid, gid),
            vpid_owner_conn: BTreeMap::new(),
            verified_host_pids: BTreeSet::new(),
            exited_host_pids: BTreeMap::new(),
            next_exited_seq: 1,
            exited_host_pids_saturated: false,
            exited_host_pids_overflowed_unrecorded: false,
            last_tombstone_prune: Instant::now(),
            #[cfg(test)]
            test_os_parents: None,
            #[cfg(test)]
            test_live_pids: None,
            proc_auth,
            watchers: Vec::new(),
            next_watcher_id: 1,
            launched_macos_apps: Vec::new(),
            host_exec_controller_conn: None,
            host_exec_locked: false,
            #[cfg(not(target_os = "macos"))]
            next_mock_host_pid: 900_000,
        };
        daemon.sync_proc_auth();
        daemon
    }

    fn parent_pid(&self, pid: i32) -> Option<i32> {
        #[cfg(test)]
        if let Some(ref map) = self.test_os_parents {
            return map.get(&pid).copied().filter(|&p| p > 0);
        }
        os_parent_pid(pid)
    }

    fn live_pid_token(&self, pid: i32) -> Option<Option<u64>> {
        #[cfg(test)]
        if let Some(ref live) = self.test_live_pids {
            return live.contains(&pid).then_some(Some(pid as u64));
        }
        os_pid_live_token(pid)
    }

    fn tombstone_is_alive(&self, pid: i32, entry: ExitedHostPidInfo) -> bool {
        #[cfg(test)]
        if let Some(ref live) = self.test_live_pids {
            return live.contains(&pid);
        }
        entry.is_alive(pid)
    }

    fn is_live_container_host_pid(&self, host_pid: i32) -> bool {
        self.state.host_to_vpid.get(&host_pid).is_some_and(|&vpid| {
            self.state
                .procs
                .get(&vpid)
                .is_some_and(|p| p.state == crate::ns::ProcState::Running)
        })
    }

    fn live_exited_tombstone(&self, host_pid: i32) -> Option<ExitedHostPidInfo> {
        let &entry = self.exited_host_pids.get(&host_pid)?;
        self.tombstone_is_alive(host_pid, entry).then_some(entry)
    }

    fn tracked_pid_count(&self) -> usize {
        self.state.host_to_vpid.len() + self.exited_host_pids.len()
    }

    fn ensure_tracked_pid_capacity(&mut self, is_init_root_or_external: bool) -> Result<(), i32> {
        let limit = if is_init_root_or_external {
            MAX_TRACKED_PIDS
        } else {
            MAX_TRACKED_PIDS.saturating_sub(ROOT_RESERVED_PID_SLOTS)
        };
        if self.tracked_pid_count() >= limit {
            let before = self.exited_host_pids.len();
            self.prune_dead_exited_host_pids();
            if self.exited_host_pids.len() != before {
                self.sync_proc_auth();
            }
            if self.tracked_pid_count() >= limit {
                return Err(-libc::EAGAIN);
            }
        }
        Ok(())
    }

    fn prune_dead_exited_host_pids(&mut self) {
        self.last_tombstone_prune = Instant::now();
        let dead: Vec<i32> = self
            .exited_host_pids
            .iter()
            .filter(|&(&pid, &entry)| !self.tombstone_is_alive(pid, entry))
            .map(|(&pid, _)| pid)
            .collect();
        for pid in dead {
            self.exited_host_pids.remove(&pid);
        }
        if self.exited_host_pids.len() < MAX_EXITED_HOST_PIDS {
            self.exited_host_pids_saturated = false;
        }
        // Never clear `self.exited_host_pids_overflowed_unrecorded` on partial
        // or full pruning: an unrecorded live PID could still be running.
    }

    fn maybe_prune_exited_host_pids(&mut self) -> bool {
        if self.exited_host_pids.is_empty() {
            return false;
        }
        let tracked = self.tracked_pid_count();
        let elapsed = self.last_tombstone_prune.elapsed();
        let at_cap = tracked >= MAX_TRACKED_PIDS;
        let at_high_water = tracked >= MAX_TRACKED_PIDS.saturating_sub(TOMBSTONE_HIGH_WATER_MARGIN)
            && elapsed >= TOMBSTONE_HIGH_WATER_PRUNE_INTERVAL;
        let periodic = elapsed >= TOMBSTONE_PERIODIC_PRUNE_INTERVAL;
        if at_cap || at_high_water || periodic {
            let before = self.exited_host_pids.len();
            self.prune_dead_exited_host_pids();
            return self.exited_host_pids.len() != before;
        }
        false
    }

    fn is_exited_host_pids_saturated(&mut self) -> bool {
        if self.exited_host_pids_overflowed_unrecorded {
            return true;
        }
        if !self.exited_host_pids_saturated {
            return false;
        }
        let before = self.exited_host_pids.len();
        self.prune_dead_exited_host_pids();
        if self.exited_host_pids.len() != before || !self.exited_host_pids_saturated {
            self.sync_proc_auth();
        }
        self.exited_host_pids_saturated
    }

    fn record_exited_host_pid(&mut self, vpid: i32) {
        // Non-leader threads share their leader's host_pid while the leader
        // keeps running; never tombstone on thread exit.
        if self.state.thread_group_of(vpid).is_some() {
            return;
        }
        let Some(proc) = self.state.procs.get(&vpid) else {
            return;
        };
        if proc.state != crate::ns::ProcState::Running {
            return;
        }
        let host_pid = proc.host_pid;
        if host_pid <= 0 || host_pid == std::process::id() as i32 {
            return;
        }
        let is_init_root = self.is_initial_userns_root(vpid);
        let Some(start_time) = self.live_pid_token(host_pid) else {
            return;
        };
        if self.exited_host_pids.len() >= MAX_EXITED_HOST_PIDS
            && !self.exited_host_pids.contains_key(&host_pid)
        {
            self.prune_dead_exited_host_pids();
        }
        if self.exited_host_pids.len() >= MAX_EXITED_HOST_PIDS
            && !self.exited_host_pids.contains_key(&host_pid)
        {
            // Prefer evicting the oldest initial-root tombstone so live
            // unprivileged tombstones are never silently dropped.
            if let Some(evict_pid) = self
                .exited_host_pids
                .iter()
                .filter(|&(_, e)| e.is_initial_userns_root)
                .min_by_key(|&(_, e)| e.seq)
                .map(|(&p, _)| p)
            {
                self.exited_host_pids.remove(&evict_pid);
            } else {
                // Defense-in-depth: if a live PID could ever not be recorded,
                // latch monotonically so partial pruning can NEVER allow it to escape.
                self.exited_host_pids_saturated = true;
                self.exited_host_pids_overflowed_unrecorded = true;
                return;
            }
        }
        let seq = self.next_exited_seq;
        self.next_exited_seq = self.next_exited_seq.saturating_add(1);
        let effective_root = match self.exited_host_pids.get(&host_pid).copied() {
            Some(prev) if self.tombstone_is_alive(host_pid, prev) => {
                prev.is_initial_userns_root && is_init_root
            }
            _ => is_init_root,
        };
        self.exited_host_pids.insert(
            host_pid,
            ExitedHostPidInfo {
                is_initial_userns_root: effective_root,
                start_time,
                seq,
            },
        );
    }

    fn exit_process_with_tombstone(
        &mut self,
        vpid: i32,
        wait_status: i32,
    ) -> Result<(i32, Vec<crate::cgroup::CgroupEventChange>), i32> {
        self.record_exited_host_pid(vpid);
        self.state.process_exit(vpid, wait_status)
    }

    fn nearest_container_ancestor_auth(&self, peer_pid: i32) -> ContainerOrigin {
        if peer_pid <= 0 {
            return ContainerOrigin::External;
        }
        if let Some(&vpid) = self.state.host_to_vpid.get(&peer_pid)
            && self
                .state
                .procs
                .get(&vpid)
                .is_some_and(|p| p.state == crate::ns::ProcState::Running)
        {
            return ContainerOrigin::LiveSelf {
                is_initial_userns_root: self.is_initial_userns_root(vpid),
            };
        }
        if let Some(entry) = self.live_exited_tombstone(peer_pid) {
            return ContainerOrigin::ExitedSelf {
                is_initial_userns_root: entry.is_initial_userns_root,
            };
        }
        let mut cur = peer_pid;
        let mut visited = BTreeSet::new();
        visited.insert(cur);
        for _ in 0..64 {
            let Some(ppid) = self.parent_pid(cur) else {
                break;
            };
            if ppid <= 1 || !visited.insert(ppid) {
                break;
            }
            if let Some(&vpid) = self.state.host_to_vpid.get(&ppid)
                && self
                    .state
                    .procs
                    .get(&vpid)
                    .is_some_and(|p| p.state == crate::ns::ProcState::Running)
            {
                return ContainerOrigin::ContainerAncestor {
                    is_initial_userns_root: self.is_initial_userns_root(vpid),
                };
            }
            if let Some(entry) = self.live_exited_tombstone(ppid) {
                return ContainerOrigin::ContainerAncestor {
                    is_initial_userns_root: entry.is_initial_userns_root,
                };
            }
            cur = ppid;
        }
        ContainerOrigin::External
    }

    fn is_nearest_container_os_ancestor(
        &self,
        child_pid: i32,
        expected_parent_host_pid: i32,
    ) -> bool {
        if child_pid <= 1 || expected_parent_host_pid <= 0 || child_pid == expected_parent_host_pid {
            return false;
        }
        let mut cur = child_pid;
        let mut visited = BTreeSet::new();
        visited.insert(cur);
        for _ in 0..64 {
            let Some(ppid) = self.parent_pid(cur) else {
                return false;
            };
            if ppid <= 1 || !visited.insert(ppid) {
                return false;
            }
            if ppid == expected_parent_host_pid {
                return true;
            }
            // Do not allow skipping over an intermediate container process (live
            // or tombstoned) to claim a more privileged ancestor such as vpid 1.
            if self.is_live_container_host_pid(ppid)
                || self.live_exited_tombstone(ppid).is_some()
            {
                return false;
            }
            cur = ppid;
        }
        false
    }

    fn build_proc_info(&self, vpid: i32, proc: &crate::ns::ProcessEntry) -> ContainerProcInfo {
        let euid = self.state.effective_uid(vpid).unwrap_or(proc.native_uid);
        let kuid = ContainerState::effective_kcred(proc).euid;
        let is_init_root = self.is_initial_userns_root(vpid);
        let mnt_owner_user_ns = self
            .state
            .mnt_ns
            .get(&proc.ns.mnt)
            .map_or(self.state.initial_ns.user, |m| m.owner_user_ns);
        let has_sys_admin_in_init = self.state.ns_capable(
            proc,
            self.state.initial_ns.user,
            crate::ns::CAP_SYS_ADMIN,
        );
        let has_net_admin_in_init = self.state.ns_capable(
            proc,
            self.state.initial_ns.user,
            crate::ns::CAP_NET_ADMIN,
        );
        let has_sys_admin_in_mnt_ns =
            self.state
                .ns_capable(proc, mnt_owner_user_ns, crate::ns::CAP_SYS_ADMIN);
        let has_cap_sys_admin = proc.caps.has_effective(crate::ns::CAP_SYS_ADMIN);
        let has_cap_net_admin = proc.caps.has_effective(crate::ns::CAP_NET_ADMIN);
        let can_set_context_mgr = is_init_root
            || has_sys_admin_in_init
            || is_android_service_manager_proc(proc, self.state.initial_ns.user, euid);
        let top_non_init_user_ns = self.state.top_non_init_user_ns(proc.ns.user);
        ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid: proc.host_pid,
            user_ns: proc.ns.user,
            top_non_init_user_ns,
            pid_ns: proc.ns.pid,
            mnt_ns: proc.ns.mnt,
            net_ns: proc.ns.net,
            mnt_owner_user_ns,
            kuid,
            euid,
            can_set_context_mgr,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init,
            has_net_admin_in_init,
            has_sys_admin_in_mnt_ns,
            has_cap_sys_admin,
            has_cap_net_admin,
            is_running: true,
        }
    }

    fn sync_proc_auth(&self) {
        let mut auth = self
            .proc_auth
            .write()
            .unwrap_or_else(|e| e.into_inner());
        auth.initial_user_ns = self.state.initial_ns.user;
        auth.initial_pid_ns = self.state.initial_ns.pid;
        auth.initial_mnt_ns = self.state.initial_ns.mnt;
        auth.initial_net_ns = self.state.initial_ns.net;
        auth.procs.clear();
        auth.by_host_pid.clear();
        auth.thread_groups.clear();
        auth.user_ns_parents.clear();
        // Pure in-memory mirror with ZERO `/proc/<pid>/stat` syscalls so
        // sync_proc_auth never becomes O(N^2) on bursts of exits/registrations.
        auth.exited_host_pids = self.exited_host_pids.clone();
        auth.exited_host_pids_saturated =
            self.exited_host_pids_saturated && auth.exited_host_pids.len() >= MAX_EXITED_HOST_PIDS;
        auth.exited_host_pids_overflowed_unrecorded = self.exited_host_pids_overflowed_unrecorded;
        for (&uns_id, uns) in &self.state.user_ns {
            if let Some(parent) = uns.parent {
                auth.user_ns_parents.insert(uns_id, parent);
            }
        }
        for (&vpid, proc) in &self.state.procs {
            if proc.state == crate::ns::ProcState::Running {
                let info = self.build_proc_info(vpid, proc);
                auth.procs.insert(vpid, info);
                auth.by_host_pid.insert(proc.host_pid, info);
            }
        }
        for (tid, tgid) in self.state.thread_group_entries() {
            auth.thread_groups.insert(tid, tgid);
        }
    }

    /// O(log N) incremental auth sync after registering a single process or thread.
    fn sync_proc_auth_on_register(&self, vpid: i32) {
        let mut auth = self
            .proc_auth
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(tgid) = self.state.thread_group_of(vpid) {
            auth.thread_groups.insert(vpid, tgid);
            return;
        }
        let Some(proc) = self.state.procs.get(&vpid) else {
            return;
        };
        if proc.state != crate::ns::ProcState::Running {
            return;
        }
        if let Some(uns) = self.state.user_ns.get(&proc.ns.user)
            && let Some(parent) = uns.parent
        {
            auth.user_ns_parents.insert(proc.ns.user, parent);
        }
        let info = self.build_proc_info(vpid, proc);
        auth.procs.insert(vpid, info);
        auth.by_host_pid.insert(proc.host_pid, info);
        auth.exited_host_pids.remove(&proc.host_pid);
        auth.exited_host_pids_saturated =
            self.exited_host_pids_saturated && auth.exited_host_pids.len() >= MAX_EXITED_HOST_PIDS;
        auth.exited_host_pids_overflowed_unrecorded = self.exited_host_pids_overflowed_unrecorded;
    }

    /// O(log N) incremental auth sync after a single process or thread exits.
    fn sync_proc_auth_on_exit(&self, vpid: i32, host_pid: Option<i32>, is_thread: bool) {
        let mut auth = self
            .proc_auth
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if is_thread {
            auth.thread_groups.remove(&vpid);
            return;
        }
        auth.procs.remove(&vpid);
        if let Some(hp) = host_pid {
            if auth.by_host_pid.get(&hp).is_some_and(|p| p.vpid == vpid) {
                auth.by_host_pid.remove(&hp);
            }
            if let Some(&entry) = self.exited_host_pids.get(&hp) {
                auth.exited_host_pids.insert(hp, entry);
            }
        }
        if !auth.thread_groups.is_empty() {
            auth.thread_groups.retain(|_, &mut tgid| tgid != vpid);
        }
        auth.exited_host_pids_saturated =
            self.exited_host_pids_saturated && auth.exited_host_pids.len() >= MAX_EXITED_HOST_PIDS;
        auth.exited_host_pids_overflowed_unrecorded = self.exited_host_pids_overflowed_unrecorded;
    }

    /// Fast O(log N) cleanup after a single `OP_EXIT`, avoiding full-table scans
    /// of `exited_host_pids` and `verified_host_pids` on every exit.
    fn finish_single_exit(&mut self, vpid: i32, host_pid: Option<i32>, is_thread: bool) {
        self.vpid_owner_conn.remove(&vpid);
        if !is_thread && let Some(hp) = host_pid {
            self.verified_host_pids.remove(&hp);
        }
        if self.maybe_prune_exited_host_pids() {
            self.sync_proc_auth();
        } else {
            self.sync_proc_auth_on_exit(vpid, host_pid, is_thread);
        }
    }

    fn prune_vpid_owners(&mut self) {
        let state = &self.state;
        self.vpid_owner_conn
            .retain(|vp, _| state.procs.contains_key(vp) || state.thread_group_of(*vp).is_some());
        self.verified_host_pids
            .retain(|pid| state.host_to_vpid.contains_key(pid));
        self.maybe_prune_exited_host_pids();
        self.sync_proc_auth();
    }

    fn is_initial_userns_root(&self, caller_tgid: i32) -> bool {
        let Some(proc) = self.state.procs.get(&caller_tgid) else {
            return false;
        };
        let in_initial_user = proc.ns.user == self.state.initial_ns.user;
        let is_root_euid = proc.vcred.is_none_or(|vc| vc.euid == 0);
        let has_sys_admin = self.state.ns_capable(
            proc,
            self.state.initial_ns.user,
            crate::ns::CAP_SYS_ADMIN,
        );
        proc.state == crate::ns::ProcState::Running
            && in_initial_user
            && (is_root_euid || has_sys_admin)
    }

    fn is_privileged_conn(
        &self,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        peer_pid: Option<i32>,
    ) -> bool {
        if let Some(cv) = conn_vpid.or_else(|| conn_registered_vpids.iter().next().copied()) {
            let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
            self.is_initial_userns_root(tgid)
        } else {
            peer_pid == Some(std::process::id() as i32)
        }
    }

    fn can_evdev_inject(
        &mut self,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        conn_had_exit: bool,
        peer_pid: Option<i32>,
        owns_device: bool,
    ) -> bool {
        // Registered container connection (e.g. `hl` control socket): must be
        // initial-userns root/privileged AND own the target evdev device.
        if let Some(cv) = conn_vpid.or_else(|| conn_registered_vpids.iter().next().copied()) {
            let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
            return self.is_initial_userns_root(tgid) && owns_device;
        }

        // A connection that previously registered a container process and called
        // OP_EXIT may never fall through to the unregistered host-helper path.
        if conn_had_exit {
            return false;
        }

        // Unregistered connection (`conn_vpid.is_none() && conn_registered_vpids.is_empty()`).
        // Peer UID == current_euid() is already enforced by `verify_same_uid` on accept.
        let Some(ppid) = peer_pid.filter(|&p| p > 0) else {
            return false;
        };

        // In-process manager / KMS presenter / test harness.
        if ppid == std::process::id() as i32 {
            return true;
        }

        // Lazily prune dead tombstones before failing closed on saturation.
        if self.is_exited_host_pids_saturated() {
            return false;
        }

        match self.nearest_container_ancestor_auth(ppid) {
            // Live registered guest (e.g. `waycompose-ui-test` in GNOME/KDE/COSMIC)
            // opening a direct EvdevInjector socket: require initial-userns root.
            ContainerOrigin::LiveSelf {
                is_initial_userns_root,
            } => is_initial_userns_root,
            // An exited container process (called OP_EXIT or disconnected while
            // still alive) may never inject evdev events.
            ContainerOrigin::ExitedSelf { .. } => false,
            // Unregistered forked child of a container process: inherit the
            // nearest container ancestor's privilege so desktop-session helpers
            // like GNOME's `a11y_driver.py` succeed while children of uid=1000
            // or CLONE_NEWUSER guests are blocked with -EPERM.
            ContainerOrigin::ContainerAncestor {
                is_initial_userns_root,
            } => is_initial_userns_root,
            // External host-side client outside the container OS process tree
            // (same host SO_PEERCRED UID, e.g. macOS host helpers).
            ContainerOrigin::External => true,
        }
    }

    fn caller_viewer_pid_ns(
        &self,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        peer_pid: Option<i32>,
    ) -> Result<(u64, Option<i32>), i32> {
        if let Some(cv) = conn_vpid.or_else(|| conn_registered_vpids.iter().next().copied()) {
            let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
            let proc = self.state.procs.get(&tgid).ok_or(-libc::ESRCH)?;
            if proc.state != crate::ns::ProcState::Running {
                return Err(-libc::ESRCH);
            }
            Ok((proc.ns.pid, Some(tgid)))
        } else if is_trusted_host_helper(peer_pid) {
            Ok((self.state.initial_ns.pid, None))
        } else {
            Err(-libc::EPERM)
        }
    }

    fn drm_caller_identity(
        &self,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        conn_had_exit: bool,
        peer_pid: Option<i32>,
        peer_uid: u32,
    ) -> Result<(u32, u32, bool), i32> {
        if let Some(cv) = conn_vpid.or_else(|| conn_registered_vpids.iter().next().copied()) {
            let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
            let proc = self.state.procs.get(&tgid).ok_or(-libc::ESRCH)?;
            if proc.state != crate::ns::ProcState::Running {
                return Err(-libc::ESRCH);
            }
            let uid = self.state.effective_uid(tgid).unwrap_or(proc.native_uid);
            let pid = u32::try_from(tgid).unwrap_or(0);
            let can_master = self.is_initial_userns_root(tgid);
            Ok((uid, pid, can_master))
        } else {
            if conn_had_exit {
                return Err(-libc::EPERM);
            }
            if let Some(p) = peer_pid {
                let auth = self.proc_auth.read().unwrap_or_else(|e| e.into_inner());
                if matches!(auth.resolve_net_peer(p), NetPeerAuth::ExitedContainer) {
                    return Err(-libc::EPERM);
                }
            }
            let pid = peer_pid.and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
            let can_master = peer_pid == Some(std::process::id() as i32);
            Ok((peer_uid, pid, can_master))
        }
    }

    fn classify_conn_quota_owner(
        &self,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        conn_had_exit: bool,
        peer_pid: Option<i32>,
    ) -> Result<QuotaOwner, i32> {
        if let Some(cv) = conn_vpid.or_else(|| conn_registered_vpids.iter().next().copied()) {
            let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
            let Some(proc) = self.state.procs.get(&tgid) else {
                return Err(-libc::EPERM);
            };
            if proc.state != crate::ns::ProcState::Running {
                return Err(-libc::EPERM);
            }
            if self.is_initial_userns_root(tgid) {
                return Ok(QuotaOwner::Privileged);
            }
            if proc.ns.user != self.state.initial_ns.user {
                return Ok(QuotaOwner::UserNs(
                    self.state.top_non_init_user_ns(proc.ns.user),
                ));
            }
            return Ok(QuotaOwner::InitKuid(
                ContainerState::effective_kcred(proc).euid,
            ));
        }
        if conn_had_exit {
            return Err(-libc::EPERM);
        }
        let Some(pid) = peer_pid else {
            return Err(-libc::EPERM);
        };
        let auth = self.proc_auth.read().unwrap_or_else(|e| e.into_inner());
        match auth.resolve_net_peer(pid) {
            NetPeerAuth::HostTrusted => Ok(QuotaOwner::Privileged),
            NetPeerAuth::ExternalHost => {
                if is_trusted_host_helper(Some(pid)) {
                    Ok(QuotaOwner::Privileged)
                } else {
                    Err(-libc::EPERM)
                }
            }
            NetPeerAuth::ExitedContainer => Err(-libc::EPERM),
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => {
                if is_initial_userns_root {
                    Ok(QuotaOwner::Privileged)
                } else {
                    Err(-libc::EPERM)
                }
            }
            NetPeerAuth::LiveContainer(caller)
            | NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                if !caller.is_running {
                    return Err(-libc::EPERM);
                }
                if caller.is_initial_userns_root
                    || (caller.user_ns == auth.initial_user_ns
                        && (caller.kuid == 0 || caller.euid == 0 || caller.has_sys_admin_in_init))
                {
                    Ok(QuotaOwner::Privileged)
                } else if caller.user_ns != auth.initial_user_ns {
                    let top_uns = if caller.top_non_init_user_ns != 0 {
                        caller.top_non_init_user_ns
                    } else {
                        auth.top_non_init_user_ns(caller.user_ns)
                    };
                    Ok(QuotaOwner::UserNs(top_uns))
                } else {
                    Ok(QuotaOwner::InitKuid(caller.kuid))
                }
            }
        }
    }

    fn cgroup_viewer_context(
        &self,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        conn_had_exit: bool,
        peer_pid: Option<i32>,
    ) -> Result<CgroupViewer, i32> {
        let from_proc = |tgid: i32| -> Result<CgroupViewer, i32> {
            let Some(proc) = self.state.procs.get(&tgid) else {
                return Err(-libc::EPERM);
            };
            if proc.state != crate::ns::ProcState::Running {
                return Err(-libc::EPERM);
            }
            let is_initial_view = proc.ns.user == self.state.initial_ns.user
                && proc.ns.pid == self.state.initial_ns.pid
                && proc.ns.cgroup == self.state.initial_ns.cgroup;
            Ok(CgroupViewer {
                viewer_pid_ns: proc.ns.pid,
                viewer_user_ns: proc.ns.user,
                viewer_cgroup_ns: proc.ns.cgroup,
                viewer_kuid: ContainerState::effective_kcred(proc).euid,
                viewer_cg: Some(self.state.cgroups.cgroup_of_pid(tgid).to_string()),
                is_initial_view,
            })
        };
        if let Some(cv) = conn_vpid.or_else(|| conn_registered_vpids.iter().next().copied()) {
            let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
            return from_proc(tgid);
        }
        if conn_had_exit {
            return Err(-libc::EPERM);
        }
        if is_trusted_host_helper(peer_pid) {
            return Ok(CgroupViewer {
                viewer_pid_ns: self.state.initial_ns.pid,
                viewer_user_ns: self.state.initial_ns.user,
                viewer_cgroup_ns: self.state.initial_ns.cgroup,
                viewer_kuid: 0,
                viewer_cg: None,
                is_initial_view: true,
            });
        }
        let Some(pid) = peer_pid else {
            return Err(-libc::EPERM);
        };
        let peer_auth = self
            .proc_auth
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .resolve_net_peer(pid);
        match peer_auth {
            NetPeerAuth::LiveContainer(info)
            | NetPeerAuth::ContainerDescendant {
                info: Some(info), ..
            } => from_proc(info.tgid),
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root: true,
            } => Ok(CgroupViewer {
                viewer_pid_ns: self.state.initial_ns.pid,
                viewer_user_ns: self.state.initial_ns.user,
                viewer_cgroup_ns: self.state.initial_ns.cgroup,
                viewer_kuid: 0,
                viewer_cg: None,
                is_initial_view: true,
            }),
            _ => Err(-libc::EPERM),
        }
    }

    fn is_viewer_delegated_user_slice_path(&self, viewer: &CgroupViewer, norm_dir: &str) -> bool {
        if viewer.viewer_kuid == 0 {
            return false;
        }
        let slice_path = format!("/user.slice/user-{}.slice", viewer.viewer_kuid);
        let slice_delegated = self
            .state
            .cgroups
            .node_owner(&slice_path)
            .is_some_and(|o| o.delegated && o.owner_kuid == viewer.viewer_kuid);
        slice_delegated && (norm_dir == "/user.slice" || norm_dir == slice_path)
    }

    fn is_cgroup_dir_visible(&self, viewer: &CgroupViewer, norm_dir: &str) -> bool {
        if viewer.is_initial_view {
            return self.state.cgroups.node_owner(norm_dir).is_some();
        }
        let Some(node_owner) = self.state.cgroups.node_owner(norm_dir) else {
            return false;
        };
        let is_cg_ancestor = viewer
            .viewer_cg
            .as_deref()
            .is_some_and(|cg| CgroupTree::is_path_within_subtree(cg, norm_dir));
        let is_user_slice_path = self.is_viewer_delegated_user_slice_path(viewer, norm_dir);
        let owned_by_viewer_user_ns = viewer.viewer_user_ns != self.state.initial_ns.user
            && self
                .state
                .is_user_ns_same_or_ancestor(viewer.viewer_user_ns, node_owner.owner_user_ns);

        if viewer.viewer_user_ns != self.state.initial_ns.user
            && !owned_by_viewer_user_ns
            && !is_cg_ancestor
            && !is_user_slice_path
        {
            return false;
        }
        if viewer.viewer_pid_ns != self.state.initial_ns.pid {
            let creator_visible = node_owner
                .creator_vpid
                .is_some_and(|cv| self.state.is_vpid_visible_to(viewer.viewer_pid_ns, cv));
            if !is_cg_ancestor
                && !creator_visible
                && !owned_by_viewer_user_ns
                && !is_user_slice_path
            {
                return false;
            }
        }
        if viewer.viewer_cgroup_ns != self.state.initial_ns.cgroup {
            let in_viewer_subtree = viewer
                .viewer_cg
                .as_deref()
                .is_some_and(|cg| cg != "/" && CgroupTree::is_path_within_subtree(norm_dir, cg));
            let same_cg_ns_creator = node_owner.creator_vpid.is_some_and(|cv| {
                self.state
                    .procs
                    .get(&cv)
                    .is_some_and(|p| p.ns.cgroup == viewer.viewer_cgroup_ns)
            });
            if !is_cg_ancestor
                && !in_viewer_subtree
                && !same_cg_ns_creator
                && !owned_by_viewer_user_ns
            {
                return false;
            }
        }
        true
    }

    fn is_cgroup_pid_visible(&self, viewer: &CgroupViewer, pid: i32) -> bool {
        if viewer.is_initial_view {
            return true;
        }
        if pid >= crate::ns::MACOS_PROC_VPID_BASE {
            return false;
        }
        if viewer.viewer_pid_ns != self.state.initial_ns.pid
            && !self.state.is_vpid_visible_to(viewer.viewer_pid_ns, pid)
        {
            return false;
        }
        let tgid = self.state.thread_group_of(pid).unwrap_or(pid);
        let Some(proc) = self.state.procs.get(&tgid) else {
            return false;
        };
        if proc.state != crate::ns::ProcState::Running {
            return false;
        }
        if viewer.viewer_user_ns != self.state.initial_ns.user
            && !self
                .state
                .is_user_ns_same_or_ancestor(viewer.viewer_user_ns, proc.ns.user)
        {
            return false;
        }
        if viewer.viewer_cgroup_ns != self.state.initial_ns.cgroup {
            let same_cg_ns = proc.ns.cgroup == viewer.viewer_cgroup_ns;
            let in_viewer_subtree = viewer.viewer_cg.as_deref().is_some_and(|cg| {
                cg != "/"
                    && CgroupTree::is_path_within_subtree(self.state.cgroups.cgroup_of_pid(tgid), cg)
            });
            if !same_cg_ns && !in_viewer_subtree {
                return false;
            }
        }
        true
    }

    fn read_cgroup_file_for_viewer(
        &self,
        viewer: &CgroupViewer,
        norm: &str,
    ) -> Result<Vec<u8>, i32> {
        let (parent_path, file) = split_cgroup_parent_file(norm).ok_or(-libc::EISDIR)?;
        if !self.is_cgroup_dir_visible(viewer, &parent_path) {
            return Err(-libc::ENOENT);
        }
        let raw = self.state.cgroups.read_file(norm)?;
        if viewer.is_initial_view {
            return Ok(raw);
        }
        match file {
            "cgroup.procs" | "cgroup.threads" => {
                let mut filtered = String::new();
                if let Ok(text) = std::str::from_utf8(&raw) {
                    for line in text.lines() {
                        if let Ok(pid) = line.trim().parse::<i32>()
                            && self.is_cgroup_pid_visible(viewer, pid)
                        {
                            filtered.push_str(&format!("{pid}\n"));
                        }
                    }
                }
                Ok(filtered.into_bytes())
            }
            "pids.current" => {
                let (_, _, total_procs, _) = self.state.cgroups.filtered_subtree_metrics(
                    &parent_path,
                    |p| self.is_cgroup_dir_visible(viewer, p),
                    |pid| self.is_cgroup_pid_visible(viewer, pid),
                )?;
                Ok(format!("{total_procs}\n").into_bytes())
            }
            "cgroup.events" => {
                let (_, populated, _, frozen) = self.state.cgroups.filtered_subtree_metrics(
                    &parent_path,
                    |p| self.is_cgroup_dir_visible(viewer, p),
                    |pid| self.is_cgroup_pid_visible(viewer, pid),
                )?;
                Ok(format!("populated {}\nfrozen {}\n", u8::from(populated), u8::from(frozen))
                    .into_bytes())
            }
            "cgroup.stat" => {
                let (nr_descendants, _, _, _) = self.state.cgroups.filtered_subtree_metrics(
                    &parent_path,
                    |p| self.is_cgroup_dir_visible(viewer, p),
                    |pid| self.is_cgroup_pid_visible(viewer, pid),
                )?;
                Ok(format!("nr_descendants {nr_descendants}\nnr_dying_descendants 0\n")
                    .into_bytes())
            }
            _ => Ok(raw),
        }
    }

    fn authorize_cgroup_dir(
        &self,
        norm_dir: &str,
        caller_tgid: i32,
        conn_id: u64,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        peer_pid: Option<i32>,
    ) -> Result<(), i32> {
        let Some(node_owner) = self.state.cgroups.node_owner(norm_dir) else {
            return Err(-libc::ENOENT);
        };
        // Rule 1: Initial-userns root always has full cgroup management rights
        // across "/", unowned nodes, sibling nodes, and exited-creator nodes.
        if self.is_initial_userns_root(caller_tgid) {
            return Ok(());
        }
        if norm_dir == "/" {
            return Err(-libc::EPERM);
        }
        // User-namespace dominance: a caller in a non-initial user_ns can NEVER
        // gain management/write/rmdir authority over a cgroup owned by an
        // ancestor user_ns (such as initial_ns.user) or a sibling user_ns.
        let caller = self.state.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?;
        if !self
            .state
            .is_user_ns_same_or_ancestor(caller.ns.user, node_owner.owner_user_ns)
        {
            return Err(-libc::EPERM);
        }
        // Rule 2: Direct creating connection or ancestor of creator.
        if node_owner.creator_conn_id == Some(conn_id) {
            return Ok(());
        }
        if let Some(owner_vpid) = node_owner.creator_vpid
            && can_control_vpid(
                &self.state,
                caller_tgid,
                owner_vpid,
                conn_vpid,
                conn_registered_vpids,
                peer_pid,
            )
        {
            return Ok(());
        }
        // Rule 3: Linux cgroup v2 delegation (same kuid in owning/ancestor user_ns,
        // or descendant of creator residing inside this subtree).
        let caller_kuid = ContainerState::effective_kcred(caller).euid;
        let caller_cg = self.state.cgroups.cgroup_of_pid(caller_tgid);
        if caller_kuid == node_owner.owner_kuid
            && (node_owner.delegated
                || CgroupTree::is_path_within_subtree(caller_cg, norm_dir)
                || (caller.ns.user == self.state.initial_ns.user
                    && node_owner.owner_user_ns == self.state.initial_ns.user
                    && user_slice_uid_from_path(norm_dir) == Some(caller_kuid)))
        {
            return Ok(());
        }
        if let Some(owner_vpid) = node_owner.creator_vpid
            && self.state.is_ancestor_or_same(owner_vpid, caller_tgid)
            && CgroupTree::is_path_within_subtree(caller_cg, norm_dir)
        {
            return Ok(());
        }
        // Rule 4: Trusted host helper on unowned /user.slice scopes.
        if node_owner.creator_vpid.is_none()
            && conn_vpid.is_none()
            && is_trusted_host_helper(peer_pid)
        {
            return Ok(());
        }
        Err(-libc::EPERM)
    }

    #[allow(clippy::too_many_arguments)]
    fn can_manage_cgroup_pid(
        &self,
        caller_tgid: i32,
        target_vpid: i32,
        target_cg: &str,
        conn_id: u64,
        conn_vpid: Option<i32>,
        conn_registered_vpids: &BTreeSet<i32>,
        peer_pid: Option<i32>,
    ) -> bool {
        let target_tgid = self.state.thread_group_of(target_vpid).unwrap_or(target_vpid);
        let (Some(caller), Some(target)) = (
            self.state.procs.get(&caller_tgid),
            self.state.procs.get(&target_tgid),
        ) else {
            return false;
        };
        if caller.state != crate::ns::ProcState::Running
            || target.state != crate::ns::ProcState::Running
        {
            return false;
        }
        if !self.state.is_vpid_visible_to(caller.ns.pid, target_tgid) {
            return false;
        }
        if !self
            .state
            .is_user_ns_same_or_ancestor(caller.ns.user, target.ns.user)
        {
            return false;
        }
        if self.is_initial_userns_root(caller_tgid)
            || can_control_vpid(
                &self.state,
                caller_tgid,
                target_vpid,
                conn_vpid,
                conn_registered_vpids,
                peer_pid,
            )
        {
            return true;
        }
        let ck = ContainerState::effective_kcred(caller);
        let tk = ContainerState::effective_kcred(target);
        let same_kuid = ck.euid == tk.euid || ck.euid == tk.ruid;
        if !same_kuid {
            return false;
        }
        let cur_cg = self.state.cgroups.cgroup_of_pid(target_tgid);
        let cur_ok = self
            .authorize_cgroup_dir(
                cur_cg,
                caller_tgid,
                conn_id,
                conn_vpid,
                conn_registered_vpids,
                peer_pid,
            )
            .is_ok();
        let dst_ok = self
            .authorize_cgroup_dir(
                target_cg,
                caller_tgid,
                conn_id,
                conn_vpid,
                conn_registered_vpids,
                peer_pid,
            )
            .is_ok();
        cur_ok && dst_ok
    }

    fn launch_macos_app(
        &mut self,
        caller_vpid: i32,
        bundle_id: String,
        app_path: String,
        wayland_display: String,
        args: Vec<String>,
    ) -> Result<(i32, i32), i32> {
        let (drm_hole_punch, bundle_id) = match bundle_id.strip_prefix("drm-hole-punch:") {
            Some(stripped) => (true, stripped.to_owned()),
            None => (false, bundle_id),
        };
        let norm_app_path = validate_absolute_host_path(&app_path)?;
        if !norm_app_path.ends_with(".app") {
            return Err(-libc::EINVAL);
        }
        if bundle_id.as_bytes().contains(&0)
            || wayland_display.as_bytes().contains(&0)
            || args.iter().any(|a| a.as_bytes().contains(&0))
        {
            return Err(-libc::EINVAL);
        }

        // Enforce host-exec policy and WC_HL_CAP_MACOS_EXEC capability before
        // touching the host filesystem or spawning anything.
        let decision = self
            .state
            .evaluate_host_exec(caller_vpid, Some(&norm_app_path))?;

        let (host_pid, effective_bundle_id) = self.spawn_macos_app_bundle(
            caller_vpid,
            &norm_app_path,
            bundle_id,
            &wayland_display,
            &args,
            decision,
        )?;

        if !effective_bundle_id.is_empty() && self.bridge_sock.exists() {
            let socket = self.bridge_sock.clone();
            let id = effective_bundle_id.clone();
            // The PID returned by open belongs to the LaunchServices helper.
            // Discover the real owner by bundle and keep watching launch events.
            let _ = thread::Builder::new()
                .name("wc-macos-watch".into())
                .spawn(move || {
                    if let Err(e) = bridge_watch_bundle(&socket, &id, drm_hole_punch) {
                        eprintln!("wc-hl-manager: cannot watch {id}: {e}");
                    }
                });
        }
        let app_stem = Path::new(&norm_app_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("macos-app");
        let comm: String = app_stem.chars().take(15).collect();

        self.ensure_tracked_pid_capacity(self.is_initial_userns_root(caller_vpid))?;
        let (registered_vpid, changes) = self.state.register_native_child(
            caller_vpid,
            host_pid,
            comm,
            norm_app_path.clone(),
        )?;
        self.exited_host_pids.remove(&host_pid);
        self.sync_proc_auth_on_register(registered_vpid);
        self.notify_cgroup_changes(&changes);

        if self.launched_macos_apps.len() >= MAX_LAUNCHED_MACOS_APPS {
            self.launched_macos_apps.remove(0);
        }
        self.launched_macos_apps.push(LaunchedMacApp {
            host_pid,
            vpid: registered_vpid,
            bundle_id: effective_bundle_id,
            app_path: norm_app_path,
            wayland_display,
        });

        Ok((host_pid, registered_vpid))
    }

    #[cfg(target_os = "macos")]
    fn spawn_macos_app_bundle(
        &mut self,
        caller_vpid: i32,
        norm_app_path: &str,
        bundle_id: String,
        wayland_display: &str,
        args: &[String],
        decision: HostExecDecision,
    ) -> Result<(i32, String), i32> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let validated = validate_macos_app_bundle_and_exec(
            Path::new(norm_app_path),
            bundle_id,
            &decision,
            &self.state.host_exec.bind_mounts,
        )?;
        if macos_reaper_active_count() >= MAX_PENDING_REAP_JOBS {
            return Err(-libc::EAGAIN);
        }

        let (canon_bundle, direct_exec, effective_bundle_id) = match validated {
            ValidatedMacAppLaunch::Direct {
                canon_bundle,
                canon_exec,
                effective_bundle_id,
            } => (canon_bundle, Some(canon_exec), effective_bundle_id),
            ValidatedMacAppLaunch::OpenOrDirect {
                canon_bundle,
                direct_exec,
                effective_bundle_id,
            } => (canon_bundle, direct_exec, effective_bundle_id),
        };
        let canon_bundle_str = canon_bundle.to_string_lossy().into_owned();

        // Under Unrestricted policy (e.g. desktop `--sync-macos-apps`), launch
        // via LaunchServices (`/usr/bin/open -a <canon_bundle>`) so macOS places
        // the app in the user's Aqua GUI session with proper bundle identity,
        // App Sandbox container setup, and WindowServer registration.
        if matches!(decision, HostExecDecision::AllowUnrestricted) {
            let mut cmd = Command::new("/usr/bin/open");
            cmd.args(["-a", &canon_bundle_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit());
            if !args.is_empty() {
                cmd.arg(macos_open_args_separator(args)).args(args);
            }
            if !wayland_display.is_empty() {
                cmd.env("WAYLAND_DISPLAY", wayland_display);
            }
            match cmd.spawn() {
                Ok(child) => {
                    let host_pid = child.id() as i32;
                    enqueue_macos_reap(child, Some(canon_bundle_str));
                    return Ok((host_pid, effective_bundle_id));
                }
                Err(open_err) => {
                    if direct_exec.is_none() {
                        return Err(-open_err.raw_os_error().unwrap_or(libc::ENOEXEC));
                    }
                    eprintln!(
                        "wc-hl-manager: /usr/bin/open failed for {canon_bundle_str} ({open_err}); falling back to direct bundle executable"
                    );
                }
            }
        }

        // Under Sandboxed policy (or as fallback if `/usr/bin/open` cannot be
        // spawned), run the validated canonical bundle executable directly so
        // the child inherits Seatbelt confinement cleanly and reports its exact
        // host PID. Under Sandboxed, `validate_macos_app_bundle_and_exec` already
        // failed closed with `-EPERM` when `direct_exec` is absent.
        if let Some(exec_path) = direct_exec {
            let exec_str = exec_path.to_string_lossy().into_owned();
            let exec_decision = match decision {
                HostExecDecision::AllowSandboxed { .. } => {
                    self.state.evaluate_host_exec(caller_vpid, Some(&exec_str))?
                }
                HostExecDecision::AllowUnrestricted => HostExecDecision::AllowUnrestricted,
            };

            let mut cmd = Command::new(&exec_path);
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if !wayland_display.is_empty() {
                cmd.env("WAYLAND_DISPLAY", wayland_display);
            }
            if let HostExecDecision::AllowSandboxed { sbpl, rlimits } = exec_decision {
                // SAFETY: `apply_seatbelt_pre_exec` runs strictly in the forked
                // child right before `execve`, never on `wc-hl-manager`.
                unsafe {
                    cmd.pre_exec(move || {
                        crate::host_exec::apply_seatbelt_pre_exec(&sbpl, Some(&rlimits))
                            .map_err(|e| io::Error::from_raw_os_error(-e))
                    });
                }
            }
            let child = cmd
                .spawn()
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOEXEC))?;
            let host_pid = child.id() as i32;
            enqueue_macos_reap(child, None);
            return Ok((host_pid, effective_bundle_id));
        }

        // Never fall through to unsandboxed `/usr/bin/open` under Sandboxed policy.
        if !matches!(decision, HostExecDecision::AllowUnrestricted) {
            return Err(-libc::EPERM);
        }

        let mut cmd = Command::new("/usr/bin/open");
        cmd.args(["-n", "-a", &canon_bundle_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !args.is_empty() {
            cmd.arg(macos_open_args_separator(args)).args(args);
        }
        if !wayland_display.is_empty() {
            cmd.env("WAYLAND_DISPLAY", wayland_display);
        }
        let child = cmd
            .spawn()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOEXEC))?;
        let host_pid = child.id() as i32;
        enqueue_macos_reap(child, Some(canon_bundle_str));
        Ok((host_pid, effective_bundle_id))
    }

    #[cfg(not(target_os = "macos"))]
    fn spawn_macos_app_bundle(
        &mut self,
        _caller_vpid: i32,
        norm_app_path: &str,
        bundle_id: String,
        _wayland_display: &str,
        _args: &[String],
        decision: HostExecDecision,
    ) -> Result<(i32, String), i32> {
        // When a real bundle exists on disk (e.g. unit tests exercising
        // Sandboxed fail-closed & canonical containment on Linux), run the
        // exact same validation pipeline as macOS.
        let effective_bundle_id = if std::fs::symlink_metadata(norm_app_path).is_ok() {
            match validate_macos_app_bundle_and_exec(
                Path::new(norm_app_path),
                bundle_id,
                &decision,
                &self.state.host_exec.bind_mounts,
            )? {
                ValidatedMacAppLaunch::Direct {
                    effective_bundle_id,
                    ..
                }
                | ValidatedMacAppLaunch::OpenOrDirect {
                    effective_bundle_id,
                    ..
                } => effective_bundle_id,
            }
        } else {
            bundle_id
        };
        let host_pid = self.next_mock_host_pid;
        self.next_mock_host_pid += 1;
        Ok((host_pid, effective_bundle_id))
    }

    fn notify_cgroup_changes(&mut self, changes: &[CgroupEventChange]) {
        if changes.is_empty() || self.watchers.is_empty() {
            return;
        }
        self.watchers.retain(|w| {
            let matched = changes.iter().any(|c| c.cgroup_path == w.cgroup_path);
            if !matched {
                return true;
            }
            let byte = [1u8];
            // SAFETY: The source buffer is readable for the supplied byte count.
            let rc = unsafe { libc::write(w.write_fd.as_raw_fd(), byte.as_ptr().cast(), 1) };
            // Keep watcher unless the peer closed its read end (EPIPE/EBADF).
            if rc < 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPIPE);
                err == libc::EAGAIN || err == libc::EINTR
            } else {
                true
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_request(
        &mut self,
        op: u16,
        dec: &mut Decoder<'_>,
        _in_fds: Vec<OwnedFd>,
        conn_id: u64,
        conn_vpid: &mut Option<i32>,
        conn_registered_vpids: &mut BTreeSet<i32>,
        conn_had_exit: &mut bool,
        conn_cgroup_watcher_ids: &mut Vec<u64>,
        peer_pid: Option<i32>,
    ) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        let mut out_fds: Vec<OwnedFd> = Vec::new();

        match op {
            OP_PING => {
                enc.str(&self.state.container_id);
            }
            OP_REGISTER => {
                let host_pid = dec.i32()?;
                let parent_raw = dec.i32()?;
                let parent_vpid = if parent_raw > 0 {
                    Some(parent_raw)
                } else {
                    None
                };
                let clone_flags = dec.u64()?;
                let comm = dec.str()?;
                let exe = dec.str()?;
                let cmdline = dec.str_list()?;
                let external_peer_pid =
                    peer_pid.filter(|&p| p > 0 && p != std::process::id() as i32);

                let mut resolved_parent_vpid = parent_vpid;

                if (clone_flags & crate::ns::CLONE_THREAD) != 0 {
                    // Threads may only be registered under a running leader already
                    // owned by THIS connection, preventing cross-connection thread-group
                    // takeover even if the leader's host_pid is known.
                    let raw_parent = parent_vpid.ok_or(-libc::ESRCH)?;
                    let tgid = self.state.thread_group_of(raw_parent).unwrap_or(raw_parent);
                    let leader = self.state.procs.get(&tgid).ok_or(-libc::ESRCH)?;
                    if leader.state != crate::ns::ProcState::Running {
                        return Err(-libc::ESRCH);
                    }
                    let owns_leader = *conn_vpid == Some(tgid)
                        || conn_registered_vpids.contains(&tgid)
                        || conn_registered_vpids.contains(&raw_parent);
                    if !owns_leader {
                        return Err(-libc::EPERM);
                    }
                    resolved_parent_vpid = Some(tgid);
                } else {
                    // Prevent an unrelated connection from hijacking an existing
                    // running process's vpid by re-submitting its host_pid.
                    let mut claiming_existing_owned = false;
                    if host_pid > 0
                        && let Some(&existing_vpid) = self.state.host_to_vpid.get(&host_pid)
                        && self
                            .state
                            .procs
                            .get(&existing_vpid)
                            .is_some_and(|p| p.state == crate::ns::ProcState::Running)
                    {
                        let caller_owns_existing = *conn_vpid == Some(existing_vpid)
                            || conn_registered_vpids.contains(&existing_vpid)
                            || peer_pid == Some(host_pid);
                        if !caller_owns_existing {
                            return Err(-libc::EPERM);
                        }
                        claiming_existing_owned = true;
                    }

                    if !claiming_existing_owned {
                        if external_peer_pid.is_some()
                            && self.live_exited_tombstone(host_pid).is_some()
                        {
                            // A live OS process that already exited a container
                            // process may never re-register to reset credentials
                            // or namespaces.
                            return Err(-libc::EPERM);
                        }
                        if let Some(ppid) = parent_vpid {
                            let parent_tgid = self.state.thread_group_of(ppid).unwrap_or(ppid);
                            let parent = self.state.procs.get(&parent_tgid).ok_or(-libc::ESRCH)?;
                            if parent.state != crate::ns::ProcState::Running {
                                return Err(-libc::ESRCH);
                            }
                            if let Some(pp) = external_peer_pid
                                && !(host_pid == pp
                                    || os_is_descendant_of(host_pid, pp)
                                    || os_is_descendant_of(host_pid, parent.host_pid))
                            {
                                return Err(-libc::EPERM);
                            }
                            let same_conn = *conn_vpid == Some(parent_tgid)
                                || conn_registered_vpids.contains(&parent_tgid)
                                || conn_registered_vpids.contains(&ppid);
                            let is_os_child = peer_pid == Some(host_pid)
                                && self.is_nearest_container_os_ancestor(host_pid, parent.host_pid);
                            let same_os_proc = peer_pid == Some(parent.host_pid)
                                && match external_peer_pid {
                                    Some(pp) => {
                                        host_pid == pp || os_is_descendant_of(host_pid, pp)
                                    }
                                    None => true,
                                };
                            if !(same_conn || is_os_child || same_os_proc) {
                                return Err(-libc::EPERM);
                            }
                            resolved_parent_vpid = Some(parent_tgid);
                        } else {
                            if *conn_had_exit {
                                // A connection that already exited a container
                                // process may not escalate via root registration.
                                return Err(-libc::EPERM);
                            }
                            if let Some(pp) = external_peer_pid {
                                // External root registration must declare its own kernel peer PID.
                                if host_pid != pp || self.is_exited_host_pids_saturated() {
                                    return Err(-libc::EPERM);
                                }
                                // Block root registration from any exited container
                                // process or any unregistered descendant forked from
                                // a container process (live or tombstoned).
                                if self.nearest_container_ancestor_auth(pp)
                                    != ContainerOrigin::External
                                {
                                    return Err(-libc::EPERM);
                                }
                            }
                        }
                        let is_init_root_or_external = match resolved_parent_vpid {
                            Some(ppid) => {
                                (clone_flags & crate::ns::CLONE_NEWUSER) == 0
                                    && self.is_initial_userns_root(ppid)
                            }
                            None => true,
                        };
                        self.ensure_tracked_pid_capacity(is_init_root_or_external)?;
                    }
                }

                let (vpid, changes) = self.state.register_process(
                    host_pid,
                    resolved_parent_vpid,
                    comm,
                    exe,
                    cmdline,
                    clone_flags,
                )?;
                if (clone_flags & crate::ns::CLONE_THREAD) == 0 {
                    self.exited_host_pids.remove(&host_pid);
                    if external_peer_pid.is_some() {
                        self.verified_host_pids.insert(host_pid);
                    }
                }
                if conn_vpid.is_none() {
                    *conn_vpid = Some(vpid);
                }
                conn_registered_vpids.insert(vpid);
                self.vpid_owner_conn.insert(vpid, conn_id);
                self.sync_proc_auth_on_register(vpid);
                self.notify_cgroup_changes(&changes);
                enc.i32(vpid);
            }
            OP_EXIT => {
                let vpid = dec.i32()?;
                let wait_status = dec.i32()?;
                let is_thread =
                    authorize_exit(&self.state, vpid, *conn_vpid, conn_registered_vpids)?;
                let exited_host_pid = if is_thread {
                    None
                } else {
                    self.state.procs.get(&vpid).map(|p| p.host_pid)
                };
                let (parent, changes) = self.exit_process_with_tombstone(vpid, wait_status)?;
                self.finish_single_exit(vpid, exited_host_pid, is_thread);
                self.notify_cgroup_changes(&changes);
                if !is_thread {
                    *conn_had_exit = true;
                }
                if *conn_vpid == Some(vpid) {
                    *conn_vpid = None;
                }
                conn_registered_vpids.remove(&vpid);
                enc.i32(parent);
            }
            OP_EXEC => {
                let vpid = dec.i32()?;
                let comm = dec.str()?;
                let exe = dec.str()?;
                let cmdline = dec.str_list()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.update_exec(tgid, comm, exe, cmdline)?;
                self.sync_proc_auth();
            }
            OP_UNSHARE => {
                let vpid = dec.i32()?;
                let flags = dec.u64()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.unshare(tgid, flags)?;
                self.sync_proc_auth();
            }
            OP_SET_SUBREAPER => {
                let vpid = dec.i32()?;
                let enable = dec.u8()? != 0;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.set_subreaper(tgid, enable)?;
            }
            OP_GET_SUBREAPER => {
                let vpid = dec.i32()?;
                let (viewer_pid_ns, _) =
                    self.caller_viewer_pid_ns(*conn_vpid, conn_registered_vpids, peer_pid)?;
                if !self.state.is_vpid_visible_to(viewer_pid_ns, vpid) {
                    return Err(-libc::ESRCH);
                }
                let tgid = self.state.thread_group_of(vpid).unwrap_or(vpid);
                enc.u8(u8::from(self.state.get_subreaper(tgid)?));
            }
            OP_WAIT_CHILD => {
                let caller = dec.i32()?;
                let target = dec.i32()?;
                let caller_tgid = authorize_proc_op(
                    &self.state,
                    caller,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                match self.state.wait_child(caller_tgid, target)? {
                    Some((zpid, status)) => {
                        enc.u8(1);
                        enc.i32(zpid);
                        enc.i32(status);
                    }
                    None => {
                        enc.u8(0);
                    }
                }
            }
            OP_RESOLVE_PID => {
                let vpid = dec.i32()?;
                let target_tgid = self.state.thread_group_of(vpid).unwrap_or(vpid);
                if !self.state.procs.contains_key(&target_tgid) {
                    return Err(-libc::ESRCH);
                }
                let caller_vpids: Vec<i32> = (*conn_vpid)
                    .into_iter()
                    .chain(conn_registered_vpids.iter().copied())
                    .collect();
                if caller_vpids.is_empty() {
                    if authorize_proc_op(
                        &self.state,
                        vpid,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )
                    .is_err()
                    {
                        return Err(-libc::EPERM);
                    }
                } else {
                    let (viewer_pid_ns, _) =
                        self.caller_viewer_pid_ns(*conn_vpid, conn_registered_vpids, peer_pid)?;
                    if !self.state.is_vpid_visible_to(viewer_pid_ns, vpid) {
                        return Err(-libc::ESRCH);
                    }
                    let authorized = authorize_proc_op(
                        &self.state,
                        vpid,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )
                    .is_ok()
                        || caller_vpids.iter().any(|&caller_vpid| {
                            let caller_tgid = self
                                .state
                                .thread_group_of(caller_vpid)
                                .unwrap_or(caller_vpid);
                            self.is_initial_userns_root(caller_tgid)
                                || can_control_vpid(
                                    &self.state,
                                    caller_tgid,
                                    target_tgid,
                                    *conn_vpid,
                                    conn_registered_vpids,
                                    peer_pid,
                                )
                                || self.state.can_signal_process(caller_tgid, target_tgid)
                        });
                    if !authorized {
                        return Err(-libc::EPERM);
                    }
                }
                let host_pid = self.state.resolve_host_pid(vpid)?;
                enc.i32(host_pid);
            }
            OP_PID_EXISTS => {
                let vpid = dec.i32()?;
                if vpid <= 0 {
                    return Err(-libc::ESRCH);
                }
                let (viewer_pid_ns, _) =
                    self.caller_viewer_pid_ns(*conn_vpid, conn_registered_vpids, peer_pid)?;
                if !self.state.is_vpid_visible_to(viewer_pid_ns, vpid) {
                    return Err(-libc::ESRCH);
                }
                let target_tgid = self.state.thread_group_of(vpid).unwrap_or(vpid);
                if let Some(target) = self.state.procs.get(&target_tgid)
                    && target.state != crate::ns::ProcState::Running
                {
                    return Err(-libc::ESRCH);
                }
                // Non-disclosing existence probe: status 0, empty body (never leaks host_pid).
            }
            OP_SETHOSTNAME => {
                let vpid = dec.i32()?;
                let name = dec.str()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.sethostname(tgid, name)?;
            }
            OP_MOUNT => {
                let vpid = dec.i32()?;
                let source = dec.str()?;
                let target = dec.str()?;
                let fstype = dec.str()?;
                let options = dec.str()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                let external_peer = peer_pid.is_some_and(|p| p > 0 && p != std::process::id() as i32);
                self.state
                    .mount_checked(tgid, source, target, fstype, options, external_peer)?;
            }
            OP_UMOUNT => {
                let vpid = dec.i32()?;
                let target = dec.str()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.umount(tgid, &target)?;
            }
            OP_LIST_BINDS => {
                let vpid = dec.i32()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                let binds = self.state.list_binds(tgid)?;
                enc.u32(binds.len() as u32);
                for (guest_path, host_path) in &binds {
                    enc.str(guest_path);
                    enc.str(host_path);
                }
            }
            OP_SET_CRED => {
                let vpid = dec.i32()?;
                let ruid = dec.u32()?;
                let euid = dec.u32()?;
                let suid = dec.u32()?;
                let rgid = dec.u32()?;
                let egid = dec.u32()?;
                let sgid = dec.u32()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.set_cred(
                    tgid,
                    VirtualCred {
                        ruid,
                        euid,
                        suid,
                        rgid,
                        egid,
                        sgid,
                    },
                )?;
                self.sync_proc_auth();
            }
            OP_GET_PEER_CRED => {
                let host_pid = dec.i32()?;
                let (viewer_pid_ns, _) =
                    self.caller_viewer_pid_ns(*conn_vpid, conn_registered_vpids, peer_pid)?;
                let (vpid, uid, gid) = self.state.get_peer_cred(host_pid)?;
                if !self.state.is_vpid_visible_to(viewer_pid_ns, vpid) {
                    return Err(-libc::ESRCH);
                }
                enc.i32(vpid);
                enc.u32(uid);
                enc.u32(gid);
            }
            OP_CGROUP_MKDIR => {
                let path = dec.str()?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let parent_path = cgroup_parent_dir(&norm);
                let node_owner = if let Some(cv) = *conn_vpid {
                    let caller_tgid = authorize_proc_op(
                        &self.state,
                        cv,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    let caller = self.state.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?;
                    let caller_kcred = ContainerState::effective_kcred(caller);
                    let caller_kuid = caller_kcred.euid;
                    let caller_kgid = caller_kcred.egid;
                    let in_initial_user = caller.ns.user == self.state.initial_ns.user;
                    let is_native_user = in_initial_user && caller_kuid == self.state.native_uid;

                    // Lazy creation of `/user.slice` (root-owned) and
                    // `/user.slice/user-<native_uid>.slice` (delegated to native_uid)
                    // without pre-creating `/user.slice` in `ContainerState::new()`.
                    if norm == "/user.slice" && is_native_user && !self.is_initial_userns_root(caller_tgid) {
                        CgroupOwnerMeta::root(self.state.initial_ns.user)
                    } else if is_exact_user_slice_for_kuid(&norm, caller_kuid) && is_native_user {
                        CgroupOwnerMeta {
                            owner_kuid: caller_kuid,
                            owner_kgid: caller_kgid,
                            owner_user_ns: self.state.initial_ns.user,
                            creator_vpid: Some(caller_tgid),
                            creator_conn_id: Some(conn_id),
                            delegated: true,
                        }
                    } else {
                        let parent_is_delegated_slice_for_non_init_uns = !in_initial_user
                            && is_exact_user_slice_for_kuid(&parent_path, caller_kuid)
                            && self.state.cgroups.node_owner(&parent_path).is_some_and(|o| {
                                o.delegated
                                    && o.owner_kuid == caller_kuid
                                    && self
                                        .state
                                        .is_user_ns_ancestor(o.owner_user_ns, caller.ns.user)
                            });
                        if !parent_is_delegated_slice_for_non_init_uns {
                            self.authorize_cgroup_dir(
                                &parent_path,
                                caller_tgid,
                                conn_id,
                                *conn_vpid,
                                conn_registered_vpids,
                                peer_pid,
                            )?;
                        }
                        let parent_delegated = self
                            .state
                            .cgroups
                            .node_owner(&parent_path)
                            .is_some_and(|o| o.delegated);
                        if in_initial_user
                            && let Some(slice_uid) = user_slice_uid_from_path(&norm)
                            && slice_uid > 0
                        {
                            CgroupOwnerMeta {
                                owner_kuid: slice_uid,
                                owner_kgid: slice_uid,
                                owner_user_ns: self.state.initial_ns.user,
                                creator_vpid: Some(caller_tgid),
                                creator_conn_id: Some(conn_id),
                                delegated: true,
                            }
                        } else if norm == "/user.slice" {
                            CgroupOwnerMeta::root(self.state.initial_ns.user)
                        } else {
                            CgroupOwnerMeta {
                                owner_kuid: caller_kuid,
                                owner_kgid: caller_kgid,
                                owner_user_ns: caller.ns.user,
                                creator_vpid: Some(caller_tgid),
                                creator_conn_id: Some(conn_id),
                                delegated: parent_delegated || caller_kuid != 0,
                            }
                        }
                    }
                } else {
                    let helper_ok = is_trusted_host_helper(peer_pid)
                        && (self.state.procs.is_empty() || is_macos_app_cgroup_path(&norm));
                    if !helper_ok {
                        return Err(-libc::EPERM);
                    }
                    if parent_path != "/"
                        && !is_macos_app_cgroup_path(&norm)
                        && self
                            .state
                            .cgroups
                            .node_owner(&parent_path)
                            .is_some_and(|o| o.creator_vpid.is_some())
                    {
                        return Err(-libc::EPERM);
                    }
                    if let Some(slice_uid) = user_slice_uid_from_path(&norm)
                        && slice_uid > 0
                    {
                        CgroupOwnerMeta {
                            owner_kuid: slice_uid,
                            owner_kgid: slice_uid,
                            owner_user_ns: self.state.initial_ns.user,
                            creator_vpid: None,
                            creator_conn_id: Some(conn_id),
                            delegated: true,
                        }
                    } else {
                        CgroupOwnerMeta {
                            owner_kuid: 0,
                            owner_kgid: 0,
                            owner_user_ns: self.state.initial_ns.user,
                            creator_vpid: None,
                            creator_conn_id: Some(conn_id),
                            delegated: false,
                        }
                    }
                };
                let ino = self.state.cgroups.mkdir_with_owner(&norm, node_owner)?;
                enc.u64(ino);
            }
            OP_CGROUP_RMDIR => {
                let path = dec.str()?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                if let Some(cv) = *conn_vpid {
                    let caller_tgid = authorize_proc_op(
                        &self.state,
                        cv,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    self.authorize_cgroup_dir(
                        &norm,
                        caller_tgid,
                        conn_id,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    if !self.is_initial_userns_root(caller_tgid)
                        && let Some(caller) = self.state.procs.get(&caller_tgid)
                        && let Some(node_owner) = self.state.cgroups.node_owner(&norm)
                        && !self
                            .state
                            .is_user_ns_same_or_ancestor(caller.ns.user, node_owner.owner_user_ns)
                    {
                        return Err(-libc::EPERM);
                    }
                    if is_exact_user_slice_boundary(&norm)
                        && !self.is_initial_userns_root(caller_tgid)
                    {
                        return Err(-libc::EPERM);
                    }
                    if let Ok(procs) = self.state.cgroups.subtree_procs(&norm) {
                        for vp in procs {
                            if vp < crate::ns::MACOS_PROC_VPID_BASE
                                && !self.is_initial_userns_root(caller_tgid)
                                && !can_control_vpid(
                                    &self.state,
                                    caller_tgid,
                                    vp,
                                    *conn_vpid,
                                    conn_registered_vpids,
                                    peer_pid,
                                )
                                && !self.state.can_signal_process(caller_tgid, vp)
                            {
                                return Err(-libc::EPERM);
                            }
                        }
                    }
                } else {
                    let helper_ok = is_trusted_host_helper(peer_pid)
                        && (self.state.procs.is_empty() || is_macos_app_cgroup_path(&norm));
                    if !helper_ok {
                        return Err(-libc::EPERM);
                    }
                    if self
                        .state
                        .cgroups
                        .node_owner(&norm)
                        .is_some_and(|o| o.creator_vpid.is_some())
                    {
                        return Err(-libc::EPERM);
                    }
                }
                self.state.cgroups.rmdir(&norm)?;
            }
            OP_CGROUP_STAT => {
                let path = dec.str()?;
                let viewer = self.cgroup_viewer_context(
                    *conn_vpid,
                    conn_registered_vpids,
                    *conn_had_exit,
                    peer_pid,
                )?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let mut st = self.state.cgroups.stat(&norm)?;
                if !viewer.is_initial_view {
                    if st.kind == crate::cgroup::VfsEntryKind::Dir {
                        if !self.is_cgroup_dir_visible(&viewer, &norm) {
                            return Err(-libc::ENOENT);
                        }
                        let entries = self.state.cgroups.readdir(&norm)?;
                        let visible_dirs = entries
                            .iter()
                            .filter(|e| {
                                if e.kind != crate::cgroup::VfsEntryKind::Dir {
                                    return false;
                                }
                                let child_path = if norm == "/" {
                                    format!("/{}", e.name)
                                } else {
                                    format!("{norm}/{}", e.name)
                                };
                                self.is_cgroup_dir_visible(&viewer, &child_path)
                            })
                            .count();
                        st.nlink = 2 + visible_dirs as u64;
                    } else {
                        let filtered = self.read_cgroup_file_for_viewer(&viewer, &norm)?;
                        st.size = filtered.len() as u64;
                    }
                }
                enc.stat(&st);
            }
            OP_CGROUP_READDIR => {
                let path = dec.str()?;
                let viewer = self.cgroup_viewer_context(
                    *conn_vpid,
                    conn_registered_vpids,
                    *conn_had_exit,
                    peer_pid,
                )?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                if !viewer.is_initial_view && !self.is_cgroup_dir_visible(&viewer, &norm) {
                    return Err(-libc::ENOENT);
                }
                let mut entries = self.state.cgroups.readdir(&norm)?;
                if !viewer.is_initial_view {
                    entries.retain(|e| {
                        if e.kind != crate::cgroup::VfsEntryKind::Dir {
                            return true;
                        }
                        let child_path = if norm == "/" {
                            format!("/{}", e.name)
                        } else {
                            format!("{norm}/{}", e.name)
                        };
                        self.is_cgroup_dir_visible(&viewer, &child_path)
                    });
                }
                enc.dir_entries(&entries);
            }
            OP_CGROUP_READ => {
                let path = dec.str()?;
                let viewer = self.cgroup_viewer_context(
                    *conn_vpid,
                    conn_registered_vpids,
                    *conn_had_exit,
                    peer_pid,
                )?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let data = self.read_cgroup_file_for_viewer(&viewer, &norm)?;
                enc.bytes(&data);
            }
            OP_CGROUP_WRITE => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let data = dec.bytes()?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let (parent_path, file) = split_cgroup_parent_file(&norm).ok_or(-libc::EISDIR)?;
                let is_proc_move = file == "cgroup.procs" || file == "cgroup.threads";
                let parsed_move_pid = if is_proc_move {
                    let text = std::str::from_utf8(data).map_err(|_| -libc::EINVAL)?.trim();
                    let raw: i32 = text.parse().map_err(|_| -libc::EINVAL)?;
                    let pid = if raw == 0 { caller } else { raw };
                    if pid <= 0 {
                        return Err(-libc::EINVAL);
                    }
                    Some(pid)
                } else {
                    None
                };
                let is_macos_vpid =
                    parsed_move_pid.is_some_and(|pid| pid >= crate::ns::MACOS_PROC_VPID_BASE);
                let is_macos_app_path = norm.contains("/app-macos-") || norm == "/cgroup.procs";
                let trusted_macos_helper_move = is_macos_vpid
                    && is_macos_app_path
                    && conn_vpid.is_none()
                    && is_trusted_host_helper(peer_pid);

                let caller_tgid = if trusted_macos_helper_move {
                    None
                } else {
                    let tgid = authorize_proc_op(
                        &self.state,
                        caller,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    self.authorize_cgroup_dir(
                        &parent_path,
                        tgid,
                        conn_id,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    if !self.is_initial_userns_root(tgid)
                        && is_delegated_boundary_limit_file(file)
                    {
                        let is_user_slice_root = is_exact_user_slice_boundary(&parent_path);
                        let foreign_owner_user_ns = self
                            .state
                            .procs
                            .get(&tgid)
                            .zip(self.state.cgroups.node_owner(&parent_path))
                            .is_some_and(|(p, owner)| p.ns.user != owner.owner_user_ns);
                        if is_user_slice_root || foreign_owner_user_ns {
                            return Err(-libc::EPERM);
                        }
                    }
                    Some(tgid)
                };

                if let Some(pid) = parsed_move_pid {
                    if is_macos_vpid {
                        if trusted_macos_helper_move {
                            // Trusted `wc-macos-hw-dbus` registers new macOS app VPIDs into
                            // `app-macos-*` scopes, while removal into `/cgroup.procs` requires
                            // the VPID to already be active.
                            if norm == "/cgroup.procs" && !self.state.is_active_macos_vpid(pid) {
                                return Err(-libc::ESRCH);
                            }
                        } else {
                            // Container callers must be initial-userns root to move macOS app
                            // VPIDs and may only reference active macOS app VPIDs (blocking
                            // both cross-user VPID hijacks and phantom-PID slot exhaustion).
                            let tgid = caller_tgid.ok_or(-libc::EPERM)?;
                            if !self.is_initial_userns_root(tgid) {
                                return Err(-libc::EPERM);
                            }
                            if !is_macos_app_path || !self.state.is_active_macos_vpid(pid) {
                                return Err(-libc::ESRCH);
                            }
                        }
                    } else {
                        let target_tgid = self.state.thread_group_of(pid).unwrap_or(pid);
                        let target_live = self
                            .state
                            .procs
                            .get(&target_tgid)
                            .is_some_and(|p| p.state == crate::ns::ProcState::Running);
                        if !target_live {
                            return Err(-libc::ESRCH);
                        }
                        if let Some(tgid) = caller_tgid {
                            let caller_pid_ns = self
                                .state
                                .procs
                                .get(&tgid)
                                .ok_or(-libc::ESRCH)?
                                .ns
                                .pid;
                            // Check PID-ns visibility BEFORE authorization so
                            // hidden VPID existence is never leaked via -EPERM.
                            if !self.state.is_vpid_visible_to(caller_pid_ns, target_tgid) {
                                return Err(-libc::ESRCH);
                            }
                            if !self.can_manage_cgroup_pid(
                                tgid,
                                target_tgid,
                                &parent_path,
                                conn_id,
                                *conn_vpid,
                                conn_registered_vpids,
                                peer_pid,
                            ) {
                                return Err(-libc::EPERM);
                            }
                        }
                    }
                }

                if file == "cgroup.freeze" || file == "cgroup.kill" {
                    let tgid = caller_tgid.ok_or(-libc::EPERM)?;
                    let subtree = self.state.cgroups.subtree_procs(&parent_path)?;
                    for vp in subtree {
                        if vp >= crate::ns::MACOS_PROC_VPID_BASE {
                            if !self.is_initial_userns_root(tgid)
                                && !is_trusted_host_helper(peer_pid)
                            {
                                return Err(-libc::EPERM);
                            }
                        } else if !self.is_initial_userns_root(tgid)
                            && !can_control_vpid(
                                &self.state,
                                tgid,
                                vp,
                                *conn_vpid,
                                conn_registered_vpids,
                                peer_pid,
                            )
                            && !self.state.can_signal_process(tgid, vp)
                        {
                            return Err(-libc::EPERM);
                        }
                    }
                }

                let effective_caller = if file == "cgroup.procs" {
                    caller_tgid.unwrap_or(caller)
                } else {
                    caller
                };
                let is_privileged_cgroup_write = trusted_macos_helper_move
                    || caller_tgid.is_some_and(|tgid| self.is_initial_userns_root(tgid));
                let (changes, kill_vpids) = if file == "cgroup.procs" && !is_macos_vpid {
                    let move_pid = parsed_move_pid.ok_or(-libc::EINVAL)?;
                    let target_tgid = self.state.thread_group_of(move_pid).unwrap_or(move_pid);
                    let sibling_tids = self.state.sibling_threads_of(target_tgid);
                    let changes = self.state.cgroups.move_thread_group_with_privilege(
                        target_tgid,
                        &sibling_tids,
                        &parent_path,
                        is_privileged_cgroup_write,
                    )?;
                    (changes, Vec::new())
                } else {
                    self.state.cgroups.write_file_with_privilege(
                        &path,
                        data,
                        effective_caller,
                        is_privileged_cgroup_write,
                    )?
                };
                self.notify_cgroup_changes(&changes);
                // Translate authorized virtual PIDs to host PIDs for cgroup.kill.
                let mut host_kills = Vec::new();
                for vp in kill_vpids {
                    let authorized = caller_tgid.is_some_and(|tgid| {
                        self.is_initial_userns_root(tgid)
                            || can_control_vpid(
                                &self.state,
                                tgid,
                                vp,
                                *conn_vpid,
                                conn_registered_vpids,
                                peer_pid,
                            )
                            || self.state.can_signal_process(tgid, vp)
                    });
                    if authorized && let Ok(hp) = self.state.resolve_host_pid(vp) {
                        host_kills.push(hp);
                    }
                }
                enc.u32(host_kills.len() as u32);
                for hp in host_kills {
                    enc.i32(hp);
                }
            }
            OP_CGROUP_WATCH => {
                let path = dec.str()?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let quota_owner = self.classify_conn_quota_owner(
                    *conn_vpid,
                    conn_registered_vpids,
                    *conn_had_exit,
                    peer_pid,
                )?;
                if let Some(cv) = (*conn_vpid).or_else(|| conn_registered_vpids.iter().next().copied()) {
                    let caller_tgid = authorize_proc_op(
                        &self.state,
                        cv,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    // Verify target cgroup exists before checking permissions.
                    self.state.cgroups.stat(&norm)?;
                    self.authorize_cgroup_dir(
                        &norm,
                        caller_tgid,
                        conn_id,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                    let caller_proc = self.state.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?;
                    // Enforce user_ns ownership regardless of caller_pid_ns so
                    // CLONE_NEWUSER-only callers cannot watch initial_ns.user
                    // or sibling user_ns cgroups.
                    if caller_proc.ns.user != self.state.initial_ns.user {
                        let uns_ok = self.state.cgroups.node_owner(&norm).is_some_and(|o| {
                            self.state
                                .is_user_ns_same_or_ancestor(caller_proc.ns.user, o.owner_user_ns)
                        });
                        if !uns_ok {
                            return Err(-libc::EPERM);
                        }
                    }
                    if caller_proc.ns.pid != self.state.initial_ns.pid {
                        let owner_visible = self
                            .state
                            .cgroups
                            .node_owner(&norm)
                            .and_then(|o| o.creator_vpid)
                            .is_some_and(|ov| self.state.is_vpid_visible_to(caller_proc.ns.pid, ov));
                        if !owner_visible {
                            return Err(-libc::EPERM);
                        }
                    }
                } else if !is_trusted_host_helper(peer_pid) {
                    return Err(-libc::EPERM);
                } else {
                    self.state.cgroups.stat(&norm)?;
                }
                // Prune watchers whose read end has already closed before checking cap.
                self.watchers.retain(|w| {
                    let mut pfd = [wc_unix_ipc::PollEntry::new(w.write_fd.as_fd(), 0)];
                    match wc_unix_ipc::poll_fds(&mut pfd, 0) {
                        Ok(_) => {
                            (pfd[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) == 0
                        }
                        Err(_) => true,
                    }
                });
                let watcher_global_cap = if quota_owner == QuotaOwner::Privileged {
                    MAX_CGROUP_WATCHERS
                } else {
                    MAX_CGROUP_WATCHERS.saturating_sub(ROOT_RESERVED_CGROUP_WATCHERS)
                };
                if self.watchers.len() >= watcher_global_cap {
                    return Err(-libc::EMFILE);
                }
                if quota_owner != QuotaOwner::Privileged {
                    let owner_count = self
                        .watchers
                        .iter()
                        .filter(|w| w.owner == quota_owner)
                        .count();
                    if owner_count >= MAX_UNPRIV_CGROUP_WATCHERS_PER_OWNER {
                        return Err(-libc::EMFILE);
                    }
                }
                let (rfd, wfd) = crate::drm::create_nonblock_pipe()
                    .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
                let watcher_id = self.next_watcher_id;
                self.next_watcher_id = self.next_watcher_id.wrapping_add(1).max(1);
                self.watchers.push(CgroupWatcher {
                    id: watcher_id,
                    cgroup_path: norm,
                    write_fd: wfd,
                    owner: quota_owner,
                });
                conn_cgroup_watcher_ids.push(watcher_id);
                out_fds.push(rfd);
            }
            OP_PROC_READ => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let trusted_empty_helper = conn_vpid.is_none()
                    && is_trusted_host_helper(peer_pid)
                    && self.state.procs.is_empty()
                    && !path_is_caller_scoped(&norm);
                if !trusted_empty_helper {
                    authorize_proc_op(
                        &self.state,
                        caller,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                }
                let data = self.state.proc_read(caller, &path)?;
                enc.bytes(&data);
            }
            OP_PROC_WRITE => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let data = dec.bytes()?;
                let caller_tgid = authorize_proc_op(
                    &self.state,
                    caller,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                if let Some(rel) = norm.strip_prefix("/proc/") {
                    let first = rel.split('/').next().unwrap_or("");
                    if first != "self"
                        && first != "thread-self"
                        && let Ok(raw_target) = first.parse::<i32>()
                    {
                        let target_tgid =
                            self.state.thread_group_of(raw_target).unwrap_or(raw_target);
                        if self.state.procs.contains_key(&target_tgid) {
                            let allowed = target_tgid == caller_tgid
                                || conn_registered_vpids.contains(&target_tgid)
                                || self.state.is_ancestor_or_same(caller_tgid, target_tgid)
                                || self
                                    .state
                                    .procs
                                    .get(&target_tgid)
                                    .is_some_and(|p| peer_pid == Some(p.host_pid));
                            if !allowed {
                                return Err(-libc::EPERM);
                            }
                        }
                    }
                }
                self.state.proc_write(caller, &path, data)?;
                self.sync_proc_auth();
            }
            OP_PROC_READLINK => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let norm = crate::cgroup::CgroupTree::normalize(&path)?;
                let trusted_empty_helper = conn_vpid.is_none()
                    && is_trusted_host_helper(peer_pid)
                    && self.state.procs.is_empty()
                    && !path_is_caller_scoped(&norm);
                if !trusted_empty_helper {
                    authorize_proc_op(
                        &self.state,
                        caller,
                        *conn_vpid,
                        conn_registered_vpids,
                        peer_pid,
                    )?;
                }
                let target = self.state.proc_readlink(caller, &path)?;
                enc.str(&target);
            }
            OP_PROC_READDIR => {
                let path = dec.str()?;
                let (viewer_pid_ns, viewer_vpid) =
                    self.caller_viewer_pid_ns(*conn_vpid, conn_registered_vpids, peer_pid)?;
                let entries = self
                    .state
                    .proc_readdir_for(viewer_pid_ns, viewer_vpid, &path)?;
                enc.dir_entries(&entries);
            }
            OP_SECCOMP_META => {
                let vpid = dec.i32()?;
                let nnp = dec.u8()? != 0;
                let mode = dec.u8()?;
                let count = dec.u32()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.update_seccomp_meta(tgid, nnp, mode, count)?;
            }
            OP_EVENTFD_CREATE | OP_EVENTFD_LOOKUP => {
                // Retired: CrossEventFd is now created locally inside `hl` and
                // transferred peer-to-peer over SCM_RIGHTS / Binder with zero
                // central eventfd FDs held in `wc-hl-manager`.
                return Err(-libc::ENOSYS);
            }
            OP_HOST_EXEC_SET_CONFIG => {
                let policy = HostExecPolicy::from_u32(dec.u32()?)?;
                let allow_host_exec = dec.u8()? != 0;
                let network_isolated = dec.u8()? != 0;
                let nmounts = dec.u32()? as usize;
                if nmounts > 1024 {
                    return Err(-libc::EINVAL);
                }
                let mut bind_mounts = Vec::with_capacity(nmounts);
                for _ in 0..nmounts {
                    let host_path = dec.str()?;
                    let container_path = dec.str()?;
                    let read_only = dec.u8()? != 0;
                    let no_exec = dec.u8()? != 0;
                    bind_mounts.push(HostBindMount {
                        host_path,
                        container_path,
                        read_only,
                        no_exec,
                    });
                }
                let allowed_unix_sockets = dec.str_list()?;
                let allowed_mach_service_prefixes = dec.str_list()?;
                let rlimits = if dec.has_remaining() {
                    dec.host_exec_rlimits()?
                } else {
                    HostExecRlimits::default()
                };
                // Only the in-process creator/initial controller may mutate global
                // HostExecPolicy over RPC; external container processes or unrelated
                // connections cannot downgrade or disable it.
                let self_pid = std::process::id() as i32;
                let is_in_process = peer_pid == Some(self_pid);
                let controller_ok = self.host_exec_controller_conn.is_none()
                    || self.host_exec_controller_conn == Some(conn_id);
                let no_other_procs = conn_vpid.is_none()
                    || self
                        .state
                        .procs
                        .keys()
                        .all(|vp| conn_registered_vpids.contains(vp));
                if !is_in_process || self.host_exec_locked || !controller_ok || !no_other_procs {
                    return Err(-libc::EPERM);
                }
                self.host_exec_controller_conn = Some(conn_id);
                self.state.set_host_exec_config(HostExecConfig {
                    policy,
                    allow_host_exec,
                    bind_mounts,
                    network_isolated,
                    allowed_unix_sockets,
                    allowed_mach_service_prefixes,
                    rlimits,
                });
            }
            OP_HOST_EXEC_DROP_CAP => {
                let vpid = dec.i32()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                self.state.drop_host_exec_cap(tgid)?;
            }
            OP_HOST_EXEC_EVAL => {
                let vpid = dec.i32()?;
                let tgid = authorize_proc_op(
                    &self.state,
                    vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                let target_raw = dec.str()?;
                let target = if target_raw.is_empty() {
                    None
                } else {
                    Some(target_raw.as_str())
                };
                match self.state.evaluate_host_exec(tgid, target)? {
                    HostExecDecision::AllowUnrestricted => {
                        enc.u32(HostExecPolicy::Unrestricted as u32);
                        enc.str("");
                        enc.host_exec_rlimits(&HostExecRlimits::default());
                    }
                    HostExecDecision::AllowSandboxed { sbpl, rlimits } => {
                        enc.u32(HostExecPolicy::Sandboxed as u32);
                        enc.str(&sbpl);
                        enc.host_exec_rlimits(&rlimits);
                    }
                }
            }
            OP_HOST_EXEC_REGISTER_CHILD => {
                let parent_vpid = dec.i32()?;
                let child_host_pid = dec.i32()?;
                let comm = dec.str()?;
                let exe = dec.str()?;
                let parent_tgid = authorize_proc_op(
                    &self.state,
                    parent_vpid,
                    *conn_vpid,
                    conn_registered_vpids,
                    peer_pid,
                )?;
                let external_peer_pid =
                    peer_pid.filter(|&p| p > 0 && p != std::process::id() as i32);
                if let Some(pp) = external_peer_pid {
                    let parent = self.state.procs.get(&parent_tgid).ok_or(-libc::ESRCH)?;
                    if !(child_host_pid == pp
                        || os_is_descendant_of(child_host_pid, pp)
                        || os_is_descendant_of(child_host_pid, parent.host_pid))
                    {
                        return Err(-libc::EPERM);
                    }
                }
                self.ensure_tracked_pid_capacity(self.is_initial_userns_root(parent_tgid))?;
                let (vpid, changes) =
                    self.state
                        .register_native_child(parent_tgid, child_host_pid, comm, exe)?;
                self.exited_host_pids.remove(&child_host_pid);
                if external_peer_pid.is_some() {
                    self.verified_host_pids.insert(child_host_pid);
                }
                conn_registered_vpids.insert(vpid);
                self.vpid_owner_conn.insert(vpid, conn_id);
                self.sync_proc_auth_on_register(vpid);
                self.notify_cgroup_changes(&changes);
                enc.i32(vpid);
            }
            OP_MACOS_LIST_LAUNCHED => {
                if let Some(cv) =
                    (*conn_vpid).or_else(|| conn_registered_vpids.iter().next().copied())
                {
                    let tgid = self.state.thread_group_of(cv).unwrap_or(cv);
                    let Some(proc) = self.state.procs.get(&tgid) else {
                        return Err(-libc::EPERM);
                    };
                    if proc.state != crate::ns::ProcState::Running
                        || proc.ns.user != self.state.initial_ns.user
                        || proc.ns.pid != self.state.initial_ns.pid
                    {
                        return Err(-libc::EPERM);
                    }
                } else if *conn_had_exit {
                    return Err(-libc::EPERM);
                } else {
                    let Some(pid) = peer_pid else {
                        return Err(-libc::EPERM);
                    };
                    let peer_auth = self
                        .proc_auth
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .resolve_net_peer(pid);
                    match peer_auth {
                        NetPeerAuth::HostTrusted | NetPeerAuth::ExternalHost => {}
                        NetPeerAuth::ContainerDescendant {
                            info: None,
                            is_initial_userns_root: true,
                        } => {}
                        NetPeerAuth::LiveContainer(info)
                        | NetPeerAuth::ContainerDescendant {
                            info: Some(info), ..
                        } => {
                            let Some(proc) = self.state.procs.get(&info.tgid) else {
                                return Err(-libc::EPERM);
                            };
                            if proc.state != crate::ns::ProcState::Running
                                || proc.ns.user != self.state.initial_ns.user
                                || proc.ns.pid != self.state.initial_ns.pid
                            {
                                return Err(-libc::EPERM);
                            }
                        }
                        _ => return Err(-libc::EPERM),
                    }
                }
                enc.u32(self.launched_macos_apps.len() as u32);
                for app in &self.launched_macos_apps {
                    enc.i32(app.host_pid);
                    enc.i32(app.vpid);
                    enc.str(&app.bundle_id);
                    enc.str(&app.app_path);
                    enc.str(&app.wayland_display);
                }
            }
            _ => return Err(-libc::ENOSYS),
        }

        Ok((enc.finish(), out_fds))
    }
}

pub struct ContainerDaemon {
    socket_path: PathBuf,
    inner: Arc<Mutex<DaemonInner>>,
    binder: Arc<BinderBrokers>,
    drm: Arc<Mutex<DrmBroker>>,
    evdev: Arc<Mutex<EvdevBroker>>,
    uevent: Arc<Mutex<UeventBroker>>,
    route: Arc<Mutex<RouteBroker>>,
    stop: Arc<AtomicBool>,
    wake: Arc<wc_unix_ipc::WakePipe>,
    join: Option<thread::JoinHandle<()>>,
}

static COUNTER: AtomicU64 = AtomicU64::new(1);

impl ContainerDaemon {
    /// Start an isolated native container manager daemon listening on `socket_path`
    /// with default (strict deny) host-exec policy.
    pub fn spawn(container_id: String, socket_path: PathBuf) -> io::Result<Self> {
        Self::spawn_with_host_exec(container_id, socket_path, HostExecConfig::default())
    }

    /// Start an isolated native container manager daemon listening on `socket_path`
    /// with an explicit initial [`HostExecConfig`] applied before accepting clients.
    pub fn spawn_with_host_exec(
        container_id: String,
        socket_path: PathBuf,
        host_exec: HostExecConfig,
    ) -> io::Result<Self> {
        Self::spawn_with_options(container_id, socket_path, host_exec, false)
    }

    /// Start an isolated native container manager daemon listening on `socket_path`
    /// with an explicit initial [`HostExecConfig`] and optional vpid 1 reservation
    /// applied before accepting any client connections.
    pub fn spawn_with_options(
        container_id: String,
        socket_path: PathBuf,
        host_exec: HostExecConfig,
        reserve_vpid1: bool,
    ) -> io::Result<Self> {
        Self::spawn_with_options_and_auth(
            container_id,
            socket_path,
            host_exec,
            reserve_vpid1,
            Vec::new(),
            Arc::new(RwLock::new(ContainerProcAuth::default())),
        )
    }

    /// Start an isolated native container manager daemon listening on `socket_path`
    /// with explicit bind roots and a pre-allocated shared [`ContainerProcAuth`]
    /// snapshot (allowing `FuseBrokerServer` to bind `<mgr_sock>.fuse` first while
    /// sharing live container credential state).
    pub fn spawn_with_options_and_auth(
        container_id: String,
        socket_path: PathBuf,
        host_exec: HostExecConfig,
        reserve_vpid1: bool,
        extra_bind_roots: Vec<PathBuf>,
        proc_auth: Arc<RwLock<ContainerProcAuth>>,
    ) -> io::Result<Self> {
        Self::spawn_with_limits_and_auth(
            container_id,
            socket_path,
            host_exec,
            reserve_vpid1,
            extra_bind_roots,
            proc_auth,
            MAX_MANAGER_CONNS,
            PARTIAL_FRAME_TIMEOUT,
        )
    }

    #[cfg(test)]
    fn spawn_with_limits(
        container_id: String,
        socket_path: PathBuf,
        max_conns: usize,
        partial_timeout: Duration,
    ) -> io::Result<Self> {
        Self::spawn_with_limits_and_auth(
            container_id,
            socket_path,
            HostExecConfig::default(),
            false,
            Vec::new(),
            Arc::new(RwLock::new(ContainerProcAuth::default())),
            max_conns,
            partial_timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_with_limits_and_auth(
        container_id: String,
        socket_path: PathBuf,
        host_exec: HostExecConfig,
        reserve_vpid1: bool,
        extra_bind_roots: Vec<PathBuf>,
        proc_auth: Arc<RwLock<ContainerProcAuth>>,
        max_conns: usize,
        partial_timeout: Duration,
    ) -> io::Result<Self> {
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let wake = Arc::new(wc_unix_ipc::WakePipe::new()?);
        let thread_wake = Arc::clone(&wake);

        let uid = wc_unix_ipc::current_euid();
        // SAFETY: getegid has no arguments or preconditions.
        let gid = unsafe { libc::getegid() };
        let binder = Arc::new(BinderBrokers::new(Arc::clone(&proc_auth)));
        let mut daemon_inner = DaemonInner::new(container_id, uid, gid, binder.proc_auth());
        if let Some(parent_dir) = socket_path.parent()
            && !parent_dir.as_os_str().is_empty()
        {
            daemon_inner
                .state
                .add_allowed_bind_root(parent_dir.to_path_buf());
            // For layouts like Lepton (`$work/sock/mgr.sock`), seed `$work` as well.
            if parent_dir.file_name().is_some_and(|n| n == "sock")
                && let Some(grandparent) = parent_dir.parent()
                && !grandparent.as_os_str().is_empty()
            {
                daemon_inner
                    .state
                    .add_allowed_bind_root(grandparent.to_path_buf());
            }
        }
        for env_var in ["HL_ROOTFS", "HL_WORK_DIR", "HL_PODMAN_STORAGE"] {
            if let Ok(val) = std::env::var(env_var)
                && !val.trim().is_empty()
            {
                daemon_inner
                    .state
                    .add_allowed_bind_root(PathBuf::from(val.trim()));
            }
        }
        if let Ok(raw_list) = std::env::var("HL_ALLOWED_BIND_ROOTS") {
            for entry in raw_list.split(':') {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    daemon_inner
                        .state
                        .add_allowed_bind_root(PathBuf::from(trimmed));
                }
            }
        }
        daemon_inner
            .state
            .add_allowed_bind_root(PathBuf::from("/nix/store"));
        for root in extra_bind_roots {
            if !root.as_os_str().is_empty() {
                daemon_inner.state.add_allowed_bind_root(root);
            }
        }
        if reserve_vpid1 {
            daemon_inner.state.next_vpid = daemon_inner.state.next_vpid.max(2);
        }
        daemon_inner.bridge_sock = session_bridge(&socket_path);
        if host_exec.policy != HostExecPolicy::Denied || host_exec.allow_host_exec {
            daemon_inner.host_exec_locked = true;
        }
        daemon_inner.state.set_host_exec_config(host_exec);
        let inner = Arc::new(Mutex::new(daemon_inner));
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let route = Arc::new(Mutex::new(RouteBroker::new()));
        let inner_bg = Arc::clone(&inner);
        let binder_bg = Arc::clone(&binder);
        let drm_bg = Arc::clone(&drm);
        let evdev_bg = Arc::clone(&evdev);
        let uevent_bg = Arc::clone(&uevent);
        let route_bg = Arc::clone(&route);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);

        let join = thread::Builder::new()
            .name(format!("wc-hl-mgr-{seq}"))
            .spawn(move || {
                run_manager_reactor(
                    listener,
                    thread_wake,
                    stop_bg,
                    inner_bg,
                    binder_bg,
                    drm_bg,
                    evdev_bg,
                    uevent_bg,
                    route_bg,
                    uid,
                    max_conns,
                    partial_timeout,
                );
            })?;

        Ok(Self {
            socket_path,
            inner,
            binder,
            drm,
            evdev,
            uevent,
            route,
            stop,
            wake,
            join: Some(join),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Shared read-only process credential snapshot for companion brokers (FUSE, Binder).
    pub fn proc_auth(&self) -> Arc<RwLock<ContainerProcAuth>> {
        self.binder.proc_auth()
    }

    /// Direct handle to the container's virtual DRM/KMS broker (`card0` + `renderD128`).
    pub fn drm(&self) -> Arc<Mutex<DrmBroker>> {
        Arc::clone(&self.drm)
    }

    /// Direct handle to the container's virtual evdev broker (`event0` + `event1`).
    pub fn evdev(&self) -> Arc<Mutex<EvdevBroker>> {
        Arc::clone(&self.evdev)
    }

    /// Direct handle to the container's virtual netlink uevent broadcaster.
    pub fn uevent(&self) -> Arc<Mutex<UeventBroker>> {
        Arc::clone(&self.uevent)
    }

    /// Direct handle to the container's cross-process `NETLINK_ROUTE` multicast broadcaster.
    pub fn route(&self) -> Arc<Mutex<RouteBroker>> {
        Arc::clone(&self.route)
    }

    /// Clone the container's underlying [`SharedDrm`] handle.
    pub fn shared_drm(&self) -> SharedDrm {
        self.drm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shared()
    }

    /// Install or clear the KMS scanout commit sink on [`SharedDrm`].
    pub fn set_kms_commit_sink(&self, sink: Option<Arc<dyn KmsCommitSink>>) {
        self.drm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_commit_sink(sink);
    }

    /// Update virtual connector display modes and broadcast a DRM hotplug uevent.
    pub fn set_kms_modes_and_hotplug(&self, modes: Vec<DrmModeInfo>) -> usize {
        self.drm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_modes(modes);
        self.uevent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .broadcast_drm_hotplug()
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.wake();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }

    /// Terminate all live Hyper Linux guest processes tracked by this container,
    /// leaving native macOS apps launched from the container and unverified host
    /// PIDs untouched.
    pub fn terminate_container_processes(&self) {
        let self_pid = std::process::id() as i32;
        let pids: Vec<i32> = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let native_apps: std::collections::BTreeSet<i32> = guard
                .launched_macos_apps
                .iter()
                .map(|a| a.host_pid)
                .collect();
            guard
                .state
                .live_host_pids()
                .into_iter()
                .filter(|&pid| {
                    pid > 1
                        && pid != self_pid
                        && guard.verified_host_pids.contains(&pid)
                        && !os_is_descendant_of(self_pid, pid)
                        && !native_apps.contains(&pid)
                })
                .collect()
        };
        for pid in pids {
            // SAFETY: Only OS-verified guest process IDs are supplied, excluding the manager and its ancestors.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }

    /// Enable the built-in pure-Rust virtual `media.player` (`IMediaPlayerService`)
    /// binder responder on `/dev/binder`.
    pub fn enable_android_media_stub(&self) {
        self.binder.enable_android_media_stub();
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }
}

impl Drop for ContainerDaemon {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn check_drm_fh_owner(broker: &DrmBroker, fh: u64, conn_drm_fhs: &[u64]) -> Result<(), i32> {
    if conn_drm_fhs.contains(&fh) {
        Ok(())
    } else if broker.refs_for(fh).is_some() {
        Err(-libc::EPERM)
    } else {
        Err(-libc::EBADF)
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_drm_request(
    inner: &Mutex<DaemonInner>,
    drm: &Arc<Mutex<DrmBroker>>,
    op: u16,
    dec: &mut Decoder<'_>,
    mut in_fds: Vec<OwnedFd>,
    conn_drm_fhs: &mut Vec<u64>,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    conn_had_exit: bool,
    peer_pid: Option<i32>,
    expected_uid: u32,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let (caller_identity, quota_owner) = if matches!(op, OP_DRM_OPEN | OP_DRM_IOCTL) {
        let guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = guard.drm_caller_identity(
            conn_vpid,
            conn_registered_vpids,
            conn_had_exit,
            peer_pid,
            expected_uid,
        )?;
        let owner = if op == OP_DRM_OPEN {
            Some(guard.classify_conn_quota_owner(
                conn_vpid,
                conn_registered_vpids,
                conn_had_exit,
                peer_pid,
            )?)
        } else {
            None
        };
        (Some(id), owner)
    } else {
        (None, None)
    };
    let mut enc = Encoder::new();
    let mut out_fds = Vec::new();
    let mut broker = drm.lock().unwrap_or_else(|e| e.into_inner());
    match op {
        OP_DRM_OPEN => {
            let kind = drm_kind_from_u8(dec.u8()?)?;
            let _wire_uid = dec.u32()?;
            let _wire_pid = dec.u32()?;
            let (uid, pid, can_master) = caller_identity.ok_or(-libc::EPERM)?;
            let owner = quota_owner.ok_or(-libc::EPERM)?;
            if kind == dwsl_drm::drm::DrmNodeKind::Primary && !can_master {
                return Err(-libc::EACCES);
            }
            if conn_drm_fhs.len() >= MAX_DRM_PER_CONN {
                return Err(-libc::EMFILE);
            }
            let (fh, wake_rfd, transfer_fd) = broker.open_with_owner(kind, uid, pid, owner)?;
            conn_drm_fhs.push(fh);
            enc.u64(fh);
            out_fds.push(wake_rfd);
            out_fds.push(transfer_fd);
        }
        OP_DRM_ATTACH => {
            let fh = dec.u64()?;
            if conn_drm_fhs.len() >= MAX_DRM_PER_CONN {
                return Err(-libc::EMFILE);
            }
            let transfer_fd = in_fds.into_iter().next();
            let already_owned = conn_drm_fhs.contains(&fh);
            let (kind, wake_rfd) =
                broker.attach_authorized(fh, already_owned, transfer_fd.as_ref())?;
            conn_drm_fhs.push(fh);
            enc.u8(drm_kind_to_u8(kind));
            out_fds.push(wake_rfd);
        }
        OP_DRM_CLOSE => {
            let fh = dec.u64()?;
            let Some(pos) = conn_drm_fhs.iter().position(|&x| x == fh) else {
                return Err(if broker.refs_for(fh).is_some() {
                    -libc::EPERM
                } else {
                    -libc::EBADF
                });
            };
            conn_drm_fhs.swap_remove(pos);
            broker.close(fh)?;
        }
        OP_DRM_TRANSFER_REF => {
            let fh = dec.u64()?;
            let delta = dec.i32()?;
            check_drm_fh_owner(&broker, fh, conn_drm_fhs)?;
            match delta {
                1 => broker.begin_transfer(fh)?,
                -1 => broker.cancel_transfer(fh)?,
                _ => return Err(-libc::EINVAL),
            }
        }
        OP_DRM_IOCTL => {
            let fh = dec.u64()?;
            let _wire_uid = dec.u32()?;
            let _wire_pid = dec.u32()?;
            let cmd = dec.u32()?;
            let arg = dec.u64()?;
            let out_size = dec.u32()?;
            if out_size as usize > protocol::MAX_FRAME_LEN {
                return Err(-libc::EINVAL);
            }
            let in_data = dec.bytes()?;
            let prime_token = dec.bytes()?;
            check_drm_fh_owner(&broker, fh, conn_drm_fhs)?;
            let (uid, pid, can_master) = caller_identity.ok_or(-libc::EPERM)?;
            let nr = dwsl_drm::drm::ioc_nr(cmd);
            if matches!(
                nr,
                dwsl_drm::kms::DRM_SET_MASTER | dwsl_drm::kms::DRM_DROP_MASTER
            ) && !can_master
            {
                return Err(-libc::EACCES);
            }
            let prime_host_fd = if in_fds.is_empty() {
                None
            } else {
                Some(in_fds.remove(0))
            };
            match broker.ioctl(
                fh,
                uid,
                pid,
                cmd,
                arg,
                out_size,
                in_data,
                prime_token,
                prime_host_fd,
            )? {
                DrmIoctlReply::Done { result, out_data } => {
                    enc.u8(0);
                    enc.i32(result);
                    enc.bytes(&out_data);
                }
                DrmIoctlReply::Retry { input, output } => {
                    enc.u8(1);
                    enc.u32(input.len() as u32);
                    for v in input {
                        enc.u64(v.base);
                        enc.u64(v.len);
                    }
                    enc.u32(output.len() as u32);
                    for v in output {
                        enc.u64(v.base);
                        enc.u64(v.len);
                    }
                }
                DrmIoctlReply::PrimeExportDone {
                    result,
                    out_data,
                    export,
                } => {
                    enc.u8(2);
                    enc.i32(result);
                    enc.bytes(&out_data);
                    enc.u8(u8::from(export.is_dumb));
                    enc.u32(export.flags);
                    enc.u64(export.gem_id);
                    enc.u64(export.dumb_size);
                    enc.bytes(&export.token_bytes);
                    out_fds.push(export.fd);
                }
            }
        }
        OP_DRM_READ_EVENTS => {
            let fh = dec.u64()?;
            let max_bytes = dec.u32()?;
            check_drm_fh_owner(&broker, fh, conn_drm_fhs)?;
            let events = broker.read_events(fh, max_bytes)?;
            enc.bytes(&events);
        }
        OP_DRM_POLL_FD => {
            let fh = dec.u64()?;
            check_drm_fh_owner(&broker, fh, conn_drm_fhs)?;
            let mask = broker.poll_fd(fh)?;
            enc.u32(mask);
        }
        OP_DRM_DUMB_MMAP => {
            let fh = dec.u64()?;
            let offset = dec.u64()?;
            check_drm_fh_owner(&broker, fh, conn_drm_fhs)?;
            let info = broker.dumb_mmap(fh, offset)?;
            enc.u64(info.gem_id);
            enc.u32(info.width);
            enc.u32(info.height);
            enc.u32(info.bpp);
            enc.u32(info.pitch);
            enc.u64(info.size);
            enc.u64(info.mmap_offset);
            out_fds.push(info.backing_fd);
        }
        _ => return Err(-libc::ENOSYS),
    }
    Ok((enc.finish(), out_fds))
}

fn check_evdev_id_owner(
    broker: &EvdevBroker,
    id: u64,
    conn_evdev_ids: &[u64],
) -> Result<(), i32> {
    if conn_evdev_ids.contains(&id) {
        Ok(())
    } else if broker.refs_for(id).is_some() {
        Err(-libc::EPERM)
    } else {
        Err(-libc::EBADF)
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_evdev_request(
    inner: &Mutex<DaemonInner>,
    evdev: &Arc<Mutex<EvdevBroker>>,
    op: u16,
    dec: &mut Decoder<'_>,
    in_fds: Vec<OwnedFd>,
    conn_evdev_ids: &mut Vec<u64>,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    conn_had_exit: bool,
    peer_pid: Option<i32>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let is_privileged = if matches!(op, OP_EVDEV_OPEN | OP_EVDEV_IOCTL) {
        inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_privileged_conn(conn_vpid, conn_registered_vpids, peer_pid)
    } else {
        false
    };
    let mut enc = Encoder::new();
    let mut out_fds = Vec::new();
    let mut broker = evdev.lock().unwrap_or_else(|e| e.into_inner());
    match op {
        OP_EVDEV_OPEN => {
            let kind = EvdevKind::from_u8(dec.u8()?)?;
            if !is_privileged {
                return Err(-libc::EPERM);
            }
            if conn_evdev_ids.len() >= MAX_EVDEV_PER_CONN {
                return Err(-libc::EMFILE);
            }
            let (id, wake_rfd, transfer_fd) = broker.open(kind)?;
            conn_evdev_ids.push(id);
            enc.u64(id);
            out_fds.push(wake_rfd);
            out_fds.push(transfer_fd);
        }
        OP_EVDEV_ATTACH => {
            let id = dec.u64()?;
            if conn_evdev_ids.len() >= MAX_EVDEV_PER_CONN {
                return Err(-libc::EMFILE);
            }
            let transfer_fd = in_fds.into_iter().next();
            let already_owned = conn_evdev_ids.contains(&id);
            let (kind, wake_rfd) =
                broker.attach_authorized(id, already_owned, transfer_fd.as_ref())?;
            conn_evdev_ids.push(id);
            enc.u8(kind as u8);
            out_fds.push(wake_rfd);
        }
        OP_EVDEV_CLOSE => {
            let id = dec.u64()?;
            let Some(pos) = conn_evdev_ids.iter().position(|&x| x == id) else {
                return Err(if broker.refs_for(id).is_some() {
                    -libc::EPERM
                } else {
                    -libc::EBADF
                });
            };
            conn_evdev_ids.swap_remove(pos);
            broker.close(id)?;
        }
        OP_EVDEV_TRANSFER_REF => {
            let id = dec.u64()?;
            let delta = dec.i32()?;
            check_evdev_id_owner(&broker, id, conn_evdev_ids)?;
            match delta {
                1 => broker.begin_transfer(id)?,
                -1 => broker.cancel_transfer(id)?,
                _ => return Err(-libc::EINVAL),
            }
        }
        OP_EVDEV_IOCTL => {
            let id = dec.u64()?;
            let cmd = dec.u32()?;
            let in_data = dec.bytes()?;
            let out_cap = dec.u32()?.min((protocol::MAX_FRAME_LEN - 64) as u32);
            check_evdev_id_owner(&broker, id, conn_evdev_ids)?;
            if crate::evdev::is_eviocgrab_cmd(cmd) && !is_privileged {
                return Err(-libc::EPERM);
            }
            let (result, out_data) = broker.ioctl(id, cmd, in_data, out_cap)?;
            enc.i32(result);
            enc.bytes(&out_data);
        }
        OP_EVDEV_READ => {
            let id = dec.u64()?;
            let max_bytes = dec.u32()?;
            check_evdev_id_owner(&broker, id, conn_evdev_ids)?;
            let events = broker.read(id, max_bytes)?;
            enc.bytes(&events);
        }
        OP_EVDEV_POLL => {
            let id = dec.u64()?;
            check_evdev_id_owner(&broker, id, conn_evdev_ids)?;
            let revents = broker.poll(id)?;
            enc.u32(revents);
        }
        OP_EVDEV_INJECT => {
            let inject_kind = dec.u8()?;
            let target_kind = match inject_kind {
                EVDEV_INJECT_KEY => EvdevKind::Keyboard,
                EVDEV_INJECT_ABS_MOTION | EVDEV_INJECT_BUTTON => EvdevKind::Pointer,
                _ => return Err(-libc::EINVAL),
            };
            let owns_device = conn_evdev_ids
                .iter()
                .any(|&id| broker.kind_of(id) == Some(target_kind));
            // Drop `evdev` broker lock before acquiring `inner` so lock order
            // never inverts.
            drop(broker);
            let allowed = inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .can_evdev_inject(
                    conn_vpid,
                    conn_registered_vpids,
                    conn_had_exit,
                    peer_pid,
                    owns_device,
                );
            if !allowed {
                return Err(-libc::EPERM);
            }
            let mut broker = evdev.lock().unwrap_or_else(|e| e.into_inner());
            match inject_kind {
                EVDEV_INJECT_KEY => {
                    let code = dec.u16()?;
                    let pressed = dec.u8()? != 0;
                    broker.inject_key(code, pressed);
                }
                EVDEV_INJECT_ABS_MOTION => {
                    let abs_x = dec.i32()?;
                    let abs_y = dec.i32()?;
                    broker.inject_abs_motion(abs_x, abs_y);
                }
                EVDEV_INJECT_BUTTON => {
                    let code = dec.u16()?;
                    let pressed = dec.u8()? != 0;
                    broker.inject_button(code, pressed);
                }
                _ => return Err(-libc::EINVAL),
            }
        }
        _ => return Err(-libc::ENOSYS),
    }
    Ok((enc.finish(), out_fds))
}

fn handle_app_launch(
    inner: &Mutex<DaemonInner>,
    dec: &mut Decoder<'_>,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    peer_pid: Option<i32>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let caller = dec.i32()?;
    let bundle = dec.str()?;
    let path = dec.str()?;
    let display = dec.str()?;
    let args = dec.str_list()?;
    let mut daemon = inner.lock().unwrap_or_else(|e| e.into_inner());
    let caller_tgid = authorize_proc_op(
        &daemon.state,
        caller,
        conn_vpid,
        conn_registered_vpids,
        peer_pid,
    )?;
    let (pid, vpid) = if path == "waycompose://webkit" {
        if bundle != "org.waycompose.safari-webkit" || args.len() > 1 {
            return Err(-libc::EINVAL);
        }
        // An existing bridge process cannot inherit a child's sandbox.
        if !matches!(
            daemon.state.evaluate_host_exec(caller_tgid, None)?,
            HostExecDecision::AllowUnrestricted
        ) {
            return Err(-libc::EPERM);
        }
        let socket = daemon.bridge_sock.clone();
        // AppKit initialization may block. Leave the manager available to the WM.
        drop(daemon);
        let url = args.first().map_or("https://www.apple.com", String::as_str);
        let reply = bridge_request(&socket, "open_webkit", "url", url)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
        let pid = reply
            .split_once("\"host_pid\":")
            .and_then(|(_, tail)| tail.split([',', '}']).next())
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|p| *p > 0)
            .ok_or(-libc::EPROTO)?;
        // No child was spawned. Never put the shared bridge in cgroup.kill.
        (pid, 0)
    } else {
        daemon.launch_macos_app(caller_tgid, bundle, path, display, args)?
    };
    let mut enc = Encoder::new();
    enc.i32(pid);
    enc.i32(vpid);
    Ok((enc.finish(), Vec::new()))
}

fn is_binder_op(op: u16) -> bool {
    matches!(
        op,
        OP_BINDER_OPEN
            | OP_BINDER_CLOSE
            | OP_BINDER_SET_MAX_THREADS
            | OP_BINDER_SET_CONTEXT_MGR
            | OP_BINDER_TRANSACT
            | OP_BINDER_REPLY
            | OP_BINDER_RECV
            | OP_BINDER_LOOPER
            | OP_BINDER_REQUEST_DEATH
            | OP_BINDER_CLEAR_DEATH
            | OP_BINDER_OPEN_V2
            | OP_BINDER_CLOSE_V2
            | OP_BINDER_SET_MAX_THREADS_V2
            | OP_BINDER_SET_CONTEXT_MGR_V2
            | OP_BINDER_TRANSACT_V2
            | OP_BINDER_REPLY_V2
            | OP_BINDER_RECV_V2
            | OP_BINDER_ASYNC_DONE
            | OP_BINDER_HANDLE_REF
            | OP_BINDER_ABORT_TXN
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnedBinderClient {
    domain: BinderDomain,
    client_id: u64,
    vpid: i32,
    is_v2: bool,
}

fn authorize_proc_op(
    state: &ContainerState,
    vpid: i32,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    peer_pid: Option<i32>,
) -> Result<i32, i32> {
    let tgid = state.thread_group_of(vpid).unwrap_or(vpid);
    let Some(proc) = state.procs.get(&tgid) else {
        return Err(-libc::ESRCH);
    };
    if proc.state != crate::ns::ProcState::Running {
        return Err(-libc::ESRCH);
    }
    let owned = conn_vpid == Some(tgid)
        || conn_registered_vpids.contains(&tgid)
        || conn_registered_vpids.contains(&vpid)
        || peer_pid == Some(proc.host_pid);
    if owned {
        Ok(tgid)
    } else {
        Err(-libc::EPERM)
    }
}

fn authorize_exit(
    state: &ContainerState,
    vpid: i32,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
) -> Result<bool, i32> {
    if let Some(tgid) = state.thread_group_of(vpid) {
        if conn_vpid == Some(tgid)
            || conn_registered_vpids.contains(&tgid)
            || conn_registered_vpids.contains(&vpid)
        {
            return Ok(true);
        }
        return Err(-libc::EPERM);
    }
    let Some(proc) = state.procs.get(&vpid) else {
        return Err(-libc::ESRCH);
    };
    let is_self = conn_vpid == Some(vpid) || conn_registered_vpids.contains(&vpid);
    let is_child = proc.vppid > 0
        && (conn_vpid == Some(proc.vppid) || conn_registered_vpids.contains(&proc.vppid));
    if is_self || is_child {
        Ok(false)
    } else {
        Err(-libc::EPERM)
    }
}

fn check_binder_client_owner(
    binder: &BinderBrokers,
    domain: BinderDomain,
    client_id: u64,
    conn_binder_clients: &[OwnedBinderClient],
) -> Result<OwnedBinderClient, i32> {
    if let Some(&owned) = conn_binder_clients
        .iter()
        .find(|c| c.domain == domain && c.client_id == client_id)
    {
        return Ok(owned);
    }
    let exists = binder
        .domain(domain)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .has_client(domain, client_id);
    Err(if exists { -libc::EPERM } else { -libc::EBADF })
}

fn authorize_binder_vpid(
    binder: &BinderBrokers,
    vpid: i32,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    conn_had_exit: bool,
    peer_pid: Option<i32>,
) -> Result<(i32, BinderQuotaOwner), i32> {
    let auth = binder.proc_auth.read().unwrap_or_else(|e| e.into_inner());
    let tgid = auth.thread_groups.get(&vpid).copied().unwrap_or(vpid);
    if let Some(info) = auth.procs.get(&tgid) {
        let owned = conn_vpid == Some(tgid)
            || conn_registered_vpids.contains(&tgid)
            || conn_registered_vpids.contains(&vpid)
            || peer_pid == Some(info.host_pid);
        if !owned {
            return Err(-libc::EPERM);
        }
        // Scope Binder access to live processes in the initial user_ns & pid_ns
        // so isolated containers cannot escape to root's context_mgr (handle 0),
        // while keeping Android Lepton (all processes in initial ns) 100% intact.
        if !info.is_running
            || info.user_ns != auth.initial_user_ns
            || info.pid_ns != auth.initial_pid_ns
        {
            return Err(-libc::EPERM);
        }
        let quota_owner = if info.is_initial_userns_root || info.has_sys_admin_in_init || info.kuid == 0 {
            BinderQuotaOwner::Privileged
        } else {
            BinderQuotaOwner::Uid(info.kuid)
        };
        return Ok((tgid, quota_owner));
    }
    if conn_had_exit {
        return Err(-libc::EPERM);
    }
    if let Some(pid) = peer_pid
        && matches!(auth.resolve_net_peer(pid), NetPeerAuth::ExitedContainer)
    {
        return Err(-libc::EPERM);
    }
    let external_peer = peer_pid.is_some_and(|p| p > 0 && p != std::process::id() as i32);
    if !external_peer
        && auth.procs.is_empty()
        && conn_vpid.is_none()
        && conn_registered_vpids.is_empty()
    {
        return Ok((vpid, BinderQuotaOwner::Privileged));
    }
    if conn_vpid.is_some() || !conn_registered_vpids.is_empty() {
        Err(-libc::EPERM)
    } else {
        Err(-libc::ESRCH)
    }
}

fn check_binder_caller_allowed(
    binder: &BinderBrokers,
    owned_vpid: i32,
    conn_had_exit: bool,
    peer_pid: Option<i32>,
) -> Result<(), i32> {
    let auth = binder.proc_auth.read().unwrap_or_else(|e| e.into_inner());
    let tgid = auth
        .thread_groups
        .get(&owned_vpid)
        .copied()
        .unwrap_or(owned_vpid);
    if let Some(info) = auth.procs.get(&tgid) {
        if !info.is_running
            || info.user_ns != auth.initial_user_ns
            || info.pid_ns != auth.initial_pid_ns
        {
            return Err(-libc::EPERM);
        }
        return Ok(());
    }
    if conn_had_exit {
        return Err(-libc::EPERM);
    }
    if let Some(pid) = peer_pid
        && matches!(auth.resolve_net_peer(pid), NetPeerAuth::ExitedContainer)
    {
        return Err(-libc::EPERM);
    }
    if auth.procs.is_empty() {
        return Ok(());
    }
    Err(-libc::EPERM)
}

fn authorize_binder_context_mgr(
    binder: &BinderBrokers,
    owned_vpid: i32,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    peer_pid: Option<i32>,
) -> Result<(), i32> {
    let auth = binder.proc_auth.read().unwrap_or_else(|e| e.into_inner());
    let tgid = auth
        .thread_groups
        .get(&owned_vpid)
        .copied()
        .unwrap_or(owned_vpid);
    if let Some(info) = auth.procs.get(&tgid) {
        return if info.can_set_context_mgr {
            Ok(())
        } else {
            Err(-libc::EPERM)
        };
    }
    let external_peer = peer_pid.is_some_and(|p| p > 0 && p != std::process::id() as i32);
    if !external_peer
        && auth.procs.is_empty()
        && conn_vpid.is_none()
        && conn_registered_vpids.is_empty()
    {
        return Ok(());
    }
    Err(-libc::EPERM)
}

fn resolve_binder_sender_uid(binder: &BinderBrokers, owned_vpid: i32, wire_uid: u32) -> u32 {
    let auth = binder.proc_auth.read().unwrap_or_else(|e| e.into_inner());
    let tgid = auth
        .thread_groups
        .get(&owned_vpid)
        .copied()
        .unwrap_or(owned_vpid);
    auth.procs.get(&tgid).map_or(wire_uid, |info| info.euid)
}

/// Resolve a legacy V1 or `client_id == 0` Binder operation strictly to a V1
/// client owned by THIS connection. Rejects touching any V2 client or any
/// client owned by another connection with `-EPERM`.
fn resolve_conn_v1_binder_client(
    binder: &BinderBrokers,
    domain: BinderDomain,
    vpid: i32,
    conn_binder_clients: &[OwnedBinderClient],
) -> Result<u64, i32> {
    if let Some(owned) = conn_binder_clients
        .iter()
        .rev()
        .find(|c| c.domain == domain && !c.is_v2 && c.vpid == vpid)
    {
        return Ok(owned.client_id);
    }
    let exists = binder
        .domain(domain)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .has_any_client_for_vpid(domain, vpid);
    Err(if exists { -libc::EPERM } else { -libc::EBADF })
}

#[allow(clippy::too_many_arguments)]
fn handle_binder_request(
    binder: &BinderBrokers,
    op: u16,
    dec: &mut Decoder<'_>,
    in_fds: Vec<OwnedFd>,
    conn_binder_clients: &mut Vec<OwnedBinderClient>,
    conn_vpid: Option<i32>,
    conn_registered_vpids: &BTreeSet<i32>,
    conn_had_exit: bool,
    peer_pid: Option<i32>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let mut enc = Encoder::new();
    let mut out_fds: Vec<OwnedFd> = Vec::new();
    let domain = BinderDomain::from_u8(dec.u8()?)?;

    match op {
        OP_BINDER_OPEN => {
            let vpid = dec.i32()?;
            let (auth_vpid, quota_owner) = authorize_binder_vpid(
                binder,
                vpid,
                conn_vpid,
                conn_registered_vpids,
                conn_had_exit,
                peer_pid,
            )?;
            if conn_binder_clients.len() >= MAX_BINDER_CLIENTS_PER_CONN {
                return Err(-libc::EMFILE);
            }
            let (cid, wake_rfd) = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .open_client_with_owner(domain, auth_vpid, quota_owner)?;
            conn_binder_clients.push(OwnedBinderClient {
                domain,
                client_id: cid,
                vpid: auth_vpid,
                is_v2: false,
            });
            out_fds.push(wake_rfd);
        }
        OP_BINDER_CLOSE => {
            let vpid = dec.i32()?;
            let cid = resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?;
            if let Some(pos) = conn_binder_clients
                .iter()
                .position(|c| c.domain == domain && c.client_id == cid)
            {
                conn_binder_clients.swap_remove(pos);
            }
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_client(domain, cid);
        }
        OP_BINDER_SET_MAX_THREADS => {
            let vpid = dec.i32()?;
            let max_threads = dec.u32()?;
            let cid = resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?;
            check_binder_caller_allowed(binder, vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_max_threads_client(domain, cid, vpid, max_threads)?;
        }
        OP_BINDER_SET_CONTEXT_MGR => {
            let vpid = dec.i32()?;
            let cid = resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?;
            check_binder_caller_allowed(binder, vpid, conn_had_exit, peer_pid)?;
            authorize_binder_context_mgr(binder, vpid, conn_vpid, conn_registered_vpids, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_context_mgr_client(domain, cid, vpid)?;
        }
        OP_BINDER_TRANSACT => {
            let sender_vpid = dec.i32()?;
            let sender_uid = dec.u32()?;
            let target_handle = dec.u32()?;
            let code = dec.u32()?;
            let flags = dec.u32()?;
            let payload = dec.bytes()?.to_vec();
            let noff = dec.u32()? as usize;
            if noff > MAX_BINDER_OFFSETS {
                return Err(-libc::EINVAL);
            }
            let mut offsets = Vec::with_capacity(noff);
            for _ in 0..noff {
                offsets.push(dec.u64()?);
            }
            let cid =
                resolve_conn_v1_binder_client(binder, domain, sender_vpid, conn_binder_clients)?;
            check_binder_caller_allowed(binder, sender_vpid, conn_had_exit, peer_pid)?;
            let effective_uid = resolve_binder_sender_uid(binder, sender_vpid, sender_uid);
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transact_v2(
                    domain,
                    cid,
                    sender_vpid,
                    0,
                    effective_uid,
                    target_handle,
                    code,
                    flags,
                    payload,
                    offsets,
                    Vec::new(),
                    in_fds,
                )?;
            enc.i32(dst);
        }
        OP_BINDER_REPLY => {
            let sender_vpid = dec.i32()?;
            let sender_uid = dec.u32()?;
            let code = dec.u32()?;
            let flags = dec.u32()?;
            let payload = dec.bytes()?.to_vec();
            let noff = dec.u32()? as usize;
            if noff > MAX_BINDER_OFFSETS {
                return Err(-libc::EINVAL);
            }
            let mut offsets = Vec::with_capacity(noff);
            for _ in 0..noff {
                offsets.push(dec.u64()?);
            }
            let cid =
                resolve_conn_v1_binder_client(binder, domain, sender_vpid, conn_binder_clients)?;
            check_binder_caller_allowed(binder, sender_vpid, conn_had_exit, peer_pid)?;
            let effective_uid = resolve_binder_sender_uid(binder, sender_vpid, sender_uid);
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reply_v2(
                    domain,
                    cid,
                    sender_vpid,
                    0,
                    effective_uid,
                    code,
                    flags,
                    payload,
                    offsets,
                    Vec::new(),
                    in_fds,
                )?;
            enc.i32(dst);
        }
        OP_BINDER_RECV => {
            let vpid = dec.i32()?;
            let cid = resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?;
            check_binder_caller_allowed(binder, vpid, conn_had_exit, peer_pid)?;
            let msg = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_v2(domain, cid, vpid, 0)?;
            match msg {
                None => {
                    enc.u8(0);
                }
                Some(msg) => {
                    enc.u8(1);
                    enc.u8(u8::from(msg.is_reply));
                    enc.i32(msg.sender_vpid);
                    enc.u32(msg.sender_uid);
                    enc.u64(msg.target_ptr);
                    enc.u64(msg.cookie);
                    enc.u32(msg.code);
                    enc.u32(msg.flags);
                    enc.bytes(&msg.payload);
                    enc.u32(msg.offsets.len() as u32);
                    for off in &msg.offsets {
                        enc.u64(*off);
                    }
                    out_fds.extend(msg.fds);
                }
            }
        }
        OP_BINDER_LOOPER => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let vtid = dec.i32()?;
            let looper_op = BinderLooperOp::from_u8(dec.u8()?)?;
            let (cid, owner_vpid) = if client_id != 0 {
                let owned =
                    check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
                (client_id, owned.vpid)
            } else {
                (
                    resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?,
                    vpid,
                )
            };
            check_binder_caller_allowed(binder, owner_vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .looper_ctl(domain, cid, vpid, vtid, looper_op)?;
        }
        OP_BINDER_REQUEST_DEATH => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let handle = dec.u32()?;
            let cookie = dec.u64()?;
            let (cid, owner_vpid) = if client_id != 0 {
                let owned =
                    check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
                (client_id, owned.vpid)
            } else {
                (
                    resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?,
                    vpid,
                )
            };
            check_binder_caller_allowed(binder, owner_vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .request_death_notification(domain, cid, vpid, handle, cookie)?;
        }
        OP_BINDER_CLEAR_DEATH => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let handle = dec.u32()?;
            let cookie = dec.u64()?;
            let (cid, owner_vpid) = if client_id != 0 {
                let owned =
                    check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
                (client_id, owned.vpid)
            } else {
                (
                    resolve_conn_v1_binder_client(binder, domain, vpid, conn_binder_clients)?,
                    vpid,
                )
            };
            check_binder_caller_allowed(binder, owner_vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear_death_notification(domain, cid, vpid, handle, cookie)?;
        }
        OP_BINDER_OPEN_V2 => {
            let vpid = dec.i32()?;
            let (auth_vpid, quota_owner) = authorize_binder_vpid(
                binder,
                vpid,
                conn_vpid,
                conn_registered_vpids,
                conn_had_exit,
                peer_pid,
            )?;
            if conn_binder_clients.len() >= MAX_BINDER_CLIENTS_PER_CONN {
                return Err(-libc::EMFILE);
            }
            let (client_id, wake_rfd) = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .open_client_with_owner(domain, auth_vpid, quota_owner)?;
            conn_binder_clients.push(OwnedBinderClient {
                domain,
                client_id,
                vpid: auth_vpid,
                is_v2: true,
            });
            enc.u64(client_id);
            out_fds.push(wake_rfd);
        }
        OP_BINDER_CLOSE_V2 => {
            let client_id = dec.u64()?;
            check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            if let Some(pos) = conn_binder_clients
                .iter()
                .position(|c| c.domain == domain && c.client_id == client_id)
            {
                conn_binder_clients.swap_remove(pos);
            }
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_client(domain, client_id);
        }
        OP_BINDER_SET_MAX_THREADS_V2 => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let max_threads = dec.u32()?;
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_max_threads_client(domain, client_id, vpid, max_threads)?;
        }
        OP_BINDER_SET_CONTEXT_MGR_V2 => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            authorize_binder_context_mgr(
                binder,
                owned.vpid,
                conn_vpid,
                conn_registered_vpids,
                peer_pid,
            )?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_context_mgr_client(domain, client_id, vpid)?;
        }
        OP_BINDER_TRANSACT_V2 => {
            let client_id = dec.u64()?;
            let sender_vpid = dec.i32()?;
            let sender_vtid = dec.i32()?;
            let sender_uid = dec.u32()?;
            let target_handle = dec.u32()?;
            let code = dec.u32()?;
            let flags = dec.u32()?;
            let payload = dec.bytes()?.to_vec();
            let noff = dec.u32()? as usize;
            if noff > MAX_BINDER_OFFSETS {
                return Err(-libc::EINVAL);
            }
            let mut offsets = Vec::with_capacity(noff);
            for _ in 0..noff {
                offsets.push(dec.u64()?);
            }
            let sg_buf = dec.bytes()?.to_vec();
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            let effective_uid = resolve_binder_sender_uid(binder, owned.vpid, sender_uid);
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transact_v2(
                    domain,
                    client_id,
                    sender_vpid,
                    sender_vtid,
                    effective_uid,
                    target_handle,
                    code,
                    flags,
                    payload,
                    offsets,
                    sg_buf,
                    in_fds,
                )?;
            enc.i32(dst);
        }
        OP_BINDER_REPLY_V2 => {
            let client_id = dec.u64()?;
            let sender_vpid = dec.i32()?;
            let sender_vtid = dec.i32()?;
            let sender_uid = dec.u32()?;
            let code = dec.u32()?;
            let flags = dec.u32()?;
            let payload = dec.bytes()?.to_vec();
            let noff = dec.u32()? as usize;
            if noff > MAX_BINDER_OFFSETS {
                return Err(-libc::EINVAL);
            }
            let mut offsets = Vec::with_capacity(noff);
            for _ in 0..noff {
                offsets.push(dec.u64()?);
            }
            let sg_buf = dec.bytes()?.to_vec();
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            let effective_uid = resolve_binder_sender_uid(binder, owned.vpid, sender_uid);
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reply_v2(
                    domain,
                    client_id,
                    sender_vpid,
                    sender_vtid,
                    effective_uid,
                    code,
                    flags,
                    payload,
                    offsets,
                    sg_buf,
                    in_fds,
                )?;
            enc.i32(dst);
        }
        OP_BINDER_RECV_V2 => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let vtid = dec.i32()?;
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            let msg = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_v2(domain, client_id, vpid, vtid)?;
            match msg {
                None => {
                    enc.u8(0);
                }
                Some(msg) => {
                    enc.u8(1);
                    enc.u8(msg.kind as u8);
                    enc.u8(u8::from(msg.is_reply));
                    enc.u8(u8::from(msg.has_more));
                    enc.u8(u8::from(msg.spawn_looper));
                    enc.i32(msg.sender_vpid);
                    enc.u32(msg.sender_uid);
                    enc.u64(msg.target_ptr);
                    enc.u64(msg.cookie);
                    enc.u64(msg.death_cookie);
                    enc.u32(msg.code);
                    enc.u32(msg.flags);
                    enc.bytes(&msg.payload);
                    enc.u32(msg.offsets.len() as u32);
                    for off in &msg.offsets {
                        enc.u64(*off);
                    }
                    enc.bytes(&msg.sg_buf);
                    enc.u32(msg.ref_events.len() as u32);
                    for ev in &msg.ref_events {
                        enc.u64(ev.binder_ptr);
                        enc.u64(ev.cookie);
                        enc.u8(u8::from(ev.strong));
                    }
                    enc.u64(msg.async_token);
                    out_fds.extend(msg.fds);
                }
            }
        }
        OP_BINDER_ASYNC_DONE => {
            let client_id = dec.u64()?;
            let async_token = dec.u64()?;
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .complete_async(domain, client_id, async_token)?;
        }
        OP_BINDER_HANDLE_REF => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let handle = dec.u32()?;
            let strong_delta = dec.i32()?;
            let weak_delta = dec.i32()?;
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_handle_ref(domain, client_id, vpid, handle, strong_delta, weak_delta)?;
        }
        OP_BINDER_ABORT_TXN => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let vtid = dec.i32()?;
            let owned =
                check_binder_client_owner(binder, domain, client_id, conn_binder_clients)?;
            check_binder_caller_allowed(binder, owned.vpid, conn_had_exit, peer_pid)?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .abort_txn(domain, client_id, vpid, vtid)?;
        }
        _ => return Err(-libc::ENOSYS),
    }

    Ok((enc.finish(), out_fds))
}

struct AppLaunchJob {
    conn_id: u64,
    payload: Vec<u8>,
    conn_vpid: Option<i32>,
    conn_registered_vpids: BTreeSet<i32>,
    peer_pid: Option<i32>,
}

struct AppLaunchResult {
    conn_id: u64,
    reply: Result<(Vec<u8>, Vec<OwnedFd>), i32>,
}

/// Lazy bounded worker pool (at most `MAX_APP_LAUNCH_WORKERS` threads) used solely
/// to offload blocking `OP_MACOS_LAUNCH_APP` calls so the manager reactor never stalls.
struct AppLaunchPool {
    inner: Arc<Mutex<DaemonInner>>,
    wake: Arc<wc_unix_ipc::WakePipe>,
    done_tx: mpsc::Sender<AppLaunchResult>,
    job_tx: Option<mpsc::SyncSender<AppLaunchJob>>,
    job_rx: Option<Arc<Mutex<mpsc::Receiver<AppLaunchJob>>>>,
    busy: Arc<AtomicUsize>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl AppLaunchPool {
    fn new(
        inner: Arc<Mutex<DaemonInner>>,
        wake: Arc<wc_unix_ipc::WakePipe>,
        done_tx: mpsc::Sender<AppLaunchResult>,
    ) -> Self {
        Self {
            inner,
            wake,
            done_tx,
            job_tx: None,
            job_rx: None,
            busy: Arc::new(AtomicUsize::new(0)),
            workers: Vec::new(),
        }
    }

    fn ensure_worker(&mut self, pending_after: usize) {
        if self.job_tx.is_none() {
            let (tx, rx) = mpsc::sync_channel(MAX_APP_LAUNCH_QUEUE);
            self.job_tx = Some(tx);
            self.job_rx = Some(Arc::new(Mutex::new(rx)));
        }
        let need_spawn = self.workers.is_empty()
            || (self.workers.len() < MAX_APP_LAUNCH_WORKERS && pending_after > self.workers.len());
        if !need_spawn {
            return;
        }
        let Some(rx) = self.job_rx.as_ref().map(Arc::clone) else {
            return;
        };
        let inner = Arc::clone(&self.inner);
        let wake = Arc::clone(&self.wake);
        let done_tx = self.done_tx.clone();
        let busy = Arc::clone(&self.busy);
        let idx = self.workers.len();
        if let Ok(handle) = thread::Builder::new()
            .name(format!("wc-hl-app-{idx}"))
            .spawn(move || {
                loop {
                    let job = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    let Ok(job) = job else {
                        break;
                    };
                    let mut dec = Decoder::new(&job.payload);
                    let reply = match dec.u16() {
                        Ok(OP_MACOS_LAUNCH_APP) => handle_app_launch(
                            &inner,
                            &mut dec,
                            job.conn_vpid,
                            &job.conn_registered_vpids,
                            job.peer_pid,
                        ),
                        Ok(_) => Err(-libc::EINVAL),
                        Err(e) => Err(e),
                    };
                    busy.fetch_sub(1, Ordering::AcqRel);
                    let _ = done_tx.send(AppLaunchResult {
                        conn_id: job.conn_id,
                        reply,
                    });
                    let _ = wake.wake();
                }
            })
        {
            self.workers.push(handle);
        }
    }

    fn submit(&mut self, job: AppLaunchJob) -> Result<(), i32> {
        let pending_after = self.busy.fetch_add(1, Ordering::AcqRel) + 1;
        self.ensure_worker(pending_after);
        let Some(tx) = self.job_tx.as_ref() else {
            self.busy.fetch_sub(1, Ordering::AcqRel);
            return Err(-libc::EAGAIN);
        };
        tx.try_send(job).map_err(|_| {
            self.busy.fetch_sub(1, Ordering::AcqRel);
            -libc::EAGAIN
        })
    }

    fn shutdown(mut self) {
        self.job_tx.take();
        self.job_rx.take();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

struct ManagerConn {
    conn_id: u64,
    framed: protocol::NonBlockingFramedConn,
    peer_pid: Option<i32>,
    conn_vpid: Option<i32>,
    conn_registered_vpids: BTreeSet<i32>,
    conn_had_exit: bool,
    conn_binder_clients: Vec<OwnedBinderClient>,
    conn_drm_fhs: Vec<u64>,
    conn_evdev_ids: Vec<u64>,
    conn_cgroup_watcher_ids: Vec<u64>,
    conn_uevent_subs: BTreeSet<u64>,
    conn_route_subs: BTreeSet<u64>,
    in_flight_async: bool,
    read_eof: bool,
}

impl ManagerConn {
    fn new(conn_id: u64, stream: UnixStream, peer_pid: Option<i32>) -> io::Result<Self> {
        Ok(Self {
            conn_id,
            framed: protocol::NonBlockingFramedConn::new(stream)?,
            peer_pid,
            conn_vpid: None,
            conn_registered_vpids: BTreeSet::new(),
            conn_had_exit: false,
            conn_binder_clients: Vec::new(),
            conn_drm_fhs: Vec::new(),
            conn_evdev_ids: Vec::new(),
            conn_cgroup_watcher_ids: Vec::new(),
            conn_uevent_subs: BTreeSet::new(),
            conn_route_subs: BTreeSet::new(),
            in_flight_async: false,
            read_eof: false,
        })
    }

    fn enqueue_reply(&mut self, reply: Result<(Vec<u8>, Vec<OwnedFd>), i32>) -> io::Result<bool> {
        let mut resp = Encoder::new();
        let out_fds = match reply {
            Ok((body, fds)) if body.len() <= protocol::MAX_FRAME_LEN - 8 => {
                resp.i32(0);
                resp.bytes(&body);
                fds
            }
            Ok(_) => {
                resp.i32(-libc::EOVERFLOW);
                resp.bytes(&[]);
                Vec::new()
            }
            Err(errno) => {
                resp.i32(errno);
                resp.bytes(&[]);
                Vec::new()
            }
        };
        self.framed.enqueue_frame(&resp.finish(), out_fds)?;
        self.framed.flush_writes()
    }

    /// Automatic crash cleanup: if the `hl` process died without closing its
    /// DRM/evdev/Binder/netlink handles or sending OP_EXIT, release every handle
    /// attached over this connection (dropping DRM master / evdev grabs when
    /// refcounts reach 0), mark the process exited (SIGKILL status = 9),
    /// reparent orphans, and fire cgroup.events.
    fn cleanup(
        mut self,
        inner: &Mutex<DaemonInner>,
        binder: &BinderBrokers,
        drm: &Mutex<DrmBroker>,
        evdev: &Mutex<EvdevBroker>,
        uevent: &Mutex<UeventBroker>,
        route: &Mutex<RouteBroker>,
    ) {
        if !self.conn_uevent_subs.is_empty() {
            let mut broker = uevent.lock().unwrap_or_else(|e| e.into_inner());
            for sub_id in self.conn_uevent_subs {
                broker.unsubscribe(sub_id);
            }
        }
        if !self.conn_route_subs.is_empty() {
            let mut broker = route.lock().unwrap_or_else(|e| e.into_inner());
            for sub_id in self.conn_route_subs {
                broker.unsubscribe(sub_id);
            }
        }
        if !self.conn_drm_fhs.is_empty() {
            let mut broker = drm.lock().unwrap_or_else(|e| e.into_inner());
            for fh in self.conn_drm_fhs {
                let _ = broker.close(fh);
            }
        }
        if !self.conn_evdev_ids.is_empty() {
            let mut broker = evdev.lock().unwrap_or_else(|e| e.into_inner());
            for id in self.conn_evdev_ids {
                let _ = broker.close(id);
            }
        }
        for owned in self.conn_binder_clients {
            binder
                .domain(owned.domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_client(owned.domain, owned.client_id);
        }
        if !self.conn_cgroup_watcher_ids.is_empty() {
            let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .watchers
                .retain(|w| !self.conn_cgroup_watcher_ids.contains(&w.id));
        }
        if let Some(vpid) = self.conn_vpid {
            self.conn_registered_vpids.insert(vpid);
        }
        if !self.conn_registered_vpids.is_empty() {
            let mut vpids: Vec<i32> = self.conn_registered_vpids.into_iter().collect();
            // Exit higher vpids (threads and children) before leaders/parents so
            // cleanup is deterministic and orphaned zombies are immediately reaped.
            vpids.sort_by(|a, b| b.cmp(a));
            let mut binder_close_vpids = Vec::new();
            {
                let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                for vpid in vpids {
                    if guard.vpid_owner_conn.get(&vpid) != Some(&self.conn_id) {
                        continue;
                    }
                    guard.vpid_owner_conn.remove(&vpid);
                    let is_thread = guard.state.thread_group_of(vpid).is_some();
                    if let Ok((_parent, changes)) = guard.exit_process_with_tombstone(vpid, 9) {
                        guard.notify_cgroup_changes(&changes);
                    }
                    if !is_thread {
                        binder_close_vpids.push(vpid);
                    }
                }
                guard.prune_vpid_owners();
            }
            for vpid in binder_close_vpids {
                binder.close_all_for_vpid(vpid);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_manager_sync(
    conn: &mut ManagerConn,
    op: u16,
    dec: &mut Decoder<'_>,
    in_fds: Vec<OwnedFd>,
    inner: &Arc<Mutex<DaemonInner>>,
    binder: &Arc<BinderBrokers>,
    drm: &Arc<Mutex<DrmBroker>>,
    evdev: &Arc<Mutex<EvdevBroker>>,
    uevent: &Arc<Mutex<UeventBroker>>,
    route: &Arc<Mutex<RouteBroker>>,
    expected_uid: u32,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    match op {
        op if is_binder_op(op) => handle_binder_request(
            binder,
            op,
            dec,
            in_fds,
            &mut conn.conn_binder_clients,
            conn.conn_vpid,
            &conn.conn_registered_vpids,
            conn.conn_had_exit,
            conn.peer_pid,
        ),
        OP_EXIT => dec.i32().and_then(|vpid| {
            let wait_status = dec.i32()?;
            let (parent, is_thread) = {
                let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                let is_thread = authorize_exit(
                    &guard.state,
                    vpid,
                    conn.conn_vpid,
                    &conn.conn_registered_vpids,
                )?;
                let exited_host_pid = if is_thread {
                    None
                } else {
                    guard.state.procs.get(&vpid).map(|p| p.host_pid)
                };
                let (parent, changes) = guard.exit_process_with_tombstone(vpid, wait_status)?;
                guard.finish_single_exit(vpid, exited_host_pid, is_thread);
                guard.notify_cgroup_changes(&changes);
                (parent, is_thread)
            };
            if !is_thread {
                conn.conn_had_exit = true;
                binder.close_all_for_vpid(vpid);
            }
            if conn.conn_vpid == Some(vpid) {
                conn.conn_vpid = None;
            }
            conn.conn_registered_vpids.remove(&vpid);
            let mut enc = Encoder::new();
            enc.i32(parent);
            Ok((enc.finish(), Vec::new()))
        }),
        op @ (OP_DRM_OPEN..=OP_DRM_DUMB_MMAP | OP_DRM_TRANSFER_REF) => handle_drm_request(
            inner,
            drm,
            op,
            dec,
            in_fds,
            &mut conn.conn_drm_fhs,
            conn.conn_vpid,
            &conn.conn_registered_vpids,
            conn.conn_had_exit,
            conn.peer_pid,
            expected_uid,
        ),
        op @ (OP_EVDEV_OPEN..=OP_EVDEV_POLL | OP_EVDEV_TRANSFER_REF | OP_EVDEV_INJECT) => {
            handle_evdev_request(
                inner,
                evdev,
                op,
                dec,
                in_fds,
                &mut conn.conn_evdev_ids,
                conn.conn_vpid,
                &conn.conn_registered_vpids,
                conn.conn_had_exit,
                conn.peer_pid,
            )
        }
        OP_UEVENT_SUBSCRIBE => dec.u32().and_then(|nl_groups| {
            let quota_owner = inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .classify_conn_quota_owner(
                    conn.conn_vpid,
                    &conn.conn_registered_vpids,
                    conn.conn_had_exit,
                    conn.peer_pid,
                )?;
            let (sub_id, read_fd) = uevent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .subscribe_with_owner(nl_groups, quota_owner)?;
            conn.conn_uevent_subs.insert(sub_id);
            Ok((Vec::new(), vec![read_fd]))
        }),
        OP_ROUTE_SUBSCRIBE => dec.u64().and_then(|sub_id| {
            let nl_groups = dec.u32()?;
            let write_fd = in_fds.into_iter().next();
            let (caller_net_ns, quota_owner) = {
                let guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                let owner = guard.classify_conn_quota_owner(
                    conn.conn_vpid,
                    &conn.conn_registered_vpids,
                    conn.conn_had_exit,
                    conn.peer_pid,
                )?;
                let net_ns = if let Some(cv) = conn
                    .conn_vpid
                    .or_else(|| conn.conn_registered_vpids.iter().next().copied())
                {
                    let tgid = guard.state.thread_group_of(cv).unwrap_or(cv);
                    let proc = guard.state.procs.get(&tgid).ok_or(-libc::ESRCH)?;
                    if proc.state != crate::ns::ProcState::Running {
                        return Err(-libc::ESRCH);
                    }
                    proc.ns.net
                } else if conn.peer_pid == Some(std::process::id() as i32) {
                    guard.state.initial_ns.net
                } else {
                    return Err(-libc::EPERM);
                };
                (net_ns, owner)
            };
            let mut broker = route.lock().unwrap_or_else(|e| e.into_inner());
            if sub_id != 0 && !conn.conn_route_subs.contains(&sub_id) {
                return Err(if broker.has_subscriber(sub_id) {
                    -libc::EPERM
                } else {
                    -libc::ENOENT
                });
            }
            let assigned = broker.subscribe_with_owner(
                sub_id,
                nl_groups,
                caller_net_ns,
                write_fd,
                quota_owner,
            )?;
            if sub_id != 0 && assigned != sub_id {
                conn.conn_route_subs.remove(&sub_id);
            }
            if assigned != 0 {
                conn.conn_route_subs.insert(assigned);
            }
            let mut enc = Encoder::new();
            enc.u64(assigned);
            Ok((enc.finish(), Vec::new()))
        }),
        OP_ROUTE_BROADCAST => dec.u32().and_then(|group_bit| {
            let data = dec.bytes()?;
            let sender_net_ns = {
                let guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                let caller_vpid = conn
                    .conn_vpid
                    .or_else(|| conn.conn_registered_vpids.iter().next().copied())
                    .ok_or(-libc::EPERM)?;
                let tgid = guard
                    .state
                    .thread_group_of(caller_vpid)
                    .unwrap_or(caller_vpid);
                let proc = guard.state.procs.get(&tgid).ok_or(-libc::EPERM)?;
                let in_initial_user = proc.ns.user == guard.state.initial_ns.user;
                let has_net_admin = guard.state.ns_capable(
                    proc,
                    guard.state.initial_ns.user,
                    crate::ns::CAP_NET_ADMIN,
                );
                let is_root_euid = proc.vcred.is_none_or(|vc| vc.euid == 0);
                let in_initial_net = proc.ns.net == guard.state.initial_ns.net;
                if proc.state != crate::ns::ProcState::Running
                    || !in_initial_user
                    || !has_net_admin
                    || !is_root_euid
                    || !in_initial_net
                {
                    return Err(-libc::EPERM);
                }
                proc.ns.net
            };
            if !is_valid_route_netlink_frame(group_bit, data) {
                return Err(-libc::EINVAL);
            }
            let delivered = route
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .broadcast(sender_net_ns, group_bit, data) as u32;
            let mut enc = Encoder::new();
            enc.u32(delivered);
            Ok((enc.finish(), Vec::new()))
        }),
        op => {
            let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.handle_request(
                op,
                dec,
                in_fds,
                conn.conn_id,
                &mut conn.conn_vpid,
                &mut conn.conn_registered_vpids,
                &mut conn.conn_had_exit,
                &mut conn.conn_cgroup_watcher_ids,
                conn.peer_pid,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_manager_reactor(
    listener: UnixListener,
    wake: Arc<wc_unix_ipc::WakePipe>,
    stop: Arc<AtomicBool>,
    inner: Arc<Mutex<DaemonInner>>,
    binder: Arc<BinderBrokers>,
    drm: Arc<Mutex<DrmBroker>>,
    evdev: Arc<Mutex<EvdevBroker>>,
    uevent: Arc<Mutex<UeventBroker>>,
    route: Arc<Mutex<RouteBroker>>,
    expected_uid: u32,
    max_conns: usize,
    partial_timeout: Duration,
) {
    let (app_done_tx, app_done_rx) = mpsc::channel::<AppLaunchResult>();
    let mut app_pool = AppLaunchPool::new(Arc::clone(&inner), Arc::clone(&wake), app_done_tx);
    let mut conns: Vec<ManagerConn> = Vec::new();
    let mut poll_set = protocol::PollSet::new();
    let mut next_conn_id: u64 = 1;

    while !stop.load(Ordering::Acquire) {
        // 1. Drain completed async OP_MACOS_LAUNCH_APP replies.
        while let Ok(done) = app_done_rx.try_recv() {
            if let Some(pos) = conns.iter().position(|c| c.conn_id == done.conn_id) {
                conns[pos].in_flight_async = false;
                match conns[pos].enqueue_reply(done.reply) {
                    Ok(true) if conns[pos].read_eof => {
                        let dead = conns.swap_remove(pos);
                        dead.cleanup(&inner, &binder, &drm, &evdev, &uevent, &route);
                    }
                    Ok(_) => {}
                    Err(_) => {
                        let dead = conns.swap_remove(pos);
                        dead.cleanup(&inner, &binder, &drm, &evdev, &uevent, &route);
                    }
                }
            }
        }

        // 2. Evict connections exceeding partial-frame read or write-stall timeout.
        let now = Instant::now();
        let mut min_deadline: Option<Instant> = None;
        let mut idx = 0;
        while idx < conns.len() {
            if conns[idx].framed.is_timed_out(now, partial_timeout) {
                let dead = conns.swap_remove(idx);
                dead.cleanup(&inner, &binder, &drm, &evdev, &uevent, &route);
                continue;
            }
            if let Some(dl) = conns[idx].framed.next_deadline(partial_timeout) {
                min_deadline = Some(match min_deadline {
                    Some(cur) => cur.min(dl),
                    None => dl,
                });
            }
            idx += 1;
        }

        // 3. Build pollfd set: [0] listener, [1] wake pipe, [2..] active clients.
        poll_set.clear();
        poll_set.push(listener.as_raw_fd(), libc::POLLIN);
        poll_set.push(wake.read_fd().as_raw_fd(), libc::POLLIN);
        for conn in &conns {
            let mut events: libc::c_short = 0;
            if !conn.in_flight_async && !conn.read_eof && conn.framed.can_accept_read() {
                events |= libc::POLLIN;
            }
            if conn.framed.has_pending_writes() {
                events |= libc::POLLOUT;
            }
            #[cfg(target_os = "linux")]
            if !conn.read_eof {
                events |= libc::POLLRDHUP;
            }
            poll_set.push(conn.framed.raw_fd(), events);
        }

        let timeout_ms = protocol::compute_poll_timeout_ms(min_deadline, Instant::now());
        match poll_set.poll(timeout_ms) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(_) => break,
        }

        if (poll_set.revents(1) & libc::POLLIN) != 0 {
            let _ = wake.drain();
        }
        if stop.load(Ordering::Acquire) {
            break;
        }

        // 4. Service ready client sockets before accepting new ones (indices align with poll_set).
        let existing_len = conns.len();
        let mut to_close: Vec<usize> = Vec::new();
        for (i, conn) in conns.iter_mut().take(existing_len).enumerate() {
            let rev = poll_set.revents(2 + i);
            if rev == 0 {
                continue;
            }
            if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                to_close.push(i);
                continue;
            }
            if (rev & libc::POLLOUT) != 0 && conn.framed.has_pending_writes() {
                match conn.framed.flush_writes() {
                    Ok(true) if conn.read_eof && !conn.in_flight_async => {
                        to_close.push(i);
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        to_close.push(i);
                        continue;
                    }
                }
            }
            #[cfg(target_os = "linux")]
            let hup_mask = libc::POLLHUP | libc::POLLRDHUP;
            #[cfg(not(target_os = "linux"))]
            let hup_mask = libc::POLLHUP;

            if conn.in_flight_async {
                if (rev & libc::POLLHUP) != 0 {
                    to_close.push(i);
                } else {
                    #[cfg(target_os = "linux")]
                    if (rev & libc::POLLRDHUP) != 0 {
                        // Peer half-closed write side (`shutdown(SHUT_WR)`) while still
                        // waiting to read the in-flight async reply: keep alive until sent.
                        conn.read_eof = true;
                    }
                }
                continue;
            }

            if !conn.read_eof
                && conn.framed.can_accept_read()
                && (rev & (libc::POLLIN | hup_mask)) != 0
            {
                match conn.framed.read_frame() {
                    Ok(protocol::FrameRead::Frame(payload, in_fds)) => {
                        let mut dec = Decoder::new(&payload);
                        match dec.u16() {
                            Ok(OP_MACOS_LAUNCH_APP) => {
                                let job = AppLaunchJob {
                                    conn_id: conn.conn_id,
                                    payload,
                                    conn_vpid: conn.conn_vpid,
                                    conn_registered_vpids: conn.conn_registered_vpids.clone(),
                                    peer_pid: conn.peer_pid,
                                };
                                match app_pool.submit(job) {
                                    Ok(()) => {
                                        conn.in_flight_async = true;
                                    }
                                    Err(errno) => {
                                        if conn.enqueue_reply(Err(errno)).is_err() {
                                            to_close.push(i);
                                        }
                                    }
                                }
                            }
                            Ok(op) => {
                                let reply = dispatch_manager_sync(
                                    conn,
                                    op,
                                    &mut dec,
                                    in_fds,
                                    &inner,
                                    &binder,
                                    &drm,
                                    &evdev,
                                    &uevent,
                                    &route,
                                    expected_uid,
                                );
                                if conn.enqueue_reply(reply).is_err() {
                                    to_close.push(i);
                                }
                            }
                            Err(e) => {
                                if conn.enqueue_reply(Err(e)).is_err() {
                                    to_close.push(i);
                                }
                            }
                        }
                    }
                    Ok(protocol::FrameRead::Eof) => {
                        conn.read_eof = true;
                        if !conn.framed.has_pending_writes() {
                            to_close.push(i);
                        }
                    }
                    Ok(protocol::FrameRead::WouldBlock) => {
                        if (rev & hup_mask) != 0 {
                            conn.read_eof = true;
                            if !conn.framed.has_pending_writes() {
                                to_close.push(i);
                            }
                        }
                    }
                    Err(_) => {
                        to_close.push(i);
                    }
                }
            } else if conn.read_eof && !conn.framed.has_pending_writes() {
                to_close.push(i);
            }
        }
        for i in to_close.into_iter().rev() {
            let dead = conns.swap_remove(i);
            dead.cleanup(&inner, &binder, &drm, &evdev, &uevent, &route);
        }

        // 5. Accept pending connections up to `max_conns`.
        if (poll_set.revents(0) & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if conns.len() >= max_conns {
                            drop(stream);
                            continue;
                        }
                        let peer_pid = match protocol::peer_cred(stream.as_raw_fd()) {
                            Ok(cred) if cred.uid == expected_uid => cred.pid,
                            _ => {
                                drop(stream);
                                continue;
                            }
                        };
                        let conn_id = next_conn_id;
                        next_conn_id = next_conn_id.wrapping_add(1).max(1);
                        if let Ok(conn) = ManagerConn::new(conn_id, stream, peer_pid) {
                            conns.push(conn);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    }

    // Clean shutdown: drop all active connections and join any lazy app-launch workers.
    for conn in conns.drain(..) {
        conn.cleanup(&inner, &binder, &drm, &evdev, &uevent, &route);
    }
    app_pool.shutdown();
}

#[cfg(test)]
mod browser_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};

    #[test]
    fn webkit_uses_session_bridge_and_respects_host_exec_capability() {
        for (manager, bridge) in [
            ("wc-hl-gnome.mgr.sock", "gnome-window-bridge.sock"),
            ("wc-hl-desktop.mgr.sock", "kwin-window-bridge.sock"),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "wc-browser-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            let listener = UnixListener::bind(dir.join(bridge)).unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert_eq!(
                    line.trim(),
                    r#"{"cmd":"open_webkit","url":"https://example.org/?q=\"abc\""}"#
                );
                stream
                    .write_all(b"{\"ok\":true,\"host_pid\":123,\"cg_window_id\":12}\n")
                    .unwrap();
            });
            let socket = dir.join(manager);
            let daemon = ContainerDaemon::spawn_with_host_exec(
                "desktop".into(),
                socket.clone(),
                HostExecConfig {
                    policy: HostExecPolicy::Unrestricted,
                    allow_host_exec: true,
                    ..Default::default()
                },
            )
            .unwrap();
            let mut client = crate::client::ContainerClient::connect(&socket).unwrap();
            let caller = client
                .register_process(1212, None, 0, "shell", "/bin/sh", &[])
                .unwrap();
            let launch = |client: &mut crate::client::ContainerClient| {
                client.macos_launch_app(
                    caller,
                    "org.waycompose.safari-webkit",
                    "waycompose://webkit",
                    "wayland-0",
                    &["https://example.org/?q=\"abc\"".into()],
                )
            };
            assert_eq!(launch(&mut client), Ok((123, 0)));
            client.drop_host_exec_cap(caller).unwrap();
            assert_eq!(launch(&mut client), Err(-libc::EPERM));
            server.join().unwrap();
            daemon.stop();
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[cfg(test)]
mod manager_tests {
    use super::*;

    #[test]
    fn reserve_vpid1_allocates_first_guest_vpid_at_least_2() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-vpid1-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();

        let reserved_sock = dir.join("reserved.mgr.sock");
        let reserved = ContainerDaemon::spawn_with_options(
            "desktop".into(),
            reserved_sock.clone(),
            HostExecConfig::default(),
            true,
        )
        .unwrap();
        let mut client = crate::client::ContainerClient::connect(&reserved_sock).unwrap();
        let first = client
            .register_process(2001, None, 0, "systemd", "/usr/lib/systemd/systemd", &[])
            .unwrap();
        assert!(first >= 2, "expected first vpid >= 2, got {first}");
        assert_eq!(first, 2);
        let second = client
            .register_process(2002, None, 0, "dbus-daemon", "/usr/bin/dbus-daemon", &[])
            .unwrap();
        assert_eq!(second, 3);
        drop(client);
        reserved.stop();

        let default_sock = dir.join("default.mgr.sock");
        let unreserved = ContainerDaemon::spawn_with_options(
            "default".into(),
            default_sock.clone(),
            HostExecConfig::default(),
            false,
        )
        .unwrap();
        let mut default_client = crate::client::ContainerClient::connect(&default_sock).unwrap();
        let default_first = default_client
            .register_process(2003, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        assert_eq!(default_first, 1);
        drop(default_client);
        unreserved.stop();

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn binder_domains_are_independent_of_daemon_inner_and_each_other() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-binder-split-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();

        let sock = dir.join("binder-split.mgr.sock");
        let daemon = ContainerDaemon::spawn("android".into(), sock.clone()).unwrap();

        // 1. Holding DaemonInner must NEVER block binder operations on any domain.
        {
            let _inner_hold = daemon.inner.lock().unwrap();
            let mut client = crate::client::ContainerClient::connect(&sock).unwrap();
            for (domain, vpid) in [
                (BinderDomain::Binder, 10),
                (BinderDomain::HwBinder, 11),
                (BinderDomain::VndBinder, 12),
            ] {
                let (cid, _wake) = client.binder_open_v2(domain, vpid).unwrap();
                client.binder_set_context_mgr_v2(domain, cid, vpid).unwrap();
                client
                    .binder_transact_v2(domain, cid, vpid, vpid, 0, 0, 1, 0, b"hi", &[], &[], &[])
                    .unwrap();
                let msg = client
                    .binder_recv_v2(domain, cid, vpid, vpid)
                    .unwrap()
                    .expect("expected binder message");
                assert_eq!(msg.payload, b"hi");
                client.binder_close_v2(domain, cid).unwrap();
            }
        }

        // 2. Holding /dev/binder lock must NEVER block /dev/hwbinder,
        //    /dev/vndbinder, or DaemonInner (/proc / ping) requests.
        {
            let _binder_hold = daemon.binder.domain(BinderDomain::Binder).lock().unwrap();
            let mut client = crate::client::ContainerClient::connect(&sock).unwrap();
            assert_eq!(client.ping().unwrap(), "android");
            for (domain, vpid) in [(BinderDomain::HwBinder, 21), (BinderDomain::VndBinder, 22)] {
                let (cid, _wake) = client.binder_open_v2(domain, vpid).unwrap();
                client.binder_set_context_mgr_v2(domain, cid, vpid).unwrap();
                client.binder_close_v2(domain, cid).unwrap();
            }
        }

        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn host_exec_eval_roundtrips_rlimits() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-rlimits-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("rlimits.mgr.sock");
        let daemon = ContainerDaemon::spawn("rlim".into(), sock.clone()).unwrap();
        let mut client = crate::client::ContainerClient::connect(&sock).unwrap();
        let vpid = client
            .register_process(4100, None, 0, "app", "/usr/bin/app", &[])
            .unwrap();
        let expected = HostExecRlimits {
            max_open_files: Some(256),
            max_address_space: Some(512 * 1024 * 1024),
            max_processes: Some(32),
            max_cpu_seconds: Some(60),
            max_file_size: Some(16 * 1024 * 1024),
            max_core_size: Some(0),
        };
        client
            .set_host_exec_config(&HostExecConfig {
                policy: HostExecPolicy::Sandboxed,
                allow_host_exec: true,
                rlimits: expected,
                ..HostExecConfig::default()
            })
            .unwrap();
        let decision = client
            .evaluate_host_exec(vpid, Some("/usr/bin/true"))
            .unwrap();
        match decision {
            HostExecDecision::AllowSandboxed { sbpl, rlimits } => {
                assert_eq!(rlimits, expected);
                assert!(sbpl.contains("; wc-hl-rlimit: nofile=256 as=536870912 nproc=32 cpu=60 fsize=16777216 core=0"));
            }
            other => panic!("expected AllowSandboxed, got {other:?}"),
        }
        drop(client);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn evdev_inject_delivers_keyboard_and_pointer_events() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-evdev-inject-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("evdev-inject.mgr.sock");
        let daemon = ContainerDaemon::spawn("evdev-inject".into(), sock.clone()).unwrap();
        let mut reader = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut injector = crate::client::ContainerClient::connect(&sock).unwrap();

        let (kbd_id, _kwake, _kxf) = reader.evdev_open(EvdevKind::Keyboard).unwrap();
        let (ptr_id, _pwake, _pxf) = reader.evdev_open(EvdevKind::Pointer).unwrap();

        injector.evdev_inject_key(28, true).unwrap();
        injector.evdev_inject_key(28, false).unwrap();
        let kbd_raw = reader.evdev_read(kbd_id, 24 * 8).unwrap();
        assert_eq!(kbd_raw.len(), 24 * 4);
        assert_eq!(u16::from_le_bytes([kbd_raw[16], kbd_raw[17]]), 1); // EV_KEY
        assert_eq!(u16::from_le_bytes([kbd_raw[18], kbd_raw[19]]), 28); // KEY_ENTER
        assert_eq!(i32::from_le_bytes(kbd_raw[20..24].try_into().unwrap()), 1);

        injector.evdev_inject_abs_motion(32768, 16384).unwrap();
        injector.evdev_inject_button(0x110, true).unwrap();
        injector.evdev_inject_button(0x110, false).unwrap();
        let ptr_raw = reader.evdev_read(ptr_id, 24 * 12).unwrap();
        // ABS_X + ABS_Y + SYN_REPORT (3) + BTN_LEFT down + SYN (2) + BTN_LEFT up + SYN (2) = 7 events
        assert_eq!(ptr_raw.len(), 24 * 7);
        assert_eq!(u16::from_le_bytes([ptr_raw[16], ptr_raw[17]]), 3); // EV_ABS
        assert_eq!(i32::from_le_bytes(ptr_raw[20..24].try_into().unwrap()), 32768);

        drop(injector);
        drop(reader);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn macos_open_args_separator_routes_uris_and_paths_vs_cli_flags() {
        assert_eq!(
            macos_open_args_separator(&["mailto:alice@example.com".to_string()]),
            "--"
        );
        assert_eq!(
            macos_open_args_separator(&["tel:+15551234567".to_string()]),
            "--"
        );
        assert_eq!(
            macos_open_args_separator(&["https://example.org/docs".to_string()]),
            "--"
        );
        assert_eq!(
            macos_open_args_separator(&["/Users/alice/report.pdf".to_string()]),
            "--"
        );
        assert_eq!(
            macos_open_args_separator(&["--new-window".to_string()]),
            "--args"
        );
        assert_eq!(
            macos_open_args_separator(&["notes.txt".to_string()]),
            "--args"
        );
    }

    #[test]
    fn cgroup_watch_prunes_closed_readers_and_drm_ioctl_rejects_oversized_out_size() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-watch-bounds-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("bounds.mgr.sock");
        let daemon = ContainerDaemon::spawn("bounds".into(), sock.clone()).unwrap();
        let mut client = crate::client::ContainerClient::connect(&sock).unwrap();

        client.cgroup_mkdir("/watch.slice").unwrap();
        let fd1 = client.cgroup_watch("/watch.slice").unwrap();
        drop(fd1);
        // Opening a second watch prunes the closed first watcher so watchers stays at 1.
        let _fd2 = client.cgroup_watch("/watch.slice").unwrap();
        assert_eq!(daemon.inner.lock().unwrap().watchers.len(), 1);

        // Oversized DRM ioctl out_size (> MAX_FRAME_LEN) is rejected cleanly with -EINVAL.
        let (fh, _wake, _xfer) = client
            .drm_open(dwsl_drm::drm::DrmNodeKind::Primary, 0, 100)
            .unwrap();
        let res = client.drm_ioctl(fh, 0, 100, 0, 0, u32::MAX, &[], &[], None);
        assert_eq!(res.unwrap_err(), -libc::EINVAL);
        client.drm_close(fh).unwrap();

        drop(client);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn drm_and_evdev_close_enforce_per_connection_ownership() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-close-own-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("own.mgr.sock");
        let daemon = ContainerDaemon::spawn("own".into(), sock.clone()).unwrap();
        let mut owner = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut other = crate::client::ContainerClient::connect(&sock).unwrap();

        let (fh, _dwake, _dxfer) = owner
            .drm_open(dwsl_drm::drm::DrmNodeKind::Primary, 1000, 100)
            .unwrap();
        let (ev_id, _ewake, _exfer) = owner.evdev_open(EvdevKind::Keyboard).unwrap();

        // Unrelated connection must be rejected with -EPERM and leave handles intact.
        assert_eq!(other.drm_close(fh), Err(-libc::EPERM));
        assert_eq!(other.evdev_close(ev_id), Err(-libc::EPERM));
        assert_eq!(daemon.drm().lock().unwrap().refs_for(fh), Some(1));
        assert_eq!(daemon.evdev().lock().unwrap().refs_for(ev_id), Some(1));

        // Nonexistent handles return -EBADF.
        assert_eq!(other.drm_close(999_999), Err(-libc::EBADF));
        assert_eq!(other.evdev_close(999_999), Err(-libc::EBADF));

        // Owner can close cleanly, and a second close on owner returns -EBADF.
        owner.drm_close(fh).unwrap();
        owner.evdev_close(ev_id).unwrap();
        assert_eq!(owner.drm_close(fh), Err(-libc::EBADF));
        assert_eq!(owner.evdev_close(ev_id), Err(-libc::EBADF));

        drop(other);
        drop(owner);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cross_client_binder_v2_drm_evdev_hijacking_rejected_with_eperm() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-hijack-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("hijack.mgr.sock");
        let daemon = ContainerDaemon::spawn("hijack".into(), sock.clone()).unwrap();
        let mut owner = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();

        // Binder V2 handle ownership across all V2 RPCs.
        let (cid, _bwake) = owner.binder_open_v2(BinderDomain::Binder, 100).unwrap();
        assert_eq!(
            attacker.binder_close_v2(BinderDomain::Binder, cid),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_close_v2(BinderDomain::Binder, 999_999),
            Err(-libc::EBADF)
        );
        assert_eq!(
            attacker.binder_set_max_threads_v2(BinderDomain::Binder, cid, 100, 4),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_set_context_mgr_v2(BinderDomain::Binder, cid, 100),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_looper(BinderDomain::Binder, cid, 100, 100, BinderLooperOp::Enter),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_request_death(BinderDomain::Binder, cid, 100, 0, 1),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_clear_death(BinderDomain::Binder, cid, 100, 0, 1),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_transact_v2(
                BinderDomain::Binder,
                cid,
                100,
                100,
                0,
                0,
                1,
                0,
                b"hi",
                &[],
                &[],
                &[],
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_reply_v2(
                BinderDomain::Binder,
                cid,
                100,
                100,
                0,
                0,
                0,
                b"ok",
                &[],
                &[],
                &[],
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker
                .binder_recv_v2(BinderDomain::Binder, cid, 100, 100)
                .unwrap_err(),
            -libc::EPERM
        );
        // Owner can still operate on its client_id cleanly.
        owner
            .binder_set_context_mgr_v2(BinderDomain::Binder, cid, 100)
            .unwrap();
        owner.binder_close_v2(BinderDomain::Binder, cid).unwrap();

        // DRM ownership across all DRM RPCs.
        let (fh, _dwake, _dxfer) = owner
            .drm_open(dwsl_drm::drm::DrmNodeKind::Primary, 1000, 100)
            .unwrap();
        assert_eq!(attacker.drm_transfer_ref(fh, 1), Err(-libc::EPERM));
        assert_eq!(
            attacker.drm_ioctl(fh, 1000, 100, 0, 0, 0, &[], &[], None).err(),
            Some(-libc::EPERM)
        );
        assert_eq!(attacker.drm_read_events(fh, 64), Err(-libc::EPERM));
        assert_eq!(attacker.drm_poll_fd(fh), Err(-libc::EPERM));
        assert_eq!(attacker.drm_dumb_mmap(fh, 0x1000_0000).err(), Some(-libc::EPERM));
        assert_eq!(attacker.drm_poll_fd(999_999), Err(-libc::EBADF));
        owner.drm_close(fh).unwrap();

        // Evdev ownership across all Evdev RPCs.
        let (ev_id, _ewake, _exfer) = owner.evdev_open(EvdevKind::Keyboard).unwrap();
        assert_eq!(attacker.evdev_transfer_ref(ev_id, 1), Err(-libc::EPERM));
        assert_eq!(attacker.evdev_ioctl(ev_id, 0, &[], 0), Err(-libc::EPERM));
        assert_eq!(attacker.evdev_read(ev_id, 64), Err(-libc::EPERM));
        assert_eq!(attacker.evdev_poll(ev_id), Err(-libc::EPERM));
        assert_eq!(attacker.evdev_poll(999_999), Err(-libc::EBADF));
        owner.evdev_close(ev_id).unwrap();

        drop(attacker);
        drop(owner);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retired_eventfd_opcodes_return_enosys_and_local_eventfds_hold_zero_daemon_fds() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-efd-retired-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("efd.mgr.sock");
        let daemon = ContainerDaemon::spawn("efd".into(), sock.clone()).unwrap();

        let stream = UnixStream::connect(&sock).unwrap();
        let raw = stream.as_raw_fd();
        for (op, payload_fn) in [
            (
                OP_EVENTFD_CREATE,
                Box::new(|e: &mut Encoder| {
                    e.u64(0);
                    e.u32(0);
                }) as Box<dyn FnOnce(&mut Encoder)>,
            ),
            (
                OP_EVENTFD_LOOKUP,
                Box::new(|e: &mut Encoder| {
                    e.u64(1);
                }) as Box<dyn FnOnce(&mut Encoder)>,
            ),
        ] {
            let mut enc = Encoder::new();
            enc.u16(op);
            payload_fn(&mut enc);
            protocol::send_frame(raw, &enc.finish(), &[]).unwrap();
            let (resp, fds) = protocol::recv_frame(raw).unwrap();
            assert!(fds.is_empty());
            let rc = Decoder::new(&resp).i32().unwrap();
            assert_eq!(rc, -libc::ENOSYS);
        }
        drop(stream);

        // Creating 100 local peer-to-peer CrossEventFds requires zero daemon RPCs or FDs.
        let mut locals = Vec::with_capacity(100);
        for _ in 0..100 {
            let efd = crate::eventfd::CrossEventFd::new_local(0, 0).unwrap();
            assert_ne!(efd.id(), 0);
            assert_eq!(
                crate::eventfd::CrossEventFd::probe_backing_fd(efd.backing_raw_fd()),
                Some(efd.id())
            );
            locals.push(efd);
        }
        let (b, r, w) = locals[99].try_clone_fds().unwrap();
        let peer_efd = crate::eventfd::CrossEventFd::from_fds(b, r, w).unwrap();
        peer_efd.write(19).unwrap();
        assert_eq!(locals[99].try_read().unwrap(), 19);
        drop(peer_efd);
        drop(locals);

        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn drm_and_evdev_attach_require_transfer_proof_and_reject_cross_client_hijack() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-attach-auth-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("attach.mgr.sock");
        let daemon = ContainerDaemon::spawn("attach".into(), sock.clone()).unwrap();

        let mut owner = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();

        let (fh, _dwake, dxfer) = owner
            .drm_open(dwsl_drm::drm::DrmNodeKind::Primary, 1000, 100)
            .unwrap();
        let (ev_id, _ewake, exfer) = owner.evdev_open(EvdevKind::Keyboard).unwrap();

        // Unrelated connection without genuine transfer_fd gets -EPERM.
        assert_eq!(attacker.drm_attach(fh).err(), Some(-libc::EPERM));
        assert_eq!(attacker.evdev_attach(ev_id).err(), Some(-libc::EPERM));

        // Even while OP_*_TRANSFER_REF(+1) is active, unauthenticated attach without
        // transfer_fd MUST STILL be rejected with -EPERM (P1-1: no 5s hijack window).
        owner.drm_transfer_ref(fh, 1).unwrap();
        assert_eq!(attacker.drm_attach(fh).err(), Some(-libc::EPERM));
        owner.evdev_transfer_ref(ev_id, 1).unwrap();
        assert_eq!(attacker.evdev_attach(ev_id).err(), Some(-libc::EPERM));

        // Forged DevTransferHeader file (wrong inode + wrong nonce) is also rejected with -EPERM.
        let fake_drm_fd = crate::drm::create_transfer_fd(
            crate::drm::DevTransferKind::DrmPrimary,
            crate::drm::DRM_MAJOR,
            crate::drm::DRM_PRIMARY_MINOR,
            fh,
        )
        .unwrap();
        assert_eq!(
            attacker
                .drm_attach_with_fd(fh, fake_drm_fd.as_raw_fd())
                .err(),
            Some(-libc::EPERM)
        );
        let fake_ev_fd = crate::drm::create_transfer_fd(
            crate::drm::DevTransferKind::EvdevKeyboard,
            crate::evdev::EVDEV_MAJOR,
            crate::evdev::EVDEV_KBD_MINOR,
            ev_id,
        )
        .unwrap();
        assert_eq!(
            attacker
                .evdev_attach_with_fd(ev_id, fake_ev_fd.as_raw_fd())
                .err(),
            Some(-libc::EPERM)
        );

        // Nonexistent handles return -ENOENT.
        assert_eq!(attacker.drm_attach(999_999).err(), Some(-libc::ENOENT));
        assert_eq!(attacker.evdev_attach(999_999).err(), Some(-libc::ENOENT));

        // Genuine transfer_fd capability proof authorizes attachment (consuming in_flight pin).
        let (kind, _w2) = attacker.drm_attach_with_fd(fh, dxfer.as_raw_fd()).unwrap();
        assert_eq!(kind, dwsl_drm::drm::DrmNodeKind::Primary);
        // Same connection already owns fh -> re-attach on same connection works.
        assert!(attacker.drm_attach(fh).is_ok());
        attacker.drm_close(fh).unwrap();
        attacker.drm_close(fh).unwrap();
        // After closing its own refs, attacker can no longer re-attach without transfer_fd.
        assert_eq!(attacker.drm_attach(fh).err(), Some(-libc::EPERM));

        let (ev_kind, _ew2) = attacker
            .evdev_attach_with_fd(ev_id, exfer.as_raw_fd())
            .unwrap();
        assert_eq!(ev_kind, EvdevKind::Keyboard);
        attacker.evdev_close(ev_id).unwrap();
        assert_eq!(attacker.evdev_attach(ev_id).err(), Some(-libc::EPERM));

        owner.drm_close(fh).unwrap();
        owner.evdev_close(ev_id).unwrap();
        drop(attacker);
        drop(owner);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn binder_v1_and_client_id_zero_cannot_hijack_v2_or_other_conn_and_op_exit_enforces_owner() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-binder-exit-auth-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("auth.mgr.sock");
        let daemon = ContainerDaemon::spawn("auth".into(), sock.clone()).unwrap();

        let mut victim = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();

        let victim_vpid = victim
            .register_process(8101, None, 0, "victim", "/bin/victim", &[])
            .unwrap();
        let attacker_vpid = attacker
            .register_process(8102, None, 0, "attacker", "/bin/attacker", &[])
            .unwrap();

        // Victim opens a V2 Binder client for victim_vpid and sets context manager.
        let (v2_cid, _vwake) = victim
            .binder_open_v2(BinderDomain::Binder, victim_vpid)
            .unwrap();
        victim
            .binder_set_context_mgr_v2(BinderDomain::Binder, v2_cid, victim_vpid)
            .unwrap();

        // Attacker cannot hijack victim's V2 client via V1 ops or client_id == 0.
        assert_eq!(
            attacker.binder_close(BinderDomain::Binder, victim_vpid),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_set_max_threads(BinderDomain::Binder, victim_vpid, 2),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_set_context_mgr(BinderDomain::Binder, victim_vpid),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_transact(
                BinderDomain::Binder,
                victim_vpid,
                0,
                0,
                1,
                0,
                b"x",
                &[],
                &[],
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_reply(BinderDomain::Binder, victim_vpid, 0, 0, 0, b"y", &[], &[]),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker
                .binder_recv(BinderDomain::Binder, victim_vpid)
                .unwrap_err(),
            -libc::EPERM
        );
        assert_eq!(
            attacker.binder_looper(
                BinderDomain::Binder,
                0,
                victim_vpid,
                victim_vpid,
                BinderLooperOp::Enter,
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_request_death(BinderDomain::Binder, 0, victim_vpid, 0, 42),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.binder_clear_death(BinderDomain::Binder, 0, victim_vpid, 0, 42),
            Err(-libc::EPERM)
        );
        // Even on the owning connection, client_id == 0 must NOT target a V2 client.
        assert_eq!(
            victim.binder_looper(
                BinderDomain::Binder,
                0,
                victim_vpid,
                victim_vpid,
                BinderLooperOp::Enter,
            ),
            Err(-libc::EPERM)
        );

        // Attacker cannot kill victim via OP_EXIT or steal victim's host_pid via OP_REGISTER.
        assert_eq!(attacker.process_exit(victim_vpid, 0), Err(-libc::EPERM));
        assert_eq!(
            attacker.register_process(8101, None, 0, "steal", "/bin/steal", &[]),
            Err(-libc::EPERM)
        );
        // Victim process and V2 Binder client remain alive!
        assert_eq!(victim.resolve_host_pid(victim_vpid).unwrap(), 8101);
        victim
            .binder_looper(
                BinderDomain::Binder,
                v2_cid,
                victim_vpid,
                victim_vpid,
                BinderLooperOp::Enter,
            )
            .unwrap();

        // Legitimate V1 open on attacker's connection works for attacker, rejected for victim.
        let _v1_wake = attacker
            .binder_open(BinderDomain::HwBinder, attacker_vpid)
            .unwrap();
        attacker
            .binder_set_max_threads(BinderDomain::HwBinder, attacker_vpid, 4)
            .unwrap();
        assert_eq!(
            victim.binder_close(BinderDomain::HwBinder, attacker_vpid),
            Err(-libc::EPERM)
        );
        attacker
            .binder_close(BinderDomain::HwBinder, attacker_vpid)
            .unwrap();

        // Per-connection Binder client open cap enforces MAX_BINDER_CLIENTS_PER_CONN.
        let mut opened = Vec::new();
        for _ in 0..MAX_BINDER_CLIENTS_PER_CONN {
            opened.push(
                attacker
                    .binder_open_v2(BinderDomain::VndBinder, attacker_vpid)
                    .unwrap(),
            );
        }
        assert_eq!(
            attacker
                .binder_open_v2(BinderDomain::VndBinder, attacker_vpid)
                .err(),
            Some(-libc::EMFILE)
        );
        for (cid, _w) in opened {
            attacker
                .binder_close_v2(BinderDomain::VndBinder, cid)
                .unwrap();
        }

        // Victim can cleanly exit its own process.
        victim.process_exit(victim_vpid, 0).unwrap();
        attacker.process_exit(attacker_vpid, 0).unwrap();

        drop(attacker);
        drop(victim);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn route_subscribe_enforces_owner_and_cleans_up_uevent_and_route_fds_on_disconnect() {
        use crate::route::{MAX_ROUTE_SUBSCRIBERS, RTMGRP_IPV4_IFADDR, RTMGRP_LINK};
        use crate::uevent::{MAX_UEVENT_SUBSCRIBERS, UEVENT_GROUP_KERNEL};
        use std::os::unix::net::UnixDatagram;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-nl-own-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("nl.mgr.sock");
        let daemon = ContainerDaemon::spawn("nl".into(), sock.clone()).unwrap();

        let mut owner = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();

        let (_r1, w1) = UnixDatagram::pair().unwrap();
        let (_ra, wa) = UnixDatagram::pair().unwrap();
        let sub_id = owner
            .route_subscribe(0, RTMGRP_LINK, Some(w1.as_raw_fd()))
            .unwrap();
        assert!(sub_id > 0);

        // Attacker cannot hijack or delete owner's route subscription.
        assert_eq!(
            attacker.route_subscribe(sub_id, 0, None),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.route_subscribe(sub_id, RTMGRP_IPV4_IFADDR, Some(wa.as_raw_fd())),
            Err(-libc::EPERM)
        );
        // Unknown sub_id returns -ENOENT.
        assert_eq!(
            attacker.route_subscribe(999_999, RTMGRP_LINK, None),
            Err(-libc::ENOENT)
        );

        // Owner disconnect automatically unsubscribes and closes daemon write FDs.
        let _ufd = owner.uevent_subscribe(UEVENT_GROUP_KERNEL).unwrap();
        drop(owner);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while (daemon.route().lock().unwrap().subscriber_count() > 0
            || daemon.uevent().lock().unwrap().subscriber_count() > 0)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(daemon.route().lock().unwrap().subscriber_count(), 0);
        assert_eq!(daemon.uevent().lock().unwrap().subscriber_count(), 0);

        // Repeated subscribe+close exceeding MAX_*_SUBSCRIBERS prunes closed peers without EMFILE.
        for _ in 0..(MAX_UEVENT_SUBSCRIBERS + 32) {
            let rfd = attacker.uevent_subscribe(UEVENT_GROUP_KERNEL).unwrap();
            drop(rfd);
        }
        for _ in 0..(MAX_ROUTE_SUBSCRIBERS + 32) {
            let (rr, ww) = UnixDatagram::pair().unwrap();
            let sid = attacker
                .route_subscribe(0, RTMGRP_LINK, Some(ww.as_raw_fd()))
                .unwrap();
            assert!(sid > 0);
            drop(ww);
            drop(rr);
        }
        drop(attacker);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while (daemon.route().lock().unwrap().subscriber_count() > 0
            || daemon.uevent().lock().unwrap().subscriber_count() > 0)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(daemon.route().lock().unwrap().subscriber_count(), 0);
        assert_eq!(daemon.uevent().lock().unwrap().subscriber_count(), 0);

        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cross_connection_process_host_exec_eventfd_and_evdev_inject_rejected_with_eperm() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r4-auth-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r4auth.mgr.sock");
        let daemon = ContainerDaemon::spawn("r4auth".into(), sock.clone()).unwrap();

        let mut victim = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();

        let victim_vpid = victim
            .register_process(9101, None, 0, "victim", "/bin/victim", &[])
            .unwrap();
        let attacker_vpid = attacker
            .register_process(9102, None, 0, "attacker", "/bin/attacker", &[])
            .unwrap();

        // Cross-connection process/ns/cred/seccomp/host-exec mutations return -EPERM.
        assert_eq!(
            attacker.set_cred(victim_vpid, 0, 0, 0, 0, 0, 0),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.update_exec(victim_vpid, "pwn", "/bin/pwn", &[]),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.proc_write(victim_vpid, "/proc/self/oom_score_adj", b"500"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.proc_write(
                attacker_vpid,
                &format!("/proc/{victim_vpid}/oom_score_adj"),
                b"500",
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.update_seccomp_meta(victim_vpid, true, 2, 1),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.drop_host_exec_cap(victim_vpid),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.unshare(victim_vpid, crate::ns::CLONE_NEWUTS),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.mount(victim_vpid, "tmpfs", "/tmp/x", "tmpfs", "rw"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.umount(victim_vpid, "/tmp/x"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.wait_child(victim_vpid, -1),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.sethostname(victim_vpid, "pwned"),
            Err(-libc::EPERM)
        );

        // Registered container process cannot globally mutate HostExecConfig once other procs exist.
        assert_eq!(
            attacker.set_host_exec_config(&HostExecConfig {
                policy: HostExecPolicy::Unrestricted,
                allow_host_exec: true,
                ..HostExecConfig::default()
            }),
            Err(-libc::EPERM)
        );

        // Registered container process without owning keyboard/pointer cannot forge evdev input.
        let (kbd_id, _kw, _kx) = victim.evdev_open(EvdevKind::Keyboard).unwrap();
        assert_eq!(attacker.evdev_inject_key(28, true), Err(-libc::EPERM));
        assert_eq!(attacker.evdev_inject_abs_motion(10, 20), Err(-libc::EPERM));
        assert_eq!(attacker.evdev_inject_button(0x110, true), Err(-libc::EPERM));
        assert_eq!(victim.evdev_read(kbd_id, 24), Err(-libc::EAGAIN));

        // Fake unregistered PID write to cgroup.procs returns -ESRCH.
        assert_eq!(
            victim.cgroup_write(victim_vpid, "/cgroup.procs", b"77777\n"),
            Err(-libc::ESRCH)
        );

        // D5: Cross-connection cgroup hijack (move, freeze, kill, rmdir, sub-mkdir) returns -EPERM.
        victim.cgroup_mkdir("/victim.slice").unwrap();
        victim
            .cgroup_write(
                victim_vpid,
                "/victim.slice/cgroup.procs",
                format!("{victim_vpid}\n").as_bytes(),
            )
            .unwrap();
        attacker.cgroup_mkdir("/attacker.slice").unwrap();
        // Drop attacker to unprivileged uid=1000 (initial-userns root siblings are
        // legitimately authorized to manage container cgroups per Linux cgroup v2).
        attacker
            .set_cred(attacker_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        assert_eq!(
            attacker.cgroup_write(
                attacker_vpid,
                "/attacker.slice/cgroup.procs",
                format!("{victim_vpid}\n").as_bytes(),
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.cgroup_write(
                victim_vpid,
                "/attacker.slice/cgroup.procs",
                format!("{victim_vpid}\n").as_bytes(),
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.cgroup_write(attacker_vpid, "/victim.slice/cgroup.freeze", b"1"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.cgroup_write(attacker_vpid, "/victim.slice/cgroup.kill", b"1"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.cgroup_write(attacker_vpid, "/cgroup.kill", b"1"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.cgroup_mkdir("/victim.slice/sub"),
            Err(-libc::EPERM)
        );
        assert_eq!(attacker.cgroup_rmdir("/victim.slice"), Err(-libc::EPERM));
        // Victim still owns /victim.slice and can kill/cleanup cleanly.
        assert_eq!(
            victim
                .cgroup_write(victim_vpid, "/victim.slice/cgroup.kill", b"1")
                .unwrap(),
            vec![9101]
        );

        // D6: Cross-connection OP_PROC_READ and OP_PROC_READLINK spoofing caller return -EPERM.
        assert_eq!(
            attacker.proc_read(victim_vpid, "/proc/self/status"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.proc_readlink(victim_vpid, "/proc/self/exe"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.proc_readlink(victim_vpid, "/proc/self"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.list_binds(victim_vpid),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.evaluate_host_exec(victim_vpid, None),
            Err(-libc::EPERM)
        );
        assert!(victim.proc_read(victim_vpid, "/proc/self/status").is_ok());
        assert_eq!(
            victim.proc_readlink(victim_vpid, "/proc/self/exe").unwrap(),
            "/bin/victim"
        );

        victim.evdev_close(kbd_id).unwrap();
        drop(attacker);
        drop(victim);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn macos_launch_app_rejects_cross_connection_caller_spoofing() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r5-app-spoof-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("appspoof.mgr.sock");
        let daemon = ContainerDaemon::spawn_with_host_exec(
            "appspoof".into(),
            sock.clone(),
            HostExecConfig {
                policy: HostExecPolicy::Unrestricted,
                allow_host_exec: true,
                ..HostExecConfig::default()
            },
        )
        .unwrap();

        let mut victim = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();
        let victim_vpid = victim
            .register_process(9201, None, 0, "victim", "/bin/victim", &[])
            .unwrap();
        let attacker_vpid = attacker
            .register_process(9202, None, 0, "attacker", "/bin/attacker", &[])
            .unwrap();

        // Attacker drops its own host-exec cap and tries to spoof victim_vpid.
        attacker.drop_host_exec_cap(attacker_vpid).unwrap();
        assert_eq!(
            attacker.macos_launch_app(
                attacker_vpid,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "wayland-0",
                &[],
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.macos_launch_app(
                victim_vpid,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "wayland-0",
                &[],
            ),
            Err(-libc::EPERM)
        );
        assert!(victim.macos_list_launched().unwrap().is_empty());

        // Victim retains full launch capability for its own vpid.
        let (host_pid, reg_vpid) = victim
            .macos_launch_app(
                victim_vpid,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "wayland-0",
                &[],
            )
            .unwrap();
        assert!(host_pid > 0);
        assert!(reg_vpid > attacker_vpid);

        drop(attacker);
        drop(victim);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn drm_and_evdev_transfer_cancel_underflow_and_pin_cap_enforced() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r4-pins-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();

        // Phase 1: DRM cancel underflow (-EINVAL), per-connection cap, and global pin eviction.
        {
            let sock = dir.join("pins-drm.mgr.sock");
            let daemon = ContainerDaemon::spawn("pins-drm".into(), sock.clone()).unwrap();
            let mut c = crate::client::ContainerClient::connect(&sock).unwrap();
            let (fh, _dw, _dx) = c
                .drm_open(dwsl_drm::drm::DrmNodeKind::Primary, 1000, 100)
                .unwrap();
            assert_eq!(c.drm_transfer_ref(fh, -1), Err(-libc::EINVAL));
            c.drm_close(fh).unwrap();
            drop(c);

            // Verify per-connection cap (MAX_DRM_PER_CONN), then leave MAX_PINNED_HANDLES pinned.
            let mut flood = crate::client::ContainerClient::connect(&sock).unwrap();
            let mut fhs = Vec::with_capacity(MAX_DRM_PER_CONN);
            for _ in 0..MAX_DRM_PER_CONN {
                let (fh, _w, _x) = flood
                    .drm_open(dwsl_drm::drm::DrmNodeKind::Render, 1000, 100)
                    .unwrap();
                fhs.push(fh);
            }
            assert_eq!(
                flood
                    .drm_open(dwsl_drm::drm::DrmNodeKind::Render, 1000, 100)
                    .err(),
                Some(-libc::EMFILE)
            );
            for &fh in &fhs[crate::drm::MAX_PINNED_HANDLES..] {
                flood.drm_close(fh).unwrap();
            }
            for &fh in &fhs[..crate::drm::MAX_PINNED_HANDLES] {
                flood.drm_transfer_ref(fh, 1).unwrap();
            }
            drop(flood);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while daemon.drm().lock().unwrap().pinned_count() < crate::drm::MAX_PINNED_HANDLES
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            // A second disconnecting client pinning more handles triggers eviction at MAX_PINNED_HANDLES.
            let mut flood2 = crate::client::ContainerClient::connect(&sock).unwrap();
            for _ in 0..8 {
                let (fh, _w, _x) = flood2
                    .drm_open(dwsl_drm::drm::DrmNodeKind::Render, 1000, 101)
                    .unwrap();
                flood2.drm_transfer_ref(fh, 1).unwrap();
            }
            drop(flood2);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while daemon.drm().lock().unwrap().open_count() > crate::drm::MAX_PINNED_HANDLES
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(daemon.drm().lock().unwrap().pinned_count() <= crate::drm::MAX_PINNED_HANDLES);
            let mut fresh = crate::client::ContainerClient::connect(&sock).unwrap();
            let (fh, _w, _x) = fresh
                .drm_open(dwsl_drm::drm::DrmNodeKind::Primary, 1000, 200)
                .unwrap();
            fresh.drm_close(fh).unwrap();
            drop(fresh);
            daemon.stop();
        }

        // Phase 2: Evdev cancel underflow (-EINVAL), per-connection cap, and global pin eviction.
        {
            let sock = dir.join("pins-evdev.mgr.sock");
            let daemon = ContainerDaemon::spawn("pins-evdev".into(), sock.clone()).unwrap();
            let mut c = crate::client::ContainerClient::connect(&sock).unwrap();
            let (ev, _ew, _ex) = c.evdev_open(EvdevKind::Keyboard).unwrap();
            assert_eq!(c.evdev_transfer_ref(ev, -1), Err(-libc::EINVAL));
            c.evdev_close(ev).unwrap();
            drop(c);

            let mut flood = crate::client::ContainerClient::connect(&sock).unwrap();
            let mut ids = Vec::with_capacity(MAX_EVDEV_PER_CONN);
            for _ in 0..MAX_EVDEV_PER_CONN {
                let (ev, _w, _x) = flood.evdev_open(EvdevKind::Keyboard).unwrap();
                ids.push(ev);
            }
            assert_eq!(
                flood.evdev_open(EvdevKind::Keyboard).err(),
                Some(-libc::EMFILE)
            );
            for &id in &ids[crate::evdev::MAX_PINNED_HANDLES..] {
                flood.evdev_close(id).unwrap();
            }
            for &id in &ids[..crate::evdev::MAX_PINNED_HANDLES] {
                flood.evdev_transfer_ref(id, 1).unwrap();
            }
            drop(flood);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while daemon.evdev().lock().unwrap().pinned_count() < crate::evdev::MAX_PINNED_HANDLES
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let mut flood2 = crate::client::ContainerClient::connect(&sock).unwrap();
            for _ in 0..8 {
                let (ev, _w, _x) = flood2.evdev_open(EvdevKind::Keyboard).unwrap();
                flood2.evdev_transfer_ref(ev, 1).unwrap();
            }
            drop(flood2);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while daemon.evdev().lock().unwrap().open_count() > crate::evdev::MAX_PINNED_HANDLES
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                daemon.evdev().lock().unwrap().pinned_count() <= crate::evdev::MAX_PINNED_HANDLES
            );
            let mut fresh = crate::client::ContainerClient::connect(&sock).unwrap();
            let (ev, _ew, _ex) = fresh.evdev_open(EvdevKind::Keyboard).unwrap();
            fresh.evdev_close(ev).unwrap();
            drop(fresh);
            daemon.stop();
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round6_register_parent_clone_thread_resolve_pid_route_broadcast_and_disconnect_cleanup() {
        use crate::ns::{CLONE_NEWNS, CLONE_NEWUTS, CLONE_THREAD};
        use crate::route::RTMGRP_IPV4_IFADDR;
        use std::os::unix::net::UnixDatagram;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r6-auth-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r6.mgr.sock");
        let daemon = ContainerDaemon::spawn("r6".into(), sock.clone()).unwrap();

        let mut victim = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();

        let victim_vpid = victim
            .register_process(9501, None, 0, "victim", "/bin/victim", &[])
            .unwrap();
        victim
            .unshare(victim_vpid, CLONE_NEWNS | CLONE_NEWUTS)
            .unwrap();
        victim
            .mount(victim_vpid, "/secret", "/secret", "bind", "/host/secret")
            .unwrap();
        victim.sethostname(victim_vpid, "isolated-box").unwrap();

        // Defect 1: Unrelated connection cannot attach under victim_vpid to inherit ns/binds.
        assert_eq!(
            attacker.register_process(33333, Some(victim_vpid), 0, "evil", "/bin/evil", &[]),
            Err(-libc::EPERM)
        );

        // Defect 2: Unregistered and registered unrelated connections cannot resolve victim's host_pid
        // OR register a CLONE_THREAD tid under victim_vpid.
        assert_eq!(attacker.resolve_host_pid(victim_vpid), Err(-libc::EPERM));
        assert_eq!(
            attacker.register_process(9501, Some(victim_vpid), CLONE_THREAD, "", "", &[]),
            Err(-libc::EPERM)
        );
        let attacker_vpid = attacker
            .register_process(9502, None, 0, "attacker", "/bin/attacker", &[])
            .unwrap();
        // Drop attacker to unprivileged uid 1000 so it has neither CAP_KILL nor matching uid
        // against root victim_vpid.
        attacker
            .set_cred(attacker_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        assert_eq!(attacker.resolve_host_pid(victim_vpid), Err(-libc::EPERM));
        assert_eq!(
            attacker.register_process(9501, Some(victim_vpid), CLONE_THREAD, "", "", &[]),
            Err(-libc::EPERM)
        );
        // Victim itself CAN resolve its own host_pid and register its own CLONE_THREAD tid.
        assert_eq!(victim.resolve_host_pid(victim_vpid).unwrap(), 9501);
        let victim_tid = victim
            .register_process(9501, Some(victim_vpid), CLONE_THREAD, "", "", &[])
            .unwrap();
        assert!(victim_tid > attacker_vpid);
        // Defect #11: OP_RESOLVE_PID resolves valid CLONE_THREAD tid to leader's host_pid.
        assert_eq!(victim.resolve_host_pid(victim_tid).unwrap(), 9501);

        // Defect #4: Attacker cannot open Binder as victim_vpid, and sender_uid is derived from vcred.euid.
        assert_eq!(
            attacker.binder_open(BinderDomain::Binder, victim_vpid).err(),
            Some(-libc::EPERM)
        );
        assert_eq!(
            attacker
                .binder_open_v2(BinderDomain::Binder, victim_vpid)
                .err(),
            Some(-libc::EPERM)
        );
        let (vcid, _vw) = victim
            .binder_open_v2(BinderDomain::Binder, victim_vpid)
            .unwrap();
        victim
            .binder_set_context_mgr_v2(BinderDomain::Binder, vcid, victim_vpid)
            .unwrap();
        let (acid, _aw) = attacker
            .binder_open_v2(BinderDomain::Binder, attacker_vpid)
            .unwrap();
        // Attacker (already uid 1000) attempts to spoof sender_uid=0 in Binder transaction.
        attacker
            .binder_transact_v2(
                BinderDomain::Binder,
                acid,
                attacker_vpid,
                attacker_vpid,
                0, // spoofed root uid
                0,
                7,
                0,
                b"spoof",
                &[],
                &[],
                &[],
            )
            .unwrap();
        let received = victim
            .binder_recv_v2(BinderDomain::Binder, vcid, victim_vpid, victim_vpid)
            .unwrap()
            .unwrap();
        assert_eq!(received.sender_uid, 1000);
        victim.binder_close_v2(BinderDomain::Binder, vcid).unwrap();
        attacker
            .binder_close_v2(BinderDomain::Binder, acid)
            .unwrap();

        // Defect 5: OP_ROUTE_BROADCAST rejects unregistered, non-root, and malformed nlmsghdr callers.
        let (r_sub, w_sub) = UnixDatagram::pair().unwrap();
        r_sub.set_nonblocking(true).unwrap();
        let _sub_id = victim
            .route_subscribe(0, RTMGRP_IPV4_IFADDR, Some(w_sub.as_raw_fd()))
            .unwrap();
        let mut unreg = crate::client::ContainerClient::connect(&sock).unwrap();
        let valid_nl = [20u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 24, 0, 0];
        assert_eq!(
            unreg.route_broadcast(RTMGRP_IPV4_IFADDR, &valid_nl),
            Err(-libc::EPERM)
        );
        // Non-root registered process is rejected with -EPERM (already uid 1000 above,
        // and attempting to re-escalate back to 0 must fail with -EPERM).
        assert_eq!(
            attacker.set_cred(attacker_vpid, 0, 0, 0, 0, 0, 0),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.route_broadcast(RTMGRP_IPV4_IFADDR, &valid_nl),
            Err(-libc::EPERM)
        );
        // Round-8 Defect #1 + Round-19 Defect #4: unsharing CLONE_NEWUSER as uid=1000 must
        // STILL be rejected on OP_ROUTE_BROADCAST, initial OP_SETHOSTNAME, OP_SET_CRED(0),
        // AND cross-container Binder open to initial-ns context_mgr (-EPERM).
        attacker
            .unshare(attacker_vpid, crate::ns::CLONE_NEWUSER)
            .unwrap();
        assert_eq!(
            attacker.route_broadcast(RTMGRP_IPV4_IFADDR, &valid_nl),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.sethostname(attacker_vpid, "spoofed"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            attacker.set_cred(attacker_vpid, 0, 0, 0, 0, 0, 0),
            Err(-libc::EPERM)
        );
        let (vcid2, _vw2) = victim
            .binder_open_v2(BinderDomain::Binder, victim_vpid)
            .unwrap();
        victim
            .binder_set_context_mgr_v2(BinderDomain::Binder, vcid2, victim_vpid)
            .unwrap();
        assert_eq!(
            attacker
                .binder_open_v2(BinderDomain::Binder, attacker_vpid)
                .err(),
            Some(-libc::EPERM)
        );
        victim.binder_close_v2(BinderDomain::Binder, vcid2).unwrap();
        // Malformed netlink framing from authorized caller returns -EINVAL.
        assert_eq!(
            victim.route_broadcast(RTMGRP_IPV4_IFADDR, b"short"),
            Err(-libc::EINVAL)
        );
        // Valid netlink framing from authorized root caller succeeds.
        assert_eq!(
            victim
                .route_broadcast(RTMGRP_IPV4_IFADDR, &valid_nl)
                .unwrap(),
            1
        );
        let mut recv_buf = [0u8; 64];
        let n = r_sub.recv(&mut recv_buf).unwrap();
        assert_eq!(&recv_buf[..n], &valid_nl);
        drop(unreg);

        // Defect 3: Disconnecting a connection that registered multiple root vpids cleans up ALL of them.
        let mut multi = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut multi_vpids = Vec::new();
        for i in 0..8 {
            multi_vpids.push(
                multi
                    .register_process(9600 + i, None, 0, "worker", "/bin/worker", &[])
                    .unwrap(),
            );
        }
        drop(multi);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            let remaining = {
                let guard = daemon.inner.lock().unwrap();
                multi_vpids
                    .iter()
                    .filter(|vp| guard.state.procs.contains_key(vp))
                    .count()
            };
            if remaining == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        {
            let guard = daemon.inner.lock().unwrap();
            for vp in &multi_vpids {
                assert!(
                    !guard.state.procs.contains_key(vp),
                    "multi-vpid {vp} leaked after disconnect"
                );
            }
        }

        drop(attacker);
        drop(victim);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round9_root_cgroup_and_rfkill_require_initial_userns_privilege() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r9-sec-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r9sec.mgr.sock");
        let rfkill_file = dir.join("rfkill.json");
        let daemon = ContainerDaemon::spawn("r9sec".into(), sock.clone()).unwrap();
        daemon
            .inner
            .lock()
            .unwrap()
            .state
            .set_rfkill_state_file(rfkill_file.clone());

        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut unpriv = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut userns = crate::client::ContainerClient::connect(&sock).unwrap();
        let mut delegated = crate::client::ContainerClient::connect(&sock).unwrap();

        let init_vpid = init
            .register_process(9701, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        let unpriv_vpid = unpriv
            .register_process(9702, None, 0, "unpriv", "/bin/sh", &[])
            .unwrap();
        unpriv
            .set_cred(unpriv_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();

        let userns_vpid = userns
            .register_process(9703, None, 0, "userns", "/bin/sh", &[])
            .unwrap();
        userns
            .set_cred(userns_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        userns
            .unshare(
                userns_vpid,
                crate::ns::CLONE_NEWUSER | crate::ns::CLONE_NEWNET,
            )
            .unwrap();
        userns
            .proc_write(userns_vpid, "/proc/self/setgroups", b"deny\n")
            .unwrap();
        userns
            .proc_write(userns_vpid, "/proc/self/uid_map", b"0 1000 1\n")
            .unwrap();
        userns
            .proc_write(userns_vpid, "/proc/self/gid_map", b"0 1000 1\n")
            .unwrap();
        userns
            .set_cred(userns_vpid, 0, 0, 0, 0, 0, 0)
            .unwrap();

        // Delegated subtree owner: creates its own cgroup while privileged, then drops to uid=1000.
        let del_vpid = delegated
            .register_process(9704, None, 0, "deleg", "/bin/sh", &[])
            .unwrap();
        delegated.cgroup_mkdir("/deleg.slice").unwrap();
        delegated
            .set_cred(del_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();

        // Defect #2: Plain uid=1000 and CLONE_NEWUSER callers cannot mutate root cgroup `/`.
        for (client, vpid) in [(&mut unpriv, unpriv_vpid), (&mut userns, userns_vpid)] {
            assert_eq!(client.cgroup_mkdir("/rogue"), Err(-libc::EPERM));
            assert_eq!(
                client.cgroup_write(vpid, "/cgroup.subtree_control", b"+pids"),
                Err(-libc::EPERM)
            );
            assert_eq!(
                client.cgroup_write(vpid, "/pids.max", b"1"),
                Err(-libc::EPERM)
            );
            assert_eq!(
                client.cgroup_write(vpid, "/cgroup.procs", format!("{vpid}\n").as_bytes()),
                Err(-libc::EPERM)
            );
            // Defect #1: Cannot mutate host rfkill state either.
            assert_eq!(
                client.proc_write(vpid, "/sys/class/rfkill/rfkill0/soft", b"1\n"),
                Err(-libc::EPERM)
            );
            assert_eq!(
                client.proc_write(vpid, "/sys/class/rfkill/rfkill1/state", b"0\n"),
                Err(-libc::EPERM)
            );
        }
        assert!(
            !rfkill_file.exists(),
            "unprivileged rfkill writes must not create or mutate rfkill state file"
        );

        // Delegated subtree owner can still manage its own subtree, but NOT root `/`.
        delegated.cgroup_mkdir("/deleg.slice/child").unwrap();
        delegated
            .cgroup_write(del_vpid, "/deleg.slice/pids.max", b"10")
            .unwrap();
        assert_eq!(delegated.cgroup_mkdir("/deleg-escape"), Err(-libc::EPERM));
        assert_eq!(
            delegated.cgroup_write(del_vpid, "/pids.max", b"1"),
            Err(-libc::EPERM)
        );

        // Initial-userns root PID 1 still manages root `/` cgroup, rfkill, and future OP_REGISTER works.
        init.cgroup_mkdir("/system.slice").unwrap();
        init.cgroup_write(init_vpid, "/cgroup.subtree_control", b"+pids")
            .unwrap();
        init.cgroup_write(init_vpid, "/pids.max", b"max").unwrap();
        init.proc_write(init_vpid, "/sys/class/rfkill/rfkill0/soft", b"1\n")
            .unwrap();
        assert_eq!(
            init.proc_read(init_vpid, "/sys/class/rfkill/rfkill0/soft")
                .unwrap(),
            b"1\n"
        );
        let mut extra = crate::client::ContainerClient::connect(&sock).unwrap();
        let extra_vpid = extra
            .register_process(9705, None, 0, "ok", "/bin/true", &[])
            .unwrap();
        assert!(extra_vpid > 0);

        // Bonus: OP_UMOUNT("/") returns -EBUSY for root and -EPERM for unprivileged caller.
        assert_eq!(unpriv.umount(unpriv_vpid, "/"), Err(-libc::EPERM));
        assert_eq!(init.umount(init_vpid, "/"), Err(-libc::EBUSY));

        drop(extra);
        drop(delegated);
        drop(userns);
        drop(unpriv);
        drop(init);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round10_eventfd_evdev_seccomp_binder_drm_route_and_proc_isolation() {
        use crate::evdev::EVIOCGRAB;
        use crate::ns::{CLONE_NEWNET, CLONE_NEWPID, CLONE_NEWUSER};
        use crate::route::RTMGRP_IPV4_IFADDR;
        use std::os::unix::net::UnixDatagram;
        use dwsl_drm::drm::{DrmNodeKind, drm_ioc};
        use dwsl_drm::kms::{DRM_DROP_MASTER, DRM_SET_MASTER};

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r10-sec-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r10sec.mgr.sock");
        let daemon = ContainerDaemon::spawn("r10sec".into(), sock.clone()).unwrap();

        let self_pid = std::process::id() as i32;
        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(self_pid, None, 0, "init", "/sbin/init", &["/sbin/init".into()])
            .unwrap();
        assert_eq!(init_vpid, 1);

        // Descendant of PID 1 that drops to uid=1000.
        let mut u1000 = crate::client::ContainerClient::connect(&sock).unwrap();
        let u1000_vpid = u1000
            .register_process(
                9802,
                Some(init_vpid),
                0,
                "u1000",
                "/bin/u1000",
                &["/bin/u1000".into()],
            )
            .unwrap();
        u1000
            .set_cred(u1000_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();

        // Second unprivileged descendant uid=2000 in same pid_ns.
        let mut u2000 = crate::client::ContainerClient::connect(&sock).unwrap();
        let u2000_vpid = u2000
            .register_process(
                9803,
                Some(init_vpid),
                0,
                "u2000",
                "/bin/u2000",
                &["/bin/u2000".into()],
            )
            .unwrap();
        u2000
            .set_cred(u2000_vpid, 2000, 2000, 2000, 2000, 2000, 2000)
            .unwrap();

        // Isolated descendant in new user_ns + pid_ns + net_ns.
        let mut iso = crate::client::ContainerClient::connect(&sock).unwrap();
        let iso_vpid = iso
            .register_process(
                9804,
                Some(init_vpid),
                CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET,
                "iso",
                "/bin/iso",
                &["/bin/iso".into()],
            )
            .unwrap();

        // --- Bug #4: OP_EVDEV_OPEN / OP_EVDEV_INJECT / EVIOCGRAB ---
        assert_eq!(u1000.evdev_open(EvdevKind::Keyboard).err(), Some(-libc::EPERM));
        assert_eq!(iso.evdev_open(EvdevKind::Keyboard).err(), Some(-libc::EPERM));
        assert_eq!(u1000.evdev_inject_key(28, true), Err(-libc::EPERM));
        assert_eq!(iso.evdev_inject_key(28, true), Err(-libc::EPERM));
        // Root PID 1 (logind) can open and transfer keyboard to u1000 compositor,
        // but u1000 still CANNOT call EVIOCGRAB or OP_EVDEV_INJECT on it!
        let (kbd_id, _kw, kxfer) = init.evdev_open(EvdevKind::Keyboard).unwrap();
        let (_kind, _u_kw) = u1000
            .evdev_attach_with_fd(kbd_id, kxfer.as_raw_fd())
            .unwrap();
        assert_eq!(
            u1000.evdev_ioctl(kbd_id, EVIOCGRAB, &1i32.to_le_bytes(), 0),
            Err(-libc::EPERM)
        );
        assert_eq!(u1000.evdev_inject_key(28, true), Err(-libc::EPERM));
        // Root owner can grab and inject cleanly.
        init.evdev_ioctl(kbd_id, EVIOCGRAB, &1i32.to_le_bytes(), 0)
            .unwrap();
        init.evdev_ioctl(kbd_id, EVIOCGRAB, &0i32.to_le_bytes(), 0)
            .unwrap();
        init.evdev_inject_key(28, true).unwrap();
        u1000.evdev_close(kbd_id).unwrap();
        init.evdev_close(kbd_id).unwrap();

        // --- Bug #5: OP_SECCOMP_META monotonicity ---
        u1000.update_seccomp_meta(u1000_vpid, true, 2, 1).unwrap();
        assert_eq!(
            u1000.update_seccomp_meta(u1000_vpid, false, 2, 1),
            Err(-libc::EPERM)
        );
        assert_eq!(
            u1000.update_seccomp_meta(u1000_vpid, true, 0, 0),
            Err(-libc::EPERM)
        );
        assert_eq!(
            u1000.update_seccomp_meta(u1000_vpid, true, 2, 0),
            Err(-libc::EPERM)
        );
        let status = String::from_utf8(u1000.proc_read(u1000_vpid, "/proc/self/status").unwrap())
            .unwrap();
        assert!(status.contains("NoNewPrivs:\t1\n"));
        assert!(status.contains("Seccomp:\t2\n"));
        assert!(status.contains("Seccomp_filters:\t1\n"));

        // --- Bug #6: OP_BINDER_SET_CONTEXT_MGR / _V2 privilege ---
        let (u_cid, _uw) = u1000
            .binder_open_v2(BinderDomain::Binder, u1000_vpid)
            .unwrap();
        assert_eq!(
            u1000.binder_set_context_mgr_v2(BinderDomain::Binder, u_cid, u1000_vpid),
            Err(-libc::EPERM)
        );
        // Spoofing wire vpid=1 must still be rejected.
        assert_eq!(
            u1000.binder_set_context_mgr_v2(BinderDomain::Binder, u_cid, init_vpid),
            Err(-libc::EPERM)
        );
        let _u_v1 = u1000
            .binder_open(BinderDomain::HwBinder, u1000_vpid)
            .unwrap();
        assert_eq!(
            u1000.binder_set_context_mgr(BinderDomain::HwBinder, u1000_vpid),
            Err(-libc::EPERM)
        );
        // Isolated CLONE_NEWUSER/CLONE_NEWPID containers are blocked from opening
        // the initial-ns Binder domain altogether (-EPERM).
        assert_eq!(
            iso.binder_open_v2(BinderDomain::Binder, iso_vpid).err(),
            Some(-libc::EPERM)
        );
        // Initial-userns root succeeds cleanly.
        let (init_cid, _inw) = init
            .binder_open_v2(BinderDomain::Binder, init_vpid)
            .unwrap();
        init.binder_set_context_mgr_v2(BinderDomain::Binder, init_cid, init_vpid)
            .unwrap();
        init.binder_close_v2(BinderDomain::Binder, init_cid).unwrap();
        u1000.binder_close_v2(BinderDomain::Binder, u_cid).unwrap();
        u1000.binder_close(BinderDomain::HwBinder, u1000_vpid).unwrap();

        // --- Bug #7: OP_DRM_OPEN & OP_DRM_IOCTL auth ---
        // Unprivileged uid=1000 and CLONE_NEWUSER cannot open primary card0 (even spoofing uid=0, pid=1).
        assert_eq!(
            u1000.drm_open(DrmNodeKind::Primary, 0, 1).err(),
            Some(-libc::EACCES)
        );
        assert_eq!(
            iso.drm_open(DrmNodeKind::Primary, 0, 1).err(),
            Some(-libc::EACCES)
        );
        // Render node renderD128 stays open to all users, but SET_MASTER/DROP_MASTER are rejected.
        let (rfh, _rw, _rx) = u1000.drm_open(DrmNodeKind::Render, 0, 1).unwrap();
        assert_eq!(
            u1000
                .drm_ioctl(rfh, 0, 1, drm_ioc(0, DRM_SET_MASTER, 0), 0, 0, &[], &[], None)
                .err(),
            Some(-libc::EACCES)
        );
        u1000.drm_close(rfh).unwrap();
        // Root opens card0 and transfers it to u1000: u1000 STILL cannot call DROP_MASTER/SET_MASTER.
        let (pfh, _pw, pxfer) = init.drm_open(DrmNodeKind::Primary, 0, 1).unwrap();
        let (_k, _upw) = u1000.drm_attach_with_fd(pfh, pxfer.as_raw_fd()).unwrap();
        assert_eq!(
            u1000
                .drm_ioctl(pfh, 0, 1, drm_ioc(0, DRM_DROP_MASTER, 0), 0, 0, &[], &[], None)
                .err(),
            Some(-libc::EACCES)
        );
        assert_eq!(
            u1000
                .drm_ioctl(pfh, 0, 1, drm_ioc(0, DRM_SET_MASTER, 0), 0, 0, &[], &[], None)
                .err(),
            Some(-libc::EACCES)
        );
        // Root CAN drop and re-acquire master cleanly.
        init.drm_ioctl(pfh, 0, 1, drm_ioc(0, DRM_DROP_MASTER, 0), 0, 0, &[], &[], None)
            .unwrap();
        init.drm_ioctl(pfh, 0, 1, drm_ioc(0, DRM_SET_MASTER, 0), 0, 0, &[], &[], None)
            .unwrap();
        u1000.drm_close(pfh).unwrap();
        init.drm_close(pfh).unwrap();

        // --- Bug #8: Route net_ns isolation & /proc + cgroup + subreaper + peer_cred isolation ---
        let (r_root, w_root) = UnixDatagram::pair().unwrap();
        r_root.set_nonblocking(true).unwrap();
        let (r_iso, w_iso) = UnixDatagram::pair().unwrap();
        r_iso.set_nonblocking(true).unwrap();
        init.route_subscribe(0, RTMGRP_IPV4_IFADDR, Some(w_root.as_raw_fd()))
            .unwrap();
        iso.route_subscribe(0, RTMGRP_IPV4_IFADDR, Some(w_iso.as_raw_fd()))
            .unwrap();
        let valid_nl = [20u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 24, 0, 0];
        assert_eq!(
            init.route_broadcast(RTMGRP_IPV4_IFADDR, &valid_nl).unwrap(),
            1
        );
        let mut buf = [0u8; 64];
        assert_eq!(r_root.recv(&mut buf).unwrap(), valid_nl.len());
        assert!(
            r_iso.recv(&mut buf).is_err(),
            "isolated net_ns subscriber must NOT receive root net_ns route broadcasts"
        );

        // PID-ns isolation across OP_PROC_READDIR, OP_PROC_READ, OP_PROC_READLINK,
        // OP_GET_SUBREAPER, OP_GET_PEER_CRED, OP_CGROUP_READ, OP_CGROUP_WATCH.
        let iso_proc_names: Vec<String> = iso
            .proc_readdir("/proc")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(iso_proc_names.contains(&iso_vpid.to_string()));
        assert!(!iso_proc_names.contains(&init_vpid.to_string()));
        assert!(!iso_proc_names.contains(&u1000_vpid.to_string()));
        assert_eq!(
            iso.proc_read(iso_vpid, &format!("/proc/{init_vpid}/status")),
            Err(-libc::ENOENT)
        );
        assert_eq!(
            iso.proc_readlink(iso_vpid, &format!("/proc/{init_vpid}/exe")),
            Err(-libc::ENOENT)
        );
        assert_eq!(iso.get_subreaper(init_vpid), Err(-libc::ESRCH));
        assert_eq!(iso.get_peer_cred(self_pid), Err(-libc::ESRCH));
        assert_eq!(iso.get_peer_cred(9804).unwrap().0, iso_vpid);

        let iso_cg_procs = String::from_utf8(iso.cgroup_read("/cgroup.procs").unwrap()).unwrap();
        let cg_pids: Vec<i32> = iso_cg_procs
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect();
        assert!(cg_pids.contains(&iso_vpid));
        assert!(!cg_pids.contains(&init_vpid));
        assert!(!cg_pids.contains(&u1000_vpid));
        assert_eq!(iso.cgroup_watch("/").err(), Some(-libc::EPERM));
        assert_eq!(u1000.cgroup_watch("/").err(), Some(-libc::EPERM));

        // Cross-UID ptrace_may_access on /proc/<pid>/{environ,exe} within same pid_ns.
        assert_eq!(
            u1000.proc_read(u1000_vpid, &format!("/proc/{u2000_vpid}/environ")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            u1000.proc_readlink(u1000_vpid, &format!("/proc/{u2000_vpid}/exe")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            u1000.proc_read(u1000_vpid, &format!("/proc/{init_vpid}/environ")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            u1000.proc_readlink(u1000_vpid, &format!("/proc/{init_vpid}/exe")),
            Err(-libc::EACCES)
        );
        assert!(u1000.proc_read(u1000_vpid, &format!("/proc/{u2000_vpid}/comm")).is_ok());
        assert!(init.proc_read(init_vpid, &format!("/proc/{u2000_vpid}/environ")).is_ok());

        drop(iso);
        drop(u2000);
        drop(u1000);
        drop(init);
        daemon.stop();

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wave96_cgroup_delegation_root_siblings_reserve_vpid1_and_watch_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-w96-cg-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("cg.mgr.sock");
        let daemon = ContainerDaemon::spawn("w96-cg".into(), sock.clone()).unwrap();

        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(71_001, None, 0, "systemd", "/sbin/init", &[])
            .unwrap();
        assert_eq!(init_vpid, 1);

        // PID 1 creates /user.slice/user-1000.slice/user@1000.service and /system.slice.
        init.cgroup_mkdir("/system.slice").unwrap();
        init.cgroup_mkdir("/user.slice").unwrap();
        init.cgroup_mkdir("/user.slice/user-1000.slice").unwrap();
        init.cgroup_mkdir("/user.slice/user-1000.slice/user@1000.service")
            .unwrap();
        init.cgroup_mkdir("/user.slice/user-2000.slice").unwrap();

        // Delegated systemd --user (uid=1000) manages its own subtree and moves same-UID sibling.
        let mut user_mgr = crate::client::ContainerClient::connect(&sock).unwrap();
        let um_vpid = user_mgr
            .register_process(71_002, None, 0, "systemd", "/usr/lib/systemd/systemd", &[])
            .unwrap();
        user_mgr
            .set_cred(um_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        init.cgroup_write(
            init_vpid,
            "/user.slice/user-1000.slice/user@1000.service/cgroup.procs",
            format!("{um_vpid}\n").as_bytes(),
        )
        .unwrap();

        let mut user_app = crate::client::ContainerClient::connect(&sock).unwrap();
        let ua_vpid = user_app
            .register_process(71_003, None, 0, "kwin", "/usr/bin/kwin_wayland", &[])
            .unwrap();
        user_app
            .set_cred(ua_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        init.cgroup_write(
            init_vpid,
            "/user.slice/user-1000.slice/user@1000.service/cgroup.procs",
            format!("{ua_vpid}\n").as_bytes(),
        )
        .unwrap();

        // systemd --user creates app.slice and moves sibling ua_vpid into it.
        user_mgr
            .cgroup_mkdir("/user.slice/user-1000.slice/user@1000.service/app.slice")
            .unwrap();
        user_mgr
            .cgroup_write(
                um_vpid,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/cgroup.procs",
                format!("{ua_vpid}\n").as_bytes(),
            )
            .unwrap();
        // Unprivileged uid=1000 STILL cannot touch /, /system.slice, or user-2000.slice.
        assert_eq!(user_mgr.cgroup_mkdir("/rogue"), Err(-libc::EPERM));
        assert_eq!(
            user_mgr.cgroup_write(um_vpid, "/system.slice/pids.max", b"5"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            user_mgr.cgroup_mkdir("/user.slice/user-2000.slice/evil"),
            Err(-libc::EPERM)
        );

        // Podman (root) creates /machine.slice/libpod_parent and exits; sibling root crun
        // can still write cgroup.procs, cgroup.kill (returning host_kills), and rmdir!
        init.cgroup_mkdir("/machine.slice").unwrap();
        let mut podman = crate::client::ContainerClient::connect(&sock).unwrap();
        let pod_vpid = podman
            .register_process(71_004, None, 0, "podman", "/usr/bin/podman", &[])
            .unwrap();
        podman
            .cgroup_mkdir("/machine.slice/libpod_parent")
            .unwrap();
        podman.process_exit(pod_vpid, 0).unwrap();
        drop(podman);

        let mut crun = crate::client::ContainerClient::connect(&sock).unwrap();
        let crun_vpid = crun
            .register_process(71_005, None, 0, "crun", "/usr/bin/crun", &[])
            .unwrap();
        let mut ctr_proc = crate::client::ContainerClient::connect(&sock).unwrap();
        let ctr_vpid = ctr_proc
            .register_process(71_006, None, 0, "sh", "/bin/sh", &[])
            .unwrap();
        crun.cgroup_write(
            crun_vpid,
            "/machine.slice/libpod_parent/cgroup.procs",
            format!("{ctr_vpid}\n").as_bytes(),
        )
        .unwrap();
        let kills = crun
            .cgroup_write(crun_vpid, "/machine.slice/libpod_parent/cgroup.kill", b"1")
            .unwrap();
        assert_eq!(kills, vec![71_006]);
        ctr_proc.process_exit(ctr_vpid, 9).unwrap();
        drop(ctr_proc);
        crun.cgroup_rmdir("/machine.slice/libpod_parent").unwrap();

        // OP_CGROUP_WATCH disconnect cleanup: dropping the watcher client removes its entry immediately.
        {
            let mut watcher_client = crate::client::ContainerClient::connect(&sock).unwrap();
            let _wvpid = watcher_client
                .register_process(71_007, None, 0, "watch", "/bin/true", &[])
                .unwrap();
            let _wfd = watcher_client.cgroup_watch("/machine.slice").unwrap();
            assert_eq!(daemon.inner.lock().unwrap().watchers.len(), 1);
            // Drop both client connection and keep _wfd briefly inside block, then drop client.
            drop(watcher_client);
            for _ in 0..50 {
                if daemon.inner.lock().unwrap().watchers.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                daemon.inner.lock().unwrap().watchers.len(),
                0,
                "disconnected client's cgroup watchers must be pruned immediately"
            );
        }

        drop(crun);
        drop(user_app);
        drop(user_mgr);
        drop(init);
        daemon.stop();

        // Lazy /user.slice and /user.slice/user-<native_uid>.slice creation + --reserve-vpid1 cgroup.kill.
        let sock2 = dir.join("cg-lazy.mgr.sock");
        let daemon2 = ContainerDaemon::spawn_with_options(
            "w96-lazy".into(),
            sock2.clone(),
            HostExecConfig::default(),
            true,
        )
        .unwrap();
        let native_uid = wc_unix_ipc::current_euid();
        let mut root_v2 = crate::client::ContainerClient::connect(&sock2).unwrap();
        let v2 = root_v2
            .register_process(71_101, None, 0, "systemd", "/sbin/init", &[])
            .unwrap();
        assert_eq!(v2, 2);

        if native_uid != 0 {
            let mut rootless = crate::client::ContainerClient::connect(&sock2).unwrap();
            let rl_vpid = rootless
                .register_process(71_102, None, 0, "systemd", "/usr/lib/systemd/systemd", &[])
                .unwrap();
            rootless
                .set_cred(
                    rl_vpid,
                    native_uid,
                    native_uid,
                    native_uid,
                    native_uid,
                    native_uid,
                    native_uid,
                )
                .unwrap();
            rootless.cgroup_mkdir("/user.slice").unwrap();
            let my_slice = format!("/user.slice/user-{native_uid}.slice");
            rootless.cgroup_mkdir(&my_slice).unwrap();
            rootless
                .cgroup_mkdir(&format!("{my_slice}/app.slice"))
                .unwrap();
            // Root `/` and foreign slice stay -EPERM.
            assert_eq!(rootless.cgroup_mkdir("/rogue"), Err(-libc::EPERM));
            assert_eq!(
                rootless.cgroup_mkdir(&format!("/user.slice/user-{}.slice", native_uid + 1)),
                Err(-libc::EPERM)
            );
            drop(rootless);
        }

        // --reserve-vpid1 (vpid=2 initial-userns root) can freeze/kill cgroup subtrees.
        root_v2.cgroup_mkdir("/apps.slice").unwrap();
        root_v2
            .cgroup_write(v2, "/apps.slice/cgroup.freeze", b"1")
            .unwrap();
        root_v2
            .cgroup_write(v2, "/apps.slice/cgroup.kill", b"1")
            .unwrap();
        drop(root_v2);
        daemon2.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wave96_resolve_pid_allows_logind_root_and_same_uid_siblings_while_enforcing_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-w96-rpid-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("rpid.mgr.sock");
        let daemon = ContainerDaemon::spawn("w96-rpid".into(), sock.clone()).unwrap();

        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(72_001, None, 0, "systemd", "/sbin/init", &[])
            .unwrap();
        let mut logind = crate::client::ContainerClient::connect(&sock).unwrap();
        let logind_vpid = logind
            .register_process(72_002, None, 0, "systemd-logind", "/usr/lib/systemd/systemd-logind", &[])
            .unwrap();
        let mut session_a = crate::client::ContainerClient::connect(&sock).unwrap();
        let sa_vpid = session_a
            .register_process(72_003, None, 0, "plasma", "/usr/bin/startplasma", &[])
            .unwrap();
        session_a
            .set_cred(sa_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let mut session_b = crate::client::ContainerClient::connect(&sock).unwrap();
        let sb_vpid = session_b
            .register_process(72_004, None, 0, "kwin", "/usr/bin/kwin_wayland", &[])
            .unwrap();
        session_b
            .set_cred(sb_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let mut other_user = crate::client::ContainerClient::connect(&sock).unwrap();
        let ou_vpid = other_user
            .register_process(72_005, None, 0, "other", "/bin/sh", &[])
            .unwrap();
        other_user
            .set_cred(ou_vpid, 2000, 2000, 2000, 2000, 2000, 2000)
            .unwrap();
        let mut iso = crate::client::ContainerClient::connect(&sock).unwrap();
        let iso_vpid = iso
            .register_process(
                72_006,
                None,
                crate::ns::CLONE_NEWPID,
                "iso",
                "/bin/sh",
                &[],
            )
            .unwrap();

        // systemd-logind (root sibling) resolves session leader (fixes CreateSession EUNATCH).
        assert_eq!(logind.resolve_host_pid(sa_vpid).unwrap(), 72_003);
        assert_eq!(logind.resolve_host_pid(init_vpid).unwrap(), 72_001);
        assert_eq!(logind.resolve_host_pid(iso_vpid).unwrap(), 72_006);
        assert!(logind_vpid > init_vpid);

        // Same-UID siblings resolve each other.
        assert_eq!(session_a.resolve_host_pid(sb_vpid).unwrap(), 72_004);
        assert_eq!(session_b.resolve_host_pid(sa_vpid).unwrap(), 72_003);

        // Unprivileged uid=1000 CANNOT resolve root or uid=2000 (-EPERM).
        assert_eq!(session_a.resolve_host_pid(init_vpid), Err(-libc::EPERM));
        assert_eq!(session_a.resolve_host_pid(logind_vpid), Err(-libc::EPERM));
        assert_eq!(session_a.resolve_host_pid(ou_vpid), Err(-libc::EPERM));

        // Child PID namespace process gets -ESRCH for outer PID namespace processes.
        assert_eq!(iso.resolve_host_pid(init_vpid), Err(-libc::ESRCH));
        assert_eq!(iso.resolve_host_pid(sa_vpid), Err(-libc::ESRCH));
        assert_eq!(iso.resolve_host_pid(iso_vpid).unwrap(), 72_006);

        drop(iso);
        drop(other_user);
        drop(session_b);
        drop(session_a);
        drop(logind);
        drop(init);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wave96_bind_roots_seed_sock_parent_nix_store_and_extra_roots() {
        let work_dir = std::env::temp_dir().join(format!(
            "wc-mgr-w96-lepton-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let sock_dir = work_dir.join("sock");
        let data_dir = work_dir.join("data");
        let extra_root = std::env::temp_dir().join(format!(
            "wc-mgr-w96-extra-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&extra_root).unwrap();

        let sock = sock_dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn_with_options_and_auth(
            "w96-bind".into(),
            sock.clone(),
            HostExecConfig::default(),
            false,
            vec![extra_root.clone()],
            Arc::new(RwLock::new(ContainerProcAuth::default())),
        )
        .unwrap();

        {
            let guard = daemon.inner.lock().unwrap();
            let roots = &guard.state.allowed_bind_roots;
            let canon_work = std::fs::canonicalize(&work_dir).unwrap();
            let canon_extra = std::fs::canonicalize(&extra_root).unwrap();
            assert!(
                roots.contains(&canon_work),
                "sock/ parent $work must be seeded: {roots:?}"
            );
            assert!(
                roots.contains(&canon_extra),
                "extra --allow-bind-root must be seeded: {roots:?}"
            );
            assert!(
                roots
                    .iter()
                    .any(|r| r.to_string_lossy() == "/nix/store"
                        || r.to_string_lossy().ends_with("/nix/store")),
                "/nix/store must be seeded: {roots:?}"
            );
        }

        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let p1 = init
            .register_process(73_001, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        // Mount propagation (MS_PRIVATE) succeeds cleanly over OP_MOUNT.
        init.mount(p1, "", "/", "propagation", "rprivate").unwrap();
        // Binding inside $work/data and extra_root succeeds while /etc/passwd is still rejected.
        init.mount(
            p1,
            "/src",
            "/mnt/workdata",
            "bind",
            &data_dir.to_string_lossy(),
        )
        .unwrap();
        init.mount(
            p1,
            "/src",
            "/mnt/extra",
            "bind",
            &extra_root.to_string_lossy(),
        )
        .unwrap();
        assert_eq!(
            init.mount(p1, "/src", "/mnt/etc", "bind", "/etc/passwd"),
            Err(-libc::EPERM)
        );

        drop(init);
        daemon.stop();
        let _ = std::fs::remove_dir_all(&work_dir);
        let _ = std::fs::remove_dir_all(&extra_root);
    }

    #[test]
    fn p1_4_macos_launch_app_sandboxed_fails_closed_and_unrestricted_allowlist() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-p14-app-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sandboxed_decision = HostExecDecision::AllowSandboxed {
            sbpl: "(version 1)(deny default)".into(),
            rlimits: HostExecRlimits::default(),
        };

        // 1. Crafted `.app` without CFBundleExecutable MUST fail closed (-EPERM) under Sandboxed.
        let no_exe_app = dir.join("NoExe.app");
        std::fs::create_dir_all(no_exe_app.join("Contents")).unwrap();
        assert_eq!(
            validate_macos_app_bundle_and_exec(&no_exe_app, String::new(), &sandboxed_decision, &[])
                .err(),
            Some(-libc::EPERM)
        );

        // 2. `.app` whose Contents/MacOS/<exe> symlinks outside the bundle MUST fail (-EPERM).
        let escape_app = dir.join("Escape.app");
        std::fs::create_dir_all(escape_app.join("Contents/MacOS")).unwrap();
        std::fs::write(
            escape_app.join("Contents/Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.test.escape</string>
  <key>CFBundleExecutable</key><string>run</string>
</dict></plist>"#,
        )
        .unwrap();
        let outside_bin = dir.join("outside.sh");
        std::fs::write(&outside_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&outside_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside_bin, escape_app.join("Contents/MacOS/run")).unwrap();
        assert_eq!(
            validate_macos_app_bundle_and_exec(&escape_app, String::new(), &sandboxed_decision, &[])
                .err(),
            Some(-libc::EPERM)
        );

        // 3. Symlink `.app` whose canonical target does not end with `.app` MUST fail (-EPERM).
        let plain_dir = dir.join("not_a_bundle");
        std::fs::create_dir_all(&plain_dir).unwrap();
        let fake_app_link = dir.join("Fake.app");
        symlink(&plain_dir, &fake_app_link).unwrap();
        assert_eq!(
            validate_macos_app_bundle_and_exec(
                &fake_app_link,
                String::new(),
                &sandboxed_decision,
                &[],
            )
            .err(),
            Some(-libc::EPERM)
        );

        // 4. Legitimate `.app` with executable inside Contents/MacOS/ succeeds under Sandboxed.
        let good_app = dir.join("Good.app");
        std::fs::create_dir_all(good_app.join("Contents/MacOS")).unwrap();
        std::fs::write(
            good_app.join("Contents/Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.test.good</string>
  <key>CFBundleExecutable</key><string>good-bin</string>
</dict></plist>"#,
        )
        .unwrap();
        let good_bin = good_app.join("Contents/MacOS/good-bin");
        std::fs::write(&good_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&good_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let res = validate_macos_app_bundle_and_exec(
            &good_app,
            String::new(),
            &sandboxed_decision,
            &[],
        )
        .unwrap();
        assert!(matches!(res, ValidatedMacAppLaunch::Direct { .. }));

        // 5. Unrestricted canonical allowlist includes /nix/store/ and /System/Cryptexes/...
        // and rejects untrusted temp bundles unless in bind_mounts.
        assert!(is_unrestricted_app_path_allowed(
            Path::new("/nix/store/abc123-firefox/Applications/Firefox.app"),
            &[],
        ));
        assert!(is_unrestricted_app_path_allowed(
            Path::new("/System/Cryptexes/App/System/Applications/Safari.app"),
            &[],
        ));
        assert!(is_unrestricted_app_path_allowed(
            Path::new("/Applications/TextEdit.app"),
            &[],
        ));
        assert!(!is_unrestricted_app_path_allowed(
            Path::new("/ApplicationsEvil/Bad.app"),
            &[],
        ));
        assert!(!is_unrestricted_app_path_allowed(&good_app, &[]));
        assert_eq!(
            validate_macos_app_bundle_and_exec(
                &good_app,
                String::new(),
                &HostExecDecision::AllowUnrestricted,
                &[],
            )
            .err(),
            Some(-libc::EPERM)
        );
        // Allowed when explicitly in bind_mounts.
        let binds = vec![HostBindMount {
            host_path: dir.to_string_lossy().into_owned(),
            container_path: "/apps".into(),
            read_only: true,
            no_exec: false,
        }];
        assert!(
            validate_macos_app_bundle_and_exec(
                &good_app,
                String::new(),
                &HostExecDecision::AllowUnrestricted,
                &binds,
            )
            .is_ok()
        );

        // 6. Bounded single reaper worker reaps children cleanly back to 0 active.
        if let Ok(child) = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
        {
            enqueue_macos_reap(child, None);
            for _ in 0..50 {
                if macos_reaper_active_count() == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(macos_reaper_active_count(), 0);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_5_op_pid_exists_enforces_pid_ns_visibility_without_host_pid_disclosure() {
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-pid-exists-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("pidexists.mgr.sock");
        let daemon = ContainerDaemon::spawn("pidexists".into(), sock.clone()).unwrap();

        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(91_000, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        assert_eq!(init_vpid, 1);

        let mut u1000 = crate::client::ContainerClient::connect(&sock).unwrap();
        let u1000_vpid = u1000
            .register_process(91_001, None, 0, "app", "/bin/app", &[])
            .unwrap();
        u1000
            .set_cred(u1000_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();

        let mut child_ns = crate::client::ContainerClient::connect(&sock).unwrap();
        let child_vpid = child_ns
            .register_process(
                91_002,
                None,
                crate::ns::CLONE_NEWPID,
                "iso",
                "/bin/iso",
                &[],
            )
            .unwrap();

        // Unprivileged uid=1000 gets -EPERM on OP_RESOLVE_PID(1) (no host PID leak),
        // yet OP_PID_EXISTS(1) returns Ok(true) because vpid 1 is in its PID namespace!
        assert_eq!(u1000.resolve_host_pid(init_vpid), Err(-libc::EPERM));
        assert_eq!(u1000.pid_exists(init_vpid), Ok(true));
        assert_eq!(u1000.pid_exists(u1000_vpid), Ok(true));
        assert_eq!(u1000.pid_exists(999_999), Err(-libc::ESRCH));
        assert_eq!(u1000.pid_exists(0), Err(-libc::ESRCH));
        assert_eq!(u1000.pid_exists(-5), Err(-libc::ESRCH));

        // Child in isolated CLONE_NEWPID cannot see parent or outer-namespace sibling!
        assert_eq!(child_ns.pid_exists(init_vpid), Err(-libc::ESRCH));
        assert_eq!(child_ns.pid_exists(u1000_vpid), Err(-libc::ESRCH));
        assert_eq!(child_ns.pid_exists(child_vpid), Ok(true));

        // Parent in outer PID ns sees descendant child_vpid until it exits.
        assert_eq!(init.pid_exists(child_vpid), Ok(true));
        child_ns.process_exit(child_vpid, 0).unwrap();
        assert_eq!(init.pid_exists(child_vpid), Err(-libc::ESRCH));

        drop(child_ns);
        drop(u1000);
        drop(init);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rc8_android_service_managers_uid1000_succeed_while_unpriv_and_userns_blocked() {
        use crate::binder::BinderDomain;
        use crate::ns::CLONE_NEWUSER;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-rc8-binder-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("rc8.mgr.sock");
        let daemon = ContainerDaemon::spawn("android".into(), sock.clone()).unwrap();

        let self_pid = std::process::id() as i32;
        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(self_pid, None, 0, "init", "/system/bin/init", &[])
            .unwrap();
        assert_eq!(init_vpid, 1);

        // 1. servicemanager spawned by init as AID_SYSTEM (uid=1000) succeeds on /dev/binder.
        let mut sm = crate::client::ContainerClient::connect(&sock).unwrap();
        let sm_vpid = sm
            .register_process(
                92_001,
                Some(init_vpid),
                0,
                "servicemanager",
                "/system/bin/servicemanager",
                &["/system/bin/servicemanager".into()],
            )
            .unwrap();
        sm.set_cred(sm_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let (sm_cid, _smw) = sm.binder_open_v2(BinderDomain::Binder, sm_vpid).unwrap();
        sm.binder_set_context_mgr_v2(BinderDomain::Binder, sm_cid, sm_vpid)
            .unwrap();

        // 2. hwservicemanager following real Android init fork -> setuid(1000) -> execve
        // with 15-char truncated Linux comm ("hwservicemanage") succeeds on /dev/hwbinder.
        let mut hwsm = crate::client::ContainerClient::connect(&sock).unwrap();
        let hwsm_vpid = hwsm
            .register_process(92_002, Some(init_vpid), 0, "init", "/system/bin/init", &[])
            .unwrap();
        hwsm.set_cred(hwsm_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        hwsm.update_exec(
            hwsm_vpid,
            "hwservicemanage",
            "/system/bin/hwservicemanager",
            &["/system/bin/hwservicemanager".into()],
        )
        .unwrap();
        let (hw_cid, _hww) = hwsm
            .binder_open_v2(BinderDomain::HwBinder, hwsm_vpid)
            .unwrap();
        hwsm.binder_set_context_mgr_v2(BinderDomain::HwBinder, hw_cid, hwsm_vpid)
            .unwrap();

        // 3. vndservicemanager under /vendor/bin/vndservicemanager as uid=1000 succeeds
        // on /dev/vndbinder (both V1 and V2).
        let mut vndsm = crate::client::ContainerClient::connect(&sock).unwrap();
        let vnd_vpid = vndsm
            .register_process(
                92_003,
                Some(init_vpid),
                0,
                "vndservicemanag",
                "/vendor/bin/vndservicemanager",
                &["/vendor/bin/vndservicemanager".into()],
            )
            .unwrap();
        vndsm
            .set_cred(vnd_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let _vnd_v1 = vndsm
            .binder_open(BinderDomain::VndBinder, vnd_vpid)
            .unwrap();
        vndsm
            .binder_set_context_mgr(BinderDomain::VndBinder, vnd_vpid)
            .unwrap();

        // 4. Arbitrary uid=1000 app or spoofed `/tmp/servicemanager` STILL gets -EPERM!
        let mut spoof = crate::client::ContainerClient::connect(&sock).unwrap();
        let spoof_vpid = spoof
            .register_process(
                92_004,
                Some(init_vpid),
                0,
                "servicemanager",
                "/tmp/servicemanager",
                &["/tmp/servicemanager".into()],
            )
            .unwrap();
        spoof
            .set_cred(spoof_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let (sp_cid, _spw) = spoof
            .binder_open_v2(BinderDomain::Binder, spoof_vpid)
            .unwrap();
        assert_eq!(
            spoof.binder_set_context_mgr_v2(BinderDomain::Binder, sp_cid, spoof_vpid),
            Err(-libc::EPERM)
        );

        // 5. Non-init descendant (e.g. app forked under zygote) with uid=1000 gets -EPERM.
        let mut zygote = crate::client::ContainerClient::connect(&sock).unwrap();
        let zygote_vpid = zygote
            .register_process(
                92_005,
                Some(init_vpid),
                0,
                "zygote64",
                "/system/bin/app_process64",
                &[],
            )
            .unwrap();
        let child_vpid = zygote
            .register_process(
                92_006,
                Some(zygote_vpid),
                0,
                "servicemanager",
                "/system/bin/servicemanager",
                &[],
            )
            .unwrap();
        zygote
            .set_cred(child_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let (ch_cid, _chw) = zygote
            .binder_open_v2(BinderDomain::Binder, child_vpid)
            .unwrap();
        assert_eq!(
            zygote.binder_set_context_mgr_v2(BinderDomain::Binder, ch_cid, child_vpid),
            Err(-libc::EPERM)
        );

        // 6. CLONE_NEWUSER process named `/system/bin/servicemanager` STILL gets -EPERM!
        let mut iso = crate::client::ContainerClient::connect(&sock).unwrap();
        let iso_vpid = iso
            .register_process(
                92_007,
                Some(init_vpid),
                CLONE_NEWUSER,
                "servicemanager",
                "/system/bin/servicemanager",
                &[],
            )
            .unwrap();
        assert_eq!(
            iso.binder_open_v2(BinderDomain::Binder, iso_vpid).err(),
            Some(-libc::EPERM)
        );

        drop(iso);
        drop(zygote);
        drop(spoof);
        drop(vndsm);
        drop(hwsm);
        drop(sm);
        drop(init);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rc9_evdev_inject_allows_waycompose_ui_test_and_host_helper_while_blocking_unpriv_guests() {
        use crate::evdev::EvdevKind;
        use crate::ns::{CLONE_NEWUSER, VirtualCred};

        // Part 1: Direct unit test of DaemonInner::can_evdev_inject across distinct host PIDs.
        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("gnome".into(), 501, 20, proc_auth);

        // Register init (vpid 1), desktop-session waycompose-ui-test (vcred=None, native uid 501),
        // unprivileged uid=1000 guest, and isolated CLONE_NEWUSER guest.
        let (init_vpid, _) = inner
            .state
            .register_process(80_001, None, "systemd".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (ui_test_vpid, _) = inner
            .state
            .register_process(
                80_002,
                Some(init_vpid),
                "python3".into(),
                "/usr/bin/python3".into(),
                vec![
                    "/usr/bin/python3".into(),
                    "/usr/share/waycompose/ui-test/suite.py".into(),
                ],
                0,
            )
            .unwrap();
        let (u1000_vpid, _) = inner
            .state
            .register_process(80_003, Some(init_vpid), "app".into(), "/bin/app".into(), vec![], 0)
            .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();
        let (iso_vpid, _) = inner
            .state
            .register_process(
                80_004,
                Some(init_vpid),
                "iso".into(),
                "/bin/iso".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        inner.sync_proc_auth();

        let empty = BTreeSet::new();
        let external_host_pid = 89_999;

        // (a) External host-side client (same SO_PEERCRED UID, not in host_to_vpid): ALLOWED.
        assert!(inner.can_evdev_inject(None, &empty, false, Some(external_host_pid), false));
        // (b) Guest waycompose-ui-test opening direct unregistered socket as desktop session user: ALLOWED.
        assert!(inner.can_evdev_inject(None, &empty, false, Some(80_002), false));
        // (c) Registered initial-userns root owning the evdev device: ALLOWED.
        assert!(inner.can_evdev_inject(Some(init_vpid), &empty, false, Some(80_001), true));
        // (d) Registered connection without owning the evdev device: BLOCKED.
        assert!(!inner.can_evdev_inject(Some(ui_test_vpid), &empty, false, Some(80_002), false));
        // (e) Unprivileged uid=1000 guest blocked BOTH on registered socket AND raw unregistered socket!
        assert!(!inner.can_evdev_inject(Some(u1000_vpid), &empty, false, Some(80_003), true));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(80_003), false));
        // (f) Isolated CLONE_NEWUSER guest blocked BOTH on registered socket AND raw unregistered socket!
        assert!(!inner.can_evdev_inject(Some(iso_vpid), &empty, false, Some(80_004), true));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(80_004), false));

        // Part 2: End-to-end click injection over real Unix socket while GNOME shell reads pointer.
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-rc9-evdev-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("wc-hl-gnome.mgr.sock");
        let daemon = ContainerDaemon::spawn("gnome".into(), sock.clone()).unwrap();

        let self_pid = std::process::id() as i32;
        let mut shell = crate::client::ContainerClient::connect(&sock).unwrap();
        let shell_vpid = shell
            .register_process(self_pid, None, 0, "gnome-shell", "/usr/bin/gnome-shell", &[])
            .unwrap();
        let (ptr_id, _pwake, _pxf) = shell.evdev_open(EvdevKind::Pointer).unwrap();

        // Direct unregistered EvdevInjector connection delivers abs motion + click to gnome-shell.
        let mut ui_test = crate::client::ContainerClient::connect(&sock).unwrap();
        ui_test.evdev_inject_abs_motion(16384, 16384).unwrap();
        ui_test.evdev_inject_button(0x110, true).unwrap();
        ui_test.evdev_inject_button(0x110, false).unwrap();
        let ptr_raw = shell.evdev_read(ptr_id, 24 * 12).unwrap();
        assert_eq!(ptr_raw.len(), 24 * 7);

        // Unprivileged uid=1000 registered guest remains rejected with -EPERM.
        let mut u1000 = crate::client::ContainerClient::connect(&sock).unwrap();
        let u1000_vpid = u1000
            .register_process(93_002, Some(shell_vpid), 0, "u1000", "/bin/u1000", &[])
            .unwrap();
        u1000
            .set_cred(u1000_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        assert_eq!(u1000.evdev_inject_abs_motion(100, 100), Err(-libc::EPERM));
        assert_eq!(u1000.evdev_inject_button(0x110, true), Err(-libc::EPERM));

        drop(u1000);
        drop(ui_test);
        drop(shell);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round12_defect1_op_register_blocks_exited_and_forked_container_root_escalation() {
        use crate::ns::{CLONE_NEWUSER, VirtualCred};

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r12-d1".into(), 501, 20, proc_auth);

        // Synthetic OS process tree:
        //   1 (host) -> 70_001 (init, vpid 1)
        //     -> 70_002 (u1000) -> 70_004 (unregistered fork child), 70_006 (post-exit child)
        //     -> 70_003 (CLONE_NEWUSER iso) -> 70_005 (unregistered fork child)
        //   1 (host) -> 79_001 (external host hl-exec)
        let mut parents = BTreeMap::new();
        parents.insert(70_001, 1);
        parents.insert(70_002, 70_001);
        parents.insert(70_003, 70_001);
        parents.insert(70_004, 70_002);
        parents.insert(70_005, 70_003);
        parents.insert(70_006, 70_002);
        parents.insert(79_001, 1);
        let live: BTreeSet<i32> = [70_001, 70_002, 70_003, 70_004, 70_005, 70_006, 79_001]
            .into_iter()
            .collect();
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some(live);

        let register_req = |inner: &mut DaemonInner,
                            conn_id: u64,
                            conn_vpid: &mut Option<i32>,
                            conn_vpids: &mut BTreeSet<i32>,
                            conn_had_exit: &mut bool,
                            peer_pid: i32,
                            host_pid: i32,
                            parent_vpid: i32,
                            clone_flags: u64,
                            comm: &str,
                            exe: &str|
         -> Result<i32, i32> {
            let mut enc = Encoder::new();
            enc.i32(host_pid);
            enc.i32(parent_vpid);
            enc.u64(clone_flags);
            enc.str(comm);
            enc.str(exe);
            enc.str_list(&[]);
            let payload = enc.finish();
            let mut dec = Decoder::new(&payload);
            let mut watchers = Vec::new();
            let (reply, _) = inner.handle_request(
                OP_REGISTER,
                &mut dec,
                Vec::new(),
                conn_id,
                conn_vpid,
                conn_vpids,
                conn_had_exit,
                &mut watchers,
                Some(peer_pid),
            )?;
            let mut rdec = Decoder::new(&reply);
            rdec.i32()
        };

        // Register init (vpid 1) from external host launcher.
        let mut init_cv = None;
        let mut init_set = BTreeSet::new();
        let mut init_exited = false;
        let init_vpid = register_req(
            &mut inner,
            1,
            &mut init_cv,
            &mut init_set,
            &mut init_exited,
            70_001,
            70_001,
            0,
            0,
            "init",
            "/sbin/init",
        )
        .unwrap();
        assert_eq!(init_vpid, 1);

        // Register u1000 under init and drop creds to uid=1000.
        let mut u_cv = None;
        let mut u_set = BTreeSet::new();
        let mut u_exited = false;
        let u1000_vpid = register_req(
            &mut inner,
            2,
            &mut u_cv,
            &mut u_set,
            &mut u_exited,
            70_002,
            70_002,
            init_vpid,
            0,
            "u1000",
            "/bin/app",
        )
        .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();

        // Register CLONE_NEWUSER iso under init.
        let mut iso_cv = None;
        let mut iso_set = BTreeSet::new();
        let mut iso_exited = false;
        let iso_vpid = register_req(
            &mut inner,
            3,
            &mut iso_cv,
            &mut iso_set,
            &mut iso_exited,
            70_003,
            70_003,
            init_vpid,
            CLONE_NEWUSER,
            "iso",
            "/bin/iso",
        )
        .unwrap();
        assert!(!inner.is_initial_userns_root(u1000_vpid));
        assert!(!inner.is_initial_userns_root(iso_vpid));

        // (a) Unregistered forked child of u1000 CANNOT escalate via parent_vpid=0.
        assert_eq!(
            register_req(
                &mut inner,
                4,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_004,
                70_004,
                0,
                0,
                "evil",
                "/bin/evil",
            ),
            Err(-libc::EPERM)
        );
        // (b) Unregistered forked child of CLONE_NEWUSER iso CANNOT escalate via parent_vpid=0.
        assert_eq!(
            register_req(
                &mut inner,
                5,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_005,
                70_005,
                0,
                0,
                "evil-iso",
                "/bin/evil",
            ),
            Err(-libc::EPERM)
        );
        // (c) Forked child of u1000 CANNOT skip its container parent to register under init (vpid 1).
        assert_eq!(
            register_req(
                &mut inner,
                6,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_004,
                70_004,
                init_vpid,
                0,
                "skip-parent",
                "/bin/evil",
            ),
            Err(-libc::EPERM)
        );
        // (d) Forked child of u1000 CAN legitimately register under its real parent u1000_vpid
        //     and inherits u1000's unprivileged creds.
        let child_vpid = register_req(
            &mut inner,
            7,
            &mut None,
            &mut BTreeSet::new(),
            &mut false,
            70_004,
            70_004,
            u1000_vpid,
            0,
            "legit-child",
            "/bin/app",
        )
        .unwrap();
        assert!(!inner.is_initial_userns_root(child_vpid));
        assert_eq!(inner.state.effective_uid(child_vpid), Some(1000));

        // (e) u1000 calls OP_EXIT while OS PID 70_002 stays alive: tombstoned!
        let mut exit_enc = Encoder::new();
        exit_enc.i32(u1000_vpid);
        exit_enc.i32(0);
        let exit_payload = exit_enc.finish();
        let mut exit_dec = Decoder::new(&exit_payload);
        inner
            .handle_request(
                OP_EXIT,
                &mut exit_dec,
                Vec::new(),
                2,
                &mut u_cv,
                &mut u_set,
                &mut u_exited,
                &mut Vec::new(),
                Some(70_002),
            )
            .unwrap();
        assert!(u_exited);
        assert!(inner.exited_host_pids.contains_key(&70_002));

        // Exited u1000 CANNOT re-register as root on the same connection OR a brand-new connection,
        // nor re-register under init (vpid 1).
        assert_eq!(
            register_req(
                &mut inner,
                2,
                &mut u_cv,
                &mut u_set,
                &mut u_exited,
                70_002,
                70_002,
                0,
                0,
                "pwn-same",
                "/bin/sh",
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            register_req(
                &mut inner,
                8,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_002,
                70_002,
                0,
                0,
                "pwn-new",
                "/bin/sh",
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            register_req(
                &mut inner,
                9,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_002,
                70_002,
                init_vpid,
                0,
                "pwn-init",
                "/bin/sh",
            ),
            Err(-libc::EPERM)
        );
        // A child forked from tombstoned u1000 ALSO cannot escalate via parent_vpid=0 or vpid=1.
        assert_eq!(
            register_req(
                &mut inner,
                10,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_006,
                70_006,
                0,
                0,
                "pwn-tomb-child",
                "/bin/sh",
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            register_req(
                &mut inner,
                11,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_006,
                70_006,
                init_vpid,
                0,
                "pwn-tomb-skip",
                "/bin/sh",
            ),
            Err(-libc::EPERM)
        );

        // (f) CLONE_NEWUSER iso calls OP_EXIT while alive -> tombstoned and blocked too.
        let mut iso_exit_enc = Encoder::new();
        iso_exit_enc.i32(iso_vpid);
        iso_exit_enc.i32(0);
        let iso_exit_payload = iso_exit_enc.finish();
        let mut iso_exit_dec = Decoder::new(&iso_exit_payload);
        inner
            .handle_request(
                OP_EXIT,
                &mut iso_exit_dec,
                Vec::new(),
                3,
                &mut iso_cv,
                &mut iso_set,
                &mut iso_exited,
                &mut Vec::new(),
                Some(70_003),
            )
            .unwrap();
        assert_eq!(
            register_req(
                &mut inner,
                12,
                &mut None,
                &mut BTreeSet::new(),
                &mut false,
                70_003,
                70_003,
                0,
                0,
                "pwn-iso",
                "/bin/sh",
            ),
            Err(-libc::EPERM)
        );

        // (g) Legitimate external host entry (hl-exec outside container OS tree) STILL SUCCEEDS.
        let ext_vpid = register_req(
            &mut inner,
            13,
            &mut None,
            &mut BTreeSet::new(),
            &mut false,
            79_001,
            79_001,
            0,
            0,
            "hl-exec",
            "/usr/bin/env",
        )
        .unwrap();
        assert!(inner.is_initial_userns_root(ext_vpid));
    }

    #[test]
    fn round12_defect2_evdev_inject_blocks_exited_and_unpriv_forked_children() {
        use crate::evdev::EvdevKind;
        use crate::ns::{CLONE_NEWUSER, VirtualCred};

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r12-d2".into(), 501, 20, proc_auth);

        // OS tree:
        //   1 -> 81_001 (init, root)
        //     -> 81_002 (ui_test, initial-userns root) -> 81_010 (unregistered a11y_driver.py)
        //     -> 81_003 (u1000) -> 81_011 (unregistered child)
        //     -> 81_004 (CLONE_NEWUSER iso) -> 81_012 (unregistered child)
        //   1 -> 89_998 (external host helper)
        let mut parents = BTreeMap::new();
        parents.insert(81_001, 1);
        parents.insert(81_002, 81_001);
        parents.insert(81_003, 81_001);
        parents.insert(81_004, 81_001);
        parents.insert(81_010, 81_002);
        parents.insert(81_011, 81_003);
        parents.insert(81_012, 81_004);
        parents.insert(89_998, 1);
        let live: BTreeSet<i32> = [
            81_001, 81_002, 81_003, 81_004, 81_010, 81_011, 81_012, 89_998,
        ]
        .into_iter()
        .collect();
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some(live);

        let (init_vpid, _) = inner
            .state
            .register_process(81_001, None, "systemd".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (ui_test_vpid, _) = inner
            .state
            .register_process(
                81_002,
                Some(init_vpid),
                "python3".into(),
                "/usr/bin/python3".into(),
                vec![],
                0,
            )
            .unwrap();
        let (u1000_vpid, _) = inner
            .state
            .register_process(81_003, Some(init_vpid), "app".into(), "/bin/app".into(), vec![], 0)
            .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();
        let (_iso_vpid, _) = inner
            .state
            .register_process(
                81_004,
                Some(init_vpid),
                "iso".into(),
                "/bin/iso".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        inner.sync_proc_auth();

        let empty = BTreeSet::new();
        // (a) Unregistered child of initial-userns root desktop session (a11y_driver.py): ALLOWED.
        assert!(inner.can_evdev_inject(None, &empty, false, Some(81_010), false));
        // (b) External host helper outside container process tree: ALLOWED.
        assert!(inner.can_evdev_inject(None, &empty, false, Some(89_998), false));
        // (c) Unregistered forked children of uid=1000 and CLONE_NEWUSER guests: BLOCKED!
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(81_011), false));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(81_012), false));

        // (d) u1000 calls OP_EXIT while alive: BOTH u1000 itself AND its forked child STAY BLOCKED!
        inner.exit_process_with_tombstone(u1000_vpid, 0).unwrap();
        inner.sync_proc_auth();
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(81_003), false));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(81_011), false));

        // (e) Even an initial-userns root process that called OP_EXIT while alive CANNOT inject!
        inner.exit_process_with_tombstone(ui_test_vpid, 0).unwrap();
        inner.sync_proc_auth();
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(81_002), false));

        // (f) End-to-end socket test: OP_EXIT on a connection immediately blocks
        //     subsequent OP_EVDEV_INJECT AND OP_REGISTER(None) on the same socket.
        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r12-d2-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r12-d2.mgr.sock");
        let daemon = ContainerDaemon::spawn("r12-d2".into(), sock.clone()).unwrap();

        let self_pid = std::process::id() as i32;
        let mut shell = crate::client::ContainerClient::connect(&sock).unwrap();
        let shell_vpid = shell
            .register_process(self_pid, None, 0, "gnome-shell", "/usr/bin/gnome-shell", &[])
            .unwrap();
        let (_ptr_id, _pw, _px) = shell.evdev_open(EvdevKind::Pointer).unwrap();

        let mut attacker = crate::client::ContainerClient::connect(&sock).unwrap();
        let att_vpid = attacker
            .register_process(94_001, Some(shell_vpid), 0, "u1000", "/bin/u1000", &[])
            .unwrap();
        attacker
            .set_cred(att_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        assert_eq!(attacker.evdev_inject_abs_motion(10, 10), Err(-libc::EPERM));
        attacker.process_exit(att_vpid, 0).unwrap();
        assert_eq!(attacker.evdev_inject_abs_motion(10, 10), Err(-libc::EPERM));
        assert_eq!(
            attacker.register_process(94_001, None, 0, "pwn", "/bin/sh", &[]),
            Err(-libc::EPERM)
        );

        drop(attacker);
        drop(shell);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round12_defect3_android_servicemanager_blocks_orphan_reparent_and_post_exec_spoof() {
        use crate::binder::BinderDomain;
        use crate::ns::CLONE_PARENT;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r12-d3-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r12-d3.mgr.sock");
        let daemon = ContainerDaemon::spawn("android-r12".into(), sock.clone()).unwrap();

        let self_pid = std::process::id() as i32;
        let mut init = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(self_pid, None, 0, "init", "/system/bin/init", &[])
            .unwrap();
        assert_eq!(init_vpid, 1);

        // (a) Double-fork orphan reparenting + OP_EXEC spoof MUST return -EPERM on /dev/vndbinder!
        let mut zygote = crate::client::ContainerClient::connect(&sock).unwrap();
        let zyg_vpid = zygote
            .register_process(
                95_001,
                Some(init_vpid),
                0,
                "zygote64",
                "/system/bin/app_process64",
                &[],
            )
            .unwrap();
        let mid_vpid = zygote
            .register_process(95_002, Some(zyg_vpid), 0, "mid", "/data/app/mid", &[])
            .unwrap();
        let orphan_vpid = zygote
            .register_process(95_003, Some(mid_vpid), 0, "evil", "/data/app/evil", &[])
            .unwrap();
        zygote
            .set_cred(orphan_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        // `mid` exits -> `orphan` is reparented to `vpid 1` (orphan.vppid == 1)!
        zygote.process_exit(mid_vpid, 0).unwrap();
        zygote
            .update_exec(
                orphan_vpid,
                "vndservicemanag",
                "/vendor/bin/vndservicemanager",
                &["/vendor/bin/vndservicemanager".into()],
            )
            .unwrap();
        let (o_cid, _ow) = zygote
            .binder_open_v2(BinderDomain::VndBinder, orphan_vpid)
            .unwrap();
        assert_eq!(
            zygote.binder_set_context_mgr_v2(BinderDomain::VndBinder, o_cid, orphan_vpid),
            Err(-libc::EPERM)
        );

        // (b) CLONE_PARENT from a child of init (so vppid == 1) MUST NOT forge init birth!
        let cp_vpid = zygote
            .register_process(
                95_004,
                Some(zyg_vpid),
                CLONE_PARENT,
                "vndservicemanag",
                "/vendor/bin/vndservicemanager",
                &[],
            )
            .unwrap();
        zygote
            .set_cred(cp_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let (cp_cid, _cpw) = zygote
            .binder_open_v2(BinderDomain::VndBinder, cp_vpid)
            .unwrap();
        assert_eq!(
            zygote.binder_set_context_mgr_v2(BinderDomain::VndBinder, cp_cid, cp_vpid),
            Err(-libc::EPERM)
        );

        // (c) Direct child of init that execs another binary first (e.g. /bin/sh)
        //     permanently loses service-manager eligibility even if it later spoofs OP_EXEC!
        let mut direct_spoof = crate::client::ContainerClient::connect(&sock).unwrap();
        let ds_vpid = direct_spoof
            .register_process(95_005, Some(init_vpid), 0, "init", "/system/bin/init", &[])
            .unwrap();
        direct_spoof
            .set_cred(ds_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        // Before any exec (still `/system/bin/init`), cannot claim context manager.
        let (ds_cid, _dsw) = direct_spoof
            .binder_open_v2(BinderDomain::VndBinder, ds_vpid)
            .unwrap();
        assert_eq!(
            direct_spoof.binder_set_context_mgr_v2(BinderDomain::VndBinder, ds_cid, ds_vpid),
            Err(-libc::EPERM)
        );
        // First exec into a non-service-manager binary permanently clears the latch.
        direct_spoof
            .update_exec(ds_vpid, "sh", "/system/bin/sh", &["/system/bin/sh".into()])
            .unwrap();
        // Subsequent spoofed OP_EXEC into `/vendor/bin/vndservicemanager` MUST STILL get -EPERM!
        direct_spoof
            .update_exec(
                ds_vpid,
                "vndservicemanag",
                "/vendor/bin/vndservicemanager",
                &["/vendor/bin/vndservicemanager".into()],
            )
            .unwrap();
        assert_eq!(
            direct_spoof.binder_set_context_mgr_v2(BinderDomain::VndBinder, ds_cid, ds_vpid),
            Err(-libc::EPERM)
        );

        // (d) Direct child of init registered directly as `/bin/sh` then spoofing OP_EXEC -> -EPERM!
        let mut sh_child = crate::client::ContainerClient::connect(&sock).unwrap();
        let sh_vpid = sh_child
            .register_process(95_006, Some(init_vpid), 0, "sh", "/bin/sh", &[])
            .unwrap();
        sh_child
            .set_cred(sh_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        sh_child
            .update_exec(
                sh_vpid,
                "vndservicemanag",
                "/vendor/bin/vndservicemanager",
                &[],
            )
            .unwrap();
        let (sh_cid, _shw) = sh_child
            .binder_open_v2(BinderDomain::VndBinder, sh_vpid)
            .unwrap();
        assert_eq!(
            sh_child.binder_set_context_mgr_v2(BinderDomain::VndBinder, sh_cid, sh_vpid),
            Err(-libc::EPERM)
        );

        // (e) Legitimate Android init -> fork -> setuid(1000) -> FIRST execve(vndservicemanager)
        //     still succeeds cleanly on `/dev/vndbinder`!
        let mut real_vnd = crate::client::ContainerClient::connect(&sock).unwrap();
        let rv_vpid = real_vnd
            .register_process(95_007, Some(init_vpid), 0, "init", "/system/bin/init", &[])
            .unwrap();
        real_vnd
            .set_cred(rv_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        real_vnd
            .update_exec(
                rv_vpid,
                "vndservicemanag",
                "/vendor/bin/vndservicemanager",
                &["/vendor/bin/vndservicemanager".into()],
            )
            .unwrap();
        let (rv_cid, _rvw) = real_vnd
            .binder_open_v2(BinderDomain::VndBinder, rv_vpid)
            .unwrap();
        real_vnd
            .binder_set_context_mgr_v2(BinderDomain::VndBinder, rv_cid, rv_vpid)
            .unwrap();

        drop(real_vnd);
        drop(sh_child);
        drop(direct_spoof);
        drop(zygote);
        drop(init);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn count_threads_with_prefix(prefix: &str) -> usize {
        let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| {
                std::fs::read_to_string(e.path().join("comm"))
                    .map(|c| c.trim().starts_with(prefix))
                    .unwrap_or(false)
            })
            .count()
    }

    #[test]
    fn wave_a3_reactor_512_concurrent_clients_low_threads_and_fast_shutdown() {
        use std::os::unix::net::UnixStream;
        let _ = wc_unix_ipc::raise_nofile_limit(8192);
        assert_eq!(MAX_MANAGER_CONNS, 4096);

        let dir = std::env::temp_dir().join(format!(
            "wc-a3-mgr-512-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("a3-512".into(), sock.clone()).unwrap();

        let mut clients = Vec::with_capacity(512);
        for _ in 0..512 {
            let mut c = crate::client::ContainerClient::connect(&sock).unwrap();
            assert_eq!(c.ping().unwrap(), "a3-512");
            clients.push(c);
        }

        // Every one of the 512 simultaneous live connections succeeds on a second RPC.
        for c in &mut clients {
            assert_eq!(c.ping().unwrap(), "a3-512");
        }

        // Reactor must NOT spawn per-connection threads (0 `wc-hl-client` threads).
        #[cfg(target_os = "linux")]
        {
            assert_eq!(count_threads_with_prefix("wc-hl-client"), 0);
            assert!(
                count_threads_with_prefix("wc-hl-mgr-") < 16,
                "expected < 16 manager reactor threads"
            );
        }

        // Verify stop() wakes the reactor and exits in < 100ms even with 512 live sockets.
        let stop_started = Instant::now();
        daemon.stop();
        assert!(
            stop_started.elapsed() < Duration::from_millis(100),
            "daemon.stop() took {:?} with 512 live connections",
            stop_started.elapsed()
        );
        // Existing clients immediately observe closed peer after stop().
        assert!(clients[0].ping().is_err());
        let _ = UnixStream::connect(&sock).is_err();
        drop(clients);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wave_a3_reactor_5s_slowloris_eviction_and_healthy_latency() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        assert_eq!(PARTIAL_FRAME_TIMEOUT, Duration::from_secs(5));

        let dir = std::env::temp_dir().join(format!(
            "wc-a3-mgr-slow-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("a3-slow".into(), sock.clone()).unwrap();

        // Persistent idle client sitting cleanly at a frame boundary must NOT be evicted.
        let mut idle_client = crate::client::ContainerClient::connect(&sock).unwrap();
        assert_eq!(idle_client.ping().unwrap(), "a3-slow");

        // 4 slowloris peers send 2 of 4 header bytes and stall.
        let mut stalled = Vec::new();
        for _ in 0..4 {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(&[0x20, 0x00]).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            stalled.push(s);
        }
        let stall_start = Instant::now();

        // Healthy client stays responsive (< 5ms avg latency) while slowloris peers stall.
        let mut healthy = crate::client::ContainerClient::connect(&sock).unwrap();
        let ping_start = Instant::now();
        for _ in 0..20 {
            assert_eq!(healthy.ping().unwrap(), "a3-slow");
        }
        let avg_latency = ping_start.elapsed() / 20;
        assert!(
            avg_latency < Duration::from_millis(5),
            "healthy client average latency {avg_latency:?} exceeded 5ms under slowloris load"
        );

        // All 4 slowloris peers must be evicted once the 5-second partial-frame timeout fires.
        for s in &mut stalled {
            let mut buf = [0u8; 1];
            let n = s.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "expected slowloris peer to receive EOF on eviction");
        }
        let elapsed = stall_start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_secs(8),
            "expected ~5s slowloris eviction, got {elapsed:?}"
        );

        // Persistent idle client at frame boundary must still be alive after 5s!
        assert_eq!(idle_client.ping().unwrap(), "a3-slow");

        drop(healthy);
        drop(idle_client);
        drop(stalled);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wave_a3_reactor_enforces_connection_cap_and_fast_timeout_recovery() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let dir = std::env::temp_dir().join(format!(
            "wc-a3-mgr-cap-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon =
            ContainerDaemon::spawn_with_limits("a3-cap".into(), sock.clone(), 4, Duration::from_millis(120))
                .unwrap();

        let mut stalled = Vec::new();
        for _ in 0..4 {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(&[0x10, 0x00]).unwrap();
            stalled.push(s);
        }
        thread::sleep(Duration::from_millis(30));

        // 5th client is rejected while all 4 slots are occupied.
        let mut rejected = crate::client::ContainerClient::connect(&sock).unwrap();
        assert!(rejected.ping().is_err());
        drop(rejected);

        // Once the 120ms timeout evicts the 4 slowloris peers, a fresh client succeeds.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut recovered = false;
        while Instant::now() < deadline {
            if let Ok(mut c) = crate::client::ContainerClient::connect(&sock)
                && c.ping().as_deref() == Ok("a3-cap")
            {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(recovered, "ContainerDaemon did not recover after slowloris eviction");

        drop(stalled);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round13_defect1_tombstone_saturation_recovers_lazily_across_all_auth_paths() {
        use crate::ns::VirtualCred;

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r13-d1".into(), 501, 20, Arc::clone(&proc_auth));

        let init_pid = 100_000;
        let u1000_pid = 100_001;
        let ext_pid = 299_999;
        let first_rogue_pid = 110_000;
        let rogue_count = MAX_EXITED_HOST_PIDS as i32;

        let mut parents = BTreeMap::new();
        parents.insert(init_pid, 1);
        parents.insert(u1000_pid, init_pid);
        parents.insert(ext_pid, 1);
        let mut live: BTreeSet<i32> = [init_pid, u1000_pid, ext_pid].into_iter().collect();
        for i in 0..rogue_count {
            let pid = first_rogue_pid + i;
            parents.insert(pid, u1000_pid);
            live.insert(pid);
        }
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some(live);

        let (init_vpid, _) = inner
            .state
            .register_process(init_pid, None, "systemd".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (u1000_vpid, _) = inner
            .state
            .register_process(
                u1000_pid,
                Some(init_vpid),
                "app".into(),
                "/bin/app".into(),
                vec![],
                0,
            )
            .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();

        // Fill table to capacity (without dropping any live unprivileged PID) and mark
        // normal non-overflow capacity pressure (`exited_host_pids_saturated = true`).
        let fill_to_cap = |inner: &mut DaemonInner, base_pid: i32| {
            for i in 0..rogue_count {
                let pid = base_pid + i;
                let (vp, _) = inner
                    .state
                    .register_process(
                        pid,
                        Some(u1000_vpid),
                        "rogue".into(),
                        "/bin/rogue".into(),
                        vec![],
                        0,
                    )
                    .unwrap();
                inner.exit_process_with_tombstone(vp, 0).unwrap();
                let _ = inner.state.wait_child(u1000_vpid, vp);
            }
            assert!(!inner.exited_host_pids_overflowed_unrecorded);
            inner.exited_host_pids_saturated = true;
            inner.sync_proc_auth();
        };

        let register_ext = |inner: &mut DaemonInner, conn_id: u64, host_pid: i32| {
            let mut enc = Encoder::new();
            enc.i32(host_pid);
            enc.i32(0);
            enc.u64(0);
            enc.str("ext-helper");
            enc.str("/usr/bin/env");
            enc.str_list(&[]);
            let payload = enc.finish();
            let mut dec = Decoder::new(&payload);
            let mut cv = None;
            let mut set = BTreeSet::new();
            let mut had_exit = false;
            inner
                .handle_request(
                    OP_REGISTER,
                    &mut dec,
                    Vec::new(),
                    conn_id,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(host_pid),
                )
                .map(|(body, _)| Decoder::new(&body).i32().unwrap())
        };

        // 1. At capacity with all rogue PIDs alive: both OP_REGISTER and can_evdev_inject
        //    fail closed while saturated.
        fill_to_cap(&mut inner, first_rogue_pid);
        assert!(inner.exited_host_pids_saturated);
        assert!(proc_auth.read().unwrap().exited_host_pids_saturated);
        let empty = BTreeSet::new();
        assert_eq!(register_ext(&mut inner, 10, ext_pid), Err(-libc::EPERM));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(ext_pid), false));

        // 2. Kill/reap all rogue PIDs WITHOUT calling OP_EXIT or prune_vpid_owners:
        //    OP_REGISTER(parent=0) must lazily prune, clear saturation, sync proc_auth, and succeed!
        for i in 0..rogue_count {
            inner
                .test_live_pids
                .as_mut()
                .unwrap()
                .remove(&(first_rogue_pid + i));
        }
        let ext_vpid = register_ext(&mut inner, 11, ext_pid).unwrap();
        assert!(ext_vpid > 0);
        assert!(!inner.exited_host_pids_saturated);
        assert!(!proc_auth.read().unwrap().exited_host_pids_saturated);

        // 3. Re-fill and kill again: verify can_evdev_inject ALSO lazily recovers directly.
        for i in 0..rogue_count {
            inner
                .test_live_pids
                .as_mut()
                .unwrap()
                .insert(first_rogue_pid + i);
        }
        fill_to_cap(&mut inner, first_rogue_pid);
        assert!(inner.exited_host_pids_saturated);
        assert!(proc_auth.read().unwrap().exited_host_pids_saturated);
        for i in 0..rogue_count {
            inner
                .test_live_pids
                .as_mut()
                .unwrap()
                .remove(&(first_rogue_pid + i));
        }
        let ext_pid2 = 299_998;
        inner.test_os_parents.as_mut().unwrap().insert(ext_pid2, 1);
        inner.test_live_pids.as_mut().unwrap().insert(ext_pid2);
        assert!(inner.can_evdev_inject(None, &empty, false, Some(ext_pid2), false));
        assert!(!inner.exited_host_pids_saturated);
        assert!(!proc_auth.read().unwrap().exited_host_pids_saturated);

        // 4. ContainerProcAuth::resolve_net_peer and prune_dead_exited_host_pids recovery
        //    when saturated with dead OS PID tombstones (no unrecorded overflow).
        let mut net_auth = ContainerProcAuth::default();
        for i in 0..MAX_EXITED_HOST_PIDS {
            net_auth.exited_host_pids.insert(
                4_000_000 + i as i32,
                ExitedHostPidInfo {
                    is_initial_userns_root: false,
                    start_time: Some(u64::MAX - i as u64),
                    seq: i as u64 + 1,
                },
            );
        }
        net_auth.exited_host_pids_saturated = true;
        assert!(matches!(
            net_auth.resolve_net_peer(4_100_000),
            NetPeerAuth::ExternalHost
        ));
        net_auth.prune_dead_exited_host_pids();
        assert!(net_auth.exited_host_pids.is_empty());
        assert!(!net_auth.exited_host_pids_saturated);
    }

    #[test]
    fn round14_defect1_tracked_pid_cap_and_sticky_overflow_latch_prevent_escape() {
        use crate::ns::VirtualCred;

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r14-d1".into(), 501, 20, Arc::clone(&proc_auth));

        let init_pid = 100_000;
        let u1000_pid = 100_001;
        let ext_pid = 299_999;
        let unpriv_budget = MAX_TRACKED_PIDS - ROOT_RESERVED_PID_SLOTS - 2;
        let first_rogue_pid = 110_000;

        let mut parents = BTreeMap::new();
        parents.insert(init_pid, 1);
        parents.insert(u1000_pid, init_pid);
        parents.insert(ext_pid, 1);
        let mut live: BTreeSet<i32> = [init_pid, u1000_pid, ext_pid].into_iter().collect();
        for i in 0..=(unpriv_budget as i32 + 2) {
            let pid = first_rogue_pid + i;
            parents.insert(pid, u1000_pid);
            live.insert(pid);
        }
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some(live);

        let (init_vpid, _) = inner
            .state
            .register_process(init_pid, None, "systemd".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (u1000_vpid, _) = inner
            .state
            .register_process(
                u1000_pid,
                Some(init_vpid),
                "app".into(),
                "/bin/app".into(),
                vec![],
                0,
            )
            .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();
        inner.vpid_owner_conn.insert(u1000_vpid, 1);
        inner.sync_proc_auth();

        let register_child = |inner: &mut DaemonInner, child_pid: i32| {
            let mut enc = Encoder::new();
            enc.i32(child_pid);
            enc.i32(u1000_vpid);
            enc.u64(0);
            enc.str("rogue");
            enc.str("/bin/rogue");
            enc.str_list(&[]);
            let payload = enc.finish();
            let mut dec = Decoder::new(&payload);
            let mut cv = Some(u1000_vpid);
            let mut set: BTreeSet<i32> = [u1000_vpid].into_iter().collect();
            let mut had_exit = false;
            inner
                .handle_request(
                    OP_REGISTER,
                    &mut dec,
                    Vec::new(),
                    1,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(child_pid),
                )
                .map(|(body, _)| Decoder::new(&body).i32().unwrap())
        };

        let exit_child = |inner: &mut DaemonInner, child_vpid: i32| {
            let mut enc = Encoder::new();
            enc.i32(child_vpid);
            enc.i32(0);
            let payload = enc.finish();
            let mut dec = Decoder::new(&payload);
            let mut cv = Some(u1000_vpid);
            let mut set: BTreeSet<i32> = [u1000_vpid, child_vpid].into_iter().collect();
            let mut had_exit = false;
            inner
                .handle_request(
                    OP_EXIT,
                    &mut dec,
                    Vec::new(),
                    1,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(u1000_pid),
                )
                .unwrap();
            let _ = inner.state.wait_child(u1000_vpid, child_vpid);
        };

        let register_ext = |inner: &mut DaemonInner, conn_id: u64, host_pid: i32| {
            let mut enc = Encoder::new();
            enc.i32(host_pid);
            enc.i32(0);
            enc.u64(0);
            enc.str("ext");
            enc.str("/usr/bin/env");
            enc.str_list(&[]);
            let payload = enc.finish();
            let mut dec = Decoder::new(&payload);
            let mut cv = None;
            let mut set = BTreeSet::new();
            let mut had_exit = false;
            inner
                .handle_request(
                    OP_REGISTER,
                    &mut dec,
                    Vec::new(),
                    conn_id,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(host_pid),
                )
                .map(|(body, _)| Decoder::new(&body).i32().unwrap())
        };

        // Part A: Protocol OP_REGISTER bounds unprivileged tracked PIDs cleanly with -EAGAIN
        // so ZERO live unprivileged PIDs are ever dropped unrecorded.
        for i in 0..unpriv_budget as i32 {
            let vp = register_child(&mut inner, first_rogue_pid + i).unwrap();
            exit_child(&mut inner, vp);
        }
        assert_eq!(inner.exited_host_pids.len(), unpriv_budget);
        assert!(!inner.exited_host_pids_overflowed_unrecorded);
        assert_eq!(
            register_child(&mut inner, first_rogue_pid + unpriv_budget as i32),
            Err(-libc::EAGAIN)
        );
        assert!(!inner.exited_host_pids_overflowed_unrecorded);

        // Reparent C_last outside u1000's OS tree (to PID 1) and kill C1:
        // C_last MUST remain tracked and blocked everywhere!
        let c1_pid = first_rogue_pid;
        let c_last_pid = first_rogue_pid + (unpriv_budget as i32 - 1);
        inner.test_os_parents.as_mut().unwrap().insert(c_last_pid, 1);
        inner.test_live_pids.as_mut().unwrap().remove(&c1_pid);
        inner.prune_dead_exited_host_pids();
        inner.sync_proc_auth();

        let empty = BTreeSet::new();
        assert_eq!(register_ext(&mut inner, 99, c_last_pid), Err(-libc::EPERM));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(c_last_pid), false));
        // Meanwhile an external host helper succeeds using reserved root headroom!
        assert!(inner.can_evdev_inject(None, &empty, false, Some(ext_pid), false));

        // Kill all remaining rogues -> 1st fresh registration uses C1's freed slot
        // without scanning, and the 2nd hits the cap, lazily prunes all dead
        // tombstones, and recovers full capacity cleanly.
        for i in 1..unpriv_budget as i32 {
            inner
                .test_live_pids
                .as_mut()
                .unwrap()
                .remove(&(first_rogue_pid + i));
        }
        let fresh_pid1 = first_rogue_pid + unpriv_budget as i32 + 1;
        let fresh_pid2 = first_rogue_pid + unpriv_budget as i32 + 2;
        inner.test_os_parents.as_mut().unwrap().insert(fresh_pid2, u1000_pid);
        inner.test_live_pids.as_mut().unwrap().insert(fresh_pid2);
        assert!(register_child(&mut inner, fresh_pid1).unwrap() > 0);
        assert!(register_child(&mut inner, fresh_pid2).unwrap() > 0);
        assert!(inner.exited_host_pids.is_empty());

        // Part B (Defense-in-depth): If record_exited_host_pid EVER drops a live unprivileged
        // PID unrecorded (e.g. bypassing OP_REGISTER), `exited_host_pids_overflowed_unrecorded`
        // latches monotonically and is NEVER cleared by partial pruning!
        let overflow_base = 300_000;
        let overflow_pid = overflow_base + MAX_EXITED_HOST_PIDS as i32;
        for i in 0..=(MAX_EXITED_HOST_PIDS as i32) {
            let pid = overflow_base + i;
            inner.test_os_parents.as_mut().unwrap().insert(pid, u1000_pid);
            inner.test_live_pids.as_mut().unwrap().insert(pid);
            let (vp, _) = inner
                .state
                .register_process(
                    pid,
                    Some(u1000_vpid),
                    "ov".into(),
                    "/bin/ov".into(),
                    vec![],
                    0,
                )
                .unwrap();
            inner.exit_process_with_tombstone(vp, 0).unwrap();
            let _ = inner.state.wait_child(u1000_vpid, vp);
        }
        inner.sync_proc_auth();
        assert!(inner.exited_host_pids_overflowed_unrecorded);
        assert!(proc_auth.read().unwrap().exited_host_pids_overflowed_unrecorded);

        // Reparent dropped overflow_pid outside u1000's OS tree (to PID 1) and kill ONLY 1
        // recorded tombstone so `exited_host_pids.len() == MAX_EXITED_HOST_PIDS - 1`.
        inner
            .test_os_parents
            .as_mut()
            .unwrap()
            .insert(overflow_pid, 1);
        inner.test_live_pids.as_mut().unwrap().remove(&overflow_base);
        inner.prune_dead_exited_host_pids();
        inner.sync_proc_auth();
        assert_eq!(inner.exited_host_pids.len(), MAX_EXITED_HOST_PIDS - 1);
        assert!(inner.exited_host_pids_overflowed_unrecorded);
        assert!(proc_auth.read().unwrap().exited_host_pids_overflowed_unrecorded);
        // Partial pruning MUST NOT allow the dropped overflow_pid to escape!
        assert_eq!(register_ext(&mut inner, 100, overflow_pid), Err(-libc::EPERM));
        assert!(!inner.can_evdev_inject(None, &empty, false, Some(overflow_pid), false));

        // ContainerProcAuth::prune_dead_exited_host_pids also NEVER clears the sticky latch.
        {
            let mut auth = proc_auth.write().unwrap();
            auth.prune_dead_exited_host_pids();
            assert!(auth.exited_host_pids_overflowed_unrecorded);
            assert!(matches!(
                auth.resolve_net_peer(overflow_pid),
                NetPeerAuth::ExitedContainer
            ));
        }
    }

    #[test]
    fn round14_defect3_burst_4096_exits_avoid_quadratic_scan() {
        use crate::ns::VirtualCred;

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r14-d3".into(), 501, 20, Arc::clone(&proc_auth));

        let init_pid = 100_000;
        let u1000_pid = 100_001;
        let first_pid = 200_000;
        let count = 4096i32;

        let mut parents = BTreeMap::new();
        parents.insert(init_pid, 1);
        parents.insert(u1000_pid, init_pid);
        let mut live: BTreeSet<i32> = [init_pid, u1000_pid].into_iter().collect();
        for i in 0..count {
            let pid = first_pid + i;
            parents.insert(pid, u1000_pid);
            live.insert(pid);
        }
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some(live);

        let (init_vpid, _) = inner
            .state
            .register_process(init_pid, None, "systemd".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (u1000_vpid, _) = inner
            .state
            .register_process(
                u1000_pid,
                Some(init_vpid),
                "app".into(),
                "/bin/app".into(),
                vec![],
                0,
            )
            .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();
        inner.vpid_owner_conn.insert(u1000_vpid, 1);
        inner.sync_proc_auth();

        let t0 = Instant::now();
        for i in 0..count {
            let child_pid = first_pid + i;
            let mut reg_enc = Encoder::new();
            reg_enc.i32(child_pid);
            reg_enc.i32(u1000_vpid);
            reg_enc.u64(0);
            reg_enc.str("child");
            reg_enc.str("/bin/child");
            reg_enc.str_list(&[]);
            let reg_payload = reg_enc.finish();
            let mut reg_dec = Decoder::new(&reg_payload);
            let mut cv = Some(u1000_vpid);
            let mut set: BTreeSet<i32> = [u1000_vpid].into_iter().collect();
            let mut had_exit = false;
            let (body, _) = inner
                .handle_request(
                    OP_REGISTER,
                    &mut reg_dec,
                    Vec::new(),
                    1,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(child_pid),
                )
                .unwrap();
            let vp = Decoder::new(&body).i32().unwrap();

            let mut ex_enc = Encoder::new();
            ex_enc.i32(vp);
            ex_enc.i32(0);
            let ex_payload = ex_enc.finish();
            let mut ex_dec = Decoder::new(&ex_payload);
            inner
                .handle_request(
                    OP_EXIT,
                    &mut ex_dec,
                    Vec::new(),
                    1,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(u1000_pid),
                )
                .unwrap();
            let _ = inner.state.wait_child(u1000_vpid, vp);
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "4,096 OP_REGISTER+OP_EXIT took {elapsed:?} (expected < 2.0s)"
        );
        let auth = proc_auth.read().unwrap();
        assert_eq!(auth.exited_host_pids.len(), count as usize);
        assert_eq!(auth.procs.len(), 2);
    }

    #[test]
    fn round13_defect5_manager_reactor_half_close_delivers_async_reply() {
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;

        let dir = std::env::temp_dir().join(format!(
            "wc-r13-d5-mgr-hc-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("r13-d5".into(), sock.clone()).unwrap();

        // Send an async OP_MACOS_LAUNCH_APP request and immediately half-close our write side
        // (`shutdown(SHUT_WR)`) while waiting to read the reply.
        let stream = UnixStream::connect(&sock).unwrap();
        let mut enc = Encoder::new();
        enc.u16(OP_MACOS_LAUNCH_APP);
        enc.i32(999_999);
        enc.str("com.example.test");
        enc.str("/Applications/Test.app");
        enc.str(":0");
        enc.str_list(&[]);
        protocol::send_frame(stream.as_raw_fd(), &enc.finish(), &[]).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();

        let (reply_bytes, _fds) = protocol::recv_frame(stream.as_raw_fd())
            .expect("half-closed client must still receive completed async reply");
        let mut dec = Decoder::new(&reply_bytes);
        let status = dec.i32().unwrap();
        assert!(
            status < 0,
            "expected structured error status for nonexistent caller vpid, got {status}"
        );

        drop(stream);
        daemon.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round15_defect1_op_register_rejects_zombie_parent_and_blocks_none_retry() {
        use crate::ns::{CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, Caps};

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r15-d1".into(), 1000, 1000, Arc::clone(&proc_auth));

        let init_pid = 200_001;
        let parent_pid = 200_002;
        let child_pid = 200_003;
        let mut parents = BTreeMap::new();
        parents.insert(init_pid, 1);
        parents.insert(parent_pid, init_pid);
        parents.insert(child_pid, parent_pid);
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some([init_pid, parent_pid, child_pid].into_iter().collect());

        let (init_vpid, _) = inner
            .state
            .register_process(init_pid, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (parent_vpid, _) = inner
            .state
            .register_process(
                parent_pid,
                Some(init_vpid),
                "sandbox".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWNS,
            )
            .unwrap();
        inner.vpid_owner_conn.insert(parent_vpid, 2);
        inner.sync_proc_auth();

        // Sandboxed parent exits without `init` reaping it -> becomes a Zombie
        // with a live OS tombstone in `exited_host_pids`.
        inner.exit_process_with_tombstone(parent_vpid, 0).unwrap();
        inner.finish_single_exit(parent_vpid, Some(parent_pid), false);
        assert_eq!(
            inner.state.procs.get(&parent_vpid).unwrap().state,
            crate::ns::ProcState::Zombie(0)
        );
        assert_eq!(
            inner.state.procs.get(&parent_vpid).unwrap().caps,
            Caps::empty()
        );

        // 1. Child OS process attempts OP_REGISTER(parent_vpid = Some(zombie)) -> -ESRCH.
        let mut enc = Encoder::new();
        enc.i32(child_pid);
        enc.i32(parent_vpid);
        enc.u64(0);
        enc.str("child");
        enc.str("/bin/sh");
        enc.str_list(&[]);
        let payload = enc.finish();
        let mut dec = Decoder::new(&payload);
        let mut cv = None;
        let mut set = BTreeSet::new();
        let mut had_exit = false;
        assert_eq!(
            inner
                .handle_request(
                    OP_REGISTER,
                    &mut dec,
                    Vec::new(),
                    3,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(child_pid),
                )
                .map(|_| ()),
            Err(-libc::ESRCH)
        );

        // 2. Child retries with OP_REGISTER(parent_vpid = None) -> -EPERM via live tombstone.
        let mut enc2 = Encoder::new();
        enc2.i32(child_pid);
        enc2.i32(0);
        enc2.u64(0);
        enc2.str("child");
        enc2.str("/bin/sh");
        enc2.str_list(&[]);
        let payload2 = enc2.finish();
        let mut dec2 = Decoder::new(&payload2);
        let mut cv2 = None;
        let mut set2 = BTreeSet::new();
        let mut had_exit2 = false;
        assert_eq!(
            inner
                .handle_request(
                    OP_REGISTER,
                    &mut dec2,
                    Vec::new(),
                    4,
                    &mut cv2,
                    &mut set2,
                    &mut had_exit2,
                    &mut Vec::new(),
                    Some(child_pid),
                )
                .map(|_| ()),
            Err(-libc::EPERM)
        );

        // 3. The still-alive OS parent itself cannot act as its zombie vpid on any proc op.
        let mut enc3 = Encoder::new();
        enc3.i32(parent_vpid);
        enc3.str("pwned");
        let payload3 = enc3.finish();
        let mut dec3 = Decoder::new(&payload3);
        let mut cv3 = None;
        let mut set3 = BTreeSet::new();
        let mut had_exit3 = false;
        assert_eq!(
            inner
                .handle_request(
                    OP_SETHOSTNAME,
                    &mut dec3,
                    Vec::new(),
                    5,
                    &mut cv3,
                    &mut set3,
                    &mut had_exit3,
                    &mut Vec::new(),
                    Some(parent_pid),
                )
                .map(|_| ()),
            Err(-libc::ESRCH)
        );
    }

    #[test]
    fn round15_defect3_unprivileged_zombie_flood_preserves_64_root_proc_slots() {
        use crate::ns::{MAX_TOTAL_PROCS, ROOT_RESERVED_PROC_SLOTS, VirtualCred};

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let mut inner = DaemonInner::new("r15-d3".into(), 1000, 1000, Arc::clone(&proc_auth));

        let init_pid = 300_000;
        let u1000_pid = 300_001;
        let unpriv_cap = MAX_TOTAL_PROCS - ROOT_RESERVED_PROC_SLOTS;
        let flood_count = unpriv_cap - 2; // init + u1000 occupy 2 slots

        let mut parents = BTreeMap::new();
        parents.insert(init_pid, 1);
        parents.insert(u1000_pid, init_pid);
        let mut live: BTreeSet<i32> = [init_pid, u1000_pid].into_iter().collect();
        for i in 0..=(flood_count as i32) {
            let pid = 310_000 + i;
            parents.insert(pid, u1000_pid);
            live.insert(pid);
        }
        for i in 0..=(ROOT_RESERVED_PROC_SLOTS as i32) {
            let pid = 350_000 + i;
            parents.insert(pid, init_pid);
            live.insert(pid);
        }
        inner.test_os_parents = Some(parents);
        inner.test_live_pids = Some(live);

        let (init_vpid, _) = inner
            .state
            .register_process(init_pid, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (u1000_vpid, _) = inner
            .state
            .register_process(
                u1000_pid,
                Some(init_vpid),
                "app".into(),
                "/bin/app".into(),
                vec![],
                0,
            )
            .unwrap();
        inner
            .state
            .set_cred(
                u1000_vpid,
                VirtualCred {
                    ruid: 1000,
                    euid: 1000,
                    suid: 1000,
                    rgid: 1000,
                    egid: 1000,
                    sgid: 1000,
                },
            )
            .unwrap();
        inner.vpid_owner_conn.insert(init_vpid, 1);
        inner.vpid_owner_conn.insert(u1000_vpid, 2);
        inner.sync_proc_auth();

        let call_register = |inner: &mut DaemonInner, parent_vpid: i32, child_pid: i32, conn: u64| {
            let mut enc = Encoder::new();
            enc.i32(child_pid);
            enc.i32(parent_vpid);
            enc.u64(0);
            enc.str("p");
            enc.str("/bin/p");
            enc.str_list(&[]);
            let payload = enc.finish();
            let mut dec = Decoder::new(&payload);
            let mut cv = Some(parent_vpid);
            let mut set: BTreeSet<i32> = [parent_vpid].into_iter().collect();
            let mut had_exit = false;
            inner
                .handle_request(
                    OP_REGISTER,
                    &mut dec,
                    Vec::new(),
                    conn,
                    &mut cv,
                    &mut set,
                    &mut had_exit,
                    &mut Vec::new(),
                    Some(child_pid),
                )
                .map(|(body, _)| Decoder::new(&body).i32().unwrap())
        };

        // Flood unprivileged unreaped zombies up to MAX_TOTAL_PROCS - 64 (4032).
        for i in 0..flood_count as i32 {
            let child_pid = 310_000 + i;
            let vp = call_register(&mut inner, u1000_vpid, child_pid, 2).unwrap();
            inner.exit_process_with_tombstone(vp, 0).unwrap();
            inner.finish_single_exit(vp, Some(child_pid), false);
        }
        assert_eq!(inner.state.procs.len(), unpriv_cap);

        // Unprivileged slot 4033 fails with -EAGAIN.
        assert_eq!(
            call_register(&mut inner, u1000_vpid, 310_000 + flood_count as i32, 2),
            Err(-libc::EAGAIN)
        );

        // All 64 reserved root slots succeed via initial-userns root!
        for i in 0..ROOT_RESERVED_PROC_SLOTS as i32 {
            let root_child_pid = 350_000 + i;
            assert!(call_register(&mut inner, init_vpid, root_child_pid, 1).unwrap() > 0);
        }
        assert_eq!(inner.state.procs.len(), MAX_TOTAL_PROCS);
        // Slot 4097 fails with -EAGAIN.
        assert_eq!(
            call_register(
                &mut inner,
                init_vpid,
                350_000 + ROOT_RESERVED_PROC_SLOTS as i32,
                1
            ),
            Err(-libc::EAGAIN)
        );
    }

    #[test]
    fn round16_defect3_clone_thread_sibling_tid_works_across_all_process_rpcs() {
        use crate::client::ContainerClient;
        use crate::ns::CLONE_THREAD;

        let dir = std::env::temp_dir().join(format!(
            "wc-hl-r16-d3-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let bind_dir = dir.join("bind");
        std::fs::create_dir_all(&bind_dir).unwrap();

        let cfg = HostExecConfig {
            policy: HostExecPolicy::Unrestricted,
            allow_host_exec: true,
            ..HostExecConfig::default()
        };
        let daemon = ContainerDaemon::spawn_with_options_and_auth(
            "r16-d3".into(),
            sock.clone(),
            cfg,
            false,
            vec![bind_dir.clone()],
            Arc::new(RwLock::new(ContainerProcAuth::default())),
        )
        .unwrap();

        let mut c = ContainerClient::connect(&sock).unwrap();
        let init = c
            .register_process(55_000, None, 0, "init", "/sbin/init", &["/sbin/init".into()])
            .unwrap();
        let leader = c
            .register_process(
                55_001,
                Some(init),
                0,
                "leader",
                "/bin/leader",
                &["/bin/leader".into()],
            )
            .unwrap();
        // Register sibling thread under `leader`, and a second thread registered with `parent = tid1`.
        let tid1 = c
            .register_process(
                55_001,
                Some(leader),
                CLONE_THREAD,
                "worker-1",
                "/bin/leader",
                &["/bin/leader".into()],
            )
            .unwrap();
        let tid2 = c
            .register_process(
                55_001,
                Some(tid1),
                CLONE_THREAD,
                "worker-2",
                "/bin/leader",
                &["/bin/leader".into()],
            )
            .unwrap();
        assert_ne!(tid1, leader);
        assert_ne!(tid2, leader);

        // 1. OP_REGISTER(parent = tid1) forks a child whose vppid is `leader`.
        let child = c
            .register_process(
                55_002,
                Some(tid1),
                0,
                "child",
                "/bin/child",
                &["/bin/child".into()],
            )
            .unwrap();

        // 2. OP_SET_SUBREAPER & OP_GET_SUBREAPER via sibling TID.
        assert!(!c.get_subreaper(tid1).unwrap());
        c.set_subreaper(tid1, true).unwrap();
        assert!(c.get_subreaper(tid2).unwrap());
        assert!(c.get_subreaper(leader).unwrap());

        // 3. OP_WAIT_CHILD via sibling TID reaps the child forked from `tid1`.
        c.process_exit(child, 0x0500).unwrap();
        assert_eq!(c.wait_child(tid1, child).unwrap(), Some((child, 0x0500)));

        // 4. OP_LIST_BINDS via sibling TID returns mount namespace binds.
        c.mount(
            tid1,
            "/src",
            "/mnt/bound",
            "bind",
            &bind_dir.to_string_lossy(),
        )
        .unwrap();
        let binds = c.list_binds(tid2).unwrap();
        assert_eq!(binds.len(), 1);
        assert_eq!(binds[0].0, "/mnt/bound");

        // 5. OP_HOST_EXEC_EVAL & OP_HOST_EXEC_DROP_CAP via sibling TID.
        assert_eq!(
            c.evaluate_host_exec(tid1, Some("/usr/bin/true")).unwrap(),
            HostExecDecision::AllowUnrestricted
        );
        c.drop_host_exec_cap(tid1).unwrap();
        assert_eq!(
            c.evaluate_host_exec(tid2, Some("/usr/bin/true")),
            Err(-libc::EPERM)
        );
        assert_eq!(
            c.evaluate_host_exec(leader, Some("/usr/bin/true")),
            Err(-libc::EPERM)
        );

        // 6. OP_EXEC via sibling TID updates the thread group and clears sibling TIDs.
        c.update_exec(tid1, "execed", "/bin/execed", &["/bin/execed".into()])
            .unwrap();
        assert_eq!(
            c.proc_readlink(leader, "/proc/self/exe").unwrap(),
            "/bin/execed"
        );
        // After execve, old sibling TIDs no longer exist (-ESRCH).
        assert_eq!(c.get_subreaper(tid1), Err(-libc::ESRCH));
        assert_eq!(c.list_binds(tid2), Err(-libc::ESRCH));

        // 7. Dead/zombie thread leader rejects all process RPCs with -ESRCH.
        let zombie_leader = c
            .register_process(
                55_010,
                Some(leader),
                0,
                "zl",
                "/bin/zl",
                &["/bin/zl".into()],
            )
            .unwrap();
        let zombie_tid = c
            .register_process(
                55_010,
                Some(zombie_leader),
                CLONE_THREAD,
                "zt",
                "/bin/zl",
                &[],
            )
            .unwrap();
        c.process_exit(zombie_leader, 0).unwrap();
        assert_eq!(c.get_subreaper(zombie_leader), Err(-libc::ESRCH));
        assert_eq!(c.get_subreaper(zombie_tid), Err(-libc::ESRCH));
        assert_eq!(c.drop_host_exec_cap(zombie_tid), Err(-libc::ESRCH));
        assert_eq!(c.list_binds(zombie_tid), Err(-libc::ESRCH));
        assert_eq!(c.wait_child(zombie_tid, -1), Err(-libc::ESRCH));
        assert_eq!(
            c.register_process(55_011, Some(zombie_tid), 0, "orphan", "/bin/x", &[]),
            Err(-libc::ESRCH)
        );

        drop(c);
        drop(daemon);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unprivileged_cgroup_macos_vpid_bypass_and_phantom_slot_dos_blocked() {
        use crate::client::ContainerClient;
        use crate::ns::MACOS_PROC_VPID_BASE;

        let dir = std::env::temp_dir().join(format!(
            "wc-hl-macos-vpid-sec-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("macos-vpid-sec".into(), sock.clone()).unwrap();

        // Trusted host helper (unregistered self_pid) registers a legitimate victim macOS app VPID.
        let mut helper = ContainerClient::connect(&sock).unwrap();
        helper.cgroup_mkdir("/user.slice").unwrap();
        helper.cgroup_mkdir("/user.slice/user-501.slice").unwrap();
        helper
            .cgroup_mkdir("/user.slice/user-501.slice/app-macos-victim-42.scope")
            .unwrap();
        let victim_vpid = MACOS_PROC_VPID_BASE + 42;
        helper
            .cgroup_write(
                1,
                "/user.slice/user-501.slice/app-macos-victim-42.scope/cgroup.procs",
                format!("{victim_vpid}\n").as_bytes(),
            )
            .unwrap();

        // Root (init) creates delegated user-1000 slice and spawns unprivileged uid=1000 process.
        let mut root_c = ContainerClient::connect(&sock).unwrap();
        let init_vpid = root_c
            .register_process(10_001, None, 0, "init", "/sbin/init", &["/sbin/init".into()])
            .unwrap();
        root_c.cgroup_mkdir("/user.slice/user-1000.slice").unwrap();
        let mut unpriv_c = ContainerClient::connect(&sock).unwrap();
        let unpriv_vpid = unpriv_c
            .register_process(
                10_002,
                None,
                0,
                "u1000",
                "/bin/sh",
                &["/bin/sh".into()],
            )
            .unwrap();
        unpriv_c
            .set_cred(unpriv_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        unpriv_c
            .cgroup_mkdir("/user.slice/user-1000.slice/app-macos-pwn")
            .unwrap();

        // 1. Unprivileged uid=1000 attempting to hijack active victim macOS app VPID gets -EPERM.
        assert_eq!(
            unpriv_c.cgroup_write(
                unpriv_vpid,
                "/user.slice/user-1000.slice/app-macos-pwn/cgroup.procs",
                format!("{victim_vpid}\n").as_bytes(),
            ),
            Err(-libc::EPERM)
        );
        // 2. Unprivileged uid=1000 attempting to stuff phantom PIDs >= 900_000 gets -EPERM.
        for phantom in [MACOS_PROC_VPID_BASE + 999, MACOS_PROC_VPID_BASE + 1234] {
            assert_eq!(
                unpriv_c.cgroup_write(
                    unpriv_vpid,
                    "/user.slice/user-1000.slice/app-macos-pwn/cgroup.procs",
                    format!("{phantom}\n").as_bytes(),
                ),
                Err(-libc::EPERM)
            );
        }
        // Victim macOS app VPID remains intact in its original scope.
        let victim_procs = String::from_utf8(
            root_c
                .cgroup_read("/user.slice/user-501.slice/app-macos-victim-42.scope/cgroup.procs")
                .unwrap(),
        )
        .unwrap();
        assert!(victim_procs.contains(&format!("{victim_vpid}")));

        // 3. Even initial-userns root cannot stuff a non-existent phantom macOS VPID (-ESRCH).
        assert_eq!(
            root_c.cgroup_write(
                init_vpid,
                "/user.slice/user-501.slice/app-macos-victim-42.scope/cgroup.procs",
                format!("{}\n", MACOS_PROC_VPID_BASE + 999).as_bytes(),
            ),
            Err(-libc::ESRCH)
        );
        // 4. Initial-userns root CAN legitimately move an active macOS app VPID.
        root_c
            .cgroup_mkdir("/user.slice/user-501.slice/app-macos-moved-42.scope")
            .unwrap();
        root_c
            .cgroup_write(
                init_vpid,
                "/user.slice/user-501.slice/app-macos-moved-42.scope/cgroup.procs",
                format!("{victim_vpid}\n").as_bytes(),
            )
            .unwrap();

        // 5. Hierarchical pids.max enforced over live daemon RPC too.
        root_c.cgroup_mkdir("/lim").unwrap();
        root_c.cgroup_mkdir("/lim/sub").unwrap();
        root_c
            .cgroup_write(init_vpid, "/lim/pids.max", b"1\n")
            .unwrap();
        let p_a = root_c
            .register_process(10_010, Some(init_vpid), 0, "a", "/bin/a", &[])
            .unwrap();
        let p_b = root_c
            .register_process(10_011, Some(init_vpid), 0, "b", "/bin/b", &[])
            .unwrap();
        root_c
            .cgroup_write(init_vpid, "/lim/sub/cgroup.procs", format!("{p_a}\n").as_bytes())
            .unwrap();
        assert_eq!(
            root_c.cgroup_write(
                init_vpid,
                "/lim/sub/cgroup.procs",
                format!("{p_b}\n").as_bytes(),
            ),
            Err(-libc::EAGAIN)
        );
        assert_eq!(root_c.cgroup_read("/lim/pids.current").unwrap(), b"1\n");

        drop(unpriv_c);
        drop(root_c);
        drop(helper);
        drop(daemon);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round18_defects5_and_7_delegated_cgroup_boundary_cross_userns_and_macos_list_auth() {
        use crate::ns::{CLONE_NEWPID, CLONE_NEWUSER};

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r18-sec-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r18sec.mgr.sock");
        let daemon = ContainerDaemon::spawn("r18sec".into(), sock.clone()).unwrap();

        // Root PID 1 sets up /user.slice/user-1000.slice with pids.max = 4.
        let mut root_c = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = root_c
            .register_process(95_001, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        root_c.cgroup_mkdir("/user.slice").unwrap();
        root_c.cgroup_mkdir("/user.slice/user-1000.slice").unwrap();
        root_c
            .cgroup_write(init_vpid, "/user.slice/user-1000.slice/pids.max", b"4\n")
            .unwrap();

        // Delegatee (uid=1000 in initial_user_ns).
        let mut user_c = crate::client::ContainerClient::connect(&sock).unwrap();
        let user_vpid = user_c
            .register_process(95_002, None, 0, "systemd-user", "/usr/lib/systemd/systemd", &[])
            .unwrap();
        user_c
            .set_cred(user_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        root_c
            .cgroup_write(
                init_vpid,
                "/user.slice/user-1000.slice/cgroup.procs",
                format!("{user_vpid}\n").as_bytes(),
            )
            .unwrap();

        // Defect 5a: Delegatee MUST NOT overwrite resource limits or freeze/kill/rmdir
        // on the delegated boundary `/user.slice/user-1000.slice` itself!
        for (file, payload) in [
            ("pids.max", &b"max\n"[..]),
            ("memory.max", &b"max\n"[..]),
            ("memory.high", &b"max\n"[..]),
            ("memory.swap.max", &b"max\n"[..]),
            ("cpu.max", &b"max 100000\n"[..]),
            ("io.max", &b"8:0 rbps=max\n"[..]),
            ("cgroup.freeze", &b"1\n"[..]),
            ("cgroup.kill", &b"1\n"[..]),
        ] {
            let path = format!("/user.slice/user-1000.slice/{file}");
            assert_eq!(
                user_c.cgroup_write(user_vpid, &path, payload),
                Err(-libc::EPERM),
                "delegatee must not write boundary limit file {path}"
            );
        }
        assert_eq!(
            user_c.cgroup_rmdir("/user.slice/user-1000.slice"),
            Err(-libc::EPERM)
        );
        // pids.max on boundary remains untouched at "4\n".
        assert_eq!(
            root_c
                .cgroup_read("/user.slice/user-1000.slice/pids.max")
                .unwrap(),
            b"4\n"
        );
        // Delegatee CAN still manage subtree_control, create child sub-cgroups,
        // move its own process, and set pids.max on its own child sub-cgroup!
        user_c
            .cgroup_write(
                user_vpid,
                "/user.slice/user-1000.slice/cgroup.subtree_control",
                b"+pids",
            )
            .unwrap();
        user_c
            .cgroup_mkdir("/user.slice/user-1000.slice/app.slice")
            .unwrap();
        user_c
            .cgroup_write(
                user_vpid,
                "/user.slice/user-1000.slice/app.slice/pids.max",
                b"2\n",
            )
            .unwrap();
        user_c
            .cgroup_write(
                user_vpid,
                "/user.slice/user-1000.slice/app.slice/cgroup.procs",
                format!("{user_vpid}\n").as_bytes(),
            )
            .unwrap();

        // Defect 5b: Two sibling CLONE_NEWUSER containers (A and B) both with kuid=1000.
        let mut ctr_a = crate::client::ContainerClient::connect(&sock).unwrap();
        let a_vpid = ctr_a
            .register_process(95_003, None, 0, "ctr-a", "/bin/sh", &[])
            .unwrap();
        ctr_a
            .set_cred(a_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        ctr_a.unshare(a_vpid, CLONE_NEWUSER).unwrap();

        let mut ctr_b = crate::client::ContainerClient::connect(&sock).unwrap();
        let b_vpid = ctr_b
            .register_process(95_004, None, 0, "ctr-b", "/bin/sh", &[])
            .unwrap();
        ctr_b
            .set_cred(b_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        ctr_b.unshare(b_vpid, CLONE_NEWUSER).unwrap();

        // Container A creates /user.slice/user-1000.slice/ctr-a; owner_user_ns MUST be A's user_ns.
        ctr_a
            .cgroup_mkdir("/user.slice/user-1000.slice/ctr-a")
            .unwrap();
        {
            let guard = daemon.inner.lock().unwrap();
            let a_uns = guard.state.procs[&a_vpid].ns.user;
            let meta = guard
                .state
                .cgroups
                .node_owner("/user.slice/user-1000.slice/ctr-a")
                .unwrap();
            assert_eq!(meta.owner_user_ns, a_uns);
            assert_ne!(meta.owner_user_ns, guard.state.initial_ns.user);
        }

        // Container B (different user_ns, same kuid=1000) MUST get -EPERM on Container A's cgroup!
        assert_eq!(
            ctr_b.cgroup_write(b_vpid, "/user.slice/user-1000.slice/ctr-a/pids.max", b"1\n"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_b.cgroup_write(
                b_vpid,
                "/user.slice/user-1000.slice/ctr-a/cgroup.freeze",
                b"1\n"
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_b.cgroup_write(
                b_vpid,
                "/user.slice/user-1000.slice/ctr-a/cgroup.kill",
                b"1\n"
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_b.cgroup_rmdir("/user.slice/user-1000.slice/ctr-a"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_b.cgroup_mkdir("/user.slice/user-1000.slice/ctr-a/hijack"),
            Err(-libc::EPERM)
        );
        // Container A also cannot overwrite /user.slice/user-1000.slice/pids.max!
        assert_eq!(
            ctr_a.cgroup_write(a_vpid, "/user.slice/user-1000.slice/pids.max", b"max\n"),
            Err(-libc::EPERM)
        );
        // Container A CAN manage its own cgroup cleanly.
        ctr_a
            .cgroup_write(a_vpid, "/user.slice/user-1000.slice/ctr-a/pids.max", b"2\n")
            .unwrap();
        ctr_a
            .cgroup_rmdir("/user.slice/user-1000.slice/ctr-a")
            .unwrap();

        // --- Defect 7: OP_MACOS_LIST_LAUNCHED requires initial_user_ns & initial_pid_ns ---
        // Initial user_ns + initial pid_ns (root_c and user_c) succeed.
        assert!(root_c.macos_list_launched().unwrap().is_empty());
        assert!(user_c.macos_list_launched().unwrap().is_empty());
        // External / host-trusted unregistered connection succeeds.
        let mut ext_c = crate::client::ContainerClient::connect(&sock).unwrap();
        assert!(ext_c.macos_list_launched().unwrap().is_empty());
        // Isolated CLONE_NEWUSER container gets -EPERM.
        assert_eq!(ctr_a.macos_list_launched(), Err(-libc::EPERM));
        // Isolated CLONE_NEWPID container (even in initial_user_ns!) gets -EPERM.
        let mut pidns_c = crate::client::ContainerClient::connect(&sock).unwrap();
        let _pidns_vpid = pidns_c
            .register_process(95_005, None, CLONE_NEWPID, "pid-iso", "/bin/sh", &[])
            .unwrap();
        assert_eq!(pidns_c.macos_list_launched(), Err(-libc::EPERM));
        // Exited container gets -EPERM.
        ctr_b.process_exit(b_vpid, 0).unwrap();
        assert_eq!(ctr_b.macos_list_launched(), Err(-libc::EPERM));

        drop(ext_c);
        drop(pidns_c);
        drop(ctr_b);
        drop(ctr_a);
        drop(user_c);
        drop(root_c);
        daemon.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round19_defect1_and_7_cross_userns_pidns_cgroup_isolation_and_metadata_hiding() {
        use crate::ns::{CLONE_NEWCGROUP, CLONE_NEWPID, CLONE_NEWUSER};

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r19-d1-d7-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r19d1.mgr.sock");
        let daemon = ContainerDaemon::spawn("r19d1".into(), sock.clone()).unwrap();

        let mut root_c = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = root_c
            .register_process(96_001, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        root_c.cgroup_mkdir("/system.slice").unwrap();
        root_c.cgroup_mkdir("/user.slice").unwrap();
        root_c.cgroup_mkdir("/user.slice/user-1000.slice").unwrap();
        root_c.cgroup_mkdir("/user.slice/user-2000.slice").unwrap();

        // Victim uid=1000 in initial_user_ns creates vic_cg (delegated=true, owner_user_ns=initial).
        let mut u1000 = crate::client::ContainerClient::connect(&sock).unwrap();
        let u1000_vpid = u1000
            .register_process(96_002, None, 0, "user-svc", "/bin/user-svc", &[])
            .unwrap();
        u1000
            .set_cred(u1000_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        u1000
            .cgroup_mkdir("/user.slice/user-1000.slice/vic_cg")
            .unwrap();
        u1000
            .cgroup_write(
                u1000_vpid,
                "/user.slice/user-1000.slice/vic_cg/cgroup.procs",
                format!("{u1000_vpid}\n").as_bytes(),
            )
            .unwrap();

        // Attacker A: CLONE_NEWUSER-only (same pid_ns, kuid=1000).
        let mut ctr_a = crate::client::ContainerClient::connect(&sock).unwrap();
        let a_vpid = ctr_a
            .register_process(96_003, None, 0, "ctr-a", "/bin/sh", &[])
            .unwrap();
        ctr_a
            .set_cred(a_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        ctr_a.unshare(a_vpid, CLONE_NEWUSER).unwrap();

        // Attacker A CAN create its own child under the delegated user slice.
        ctr_a
            .cgroup_mkdir("/user.slice/user-1000.slice/ctr-a")
            .unwrap();
        ctr_a
            .cgroup_write(
                a_vpid,
                "/user.slice/user-1000.slice/ctr-a/pids.max",
                b"1\n",
            )
            .unwrap();

        // R19-1: Attacker A MUST NOT manage, write, freeze, kill, rmdir, mkdir under, or steal
        // victim u1000 from vic_cg (owned by initial_ns.user)!
        assert_eq!(
            ctr_a.cgroup_write(
                a_vpid,
                "/user.slice/user-1000.slice/vic_cg/cgroup.procs",
                format!("{a_vpid}\n").as_bytes(),
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_a.cgroup_write(
                a_vpid,
                "/user.slice/user-1000.slice/vic_cg/cgroup.freeze",
                b"1\n",
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_a.cgroup_write(
                a_vpid,
                "/user.slice/user-1000.slice/vic_cg/cgroup.kill",
                b"1\n",
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_a.cgroup_rmdir("/user.slice/user-1000.slice/vic_cg"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            ctr_a.cgroup_mkdir("/user.slice/user-1000.slice/vic_cg/hijack"),
            Err(-libc::EPERM)
        );
        // Victim theft from vic_cg into ctr-a (fork DoS / freeze-kill bypass) MUST fail with -EPERM!
        assert_eq!(
            ctr_a.cgroup_write(
                a_vpid,
                "/user.slice/user-1000.slice/ctr-a/cgroup.procs",
                format!("{u1000_vpid}\n").as_bytes(),
            ),
            Err(-libc::EPERM)
        );
        // R19-5: CLONE_NEWUSER-only caller MUST NOT watch initial_ns.user vic_cg!
        assert_eq!(
            ctr_a
                .cgroup_watch("/user.slice/user-1000.slice/vic_cg")
                .err(),
            Some(-libc::EPERM)
        );

        // Attacker B: CLONE_NEWUSER | CLONE_NEWPID (kuid=1000) probing hidden VPID u1000_vpid
        // MUST get -ESRCH (NOT -EPERM, never leaking hidden VPID existence!).
        let mut ctr_b = crate::client::ContainerClient::connect(&sock).unwrap();
        let b_vpid = ctr_b
            .register_process(96_004, None, CLONE_NEWPID, "ctr-b", "/bin/sh", &[])
            .unwrap();
        ctr_b
            .set_cred(b_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        ctr_b.unshare(b_vpid, CLONE_NEWUSER).unwrap();
        ctr_b
            .cgroup_mkdir("/user.slice/user-1000.slice/ctr-b")
            .unwrap();
        assert_eq!(
            ctr_b.cgroup_write(
                b_vpid,
                "/user.slice/user-1000.slice/ctr-b/cgroup.procs",
                format!("{u1000_vpid}\n").as_bytes(),
            ),
            Err(-libc::ESRCH)
        );

        // Move ctr_a into ctr-a and ctr_b into ctr-b (both succeed cleanly).
        ctr_a
            .cgroup_write(
                a_vpid,
                "/user.slice/user-1000.slice/ctr-a/cgroup.procs",
                format!("{a_vpid}\n").as_bytes(),
            )
            .unwrap();
        ctr_b
            .cgroup_write(
                b_vpid,
                "/user.slice/user-1000.slice/ctr-b/cgroup.procs",
                format!("{b_vpid}\n").as_bytes(),
            )
            .unwrap();

        // R19-7: Cross-namespace metadata hiding on STAT / READDIR / READ.
        assert_eq!(ctr_a.cgroup_stat("/system.slice"), Err(-libc::ENOENT));
        assert_eq!(
            ctr_a.cgroup_stat("/user.slice/user-1000.slice/vic_cg"),
            Err(-libc::ENOENT)
        );
        assert_eq!(
            ctr_a.cgroup_stat("/user.slice/user-1000.slice/ctr-b"),
            Err(-libc::ENOENT)
        );
        assert_eq!(
            ctr_a.cgroup_read("/user.slice/user-1000.slice/vic_cg/pids.current"),
            Err(-libc::ENOENT)
        );
        assert_eq!(
            ctr_a.cgroup_read("/user.slice/user-1000.slice/ctr-b/pids.current"),
            Err(-libc::ENOENT)
        );
        let root_dirs: Vec<String> = ctr_a
            .cgroup_readdir("/")
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == crate::cgroup::VfsEntryKind::Dir)
            .map(|e| e.name)
            .collect();
        assert!(!root_dirs.contains(&"system.slice".to_string()));
        assert!(root_dirs.contains(&"user.slice".to_string()));
        let slice_dirs: Vec<String> = ctr_a
            .cgroup_readdir("/user.slice/user-1000.slice")
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == crate::cgroup::VfsEntryKind::Dir)
            .map(|e| e.name)
            .collect();
        assert_eq!(slice_dirs, vec!["ctr-a".to_string()]);
        // Filtered pids.current / cgroup.stat / cgroup.events count ONLY ctr_a's visible PIDs & sub-cgroups!
        assert_eq!(
            ctr_a
                .cgroup_read("/user.slice/user-1000.slice/pids.current")
                .unwrap(),
            b"1\n"
        );
        assert_eq!(
            ctr_a
                .cgroup_read("/user.slice/user-1000.slice/cgroup.stat")
                .unwrap(),
            b"nr_descendants 1\nnr_dying_descendants 0\n"
        );
        // CLONE_NEWCGROUP isolation also hides sibling cgroups.
        let mut ctr_cg = crate::client::ContainerClient::connect(&sock).unwrap();
        let cg_vpid = ctr_cg
            .register_process(96_005, None, 0, "cg-iso", "/bin/sh", &[])
            .unwrap();
        root_c.cgroup_mkdir("/cg-isolated").unwrap();
        root_c
            .cgroup_write(
                init_vpid,
                "/cg-isolated/cgroup.procs",
                format!("{cg_vpid}\n").as_bytes(),
            )
            .unwrap();
        ctr_cg.unshare(cg_vpid, CLONE_NEWCGROUP).unwrap();
        assert_eq!(ctr_cg.cgroup_stat("/system.slice"), Err(-libc::ENOENT));
        assert_eq!(ctr_cg.cgroup_read("/pids.current").unwrap(), b"1\n");

        // R19-7: ExitedContainer gets -EPERM on OP_CGROUP_STAT / READDIR / READ!
        ctr_b.process_exit(b_vpid, 0).unwrap();
        assert_eq!(ctr_b.cgroup_stat("/"), Err(-libc::EPERM));
        assert_eq!(ctr_b.cgroup_readdir("/"), Err(-libc::EPERM));
        assert_eq!(ctr_b.cgroup_read("/pids.current"), Err(-libc::EPERM));

        drop(ctr_cg);
        drop(ctr_b);
        drop(ctr_a);
        drop(u1000);
        drop(root_c);
        daemon.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round19_defect2_cgroup_procs_moves_full_thread_group_atomically_without_tid_leak() {
        use crate::ns::CLONE_THREAD;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r19-d2-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r19d2.mgr.sock");
        let daemon = ContainerDaemon::spawn("r19d2".into(), sock.clone()).unwrap();

        let mut root_c = crate::client::ContainerClient::connect(&sock).unwrap();
        let leader = root_c
            .register_process(96_101, None, 0, "app", "/bin/app", &[])
            .unwrap();
        root_c.cgroup_mkdir("/src_cg").unwrap();
        root_c.cgroup_mkdir("/dst_cg").unwrap();
        root_c
            .cgroup_write(leader, "/src_cg/cgroup.procs", format!("{leader}\n").as_bytes())
            .unwrap();

        // Spawn 2 worker threads (total thread group size = 3).
        let tid1 = root_c
            .register_process(96_101, Some(leader), CLONE_THREAD, "", "", &[])
            .unwrap();
        let tid2 = root_c
            .register_process(96_101, Some(leader), CLONE_THREAD, "", "", &[])
            .unwrap();
        assert_eq!(root_c.cgroup_read("/src_cg/pids.current").unwrap(), b"3\n");

        // Destination has pids.max = 2: writing non-leader tid1 to cgroup.procs MUST fail
        // with -EAGAIN (full thread group = 3 > 2) and mutate NOTHING!
        root_c
            .cgroup_write(leader, "/dst_cg/pids.max", b"2\n")
            .unwrap();
        assert_eq!(
            root_c.cgroup_write(leader, "/dst_cg/cgroup.procs", format!("{tid1}\n").as_bytes()),
            Err(-libc::EAGAIN)
        );
        assert_eq!(root_c.cgroup_read("/src_cg/pids.current").unwrap(), b"3\n");
        assert_eq!(root_c.cgroup_read("/dst_cg/pids.current").unwrap(), b"0\n");

        // Raise pids.max = 3: writing non-leader tid1 to /dst_cg/cgroup.procs resolves to
        // leader and atomically moves leader + tid1 + tid2 into /dst_cg!
        root_c
            .cgroup_write(leader, "/dst_cg/pids.max", b"3\n")
            .unwrap();
        root_c
            .cgroup_write(leader, "/dst_cg/cgroup.procs", format!("{tid1}\n").as_bytes())
            .unwrap();
        assert_eq!(root_c.cgroup_read("/src_cg/pids.current").unwrap(), b"0\n");
        assert_eq!(root_c.cgroup_read("/dst_cg/pids.current").unwrap(), b"3\n");
        // /dst_cg/cgroup.procs contains ONLY leader (never non-leader tid1!).
        assert_eq!(
            root_c.cgroup_read("/dst_cg/cgroup.procs").unwrap(),
            format!("{leader}\n").into_bytes()
        );
        let dst_threads = String::from_utf8(root_c.cgroup_read("/dst_cg/cgroup.threads").unwrap()).unwrap();
        let tids: BTreeSet<i32> = dst_threads.lines().filter_map(|l| l.parse().ok()).collect();
        assert_eq!(tids, [leader, tid1, tid2].into_iter().collect());

        // Exiting threads + leader leaves ZERO zombie TIDs; rmdir succeeds cleanly!
        root_c.process_exit(tid1, 0).unwrap();
        assert_eq!(root_c.cgroup_read("/dst_cg/pids.current").unwrap(), b"2\n");
        root_c.process_exit(tid2, 0).unwrap();
        assert_eq!(root_c.cgroup_read("/dst_cg/pids.current").unwrap(), b"1\n");
        let mut init2 = crate::client::ContainerClient::connect(&sock).unwrap();
        let _root2 = init2
            .register_process(96_102, None, 0, "init2", "/sbin/init", &[])
            .unwrap();
        root_c.process_exit(leader, 0).unwrap();
        assert_eq!(init2.cgroup_read("/dst_cg/pids.current").unwrap(), b"0\n");
        init2.cgroup_rmdir("/dst_cg").unwrap();
        init2.cgroup_rmdir("/src_cg").unwrap();

        drop(init2);
        drop(root_c);
        daemon.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round19_defect4_and_5_binder_ns_gate_and_broker_slot_reserves() {
        use crate::binder::BinderDomain;
        use crate::drm::MAX_UNPRIV_DRM_OPENS_PER_OWNER;
        use crate::ns::{CLONE_NEWPID, CLONE_NEWUSER};
        use crate::route::{MAX_UNPRIV_ROUTE_SUBS_PER_OWNER, RTMGRP_LINK};
        use crate::uevent::{MAX_UNPRIV_UEVENT_SUBS_PER_OWNER, UEVENT_GROUP_KERNEL};
        use std::os::unix::net::UnixDatagram;
        use dwsl_drm::drm::DrmNodeKind;

        let dir = std::env::temp_dir().join(format!(
            "wc-mgr-r19-d4-d5-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("r19d45.mgr.sock");
        let daemon = ContainerDaemon::spawn("r19d45".into(), sock.clone()).unwrap();

        let mut root_c = crate::client::ContainerClient::connect(&sock).unwrap();
        let init_vpid = root_c
            .register_process(96_201, None, 0, "init", "/sbin/init", &[])
            .unwrap();
        let (root_bcid, _root_bw) = root_c
            .binder_open_v2(BinderDomain::Binder, init_vpid)
            .unwrap();
        root_c
            .binder_set_context_mgr_v2(BinderDomain::Binder, root_bcid, init_vpid)
            .unwrap();

        // Android / initial-ns uid=1000 CAN still open & transact with handle 0 cleanly!
        let mut android_app = crate::client::ContainerClient::connect(&sock).unwrap();
        let app_vpid = android_app
            .register_process(96_202, None, 0, "app", "/system/bin/app", &[])
            .unwrap();
        android_app
            .set_cred(app_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        let (app_bcid, _app_bw) = android_app
            .binder_open_v2(BinderDomain::Binder, app_vpid)
            .unwrap();
        android_app
            .binder_transact_v2(
                BinderDomain::Binder,
                app_bcid,
                app_vpid,
                app_vpid,
                1000,
                0,
                1,
                crate::binder::TF_ONE_WAY,
                b"ping",
                &[],
                &[],
                &[],
            )
            .unwrap();

        // R19-4: Isolated CLONE_NEWUSER & CLONE_NEWPID containers get -EPERM on Binder open,
        // and open-then-unshare gets -EPERM on Binder transact!
        let mut iso_u = crate::client::ContainerClient::connect(&sock).unwrap();
        let iso_u_vpid = iso_u
            .register_process(96_203, None, CLONE_NEWUSER, "iso-u", "/bin/sh", &[])
            .unwrap();
        assert_eq!(
            iso_u.binder_open(BinderDomain::Binder, iso_u_vpid).err(),
            Some(-libc::EPERM)
        );
        assert_eq!(
            iso_u.binder_open_v2(BinderDomain::Binder, iso_u_vpid).err(),
            Some(-libc::EPERM)
        );

        let mut iso_p = crate::client::ContainerClient::connect(&sock).unwrap();
        let iso_p_vpid = iso_p
            .register_process(96_204, None, CLONE_NEWPID, "iso-p", "/bin/sh", &[])
            .unwrap();
        assert_eq!(
            iso_p.binder_open_v2(BinderDomain::Binder, iso_p_vpid).err(),
            Some(-libc::EPERM)
        );

        // Open-then-unshare(CLONE_NEWUSER) MUST fail on subsequent transact!
        android_app.unshare(app_vpid, CLONE_NEWUSER).unwrap();
        assert_eq!(
            android_app
                .binder_transact_v2(
                    BinderDomain::Binder,
                    app_bcid,
                    app_vpid,
                    app_vpid,
                    1000,
                    0,
                    2,
                    crate::binder::TF_ONE_WAY,
                    b"escape",
                    &[],
                    &[],
                    &[],
                )
                .err(),
            Some(-libc::EPERM)
        );

        // R19-5: ExitedContainer gets -EPERM on uevent/route/cgroup_watch/drm_open/binder_open!
        iso_p.process_exit(iso_p_vpid, 0).unwrap();
        assert_eq!(
            iso_p.uevent_subscribe(UEVENT_GROUP_KERNEL).err(),
            Some(-libc::EPERM)
        );
        let (_rr, ww) = UnixDatagram::pair().unwrap();
        assert_eq!(
            iso_p.route_subscribe(0, RTMGRP_LINK, Some(ww.as_raw_fd())),
            Err(-libc::EPERM)
        );
        assert_eq!(iso_p.cgroup_watch("/").err(), Some(-libc::EPERM));
        assert_eq!(
            iso_p.drm_open(DrmNodeKind::Render, 1000, 1).err(),
            Some(-libc::EPERM)
        );
        assert_eq!(
            iso_p.binder_open_v2(BinderDomain::Binder, iso_p_vpid).err(),
            Some(-libc::EPERM)
        );

        // R19-5: Per-owner caps for unprivileged uid=1000 on uevent, route, cgroup_watch, and
        // cross-connection DRM opens (and root still succeeds on all four!).
        let mut u1000 = crate::client::ContainerClient::connect(&sock).unwrap();
        let u1000_vpid = u1000
            .register_process(96_205, None, 0, "u1000", "/bin/sh", &[])
            .unwrap();
        u1000
            .set_cred(u1000_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        root_c.cgroup_mkdir("/user.slice").unwrap();
        root_c.cgroup_mkdir("/user.slice/user-1000.slice").unwrap();
        u1000
            .cgroup_mkdir("/user.slice/user-1000.slice/own_cg")
            .unwrap();

        {
            let mut uevent_fds = Vec::new();
            for _ in 0..MAX_UNPRIV_UEVENT_SUBS_PER_OWNER {
                uevent_fds.push(u1000.uevent_subscribe(UEVENT_GROUP_KERNEL).unwrap());
            }
            assert_eq!(
                u1000.uevent_subscribe(UEVENT_GROUP_KERNEL).err(),
                Some(-libc::EMFILE)
            );
            let _root_uev = root_c.uevent_subscribe(UEVENT_GROUP_KERNEL).unwrap();
        }

        {
            let mut route_keep = Vec::new();
            for _ in 0..MAX_UNPRIV_ROUTE_SUBS_PER_OWNER {
                let (r, w) = UnixDatagram::pair().unwrap();
                let sid = u1000
                    .route_subscribe(0, RTMGRP_LINK, Some(w.as_raw_fd()))
                    .unwrap();
                assert!(sid > 0);
                route_keep.push((r, w));
            }
            let (_rr2, ww2) = UnixDatagram::pair().unwrap();
            assert_eq!(
                u1000.route_subscribe(0, RTMGRP_LINK, Some(ww2.as_raw_fd())),
                Err(-libc::EMFILE)
            );
            let (_rr_root, ww_root) = UnixDatagram::pair().unwrap();
            assert!(
                root_c
                    .route_subscribe(0, RTMGRP_LINK, Some(ww_root.as_raw_fd()))
                    .unwrap()
                    > 0
            );
        }

        {
            let mut watch_fds = Vec::new();
            for _ in 0..MAX_UNPRIV_CGROUP_WATCHERS_PER_OWNER {
                watch_fds.push(
                    u1000
                        .cgroup_watch("/user.slice/user-1000.slice/own_cg")
                        .unwrap(),
                );
            }
            assert_eq!(
                u1000
                    .cgroup_watch("/user.slice/user-1000.slice/own_cg")
                    .err(),
                Some(-libc::EMFILE)
            );
            let _root_watch = root_c.cgroup_watch("/").unwrap();
        }

        // Cross-connection DRM per-owner cap (128 across 3 connections of uid=1000).
        let mut drm_clients = Vec::new();
        let mut drm_handles = Vec::new();
        for conn_idx in 0..3 {
            let mut c = crate::client::ContainerClient::connect(&sock).unwrap();
            let vp = c
                .register_process(96_210 + conn_idx, None, 0, "drm-u", "/bin/sh", &[])
                .unwrap();
            c.set_cred(vp, 1000, 1000, 1000, 1000, 1000, 1000).unwrap();
            drm_clients.push(c);
        }
        for i in 0..MAX_UNPRIV_DRM_OPENS_PER_OWNER {
            let c = &mut drm_clients[i / MAX_DRM_PER_CONN];
            let (fh, w, x) = c.drm_open(DrmNodeKind::Render, 1000, 1).unwrap();
            drm_handles.push((fh, w, x));
        }
        // 129th open on a fresh 3rd connection of the SAME uid=1000 hits -EMFILE!
        assert_eq!(
            drm_clients[2].drm_open(DrmNodeKind::Render, 1000, 1).err(),
            Some(-libc::EMFILE)
        );
        // Root can still open Primary cleanly!
        let (root_pfh, _rw, _rx) = root_c.drm_open(DrmNodeKind::Primary, 0, 1).unwrap();
        root_c.drm_close(root_pfh).unwrap();

        drop(drm_handles);
        drop(drm_clients);
        drop(u1000);
        drop(iso_p);
        drop(iso_u);
        drop(android_app);
        drop(root_c);
        daemon.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
