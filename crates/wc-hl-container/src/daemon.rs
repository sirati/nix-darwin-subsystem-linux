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

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use dwsl_drm::drm::SharedDrm;
use dwsl_drm::kms::{DrmModeInfo, KmsCommitSink};

use crate::binder::{BinderBroker, BinderDomain, BinderLooperOp, MAX_BINDER_OFFSETS};
use crate::cgroup::CgroupEventChange;
use crate::drm::{DrmBroker, DrmIoctlReply, drm_kind_from_u8, drm_kind_to_u8};
use crate::evdev::{EvdevBroker, EvdevKind};
use crate::eventfd::CrossEventFd;
use crate::host_exec::{
    HostBindMount, HostExecConfig, HostExecDecision, HostExecPolicy, HostExecRlimits,
    validate_absolute_host_path,
};
use crate::macos_apps::LaunchedMacApp;
use crate::ns::{ContainerState, VirtualCred};
use crate::protocol::{
    self, Decoder, Encoder, OP_BINDER_CLEAR_DEATH, OP_BINDER_CLOSE, OP_BINDER_CLOSE_V2,
    OP_BINDER_LOOPER, OP_BINDER_OPEN, OP_BINDER_OPEN_V2, OP_BINDER_RECV, OP_BINDER_RECV_V2,
    OP_BINDER_REPLY, OP_BINDER_REPLY_V2, OP_BINDER_REQUEST_DEATH, OP_BINDER_SET_CONTEXT_MGR,
    OP_BINDER_SET_CONTEXT_MGR_V2, OP_BINDER_SET_MAX_THREADS, OP_BINDER_SET_MAX_THREADS_V2,
    OP_BINDER_TRANSACT, OP_BINDER_TRANSACT_V2, OP_CGROUP_MKDIR, OP_CGROUP_READ, OP_CGROUP_READDIR,
    OP_CGROUP_RMDIR, OP_CGROUP_STAT, OP_CGROUP_WATCH, OP_CGROUP_WRITE, OP_DRM_ATTACH, OP_DRM_CLOSE,
    OP_DRM_DUMB_MMAP, OP_DRM_IOCTL, OP_DRM_OPEN, OP_DRM_POLL_FD, OP_DRM_READ_EVENTS,
    OP_DRM_TRANSFER_REF, OP_EVDEV_ATTACH, OP_EVDEV_CLOSE, OP_EVDEV_INJECT, OP_EVDEV_IOCTL,
    OP_EVDEV_OPEN, OP_EVDEV_POLL, OP_EVDEV_READ, OP_EVDEV_TRANSFER_REF, EVDEV_INJECT_ABS_MOTION,
    EVDEV_INJECT_BUTTON, EVDEV_INJECT_KEY,
    OP_EVENTFD_CREATE, OP_EVENTFD_LOOKUP, OP_EXEC, OP_EXIT, OP_GET_PEER_CRED, OP_GET_SUBREAPER,
    OP_HOST_EXEC_DROP_CAP, OP_HOST_EXEC_EVAL, OP_HOST_EXEC_REGISTER_CHILD, OP_HOST_EXEC_SET_CONFIG,
    OP_LIST_BINDS, OP_MACOS_LAUNCH_APP, OP_MACOS_LIST_LAUNCHED, OP_MOUNT, OP_PING, OP_PROC_READ,
    OP_PROC_READDIR, OP_PROC_READLINK, OP_PROC_WRITE, OP_REGISTER, OP_RESOLVE_PID,
    OP_ROUTE_BROADCAST, OP_ROUTE_SUBSCRIBE, OP_SECCOMP_META,
    OP_SET_CRED, OP_SETHOSTNAME, OP_SET_SUBREAPER, OP_UEVENT_SUBSCRIBE, OP_UMOUNT, OP_UNSHARE,
    OP_WAIT_CHILD,
};
use crate::route::RouteBroker;
use crate::uevent::UeventBroker;

struct CgroupWatcher {
    cgroup_path: String,
    write_fd: OwnedFd,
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

/// Per-domain Binder broker locks so `/dev/binder`, `/dev/hwbinder`, and
/// `/dev/vndbinder` never contend with each other or with `DaemonInner`
/// (`/proc`, cgroup, vpid, eventfd, host-exec queries).
struct BinderBrokers {
    binder: Mutex<BinderBroker>,
    hwbinder: Mutex<BinderBroker>,
    vndbinder: Mutex<BinderBroker>,
}

impl BinderBrokers {
    fn new() -> Self {
        Self {
            binder: Mutex::new(BinderBroker::default()),
            hwbinder: Mutex::new(BinderBroker::default()),
            vndbinder: Mutex::new(BinderBroker::default()),
        }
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

struct DaemonInner {
    bridge_sock: PathBuf,
    state: ContainerState,
    watchers: Vec<CgroupWatcher>,
    eventfds: BTreeMap<u64, CrossEventFd>,
    next_efd_id: u64,
    launched_macos_apps: Vec<LaunchedMacApp>,
    #[cfg(not(target_os = "macos"))]
    next_mock_host_pid: i32,
}

impl DaemonInner {
    fn new(container_id: String, uid: u32, gid: u32) -> Self {
        Self {
            bridge_sock: PathBuf::new(),
            state: ContainerState::new(container_id, uid, gid),
            watchers: Vec::new(),
            eventfds: BTreeMap::new(),
            next_efd_id: 1,
            launched_macos_apps: Vec::new(),
            #[cfg(not(target_os = "macos"))]
            next_mock_host_pid: 900_000,
        }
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

        let (registered_vpid, changes) = self.state.register_native_child(
            caller_vpid,
            host_pid,
            comm,
            norm_app_path.clone(),
        )?;
        self.notify_cgroup_changes(&changes);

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

        let bundle_dir = Path::new(norm_app_path);
        if !bundle_dir.is_dir() {
            return Err(-libc::ENOENT);
        }

        let plist_info = std::fs::read(bundle_dir.join("Contents").join("Info.plist"))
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

        // Prefer direct bundle executable spawn so we obtain the exact child
        // host PID immediately and inherit Seatbelt confinement cleanly.
        let direct_exec = plist_info
            .as_ref()
            .and_then(|i| i.executable.as_deref())
            .map(|exe| bundle_dir.join("Contents").join("MacOS").join(exe))
            .filter(|p| {
                std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            });

        // Under Unrestricted policy (e.g. desktop `--sync-macos-apps`), launch
        // via LaunchServices (`/usr/bin/open -a <app_path>`) so macOS places
        // the app in the user's Aqua GUI session with proper bundle identity,
        // App Sandbox container setup, and WindowServer registration.
        if matches!(decision, HostExecDecision::AllowUnrestricted) {
            let mut cmd = Command::new("/usr/bin/open");
            cmd.args(["-a", norm_app_path])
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
                Ok(mut child) => {
                    let host_pid = child.id() as i32;
                    let app_label = norm_app_path.to_string();
                    let _ = thread::Builder::new()
                        .name("wc-macos-open-reap".into())
                        .spawn(move || match child.wait() {
                            Ok(status) if !status.success() => {
                                eprintln!(
                                    "wc-hl-manager: /usr/bin/open -a {app_label} exited with {status}"
                                );
                            }
                            Err(e) => {
                                eprintln!(
                                    "wc-hl-manager: wait on /usr/bin/open -a {app_label} failed: {e}"
                                );
                            }
                            _ => {}
                        });
                    return Ok((host_pid, effective_bundle_id));
                }
                Err(open_err) => {
                    if direct_exec.is_none() {
                        return Err(-open_err.raw_os_error().unwrap_or(libc::ENOEXEC));
                    }
                    eprintln!(
                        "wc-hl-manager: /usr/bin/open failed for {norm_app_path} ({open_err}); falling back to direct bundle executable"
                    );
                }
            }
        }

        // Under Sandboxed policy (or as fallback if `/usr/bin/open` cannot be
        // spawned), run the bundle executable directly so the child inherits
        // Seatbelt confinement cleanly and reports its exact host PID.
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
            let mut child = cmd
                .spawn()
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOEXEC))?;
            let host_pid = child.id() as i32;
            let _ = thread::Builder::new()
                .name("wc-macos-reap".into())
                .spawn(move || {
                    let _ = child.wait();
                });
            return Ok((host_pid, effective_bundle_id));
        }

        // Fallback to `/usr/bin/open -n -a <app_path>` when CFBundleExecutable
        // is absent or requires LaunchServices.
        let mut cmd = Command::new("/usr/bin/open");
        cmd.args(["-n", "-a", norm_app_path])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !args.is_empty() {
            cmd.arg(macos_open_args_separator(args)).args(args);
        }
        if !wayland_display.is_empty() {
            cmd.env("WAYLAND_DISPLAY", wayland_display);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOEXEC))?;
        let host_pid = child.id() as i32;
        let _ = thread::Builder::new()
            .name("wc-macos-open-reap".into())
            .spawn(move || {
                let _ = child.wait();
            });
        Ok((host_pid, effective_bundle_id))
    }

    #[cfg(not(target_os = "macos"))]
    fn spawn_macos_app_bundle(
        &mut self,
        _caller_vpid: i32,
        _norm_app_path: &str,
        bundle_id: String,
        _wayland_display: &str,
        _args: &[String],
        _decision: HostExecDecision,
    ) -> Result<(i32, String), i32> {
        let host_pid = self.next_mock_host_pid;
        self.next_mock_host_pid += 1;
        Ok((host_pid, bundle_id))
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

    fn handle_request(
        &mut self,
        op: u16,
        dec: &mut Decoder<'_>,
        conn_vpid: &mut Option<i32>,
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
                let (vpid, changes) = self.state.register_process(
                    host_pid,
                    parent_vpid,
                    comm,
                    exe,
                    cmdline,
                    clone_flags,
                )?;
                if conn_vpid.is_none() {
                    *conn_vpid = Some(vpid);
                }
                self.notify_cgroup_changes(&changes);
                enc.i32(vpid);
            }
            OP_EXIT => {
                let vpid = dec.i32()?;
                let wait_status = dec.i32()?;
                let (parent, changes) = self.state.process_exit(vpid, wait_status)?;
                self.notify_cgroup_changes(&changes);
                if *conn_vpid == Some(vpid) {
                    *conn_vpid = None;
                }
                enc.i32(parent);
            }
            OP_EXEC => {
                let vpid = dec.i32()?;
                let comm = dec.str()?;
                let exe = dec.str()?;
                let cmdline = dec.str_list()?;
                self.state.update_exec(vpid, comm, exe, cmdline)?;
            }
            OP_UNSHARE => {
                let vpid = dec.i32()?;
                let flags = dec.u64()?;
                self.state.unshare(vpid, flags)?;
            }
            OP_SET_SUBREAPER => {
                let vpid = dec.i32()?;
                let enable = dec.u8()? != 0;
                self.state.set_subreaper(vpid, enable)?;
            }
            OP_GET_SUBREAPER => {
                let vpid = dec.i32()?;
                enc.u8(u8::from(self.state.get_subreaper(vpid)?));
            }
            OP_WAIT_CHILD => {
                let caller = dec.i32()?;
                let target = dec.i32()?;
                match self.state.wait_child(caller, target)? {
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
                let host_pid = self.state.resolve_host_pid(vpid)?;
                enc.i32(host_pid);
            }
            OP_SETHOSTNAME => {
                let vpid = dec.i32()?;
                let name = dec.str()?;
                self.state.sethostname(vpid, name)?;
            }
            OP_MOUNT => {
                let vpid = dec.i32()?;
                let source = dec.str()?;
                let target = dec.str()?;
                let fstype = dec.str()?;
                let options = dec.str()?;
                self.state.mount(vpid, source, target, fstype, options)?;
            }
            OP_UMOUNT => {
                let vpid = dec.i32()?;
                let target = dec.str()?;
                self.state.umount(vpid, &target)?;
            }
            OP_LIST_BINDS => {
                let vpid = dec.i32()?;
                let binds = self.state.list_binds(vpid)?;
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
                self.state.set_cred(
                    vpid,
                    VirtualCred {
                        ruid,
                        euid,
                        suid,
                        rgid,
                        egid,
                        sgid,
                    },
                )?;
            }
            OP_GET_PEER_CRED => {
                let host_pid = dec.i32()?;
                let (vpid, uid, gid) = self.state.get_peer_cred(host_pid)?;
                enc.i32(vpid);
                enc.u32(uid);
                enc.u32(gid);
            }
            OP_CGROUP_MKDIR => {
                let path = dec.str()?;
                let ino = self.state.cgroups.mkdir(&path)?;
                enc.u64(ino);
            }
            OP_CGROUP_RMDIR => {
                let path = dec.str()?;
                self.state.cgroups.rmdir(&path)?;
            }
            OP_CGROUP_STAT => {
                let path = dec.str()?;
                let st = self.state.cgroups.stat(&path)?;
                enc.stat(&st);
            }
            OP_CGROUP_READDIR => {
                let path = dec.str()?;
                let entries = self.state.cgroups.readdir(&path)?;
                enc.dir_entries(&entries);
            }
            OP_CGROUP_READ => {
                let path = dec.str()?;
                let data = self.state.cgroups.read_file(&path)?;
                enc.bytes(&data);
            }
            OP_CGROUP_WRITE => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let data = dec.bytes()?;
                let (changes, kill_vpids) =
                    self.state.cgroups.write_file(&path, data, caller)?;
                self.notify_cgroup_changes(&changes);
                // Translate virtual PIDs to host PIDs for cgroup.kill.
                let mut host_kills = Vec::new();
                for vp in kill_vpids {
                    if let Ok(hp) = self.state.resolve_host_pid(vp) {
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
                // Verify target cgroup exists.
                self.state.cgroups.stat(&norm)?;
                let (rfd, wfd) = crate::drm::create_nonblock_pipe()
                    .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
                self.watchers.push(CgroupWatcher {
                    cgroup_path: norm,
                    write_fd: wfd,
                });
                out_fds.push(rfd);
            }
            OP_PROC_READ => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let data = self.state.proc_read(caller, &path)?;
                enc.bytes(&data);
            }
            OP_PROC_WRITE => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let data = dec.bytes()?;
                self.state.proc_write(caller, &path, data)?;
            }
            OP_PROC_READLINK => {
                let caller = dec.i32()?;
                let path = dec.str()?;
                let target = self.state.proc_readlink(caller, &path)?;
                enc.str(&target);
            }
            OP_PROC_READDIR => {
                let path = dec.str()?;
                let entries = self.state.proc_readdir(&path)?;
                enc.dir_entries(&entries);
            }
            OP_SECCOMP_META => {
                let vpid = dec.i32()?;
                let nnp = dec.u8()? != 0;
                let mode = dec.u8()?;
                let count = dec.u32()?;
                self.state.update_seccomp_meta(vpid, nnp, mode, count)?;
            }
            OP_EVENTFD_CREATE => {
                let initval = dec.u64()?;
                let flags = dec.u32()?;
                let id = self.next_efd_id;
                self.next_efd_id += 1;
                let efd = CrossEventFd::new_with_id(id, initval, flags).map_err(|e| {
                    -e.raw_os_error().unwrap_or(libc::ENOMEM)
                })?;
                let (b_fd, r_fd, w_fd) = efd.try_clone_fds().map_err(|e| {
                    -e.raw_os_error().unwrap_or(libc::EMFILE)
                })?;
                // Bound retained cross-box eventfd lookup entries so long-running
                // containers (Android/Plasma) never exhaust host file descriptors.
                while self.eventfds.len() >= 1024 {
                    if let Some((&oldest_id, _)) = self.eventfds.iter().next() {
                        self.eventfds.remove(&oldest_id);
                    } else {
                        break;
                    }
                }
                self.eventfds.insert(id, efd);
                enc.u64(id);
                out_fds.push(b_fd);
                out_fds.push(r_fd);
                out_fds.push(w_fd);
            }
            OP_EVENTFD_LOOKUP => {
                let id = dec.u64()?;
                let efd = self.eventfds.get(&id).ok_or(-libc::ENOENT)?;
                let (b_fd, r_fd, w_fd) = efd.try_clone_fds().map_err(|e| {
                    -e.raw_os_error().unwrap_or(libc::EMFILE)
                })?;
                enc.u64(id);
                out_fds.push(b_fd);
                out_fds.push(r_fd);
                out_fds.push(w_fd);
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
                self.state.drop_host_exec_cap(vpid)?;
            }
            OP_HOST_EXEC_EVAL => {
                let vpid = dec.i32()?;
                let target_raw = dec.str()?;
                let target = if target_raw.is_empty() {
                    None
                } else {
                    Some(target_raw.as_str())
                };
                match self.state.evaluate_host_exec(vpid, target)? {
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
                let (vpid, changes) =
                    self.state
                        .register_native_child(parent_vpid, child_host_pid, comm, exe)?;
                self.notify_cgroup_changes(&changes);
                enc.i32(vpid);
            }
            OP_MACOS_LIST_LAUNCHED => {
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
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let wake = Arc::new(wc_unix_ipc::WakePipe::new()?);
        let thread_wake = Arc::clone(&wake);

        let uid = wc_unix_ipc::current_euid();
        // SAFETY: getegid has no arguments or preconditions.
        let gid = unsafe { libc::getegid() };
        let mut daemon_inner = DaemonInner::new(container_id, uid, gid);
        if reserve_vpid1 {
            daemon_inner.state.next_vpid = daemon_inner.state.next_vpid.max(2);
        }
        daemon_inner.bridge_sock = session_bridge(&socket_path);
        daemon_inner.state.set_host_exec_config(host_exec);
        let inner = Arc::new(Mutex::new(daemon_inner));
        let binder = Arc::new(BinderBrokers::new());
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
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let inner_c = Arc::clone(&inner_bg);
                            let binder_c = Arc::clone(&binder_bg);
                            let drm_c = Arc::clone(&drm_bg);
                            let evdev_c = Arc::clone(&evdev_bg);
                            let uevent_c = Arc::clone(&uevent_bg);
                            let route_c = Arc::clone(&route_bg);
                            let expected_uid = uid;
                            let _ = thread::spawn(move || {
                                handle_client(
                                    stream,
                                    inner_c,
                                    binder_c,
                                    drm_c,
                                    evdev_c,
                                    uevent_c,
                                    route_c,
                                    expected_uid,
                                );
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            let mut pfds = [
                                wc_unix_ipc::PollEntry::new(listener.as_fd(), libc::POLLIN),
                                wc_unix_ipc::PollEntry::new(thread_wake.read_fd(), libc::POLLIN),
                            ];
                            if wc_unix_ipc::poll_fds(&mut pfds, -1).is_err() {
                                break;
                            }
                            if pfds[1].revents & libc::POLLIN != 0 {
                                let _ = thread_wake.drain();
                            }
                        }
                        Err(_) => break,
                    }
                }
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
    /// leaving native macOS apps launched from the container untouched.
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
                .filter(|&pid| pid > 1 && pid != self_pid && !native_apps.contains(&pid))
                .collect()
        };
        for pid in pids {
            // SAFETY: Only positive guest process IDs are supplied, excluding the manager itself.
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

fn handle_drm_request(
    drm: &Arc<Mutex<DrmBroker>>,
    op: u16,
    dec: &mut Decoder<'_>,
    mut in_fds: Vec<OwnedFd>,
    conn_drm_fhs: &mut Vec<u64>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let mut enc = Encoder::new();
    let mut out_fds = Vec::new();
    let mut broker = drm.lock().unwrap_or_else(|e| e.into_inner());
    match op {
        OP_DRM_OPEN => {
            let kind = drm_kind_from_u8(dec.u8()?)?;
            let uid = dec.u32()?;
            let pid = dec.u32()?;
            let (fh, wake_rfd, transfer_fd) = broker.open(kind, uid, pid)?;
            conn_drm_fhs.push(fh);
            enc.u64(fh);
            out_fds.push(wake_rfd);
            out_fds.push(transfer_fd);
        }
        OP_DRM_ATTACH => {
            let fh = dec.u64()?;
            let (kind, wake_rfd, transfer_fd) = broker.attach(fh)?;
            conn_drm_fhs.push(fh);
            enc.u8(drm_kind_to_u8(kind));
            out_fds.push(wake_rfd);
            out_fds.push(transfer_fd);
        }
        OP_DRM_CLOSE => {
            let fh = dec.u64()?;
            if let Some(pos) = conn_drm_fhs.iter().position(|&x| x == fh) {
                conn_drm_fhs.swap_remove(pos);
            }
            broker.close(fh)?;
        }
        OP_DRM_TRANSFER_REF => {
            let fh = dec.u64()?;
            let delta = dec.i32()?;
            match delta {
                1 => broker.begin_transfer(fh)?,
                -1 => broker.cancel_transfer(fh)?,
                _ => return Err(-libc::EINVAL),
            }
        }
        OP_DRM_IOCTL => {
            let fh = dec.u64()?;
            let uid = dec.u32()?;
            let pid = dec.u32()?;
            let cmd = dec.u32()?;
            let arg = dec.u64()?;
            let out_size = dec.u32()?;
            let in_data = dec.bytes()?;
            let prime_token = dec.bytes()?;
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
            let events = broker.read_events(fh, max_bytes)?;
            enc.bytes(&events);
        }
        OP_DRM_POLL_FD => {
            let fh = dec.u64()?;
            let mask = broker.poll_fd(fh)?;
            enc.u32(mask);
        }
        OP_DRM_DUMB_MMAP => {
            let fh = dec.u64()?;
            let offset = dec.u64()?;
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

fn handle_evdev_request(
    evdev: &Arc<Mutex<EvdevBroker>>,
    op: u16,
    dec: &mut Decoder<'_>,
    conn_evdev_ids: &mut Vec<u64>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let mut enc = Encoder::new();
    let mut out_fds = Vec::new();
    let mut broker = evdev.lock().unwrap_or_else(|e| e.into_inner());
    match op {
        OP_EVDEV_OPEN => {
            let kind = EvdevKind::from_u8(dec.u8()?)?;
            let (id, wake_rfd, transfer_fd) = broker.open(kind)?;
            conn_evdev_ids.push(id);
            enc.u64(id);
            out_fds.push(wake_rfd);
            out_fds.push(transfer_fd);
        }
        OP_EVDEV_ATTACH => {
            let id = dec.u64()?;
            let (kind, wake_rfd, transfer_fd) = broker.attach(id)?;
            conn_evdev_ids.push(id);
            enc.u8(kind as u8);
            out_fds.push(wake_rfd);
            out_fds.push(transfer_fd);
        }
        OP_EVDEV_CLOSE => {
            let id = dec.u64()?;
            if let Some(pos) = conn_evdev_ids.iter().position(|&x| x == id) {
                conn_evdev_ids.swap_remove(pos);
            }
            broker.close(id)?;
        }
        OP_EVDEV_TRANSFER_REF => {
            let id = dec.u64()?;
            let delta = dec.i32()?;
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
            let out_cap = dec.u32()?;
            let (result, out_data) = broker.ioctl(id, cmd, in_data, out_cap)?;
            enc.i32(result);
            enc.bytes(&out_data);
        }
        OP_EVDEV_READ => {
            let id = dec.u64()?;
            let max_bytes = dec.u32()?;
            let events = broker.read(id, max_bytes)?;
            enc.bytes(&events);
        }
        OP_EVDEV_POLL => {
            let id = dec.u64()?;
            let revents = broker.poll(id)?;
            enc.u32(revents);
        }
        OP_EVDEV_INJECT => match dec.u8()? {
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
        },
        _ => return Err(-libc::ENOSYS),
    }
    Ok((enc.finish(), out_fds))
}

fn handle_app_launch(
    inner: &Mutex<DaemonInner>,
    dec: &mut Decoder<'_>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let caller = dec.i32()?;
    let bundle = dec.str()?;
    let path = dec.str()?;
    let display = dec.str()?;
    let args = dec.str_list()?;
    let mut daemon = inner.lock().unwrap_or_else(|e| e.into_inner());
    let (pid, vpid) = if path == "waycompose://webkit" {
        if bundle != "org.waycompose.safari-webkit" || args.len() > 1 {
            return Err(-libc::EINVAL);
        }
        // An existing bridge process cannot inherit a child's sandbox.
        if !matches!(
            daemon.state.evaluate_host_exec(caller, None)?,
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
        daemon.launch_macos_app(caller, bundle, path, display, args)?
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
    )
}

fn handle_binder_request(
    binder: &BinderBrokers,
    op: u16,
    dec: &mut Decoder<'_>,
    in_fds: Vec<OwnedFd>,
    conn_binder_clients: &mut Vec<(BinderDomain, u64)>,
) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
    let mut enc = Encoder::new();
    let mut out_fds: Vec<OwnedFd> = Vec::new();
    let domain = BinderDomain::from_u8(dec.u8()?)?;

    match op {
        OP_BINDER_OPEN => {
            let vpid = dec.i32()?;
            let (cid, wake_rfd) = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .open_client(domain, vpid)?;
            conn_binder_clients.push((domain, cid));
            out_fds.push(wake_rfd);
        }
        OP_BINDER_CLOSE => {
            let vpid = dec.i32()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close(domain, vpid);
        }
        OP_BINDER_SET_MAX_THREADS => {
            let vpid = dec.i32()?;
            let max_threads = dec.u32()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_max_threads(domain, vpid, max_threads)?;
        }
        OP_BINDER_SET_CONTEXT_MGR => {
            let vpid = dec.i32()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_context_mgr(domain, vpid)?;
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
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transact(
                    domain,
                    sender_vpid,
                    sender_uid,
                    target_handle,
                    code,
                    flags,
                    payload,
                    offsets,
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
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reply(
                    domain,
                    sender_vpid,
                    sender_uid,
                    code,
                    flags,
                    payload,
                    offsets,
                    in_fds,
                )?;
            enc.i32(dst);
        }
        OP_BINDER_RECV => {
            let vpid = dec.i32()?;
            let msg = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_inbox(domain, vpid)?;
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
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .looper_ctl(domain, client_id, vpid, vtid, looper_op)?;
        }
        OP_BINDER_REQUEST_DEATH => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let handle = dec.u32()?;
            let cookie = dec.u64()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .request_death_notification(domain, client_id, vpid, handle, cookie)?;
        }
        OP_BINDER_CLEAR_DEATH => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let handle = dec.u32()?;
            let cookie = dec.u64()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear_death_notification(domain, client_id, vpid, handle, cookie)?;
        }
        OP_BINDER_OPEN_V2 => {
            let vpid = dec.i32()?;
            let (client_id, wake_rfd) = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .open_client(domain, vpid)?;
            conn_binder_clients.push((domain, client_id));
            enc.u64(client_id);
            out_fds.push(wake_rfd);
        }
        OP_BINDER_CLOSE_V2 => {
            let client_id = dec.u64()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_client(domain, client_id);
            conn_binder_clients.retain(|&(d, c)| !(d == domain && c == client_id));
        }
        OP_BINDER_SET_MAX_THREADS_V2 => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
            let max_threads = dec.u32()?;
            binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_max_threads_client(domain, client_id, vpid, max_threads)?;
        }
        OP_BINDER_SET_CONTEXT_MGR_V2 => {
            let client_id = dec.u64()?;
            let vpid = dec.i32()?;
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
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transact_v2(
                    domain,
                    client_id,
                    sender_vpid,
                    sender_vtid,
                    sender_uid,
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
            let dst = binder
                .domain(domain)
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reply_v2(
                    domain,
                    client_id,
                    sender_vpid,
                    sender_vtid,
                    sender_uid,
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
                    out_fds.extend(msg.fds);
                }
            }
        }
        _ => return Err(-libc::ENOSYS),
    }

    Ok((enc.finish(), out_fds))
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    stream: UnixStream,
    inner: Arc<Mutex<DaemonInner>>,
    binder: Arc<BinderBrokers>,
    drm: Arc<Mutex<DrmBroker>>,
    evdev: Arc<Mutex<EvdevBroker>>,
    uevent: Arc<Mutex<UeventBroker>>,
    route: Arc<Mutex<RouteBroker>>,
    expected_uid: u32,
) {
    let sock = stream.as_raw_fd();
    // Enforce same-UID peer identity using OS kernel credentials (no crypto).
    match protocol::peer_uid(sock) {
        Ok(uid) if uid == expected_uid => {}
        _ => return,
    }
    let _ = stream.set_nonblocking(false);

    let mut conn_vpid: Option<i32> = None;
    let mut conn_binder_clients: Vec<(BinderDomain, u64)> = Vec::new();
    let mut conn_drm_fhs: Vec<u64> = Vec::new();
    let mut conn_evdev_ids: Vec<u64> = Vec::new();
    while let Ok((payload, in_fds)) = protocol::recv_frame(sock) {
        let mut dec = Decoder::new(&payload);
        let reply = match dec.u16() {
            Ok(OP_MACOS_LAUNCH_APP) => handle_app_launch(&inner, &mut dec),
            Ok(op) if is_binder_op(op) => {
                handle_binder_request(&binder, op, &mut dec, in_fds, &mut conn_binder_clients)
            }
            Ok(OP_EXIT) => dec.i32().and_then(|vpid| {
                let wait_status = dec.i32()?;
                binder.close_all_for_vpid(vpid);
                let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                let (parent, changes) = guard.state.process_exit(vpid, wait_status)?;
                guard.notify_cgroup_changes(&changes);
                if conn_vpid == Some(vpid) {
                    conn_vpid = None;
                }
                let mut enc = Encoder::new();
                enc.i32(parent);
                Ok((enc.finish(), Vec::new()))
            }),
            Ok(op @ (OP_DRM_OPEN..=OP_DRM_DUMB_MMAP | OP_DRM_TRANSFER_REF)) => {
                handle_drm_request(&drm, op, &mut dec, in_fds, &mut conn_drm_fhs)
            }
            Ok(op @ (OP_EVDEV_OPEN..=OP_EVDEV_POLL | OP_EVDEV_TRANSFER_REF | OP_EVDEV_INJECT)) => {
                handle_evdev_request(&evdev, op, &mut dec, &mut conn_evdev_ids)
            }
            Ok(OP_UEVENT_SUBSCRIBE) => dec.u32().and_then(|nl_groups| {
                let read_fd = uevent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .subscribe(nl_groups)?;
                Ok((Vec::new(), vec![read_fd]))
            }),
            Ok(OP_ROUTE_SUBSCRIBE) => dec.u64().and_then(|sub_id| {
                let nl_groups = dec.u32()?;
                let write_fd = in_fds.into_iter().next();
                let assigned = route
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .subscribe(sub_id, nl_groups, write_fd)?;
                let mut enc = Encoder::new();
                enc.u64(assigned);
                Ok((enc.finish(), Vec::new()))
            }),
            Ok(OP_ROUTE_BROADCAST) => dec.u32().and_then(|group_bit| {
                let data = dec.bytes()?;
                let delivered = route
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .broadcast(group_bit, data) as u32;
                let mut enc = Encoder::new();
                enc.u32(delivered);
                Ok((enc.finish(), Vec::new()))
            }),
            Ok(op) => {
                let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.handle_request(op, &mut dec, &mut conn_vpid)
            }
            Err(e) => Err(e),
        };
        let mut resp = Encoder::new();
        let out_fds = match reply {
            Ok((body, fds)) => {
                resp.i32(0);
                resp.bytes(&body);
                fds
            }
            Err(errno) => {
                resp.i32(errno);
                resp.bytes(&[]);
                Vec::new()
            }
        };
        let raw_fds = protocol::raw_fds(&out_fds);
        if protocol::send_frame(sock, &resp.finish(), &raw_fds).is_err() {
            break;
        }
    }

    // Automatic crash cleanup: if the `hl` process died without closing its
    // DRM/evdev/Binder handles or sending OP_EXIT, release every handle
    // attached over this connection (dropping DRM master / evdev grabs when
    // refcounts reach 0), mark the process exited (SIGKILL status = 9),
    // reparent orphans, and fire cgroup.events.
    if !conn_drm_fhs.is_empty() {
        let mut broker = drm.lock().unwrap_or_else(|e| e.into_inner());
        for fh in conn_drm_fhs {
            let _ = broker.close(fh);
        }
    }
    if !conn_evdev_ids.is_empty() {
        let mut broker = evdev.lock().unwrap_or_else(|e| e.into_inner());
        for id in conn_evdev_ids {
            let _ = broker.close(id);
        }
    }
    for (domain, cid) in conn_binder_clients {
        binder
            .domain(domain)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .close_client(domain, cid);
    }
    if let Some(vpid) = conn_vpid {
        binder.close_all_for_vpid(vpid);
        let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok((_parent, changes)) = guard.state.process_exit(vpid, 9) {
            guard.notify_cgroup_changes(&changes);
        }
    }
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
}
