//! Native macOS Sleep & Display-Idle Inhibition ("Caffeination") controlled by
//! Linux `org.freedesktop.login1` clients (KDE PowerDevil / KWin and GNOME).
//!
//! Architecture:
//! - Platform-neutral [`SleepInhibitBackend`] trait and deterministic
//!   [`MockSleepInhibitBackend`] for unit tests on Linux and headless hosts.
//! - macOS backend (`#[cfg(target_os = "macos")]` [`macos::MacOsSleepInhibitBackend`])
//!   dynamically loading `IOKit.framework` (`IOPMAssertionCreateWithName` /
//!   `IOPMAssertionRelease`) and `CoreFoundation.framework` via `dlopen` with
//!   zero extra Cargo dependencies or linker flags.
//! - [`SleepInhibitorManager`] for KDE mode (owning `org.freedesktop.login1`):
//!   issues pipe write-end FDs for `Inhibit(what, who, why, mode)` via D-Bus
//!   `SCM_RIGHTS`, refcounts at most one macOS `PreventUserIdleSystemSleep` and
//!   one `PreventUserIdleDisplaySleep` assertion, and monitors retained read-end
//!   pipe FDs in the caller's `poll` loop for instant `POLLHUP` auto-release at
//!   0.0% idle CPU.
//! - [`Login1InhibitMirror`] for GNOME `--no-login1` mode: passively mirrors
//!   guest `systemd-logind` `BlockInhibited` `PropertiesChanged` signals into
//!   macOS `IOPMAssertion`s, releasing all assertions cleanly on `Drop`.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use wc_unix_ipc::{PollEntry, poll_fds, send_with_fds, set_nonblocking};

use crate::hw_wifi::{
    DbusEndian, DbusMessage, DbusReader, DbusWriter, MSG_TYPE_METHOD_CALL, MSG_TYPE_SIGNAL,
};

use super::{DBUS_PROPS_IFACE, LOGIN1_MANAGER_IFACE, LOGIN1_MANAGER_PATH};

/// D-Bus header field code for `UNIX_FDS` (`u`).
pub const FIELD_UNIX_FDS: u8 = 9;

/// D-Bus match rule for passive GNOME `--no-login1` `BlockInhibited` mirroring.
pub const LOGIN1_PROPERTIES_CHANGED_MATCH: &str = "type='signal',sender='org.freedesktop.login1',path='/org/freedesktop/login1',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'";

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;

const CANONICAL_WHAT_ORDER: [&str; 8] = [
    "shutdown",
    "sleep",
    "idle",
    "handle-power-key",
    "handle-suspend-key",
    "handle-hibernate-key",
    "handle-lid-switch",
    "handle-reboot-key",
];

// -------------------------------------------------- Platform-neutral trait ---

/// Kind of host power-management assertion to hold on macOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SleepInhibitKind {
    /// Prevents idle system sleep (`kIOPMAssertionTypePreventUserIdleSystemSleep`).
    SystemSleep,
    /// Prevents display dimming / display sleep (`kIOPMAssertionTypePreventUserIdleDisplaySleep`).
    DisplayIdle,
}

/// Platform-neutral sleep / display-idle assertion backend.
pub trait SleepInhibitBackend: Send + Sync {
    /// Acquire a host power assertion and return its opaque assertion ID.
    fn acquire(&self, kind: SleepInhibitKind, reason: &str) -> io::Result<u64>;

    /// Release a previously acquired host power assertion.
    fn release(&self, assertion_id: u64) -> io::Result<()>;
}

// --------------------------------------------------- Linux / mock backend ---

/// Deterministic in-memory sleep-inhibition backend for Linux and unit tests.
pub struct MockSleepInhibitBackend {
    next_id: AtomicU64,
    active: Mutex<BTreeMap<u64, (SleepInhibitKind, String)>>,
    acquired_log: Mutex<Vec<(u64, SleepInhibitKind, String)>>,
    released_log: Mutex<Vec<u64>>,
    forced_error: Mutex<Option<String>>,
}

impl Default for MockSleepInhibitBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockSleepInhibitBackend {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            active: Mutex::new(BTreeMap::new()),
            acquired_log: Mutex::new(Vec::new()),
            released_log: Mutex::new(Vec::new()),
            forced_error: Mutex::new(None),
        }
    }

    pub fn active_assertions(&self) -> Vec<(u64, SleepInhibitKind, String)> {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(&id, (k, r))| (id, *k, r.clone()))
            .collect()
    }

    pub fn active_count(&self) -> usize {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn active_count_for(&self, kind: SleepInhibitKind) -> usize {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|(k, _)| *k == kind)
            .count()
    }

    pub fn has_active(&self, kind: SleepInhibitKind) -> bool {
        self.active_count_for(kind) > 0
    }

    pub fn acquired_count(&self) -> usize {
        self.acquired_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn released_count(&self) -> usize {
        self.released_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn set_forced_error(&self, err: Option<String>) {
        *self.forced_error.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }
}

impl SleepInhibitBackend for MockSleepInhibitBackend {
    fn acquire(&self, kind: SleepInhibitKind, reason: &str) -> io::Result<u64> {
        if let Some(msg) = self
            .forced_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Err(io::Error::other(msg.clone()));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, (kind, reason.to_string()));
        self.acquired_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id, kind, reason.to_string()));
        Ok(id)
    }

    fn release(&self, assertion_id: u64) -> io::Result<()> {
        let removed = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&assertion_id);
        if removed.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown or already released assertion id {assertion_id}"),
            ));
        }
        self.released_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(assertion_id);
        Ok(())
    }
}

// -------------------------------------------------- Opt-in host power API ---

/// Policy controlling whether `org.freedesktop.login1.Manager` exposes and
/// executes macOS host power actions (`PowerOff`, `Reboot`, `Suspend`).
///
/// Disabled by default in windowed mode so clicking Shutdown inside a KWin or
/// GNOME window never powers off the host Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HostPowerPolicy {
    pub allow_host_power: bool,
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl HostPowerPolicy {
    pub const fn new(allow_host_power: bool) -> Self {
        Self { allow_host_power }
    }

    pub const fn disabled() -> Self {
        Self {
            allow_host_power: false,
        }
    }

    pub const fn enabled() -> Self {
        Self {
            allow_host_power: true,
        }
    }

    pub const fn is_allowed(self) -> bool {
        self.allow_host_power
    }

    /// Resolve host power policy from explicit `(WC_ALLOW_HOST_POWER, WC_MAC_SOLE_WM)` values:
    /// - If `WC_ALLOW_HOST_POWER` is `"0"` / `"false"` -> `false` (disabled even in sole-WM mode).
    /// - Else if `WC_ALLOW_HOST_POWER` is `"1"` / `"true"` -> `true` (enabled).
    /// - Else if `WC_MAC_SOLE_WM` is `"1"` / `"true"` -> `true` (auto-enabled in sole-WM shell mode).
    /// - Else -> `false` (disabled by default in windowed mode).
    pub fn from_env_values(allow_host_power: Option<&str>, mac_sole_wm: Option<&str>) -> Self {
        if let Some(raw) = allow_host_power
            && let Some(flag) = parse_env_bool(raw)
        {
            return Self {
                allow_host_power: flag,
            };
        }
        if let Some(raw) = mac_sole_wm
            && parse_env_bool(raw) == Some(true)
        {
            return Self {
                allow_host_power: true,
            };
        }
        Self {
            allow_host_power: false,
        }
    }

    /// Resolve host power policy from the current process environment
    /// (`WC_ALLOW_HOST_POWER`, `WC_MAC_SOLE_WM`).
    pub fn from_env() -> Self {
        let allow = std::env::var("WC_ALLOW_HOST_POWER").ok();
        let sole = std::env::var("WC_MAC_SOLE_WM").ok();
        Self::from_env_values(allow.as_deref(), sole.as_deref())
    }
}

/// Host power action requested through `org.freedesktop.login1.Manager`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HostPowerAction {
    PowerOff,
    Reboot,
    Suspend,
}

impl HostPowerAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PowerOff => "poweroff",
            Self::Reboot => "reboot",
            Self::Suspend => "suspend",
        }
    }

    /// AppleScript expression passed to `/usr/bin/osascript -e` on macOS.
    pub const fn macos_applescript(self) -> &'static str {
        match self {
            Self::PowerOff => r#"tell application "System Events" to shut down"#,
            Self::Reboot => r#"tell application "System Events" to restart"#,
            Self::Suspend => r#"tell application "System Events" to sleep"#,
        }
    }
}

/// Platform-neutral backend that executes host power actions when allowed by [`HostPowerPolicy`].
pub trait HostPowerBackend: Send + Sync {
    fn execute(&self, action: HostPowerAction) -> io::Result<()>;
}

/// Deterministic in-memory host power backend for Linux and unit tests.
pub struct MockHostPowerBackend {
    actions: Mutex<Vec<HostPowerAction>>,
    forced_error: Mutex<Option<String>>,
}

impl Default for MockHostPowerBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockHostPowerBackend {
    pub fn new() -> Self {
        Self {
            actions: Mutex::new(Vec::new()),
            forced_error: Mutex::new(None),
        }
    }

    pub fn executed_actions(&self) -> Vec<HostPowerAction> {
        self.actions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_forced_error(&self, err: Option<String>) {
        *self.forced_error.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }
}

impl HostPowerBackend for MockHostPowerBackend {
    fn execute(&self, action: HostPowerAction) -> io::Result<()> {
        if let Some(msg) = self
            .forced_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Err(io::Error::other(msg.clone()));
        }
        self.actions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(action);
        Ok(())
    }
}

/// Error message returned when host power control is requested without opt-in.
pub const HOST_POWER_DISABLED_MSG: &str = "Host power control is disabled; enable WC_ALLOW_HOST_POWER=1 or use Waycompose Hardware Settings to opt in";

/// Map a systemd target unit name (e.g. `poweroff.target`, `reboot.target`,
/// `suspend.target`, `hibernate.target`) to a [`HostPowerAction`].
pub fn host_power_action_for_unit(unit: &str) -> Option<HostPowerAction> {
    match unit.trim() {
        "poweroff.target" | "halt.target" => Some(HostPowerAction::PowerOff),
        "reboot.target" | "soft-reboot.target" | "kexec.target" => Some(HostPowerAction::Reboot),
        "suspend.target"
        | "hibernate.target"
        | "hybrid-sleep.target"
        | "suspend-then-hibernate.target" => Some(HostPowerAction::Suspend),
        _ => None,
    }
}

/// Parse either an action keyword (`poweroff`/`reboot`/`suspend`) or a systemd
/// target unit name (`poweroff.target`/...) into a [`HostPowerAction`].
pub fn parse_host_power_action(raw: &str) -> Option<HostPowerAction> {
    if let Some(a) = host_power_action_for_unit(raw) {
        return Some(a);
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "poweroff" | "shutdown" | "halt" => Some(HostPowerAction::PowerOff),
        "reboot" | "restart" => Some(HostPowerAction::Reboot),
        "suspend" | "sleep" | "hibernate" => Some(HostPowerAction::Suspend),
        _ => None,
    }
}

/// Policy-gated host power dispatcher used both by owned `org.freedesktop.login1`
/// and by `org.waycompose.Hardware.Power` (which `wc-systemd1-shim.mjs` invokes
/// in default DRM/KMS `--no-login1` mode).
pub struct HostPowerDispatcher {
    policy: HostPowerPolicy,
    backend: Arc<dyn HostPowerBackend>,
}

impl HostPowerDispatcher {
    pub fn new(policy: HostPowerPolicy, backend: Arc<dyn HostPowerBackend>) -> Self {
        Self { policy, backend }
    }

    pub fn from_env_with_default_backend() -> Self {
        Self::new(HostPowerPolicy::from_env(), default_host_power_backend())
    }

    pub const fn policy(&self) -> HostPowerPolicy {
        self.policy
    }

    pub const fn is_allowed(&self) -> bool {
        self.policy.is_allowed()
    }

    pub const fn can_power_off(&self) -> &'static str {
        if self.policy.is_allowed() { "yes" } else { "no" }
    }

    pub const fn can_reboot(&self) -> &'static str {
        if self.policy.is_allowed() { "yes" } else { "no" }
    }

    pub const fn can_suspend(&self) -> &'static str {
        if self.policy.is_allowed() { "yes" } else { "no" }
    }

    /// Execute `action` if allowed by `self.policy`, returning `PermissionDenied`
    /// with [`HOST_POWER_DISABLED_MSG`] when disabled.
    pub fn execute_action(&self, action: HostPowerAction) -> io::Result<()> {
        if !self.policy.is_allowed() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                HOST_POWER_DISABLED_MSG,
            ));
        }
        self.backend.execute(action)
    }

    /// If `unit` is a host power/sleep systemd target, enforce policy and execute it.
    /// Returns `None` for non-power units (e.g. `graphical.target`).
    pub fn execute_unit(&self, unit: &str) -> Option<io::Result<()>> {
        host_power_action_for_unit(unit).map(|action| self.execute_action(action))
    }
}

/// Construct the platform-default [`HostPowerBackend`].
pub fn default_host_power_backend() -> Arc<dyn HostPowerBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacOsHostPowerBackend::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(MockHostPowerBackend::new())
    }
}

// ------------------------------------------------------ macOS live backend ---

#[cfg(target_os = "macos")]
pub mod macos {
    use super::{SleepInhibitBackend, SleepInhibitKind};
    use std::collections::BTreeSet;
    use std::ffi::{CString, c_char, c_void};
    use std::io;
    use std::ptr;
    use std::sync::Mutex;

    type IopmAssertionCreateWithNameFn =
        unsafe extern "C" fn(*const c_void, u32, *const c_void, *mut u32) -> i32;
    type IopmAssertionReleaseFn = unsafe extern "C" fn(u32) -> i32;
    type CfStringCreateWithCStringFn =
        unsafe extern "C" fn(*const c_void, *const c_char, u32) -> *const c_void;
    type CfReleaseFn = unsafe extern "C" fn(*const c_void);

    const K_IOPM_ASSERTION_LEVEL_ON: u32 = 255;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const MAX_REASON_BYTES: usize = 128;

    struct ResolvedApis {
        create_assertion: Option<IopmAssertionCreateWithNameFn>,
        release_assertion: Option<IopmAssertionReleaseFn>,
        cf_string_create: Option<CfStringCreateWithCStringFn>,
        cf_release: Option<CfReleaseFn>,
    }

    // SAFETY: ResolvedApis stores only immutable process-lifetime function pointers
    // returned by dlsym on system frameworks.
    unsafe impl Send for ResolvedApis {}
    // SAFETY: ResolvedApis stores only immutable process-lifetime function pointers
    // returned by dlsym on system frameworks.
    unsafe impl Sync for ResolvedApis {}

    unsafe fn open_lib(path: &[u8]) -> *mut c_void {
        // SAFETY: `path` is a NUL-terminated static byte slice.
        unsafe {
            libc::dlopen(
                path.as_ptr().cast::<c_char>(),
                libc::RTLD_LAZY | libc::RTLD_LOCAL,
            )
        }
    }

    unsafe fn sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
        if handle.is_null() {
            return None;
        }
        // SAFETY: `handle` is a valid dlopen handle and `name` is NUL-terminated.
        let ptr = unsafe { libc::dlsym(handle, name.as_ptr().cast::<c_char>()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Caller supplies the matching C function pointer type `T`.
        Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
    }

    impl ResolvedApis {
        fn load() -> Self {
            // SAFETY: Dynamically loads standard macOS frameworks using static
            // NUL-terminated paths and symbol names. Handles remain loaded for
            // process lifetime so function pointers stay valid.
            unsafe {
                let iokit = open_lib(b"/System/Library/Frameworks/IOKit.framework/IOKit\0");
                let cf = open_lib(
                    b"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\0",
                );
                Self {
                    create_assertion: sym(iokit, b"IOPMAssertionCreateWithName\0"),
                    release_assertion: sym(iokit, b"IOPMAssertionRelease\0"),
                    cf_string_create: sym(cf, b"CFStringCreateWithCString\0"),
                    cf_release: sym(cf, b"CFRelease\0"),
                }
            }
        }
    }

    fn sanitize_reason(reason: &str) -> CString {
        let cleaned: String = reason
            .chars()
            .map(|c| if c == '\0' { ' ' } else { c })
            .collect();
        let trimmed = cleaned.trim();
        let source = if trimmed.is_empty() {
            "Hyper Linux inhibitor"
        } else {
            trimmed
        };
        let mut end = source.len().min(MAX_REASON_BYTES);
        while end > 0 && !source.is_char_boundary(end) {
            end -= 1;
        }
        let slice = if end == 0 {
            "Hyper Linux inhibitor"
        } else {
            &source[..end]
        };
        CString::new(slice).unwrap_or_else(|_| {
            CString::new("Hyper Linux inhibitor").unwrap_or_else(|_| CString::default())
        })
    }

    /// Real macOS `IOKit` power-management assertion backend (`IOPMAssertionCreateWithName` /
    /// `IOPMAssertionRelease`), visible in `pmset -g assertions`.
    pub struct MacOsSleepInhibitBackend {
        apis: ResolvedApis,
        active: Mutex<BTreeSet<u32>>,
    }

    impl Default for MacOsSleepInhibitBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsSleepInhibitBackend {
        pub fn new() -> Self {
            Self {
                apis: ResolvedApis::load(),
                active: Mutex::new(BTreeSet::new()),
            }
        }
    }

    impl SleepInhibitBackend for MacOsSleepInhibitBackend {
        fn acquire(&self, kind: SleepInhibitKind, reason: &str) -> io::Result<u64> {
            let (Some(create_fn), Some(cf_str_fn), Some(cf_rel_fn)) = (
                self.apis.create_assertion,
                self.apis.cf_string_create,
                self.apis.cf_release,
            ) else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "IOKit IOPMAssertionCreateWithName unavailable",
                ));
            };

            let type_bytes: &[u8] = match kind {
                SleepInhibitKind::SystemSleep => b"PreventUserIdleSystemSleep\0",
                SleepInhibitKind::DisplayIdle => b"PreventUserIdleDisplaySleep\0",
            };
            let reason_cstr = sanitize_reason(reason);

            // SAFETY: Both C strings are valid NUL-terminated UTF-8 buffers.
            // Both created CFStrings are unconditionally released via CFRelease.
            unsafe {
                let type_cf = cf_str_fn(
                    ptr::null(),
                    type_bytes.as_ptr().cast::<c_char>(),
                    K_CF_STRING_ENCODING_UTF8,
                );
                if type_cf.is_null() {
                    return Err(io::Error::other("CFStringCreateWithCString failed for type"));
                }
                let reason_cf = cf_str_fn(
                    ptr::null(),
                    reason_cstr.as_ptr(),
                    K_CF_STRING_ENCODING_UTF8,
                );
                if reason_cf.is_null() {
                    cf_rel_fn(type_cf);
                    return Err(io::Error::other(
                        "CFStringCreateWithCString failed for reason",
                    ));
                }

                let mut assertion_id: u32 = 0;
                let rc = create_fn(
                    type_cf,
                    K_IOPM_ASSERTION_LEVEL_ON,
                    reason_cf,
                    &mut assertion_id,
                );
                cf_rel_fn(reason_cf);
                cf_rel_fn(type_cf);

                if rc != 0 {
                    return Err(io::Error::other(format!(
                        "IOPMAssertionCreateWithName failed with IOReturn 0x{rc:08x}"
                    )));
                }
                self.active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(assertion_id);
                Ok(u64::from(assertion_id))
            }
        }

        fn release(&self, assertion_id: u64) -> io::Result<()> {
            let id = u32::try_from(assertion_id).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid macOS IOPMAssertionID {assertion_id}"),
                )
            })?;
            let Some(release_fn) = self.apis.release_assertion else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "IOKit IOPMAssertionRelease unavailable",
                ));
            };
            self.active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            // SAFETY: `id` was returned by IOPMAssertionCreateWithName.
            let rc = unsafe { release_fn(id) };
            if rc != 0 {
                return Err(io::Error::other(format!(
                    "IOPMAssertionRelease({id}) failed with IOReturn 0x{rc:08x}"
                )));
            }
            Ok(())
        }
    }

    impl Drop for MacOsSleepInhibitBackend {
        fn drop(&mut self) {
            let Some(release_fn) = self.apis.release_assertion else {
                return;
            };
            let ids: Vec<u32> = self
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .copied()
                .collect();
            for id in ids {
                // SAFETY: Releases every assertion still held by this backend on exit.
                let _ = unsafe { release_fn(id) };
            }
        }
    }

    /// Live macOS host power backend invoking `/usr/bin/osascript` against
    /// `System Events` (`shut down` / `restart` / `sleep`).
    ///
    /// Guarded by `WC_DISABLE_LIVE_HOST_POWER` (and `cfg!(test)`) so tests can
    /// never trigger real macOS shutdown, reboot, or sleep.
    pub struct MacOsHostPowerBackend;

    impl Default for MacOsHostPowerBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsHostPowerBackend {
        pub const fn new() -> Self {
            Self
        }

        fn is_live_disabled() -> bool {
            if cfg!(test) {
                return true;
            }
            std::env::var("WC_DISABLE_LIVE_HOST_POWER")
                .ok()
                .and_then(|v| super::parse_env_bool(&v))
                .unwrap_or(false)
        }
    }

    impl super::HostPowerBackend for MacOsHostPowerBackend {
        fn execute(&self, action: super::HostPowerAction) -> io::Result<()> {
            if Self::is_live_disabled() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "live macOS host power action '{}' disabled by WC_DISABLE_LIVE_HOST_POWER",
                        action.as_str()
                    ),
                ));
            }
            let status = std::process::Command::new("/usr/bin/osascript")
                .args(["-e", action.macos_applescript()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!(
                    "osascript host power '{}' exited with {status}",
                    action.as_str()
                )));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::MacOsHostPowerBackend;

// -------------------------------------------------- Pipe & token utilities ---

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `fds` is a valid 2-element array for pipe2.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `fds` is a valid 2-element array for pipe.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        for &fd in &fds {
            // SAFETY: Sets FD_CLOEXEC on freshly created pipe descriptors.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                let err = io::Error::last_os_error();
                // SAFETY: Clean up both newly created descriptors on failure.
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                return Err(err);
            }
        }
    }
    // SAFETY: `pipe`/`pipe2` succeeded and returned two freshly owned descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe`/`pipe2` succeeded and returned two freshly owned descriptors.
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    set_nonblocking(read_fd.as_fd(), true)?;
    Ok((read_fd, write_fd))
}

fn drain_pipe_is_eof(fd: BorrowedFd<'_>) -> bool {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `fd` is a valid non-blocking pipe read end and `buf` is writable.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n == 0 {
            return true;
        }
        if n > 0 {
            continue;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            return false;
        }
        return true;
    }
}

/// Parse a colon-separated `org.freedesktop.login1` `what` string into deduplicated tokens.
pub fn parse_inhibit_what(what: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for raw in what.split(':') {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        if !tokens.iter().any(|existing| existing == tok) {
            tokens.push(tok.to_string());
        }
    }
    tokens
}

/// Determine whether a colon-separated `what` string requests `(system_sleep, display_idle)`.
pub fn inhibit_kinds_from_what(what: &str) -> (bool, bool) {
    let mut sleep = false;
    let mut idle = false;
    for raw in what.split(':') {
        match raw.trim() {
            "sleep" => sleep = true,
            "idle" => idle = true,
            _ => {}
        }
    }
    (sleep, idle)
}

fn format_canonical_what<'a>(tokens: impl IntoIterator<Item = &'a str>) -> String {
    let mut unique: Vec<&'a str> = Vec::new();
    for tok in tokens {
        if !tok.is_empty() && !unique.contains(&tok) {
            unique.push(tok);
        }
    }
    let mut ordered: Vec<&'a str> = Vec::with_capacity(unique.len());
    for canonical in CANONICAL_WHAT_ORDER {
        if unique.contains(&canonical) {
            ordered.push(canonical);
        }
    }
    let mut extra: Vec<&'a str> = unique
        .into_iter()
        .filter(|tok| !CANONICAL_WHAT_ORDER.contains(tok))
        .collect();
    extra.sort_unstable();
    ordered.extend(extra);
    ordered.join(":")
}

// ---------------------------------------------- Active Inhibitor Manager ---

/// Public metadata for one active `org.freedesktop.login1` inhibitor lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InhibitorLockInfo {
    pub id: u64,
    pub what: String,
    pub who: String,
    pub why: String,
    pub mode: String,
    pub uid: u32,
    pub pid: u32,
}

struct InhibitorLock {
    info: InhibitorLockInfo,
    tokens: Vec<String>,
    read_fd: OwnedFd,
    kinds: Vec<SleepInhibitKind>,
}

struct ActiveAssertion {
    assertion_id: u64,
    refcount: usize,
}

/// Manages active Linux `org.freedesktop.login1` inhibitor locks and refcounted
/// macOS power assertions.
pub struct SleepInhibitorManager<S: SleepInhibitBackend> {
    backend: Arc<S>,
    next_id: u64,
    locks: Vec<InhibitorLock>,
    system_sleep: Option<ActiveAssertion>,
    display_idle: Option<ActiveAssertion>,
}

impl<S: SleepInhibitBackend> SleepInhibitorManager<S> {
    pub fn new(backend: Arc<S>) -> Self {
        Self {
            backend,
            next_id: 1,
            locks: Vec::new(),
            system_sleep: None,
            display_idle: None,
        }
    }

    pub fn backend(&self) -> &Arc<S> {
        &self.backend
    }

    fn acquire_kind(&mut self, kind: SleepInhibitKind, reason: &str) -> io::Result<()> {
        let slot = match kind {
            SleepInhibitKind::SystemSleep => &mut self.system_sleep,
            SleepInhibitKind::DisplayIdle => &mut self.display_idle,
        };
        if let Some(active) = slot.as_mut() {
            active.refcount += 1;
            return Ok(());
        }
        let assertion_id = self.backend.acquire(kind, reason)?;
        *slot = Some(ActiveAssertion {
            assertion_id,
            refcount: 1,
        });
        Ok(())
    }

    fn release_kind(&mut self, kind: SleepInhibitKind) {
        let slot = match kind {
            SleepInhibitKind::SystemSleep => &mut self.system_sleep,
            SleepInhibitKind::DisplayIdle => &mut self.display_idle,
        };
        let release_id = match slot.as_mut() {
            Some(active) if active.refcount > 1 => {
                active.refcount -= 1;
                None
            }
            Some(_) => slot.take().map(|a| a.assertion_id),
            None => None,
        };
        if let Some(id) = release_id {
            let _ = self.backend.release(id);
        }
    }

    /// Create a new inhibitor lock, returning `(write_fd, lock_id)`.
    ///
    /// The caller must pass `write_fd` to the D-Bus client over `SCM_RIGHTS` and
    /// drop its local copy; closing the last copy of `write_fd` triggers `POLLHUP`
    /// on the manager's retained read end.
    pub fn inhibit(
        &mut self,
        what: &str,
        who: &str,
        why: &str,
        mode: &str,
        uid: u32,
        pid: u32,
    ) -> io::Result<(OwnedFd, u64)> {
        if mode != "block" && mode != "delay" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported inhibit mode '{mode}'"),
            ));
        }
        let tokens = parse_inhibit_what(what);
        if tokens.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inhibit 'what' must contain at least one token",
            ));
        }
        let (read_fd, write_fd) = create_cloexec_pipe()?;

        let reason = match (who.trim(), why.trim()) {
            ("", "") => "Linux login1 inhibitor".to_string(),
            (w, "") => w.to_string(),
            ("", r) => r.to_string(),
            (w, r) => format!("{w}: {r}"),
        };

        let mut acquired_kinds = Vec::new();
        if mode == "block" {
            let (wants_sleep, wants_idle) = inhibit_kinds_from_what(what);
            if wants_sleep {
                self.acquire_kind(SleepInhibitKind::SystemSleep, &reason)?;
                acquired_kinds.push(SleepInhibitKind::SystemSleep);
            }
            if wants_idle {
                if let Err(err) = self.acquire_kind(SleepInhibitKind::DisplayIdle, &reason) {
                    for kind in acquired_kinds {
                        self.release_kind(kind);
                    }
                    return Err(err);
                }
                acquired_kinds.push(SleepInhibitKind::DisplayIdle);
            }
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let canonical_what = format_canonical_what(tokens.iter().map(String::as_str));
        self.locks.push(InhibitorLock {
            info: InhibitorLockInfo {
                id,
                what: canonical_what,
                who: who.to_string(),
                why: why.to_string(),
                mode: mode.to_string(),
                uid,
                pid,
            },
            tokens,
            read_fd,
            kinds: acquired_kinds,
        });
        Ok((write_fd, id))
    }

    /// Borrow all retained read-end pipe FDs for registration in `poll_fds`.
    pub fn poll_fds(&self) -> Vec<(u64, BorrowedFd<'_>)> {
        self.locks
            .iter()
            .map(|lock| (lock.info.id, lock.read_fd.as_fd()))
            .collect()
    }

    /// Process a `poll` readiness event for `lock_id`. Returns `true` if the lock
    /// closed and was removed.
    pub fn check_and_reap(&mut self, lock_id: u64, revents: i16) -> bool {
        let Some(pos) = self.locks.iter().position(|l| l.info.id == lock_id) else {
            return false;
        };
        let closed = if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            true
        } else if revents & libc::POLLIN != 0 {
            drain_pipe_is_eof(self.locks[pos].read_fd.as_fd())
        } else {
            false
        };
        if closed {
            let lock = self.locks.remove(pos);
            for kind in lock.kinds {
                self.release_kind(kind);
            }
            return true;
        }
        false
    }

    /// Perform a non-blocking poll (`timeout = 0`) across all held read-end pipes
    /// and release any locks whose write end has closed. Returns removed lock IDs.
    pub fn reap_closed(&mut self) -> Vec<u64> {
        if self.locks.is_empty() {
            return Vec::new();
        }
        let ready: Vec<(u64, i16)> = {
            let mut entries: Vec<PollEntry<'_>> = self
                .locks
                .iter()
                .map(|l| PollEntry::new(l.read_fd.as_fd(), libc::POLLIN | libc::POLLHUP))
                .collect();
            if poll_fds(&mut entries, 0).is_err() {
                return Vec::new();
            }
            self.locks
                .iter()
                .zip(entries.iter())
                .filter(|(_, e)| e.revents != 0)
                .map(|(l, e)| (l.info.id, e.revents))
                .collect()
        };
        let mut removed = Vec::new();
        for (id, revents) in ready {
            if self.check_and_reap(id, revents) {
                removed.push(id);
            }
        }
        removed
    }

    /// Explicitly release a lock by ID.
    pub fn release_lock(&mut self, lock_id: u64) -> bool {
        let Some(pos) = self.locks.iter().position(|l| l.info.id == lock_id) else {
            return false;
        };
        let lock = self.locks.remove(pos);
        for kind in lock.kinds {
            self.release_kind(kind);
        }
        true
    }

    pub fn active_lock_count(&self) -> usize {
        self.locks.len()
    }

    /// Snapshot active inhibitors for `org.freedesktop.login1.Manager.ListInhibitors`.
    pub fn list_inhibitors(&self) -> Vec<InhibitorLockInfo> {
        self.locks.iter().map(|l| l.info.clone()).collect()
    }

    /// Colon-separated active `"block"` `what` tokens (`BlockInhibited` property).
    pub fn block_inhibited(&self) -> String {
        format_canonical_what(
            self.locks
                .iter()
                .filter(|l| l.info.mode == "block")
                .flat_map(|l| l.tokens.iter().map(String::as_str)),
        )
    }

    /// Colon-separated active `"delay"` `what` tokens (`DelayInhibited` property).
    pub fn delay_inhibited(&self) -> String {
        format_canonical_what(
            self.locks
                .iter()
                .filter(|l| l.info.mode == "delay")
                .flat_map(|l| l.tokens.iter().map(String::as_str)),
        )
    }
}

impl<S: SleepInhibitBackend> Drop for SleepInhibitorManager<S> {
    fn drop(&mut self) {
        self.locks.clear();
        if let Some(active) = self.system_sleep.take() {
            let _ = self.backend.release(active.assertion_id);
        }
        if let Some(active) = self.display_idle.take() {
            let _ = self.backend.release(active.assertion_id);
        }
    }
}

// ----------------------------------------- GNOME --no-login1 mirror watcher ---

/// Outcome of processing a `PropertiesChanged` signal in [`Login1InhibitMirror`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorSignalAction {
    /// Signal was unrelated to `org.freedesktop.login1.Manager.BlockInhibited`.
    Ignored,
    /// `BlockInhibited` was updated directly from the signal payload.
    Updated,
    /// `BlockInhibited` appeared in `invalidated_properties`; caller should re-query via `Properties.Get`.
    NeedRefresh,
}

/// Passive signal-driven watcher mirroring guest `systemd-logind` `BlockInhibited`
/// state into macOS `IOPMAssertion`s when running in GNOME `--no-login1` mode.
pub struct Login1InhibitMirror<S: SleepInhibitBackend> {
    backend: Arc<S>,
    system_sleep: Option<u64>,
    display_idle: Option<u64>,
    last_block_inhibited: String,
}

impl<S: SleepInhibitBackend> Login1InhibitMirror<S> {
    pub fn new(backend: Arc<S>) -> Self {
        Self {
            backend,
            system_sleep: None,
            display_idle: None,
            last_block_inhibited: String::new(),
        }
    }

    pub fn backend(&self) -> &Arc<S> {
        &self.backend
    }

    pub fn block_inhibited(&self) -> &str {
        &self.last_block_inhibited
    }

    /// Synchronize macOS `SystemSleep` and `DisplayIdle` assertions with the given
    /// colon-separated `BlockInhibited` property value.
    pub fn update_block_inhibited(&mut self, block_inhibited: &str) -> io::Result<()> {
        let (wants_sleep, wants_idle) = inhibit_kinds_from_what(block_inhibited);

        if wants_sleep && self.system_sleep.is_none() {
            let id = self.backend.acquire(
                SleepInhibitKind::SystemSleep,
                "GNOME systemd-logind sleep inhibitor",
            )?;
            self.system_sleep = Some(id);
        } else if !wants_sleep
            && let Some(id) = self.system_sleep.take()
        {
            self.backend.release(id)?;
        }

        if wants_idle && self.display_idle.is_none() {
            let id = self.backend.acquire(
                SleepInhibitKind::DisplayIdle,
                "GNOME systemd-logind idle inhibitor",
            )?;
            self.display_idle = Some(id);
        } else if !wants_idle
            && let Some(id) = self.display_idle.take()
        {
            self.backend.release(id)?;
        }

        self.last_block_inhibited =
            format_canonical_what(parse_inhibit_what(block_inhibited).iter().map(String::as_str));
        Ok(())
    }

    /// Handle a decoded D-Bus `org.freedesktop.DBus.Properties.PropertiesChanged`
    /// signal from guest `org.freedesktop.login1`.
    pub fn handle_properties_changed(
        &mut self,
        msg: &DbusMessage,
    ) -> io::Result<MirrorSignalAction> {
        if msg.msg_type != MSG_TYPE_SIGNAL
            || msg.path.as_deref() != Some(LOGIN1_MANAGER_PATH)
            || msg.interface.as_deref() != Some(DBUS_PROPS_IFACE)
            || msg.member.as_deref() != Some("PropertiesChanged")
        {
            return Ok(MirrorSignalAction::Ignored);
        }

        let mut r = DbusReader::new(&msg.body, msg.endian);
        let iface = r.get_str()?;
        if iface != LOGIN1_MANAGER_IFACE {
            return Ok(MirrorSignalAction::Ignored);
        }

        let mut found_value: Option<String> = None;
        let _ = r.read_array(8, |r| {
            r.align_to(8)?;
            let key = r.get_str()?;
            let sig = r.get_sig()?;
            if key == "BlockInhibited" && sig == "s" {
                found_value = Some(r.get_str()?);
            } else {
                skip_dbus_value(r, &sig, 0)?;
            }
            Ok(())
        })?;

        let invalidated = r.read_array(4, |r| r.get_str())?;

        if let Some(val) = found_value {
            self.update_block_inhibited(&val)?;
            return Ok(MirrorSignalAction::Updated);
        }
        if invalidated.iter().any(|k| k == "BlockInhibited") {
            return Ok(MirrorSignalAction::NeedRefresh);
        }
        Ok(MirrorSignalAction::Ignored)
    }

    /// Release all currently held macOS assertions.
    pub fn release_all(&mut self) {
        if let Some(id) = self.system_sleep.take() {
            let _ = self.backend.release(id);
        }
        if let Some(id) = self.display_idle.take() {
            let _ = self.backend.release(id);
        }
        self.last_block_inhibited.clear();
    }
}

impl<S: SleepInhibitBackend> Drop for Login1InhibitMirror<S> {
    fn drop(&mut self) {
        self.release_all();
    }
}

// ------------------------------------------------ D-Bus wire & FD helpers ---

/// A D-Bus reply or signal message paired with any attached Unix FDs to send via `SCM_RIGHTS`.
#[derive(Debug)]
pub struct DbusReply {
    pub message: DbusMessage,
    pub fds: Vec<OwnedFd>,
}

impl DbusReply {
    pub fn plain(message: DbusMessage) -> Self {
        Self {
            message,
            fds: Vec::new(),
        }
    }

    pub fn with_fd(message: DbusMessage, fd: OwnedFd) -> Self {
        Self {
            message,
            fds: vec![fd],
        }
    }

    pub fn encode_with_fds(self) -> (Vec<u8>, Vec<OwnedFd>) {
        let bytes = encode_dbus_message_with_unix_fds(&self.message, self.fds.len() as u32);
        (bytes, self.fds)
    }
}

fn put_header_field(w: &mut DbusWriter, code: u8, sig: &str, f: impl FnOnce(&mut DbusWriter)) {
    w.align_to(8);
    w.put_u8(code);
    w.put_sig(sig);
    f(w);
}

/// Encode a [`DbusMessage`] including the `UNIX_FDS` (code 9) header field when `unix_fds > 0`.
pub fn encode_dbus_message_with_unix_fds(msg: &DbusMessage, unix_fds: u32) -> Vec<u8> {
    if unix_fds == 0 {
        return msg.encode();
    }
    let mut w = DbusWriter::new_le();
    w.put_u8(b'l');
    w.put_u8(msg.msg_type);
    w.put_u8(msg.flags);
    w.put_u8(1);
    w.put_u32(msg.body.len() as u32);
    w.put_u32(msg.serial);

    w.put_array(8, |w| {
        if let Some(ref p) = msg.path {
            put_header_field(w, FIELD_PATH, "o", |w| w.put_obj_path(p));
        }
        if let Some(ref iface) = msg.interface {
            put_header_field(w, FIELD_INTERFACE, "s", |w| w.put_str(iface));
        }
        if let Some(ref m) = msg.member {
            put_header_field(w, FIELD_MEMBER, "s", |w| w.put_str(m));
        }
        if let Some(ref e) = msg.error_name {
            put_header_field(w, FIELD_ERROR_NAME, "s", |w| w.put_str(e));
        }
        if let Some(rs) = msg.reply_serial {
            put_header_field(w, FIELD_REPLY_SERIAL, "u", |w| w.put_u32(rs));
        }
        if let Some(ref d) = msg.destination {
            put_header_field(w, FIELD_DESTINATION, "s", |w| w.put_str(d));
        }
        if let Some(ref s) = msg.sender {
            put_header_field(w, FIELD_SENDER, "s", |w| w.put_str(s));
        }
        if let Some(ref sig) = msg.signature {
            put_header_field(w, FIELD_SIGNATURE, "g", |w| w.put_sig(sig));
        }
        put_header_field(w, FIELD_UNIX_FDS, "u", |w| w.put_u32(unix_fds));
    });
    w.align_to(8);
    let mut raw = w.finish();
    raw.extend_from_slice(&msg.body);
    raw
}

/// Send an encoded D-Bus wire frame with optional `SCM_RIGHTS` file descriptors.
pub fn send_dbus_frame_with_fds(
    mut socket: &UnixStream,
    frame: &[u8],
    fds: &[OwnedFd],
) -> io::Result<()> {
    if fds.is_empty() {
        return socket.write_all(frame);
    }
    let borrowed: Vec<BorrowedFd<'_>> = fds.iter().map(AsFd::as_fd).collect();
    let sent = send_with_fds(socket.as_fd(), frame, &borrowed)?;
    if sent < frame.len() {
        socket.write_all(&frame[sent..])?;
    }
    Ok(())
}

/// Build an `org.freedesktop.DBus.Properties.PropertiesChanged` signal for
/// `org.freedesktop.login1.Manager` `BlockInhibited` / `DelayInhibited`.
pub fn build_inhibited_properties_changed_signal(
    serial: u32,
    block_inhibited: Option<&str>,
    delay_inhibited: Option<&str>,
) -> DbusMessage {
    let mut w = DbusWriter::new_le();
    w.put_str(LOGIN1_MANAGER_IFACE);
    w.put_array(8, |w| {
        if let Some(block) = block_inhibited {
            w.put_dict_entry_sv("BlockInhibited", |w| w.put_variant_str(block));
        }
        if let Some(delay) = delay_inhibited {
            w.put_dict_entry_sv("DelayInhibited", |w| w.put_variant_str(delay));
        }
    });
    w.put_array(4, |_| {});
    DbusMessage {
        endian: DbusEndian::Little,
        msg_type: MSG_TYPE_SIGNAL,
        flags: 0,
        serial,
        path: Some(LOGIN1_MANAGER_PATH.to_string()),
        interface: Some(DBUS_PROPS_IFACE.to_string()),
        member: Some("PropertiesChanged".to_string()),
        error_name: None,
        reply_serial: None,
        destination: None,
        sender: None,
        signature: Some("sa{sv}as".to_string()),
        body: w.finish(),
    }
}

/// Build a `Properties.Get("org.freedesktop.login1.Manager", "BlockInhibited")` method call.
pub fn build_get_block_inhibited_call(serial: u32) -> DbusMessage {
    let mut w = DbusWriter::new_le();
    w.put_str(LOGIN1_MANAGER_IFACE);
    w.put_str("BlockInhibited");
    DbusMessage {
        endian: DbusEndian::Little,
        msg_type: MSG_TYPE_METHOD_CALL,
        flags: 0,
        serial,
        path: Some(LOGIN1_MANAGER_PATH.to_string()),
        interface: Some(DBUS_PROPS_IFACE.to_string()),
        member: Some("Get".to_string()),
        error_name: None,
        reply_serial: None,
        destination: Some(super::LOGIN1_SERVICE.to_string()),
        sender: None,
        signature: Some("ss".to_string()),
        body: w.finish(),
    }
}

// ----------------------------------------- General D-Bus signature skipper ---

fn complete_type_len(sig: &str) -> io::Result<usize> {
    let bytes = sig.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty D-Bus type signature",
        ));
    };
    match first {
        b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b's' | b'o' | b'g'
        | b'v' | b'h' => Ok(1),
        b'a' => {
            let elem_len = complete_type_len(&sig[1..])?;
            Ok(1 + elem_len)
        }
        b'(' | b'{' => {
            let close = if first == b'(' { b')' } else { b'}' };
            let mut depth = 0usize;
            for (idx, &b) in bytes.iter().enumerate() {
                if b == first {
                    depth += 1;
                } else if b == close {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(idx + 1);
                    }
                }
            }
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unterminated D-Bus container signature '{sig}'"),
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid D-Bus type byte 0x{first:02x}"),
        )),
    }
}

fn dbus_type_align(sig: &str) -> io::Result<usize> {
    let Some(&first) = sig.as_bytes().first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty D-Bus type signature",
        ));
    };
    match first {
        b'y' | b'g' | b'v' => Ok(1),
        b'n' | b'q' => Ok(2),
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => Ok(4),
        b'x' | b't' | b'd' | b'(' | b'{' => Ok(8),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid D-Bus type byte 0x{first:02x}"),
        )),
    }
}

fn skip_dbus_value(r: &mut DbusReader<'_>, sig: &str, depth: usize) -> io::Result<()> {
    if depth > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "D-Bus signature nesting too deep",
        ));
    }
    let Some(&first) = sig.as_bytes().first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty D-Bus type signature",
        ));
    };
    match first {
        b'y' => {
            let _ = r.get_u8()?;
            Ok(())
        }
        b'n' | b'q' => {
            r.align_to(2)?;
            let _ = r.get_u8()?;
            let _ = r.get_u8()?;
            Ok(())
        }
        b'b' | b'i' | b'u' | b'h' => {
            let _ = r.get_u32()?;
            Ok(())
        }
        b'x' | b't' | b'd' => {
            let _ = r.get_u64()?;
            Ok(())
        }
        b's' | b'o' => {
            let _ = r.get_str()?;
            Ok(())
        }
        b'g' => {
            let _ = r.get_sig()?;
            Ok(())
        }
        b'v' => {
            let inner = r.get_sig()?;
            skip_dbus_value(r, &inner, depth + 1)
        }
        b'a' => {
            let elem_sig = &sig[1..];
            let align = dbus_type_align(elem_sig)?;
            let _ = r.read_array(align, |r| skip_dbus_value(r, elem_sig, depth + 1))?;
            Ok(())
        }
        b'(' | b'{' => {
            let len = complete_type_len(sig)?;
            if len < 3 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("empty D-Bus container signature '{sig}'"),
                ));
            }
            r.align_to(8)?;
            let mut inner = &sig[1..len - 1];
            while !inner.is_empty() {
                let field_len = complete_type_len(inner)?;
                skip_dbus_value(r, &inner[..field_len], depth + 1)?;
                inner = &inner[field_len..];
            }
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported D-Bus signature '{sig}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inhibit_sleep_and_idle_acquires_and_releases_on_fd_close() {
        let backend = Arc::new(MockSleepInhibitBackend::new());
        let mut mgr = SleepInhibitorManager::new(Arc::clone(&backend));

        let (write_fd, lock_id) = mgr
            .inhibit(
                "sleep:idle",
                "PowerDevil",
                "User toggled keep awake",
                "block",
                1000,
                4242,
            )
            .unwrap();

        assert_eq!(mgr.active_lock_count(), 1);
        assert_eq!(mgr.block_inhibited(), "sleep:idle");
        assert_eq!(mgr.delay_inhibited(), "");
        assert!(backend.has_active(SleepInhibitKind::SystemSleep));
        assert!(backend.has_active(SleepInhibitKind::DisplayIdle));
        assert_eq!(backend.active_count(), 2);

        // While write_fd is open, reaping removes nothing.
        assert!(mgr.reap_closed().is_empty());
        assert_eq!(backend.active_count(), 2);

        // Drop the returned write-end FD -> poll immediately detects POLLHUP.
        drop(write_fd);
        let reaped = mgr.reap_closed();
        assert_eq!(reaped, vec![lock_id]);
        assert_eq!(mgr.active_lock_count(), 0);
        assert_eq!(mgr.block_inhibited(), "");
        assert_eq!(backend.active_count(), 0);
        assert_eq!(backend.acquired_count(), 2);
        assert_eq!(backend.released_count(), 2);
    }

    #[test]
    fn multiple_inhibitors_refcount_assertions() {
        let backend = Arc::new(MockSleepInhibitBackend::new());
        let mut mgr = SleepInhibitorManager::new(Arc::clone(&backend));

        let (fd1, id1) = mgr
            .inhibit("sleep", "Firefox", "Playing video", "block", 1000, 100)
            .unwrap();
        assert_eq!(backend.active_count_for(SleepInhibitKind::SystemSleep), 1);
        assert_eq!(backend.acquired_count(), 1);

        let (fd2, id2) = mgr
            .inhibit("sleep:idle", "PowerDevil", "Caffeinate", "block", 1000, 200)
            .unwrap();
        // Deduplicated: still exactly 1 SystemSleep assertion + 1 DisplayIdle assertion.
        assert_eq!(backend.active_count_for(SleepInhibitKind::SystemSleep), 1);
        assert_eq!(backend.active_count_for(SleepInhibitKind::DisplayIdle), 1);
        assert_eq!(backend.acquired_count(), 2);
        assert_eq!(mgr.block_inhibited(), "sleep:idle");

        // Closing the first lock must keep SystemSleep alive (refcount 2 -> 1).
        drop(fd1);
        assert_eq!(mgr.reap_closed(), vec![id1]);
        assert_eq!(backend.active_count_for(SleepInhibitKind::SystemSleep), 1);
        assert_eq!(backend.active_count_for(SleepInhibitKind::DisplayIdle), 1);
        assert_eq!(backend.released_count(), 0);
        assert_eq!(mgr.block_inhibited(), "sleep:idle");

        // Closing the second lock releases both assertions cleanly.
        drop(fd2);
        assert_eq!(mgr.reap_closed(), vec![id2]);
        assert_eq!(backend.active_count(), 0);
        assert_eq!(backend.released_count(), 2);
        assert_eq!(mgr.block_inhibited(), "");
    }

    #[test]
    fn gnome_login1_mirror_tracks_block_inhibited_transitions() {
        let backend = Arc::new(MockSleepInhibitBackend::new());
        {
            let mut mirror = Login1InhibitMirror::new(Arc::clone(&backend));

            // "sleep" -> acquires SystemSleep only
            let sig1 = build_inhibited_properties_changed_signal(1, Some("sleep"), None);
            assert_eq!(
                mirror.handle_properties_changed(&sig1).unwrap(),
                MirrorSignalAction::Updated
            );
            assert!(backend.has_active(SleepInhibitKind::SystemSleep));
            assert!(!backend.has_active(SleepInhibitKind::DisplayIdle));
            assert_eq!(backend.active_count(), 1);

            // "sleep:idle" -> keeps existing SystemSleep, acquires DisplayIdle
            let sig2 = build_inhibited_properties_changed_signal(2, Some("sleep:idle"), None);
            assert_eq!(
                mirror.handle_properties_changed(&sig2).unwrap(),
                MirrorSignalAction::Updated
            );
            assert!(backend.has_active(SleepInhibitKind::SystemSleep));
            assert!(backend.has_active(SleepInhibitKind::DisplayIdle));
            assert_eq!(backend.active_count(), 2);
            assert_eq!(backend.acquired_count(), 2);

            // "idle" -> releases SystemSleep, keeps DisplayIdle
            let sig3 = build_inhibited_properties_changed_signal(3, Some("idle"), None);
            assert_eq!(
                mirror.handle_properties_changed(&sig3).unwrap(),
                MirrorSignalAction::Updated
            );
            assert!(!backend.has_active(SleepInhibitKind::SystemSleep));
            assert!(backend.has_active(SleepInhibitKind::DisplayIdle));
            assert_eq!(backend.active_count(), 1);
            assert_eq!(backend.released_count(), 1);

            // "" -> releases DisplayIdle, zero leaks
            let sig4 = build_inhibited_properties_changed_signal(4, Some(""), None);
            assert_eq!(
                mirror.handle_properties_changed(&sig4).unwrap(),
                MirrorSignalAction::Updated
            );
            assert_eq!(backend.active_count(), 0);
            assert_eq!(backend.acquired_count(), 2);
            assert_eq!(backend.released_count(), 2);

            // Re-acquire "sleep:idle" and verify Drop cleans up automatically.
            mirror.update_block_inhibited("sleep:idle").unwrap();
            assert_eq!(backend.active_count(), 2);
        }
        assert_eq!(backend.active_count(), 0);
        assert_eq!(backend.acquired_count(), 4);
        assert_eq!(backend.released_count(), 4);
    }

    #[test]
    fn mirror_skips_unrelated_complex_properties_in_properties_changed() {
        let backend = Arc::new(MockSleepInhibitBackend::new());
        let mut mirror = Login1InhibitMirror::new(Arc::clone(&backend));

        // Simulate systemd-logind emitting ScheduledShutdown "(st)" alongside BlockInhibited "s".
        let mut w = DbusWriter::new_le();
        w.put_str(LOGIN1_MANAGER_IFACE);
        w.put_array(8, |w| {
            w.put_dict_entry_sv("ScheduledShutdown", |w| {
                w.put_sig("(st)");
                w.align_to(8);
                w.put_str("poweroff");
                w.put_u64(1_700_000_000);
            });
            w.put_dict_entry_sv("BlockInhibited", |w| w.put_variant_str("sleep:idle"));
        });
        w.put_array(4, |_| {});

        let sig = DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 7,
            path: Some(LOGIN1_MANAGER_PATH.to_string()),
            interface: Some(DBUS_PROPS_IFACE.to_string()),
            member: Some("PropertiesChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(":1.1".to_string()),
            signature: Some("sa{sv}as".to_string()),
            body: w.finish(),
        };
        assert_eq!(
            mirror.handle_properties_changed(&sig).unwrap(),
            MirrorSignalAction::Updated
        );
        assert!(backend.has_active(SleepInhibitKind::SystemSleep));
        assert!(backend.has_active(SleepInhibitKind::DisplayIdle));
    }

    #[test]
    fn encode_with_unix_fds_includes_field_9_and_decodes_cleanly() {
        let mut body = DbusWriter::new_le();
        body.put_u32(0);
        let msg = DbusMessage {
            endian: DbusEndian::Little,
            msg_type: crate::hw_wifi::MSG_TYPE_METHOD_RETURN,
            flags: 0,
            serial: 5,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(4),
            destination: Some(":1.42".to_string()),
            sender: None,
            signature: Some("h".to_string()),
            body: body.finish(),
        };
        let encoded = encode_dbus_message_with_unix_fds(&msg, 1);

        // Verify header field 9 (UNIX_FDS) is present with value 1.
        let fields_len = u32::from_le_bytes(encoded[12..16].try_into().unwrap()) as usize;
        let mut r = DbusReader::new(&encoded[16..16 + fields_len], DbusEndian::Little);
        let mut found_unix_fds = None;
        while let Ok(()) = r.align_to(8) {
            let Ok(code) = r.get_u8() else {
                break;
            };
            let sig = r.get_sig().unwrap();
            if code == FIELD_UNIX_FDS {
                assert_eq!(sig, "u");
                found_unix_fds = Some(r.get_u32().unwrap());
            } else {
                skip_dbus_value(&mut r, &sig, 0).unwrap();
            }
        }
        assert_eq!(found_unix_fds, Some(1));

        // Verify standard DbusMessage::decode also parses the frame without error.
        let decoded = DbusMessage::decode(&encoded).unwrap();
        assert_eq!(decoded.reply_serial, Some(4));
        assert_eq!(decoded.signature.as_deref(), Some("h"));
        assert_eq!(
            DbusReader::new(&decoded.body, decoded.endian)
                .get_u32()
                .unwrap(),
            0
        );
    }

    #[test]
    fn host_power_policy_resolution_matrix() {
        // Windowed default: strictly disabled.
        assert!(!HostPowerPolicy::from_env_values(None, None).is_allowed());
        assert!(!HostPowerPolicy::from_env_values(Some(""), Some("")).is_allowed());

        // Explicit opt-in enables host power.
        assert!(HostPowerPolicy::from_env_values(Some("1"), None).is_allowed());
        assert!(HostPowerPolicy::from_env_values(Some("true"), None).is_allowed());
        assert!(HostPowerPolicy::from_env_values(Some("TRUE"), None).is_allowed());

        // Sole-WM full-screen shell mode auto-enables host power.
        assert!(HostPowerPolicy::from_env_values(None, Some("1")).is_allowed());
        assert!(HostPowerPolicy::from_env_values(None, Some("true")).is_allowed());
        assert!(HostPowerPolicy::from_env_values(Some(""), Some("1")).is_allowed());

        // Explicit WC_ALLOW_HOST_POWER=0 / false overrides WC_MAC_SOLE_WM=1.
        assert!(!HostPowerPolicy::from_env_values(Some("0"), Some("1")).is_allowed());
        assert!(!HostPowerPolicy::from_env_values(Some("false"), Some("true")).is_allowed());
        assert!(!HostPowerPolicy::from_env_values(Some("0"), None).is_allowed());
        assert!(!HostPowerPolicy::from_env_values(Some("false"), None).is_allowed());

        // Verify macOS AppleScript commands are exact and shell-free.
        assert_eq!(
            HostPowerAction::PowerOff.macos_applescript(),
            r#"tell application "System Events" to shut down"#
        );
        assert_eq!(
            HostPowerAction::Reboot.macos_applescript(),
            r#"tell application "System Events" to restart"#
        );
        assert_eq!(
            HostPowerAction::Suspend.macos_applescript(),
            r#"tell application "System Events" to sleep"#
        );
    }

    #[test]
    fn mock_host_power_backend_records_actions_and_errors() {
        let backend = MockHostPowerBackend::new();
        backend.execute(HostPowerAction::Suspend).unwrap();
        backend.execute(HostPowerAction::Reboot).unwrap();
        backend.execute(HostPowerAction::PowerOff).unwrap();
        assert_eq!(
            backend.executed_actions(),
            vec![
                HostPowerAction::Suspend,
                HostPowerAction::Reboot,
                HostPowerAction::PowerOff,
            ]
        );

        backend.set_forced_error(Some("simulated failure".to_string()));
        let err = backend.execute(HostPowerAction::PowerOff).unwrap_err();
        assert!(err.to_string().contains("simulated failure"));
    }

    #[test]
    fn host_power_dispatcher_enforces_opt_in_policy_for_units_and_actions() {
        let backend = Arc::new(MockHostPowerBackend::new());
        let disabled = HostPowerDispatcher::new(HostPowerPolicy::disabled(), backend.clone());
        assert!(!disabled.is_allowed());
        assert_eq!(disabled.can_power_off(), "no");
        assert_eq!(disabled.can_reboot(), "no");
        assert_eq!(disabled.can_suspend(), "no");

        for unit in [
            "poweroff.target",
            "halt.target",
            "reboot.target",
            "suspend.target",
            "hibernate.target",
        ] {
            let err = disabled
                .execute_unit(unit)
                .expect("power target must be recognized")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("WC_ALLOW_HOST_POWER=1"));
        }
        assert!(disabled.execute_unit("graphical.target").is_none());
        assert!(backend.executed_actions().is_empty());

        let enabled = HostPowerDispatcher::new(HostPowerPolicy::enabled(), backend.clone());
        assert!(enabled.is_allowed());
        assert_eq!(enabled.can_power_off(), "yes");
        assert_eq!(enabled.can_reboot(), "yes");
        assert_eq!(enabled.can_suspend(), "yes");

        enabled.execute_unit("suspend.target").unwrap().unwrap();
        enabled.execute_unit("hibernate.target").unwrap().unwrap();
        enabled.execute_unit("reboot.target").unwrap().unwrap();
        enabled.execute_unit("poweroff.target").unwrap().unwrap();
        assert_eq!(
            backend.executed_actions(),
            vec![
                HostPowerAction::Suspend,
                HostPowerAction::Suspend,
                HostPowerAction::Reboot,
                HostPowerAction::PowerOff,
            ]
        );
        assert_eq!(
            parse_host_power_action("poweroff"),
            Some(HostPowerAction::PowerOff)
        );
        assert_eq!(
            parse_host_power_action("reboot.target"),
            Some(HostPowerAction::Reboot)
        );
        assert_eq!(
            parse_host_power_action("hibernate.target"),
            Some(HostPowerAction::Suspend)
        );
        assert_eq!(parse_host_power_action("graphical.target"), None);
    }
}
