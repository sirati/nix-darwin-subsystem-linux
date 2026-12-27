//! Per-window close & last-window-closed policy persistence plus interactive
//! `org.freedesktop.Notifications` confirmation for macOS apps that stay alive
//! in the background after their last window closes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use wc_unix_ipc::i18n;

use crate::dbus_bridge::{
    DBUS_DAEMON_DEST, DBUS_DAEMON_IFACE, DBUS_DAEMON_PATH, DbusMessage, DbusReader, DbusWriter,
    MSG_TYPE_SIGNAL,
};
use crate::kwin_ipc::{JsonValue, json_escape, parse_json};
use crate::macos_ax::{MacWindowBackend, RunningAppInfo, TccPermissionsStatus, sanitize_session_id};

pub const NOTIFICATIONS_DEST: &str = "org.freedesktop.Notifications";
pub const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
pub const NOTIFICATIONS_IFACE: &str = "org.freedesktop.Notifications";

pub const ACTION_QUIT: &str = "quit";
pub const ACTION_ALWAYS_QUIT: &str = "always_quit";
pub const ACTION_KEEP: &str = "keep";
pub const ACTION_ALWAYS_KEEP: &str = "always_keep";

pub const ACTION_OPEN_ACCESSIBILITY: &str = "open_accessibility";
pub const ACTION_OPEN_SCREEN_RECORDING: &str = "open_screen_recording";
pub const ACTION_OPEN_LOCATION: &str = "open_location";
pub const ACTION_OPEN_BLUETOOTH: &str = "open_bluetooth";
pub const ACTION_OPEN_CAMERA: &str = "open_camera";
pub const ACTION_OPEN_MANAGER: &str = "open_manager";

/// Internal bundle sentinel used by [`crate::bridge::WindowBridge::drain_pending_notify_asks`]
/// to dispatch the one-shot startup missing-permissions notification over the existing
/// notification queue without changing the daemon binary.
pub const PERMISSIONS_NOTIFY_SENTINEL: &str = "__waycompose_tcc_permissions__";

/// Internal bundle sentinel used when Print via macOS falls back to opening the
/// native macOS Print dialog because Screen Recording or Accessibility is missing.
pub const PRINT_FALLBACK_NOTIFY_SENTINEL: &str = "__waycompose_print_fallback__";

/// Localization key for the protected Waycompose system-app hover tooltip.
pub const PROTECTED_SYSTEM_APP_TOOLTIP_KEY: &str = "manager.protected_system_app_tooltip";

/// Error and English fallback tooltip shown when a user or caller attempts to
/// quit a protected Waycompose window manager / display / graphics stack app.
pub const PROTECTED_SYSTEM_APP_ERR: &str =
    "This is your window manager, display, and graphics stack. You cannot quit it.";

/// Hover tooltip shown for protected Waycompose session infrastructure daemons
/// (`wc-macos-window-bridge`, `WaycomposeHardwareHelper`, `wc-macos-hw-dbus`)
/// that cannot be quit but expose a safe Restart button.
pub const PROTECTED_SESSION_SERVICE_TOOLTIP: &str =
    "Protected Waycompose session infrastructure service. You cannot quit it; use Restart to recover it safely.";

/// Returns `true` if `(bundle_id, name)` belongs to Waycompose itself (the
/// window manager, display compositor face, graphics stack, or hardware helper)
/// and must NEVER be terminated from the Task Manager, IPC, D-Bus, or logout
/// cleanup.
pub fn is_protected_system_app(bundle_id: &str, name: &str) -> bool {
    let norm_bundle = bundle_id.trim().to_ascii_lowercase();
    if norm_bundle == "org.waycompose" || norm_bundle.starts_with("org.waycompose.") {
        return true;
    }
    let norm_name = name.trim().to_ascii_lowercase();
    let base_name = norm_name.strip_suffix(".app").unwrap_or(&norm_name);
    matches!(
        base_name,
        "waycompose"
            | "waycomposehardwarehelper"
            | "wc-compositor"
            | "wc-hl-face"
            | "sv-guest"
            | "sv-hostd"
            | "sv-gpu-server"
            | "wc-macos-window-bridge"
            | "wc-macos-hw-dbus"
            | "wc-macos-hw-helper"
            | "wc-hl-manager"
            | "wc-broker"
            | "wc-net-broker"
            | "wc-touchid-keyring"
            | "wc-tray-host"
            | "wc-proxy"
            | "wc-server"
            | "wc-arena-host"
            | "wc-ui-agent"
            | "wc-pulseaudio"
            | "wc-pipewire"
            | "wc-hl-compositor"
    )
}

/// Returns the canonical restartable protected session-service identifier when
/// `(bundle_id, name)` refers to a safely restartable session daemon
/// (`"wc-macos-window-bridge"`, `"WaycomposeHardwareHelper"`, or
/// `"wc-macos-hw-dbus"`).
///
/// Always returns `None` for the compositor/WM (`sv-guest`, `wc-compositor`,
/// `wc-hl-compositor`, `wc-hl-face`, `Waycompose`, `org.waycompose.hl-app.*`)
/// and for ordinary non-protected macOS apps.
pub fn restartable_service_id(bundle_id: &str, name: &str) -> Option<&'static str> {
    let norm_bundle = bundle_id.trim().to_ascii_lowercase();
    let norm_name = name.trim().to_ascii_lowercase();
    let base_name = norm_name.strip_suffix(".app").unwrap_or(&norm_name);

    if base_name == "wc-macos-window-bridge"
        || norm_bundle == "org.waycompose.macos-window-bridge"
        || norm_bundle == "org.waycompose.window-bridge"
        || norm_bundle == "org.waycompose.macwindowbridge"
    {
        return Some("wc-macos-window-bridge");
    }
    if base_name == "waycomposehardwarehelper"
        || base_name == "wc-macos-hw-helper"
        || norm_bundle == "org.waycompose.hardwarehelper"
        || norm_bundle == "org.waycompose.hardware-helper"
    {
        return Some("WaycomposeHardwareHelper");
    }
    if base_name == "wc-macos-hw-dbus"
        || norm_bundle == "org.waycompose.macos-hw-dbus"
        || norm_bundle == "org.waycompose.hw-dbus"
    {
        return Some("wc-macos-hw-dbus");
    }
    None
}

/// Classify an executable name or path belonging to Waycompose's host session
/// infrastructure into `(canonical_name, canonical_bundle_id)`.
///
/// Used when augmenting `NSWorkspace.shared.runningApplications` so non-bundle
/// daemons (`wc-macos-window-bridge`, `sv-guest`, `wc-compositor`,
/// `wc-macos-hw-dbus`) and `WaycomposeHardwareHelper` appear in
/// `ListRunningApps` with accurate protection and restart flags.
pub fn classify_waycompose_infra_binary(exe_or_name: &str) -> Option<(&'static str, &'static str)> {
    let trimmed = exe_or_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".app").unwrap_or(&lower);
    match stem {
        "wc-macos-window-bridge" => Some((
            "wc-macos-window-bridge",
            "org.waycompose.macos-window-bridge",
        )),
        "sv-guest" => Some(("sv-guest", "org.waycompose.sv-guest")),
        "wc-compositor" => Some(("wc-compositor", "org.waycompose.compositor")),
        "wc-macos-hw-dbus" => Some(("wc-macos-hw-dbus", "org.waycompose.macos-hw-dbus")),
        "wc-macos-hw-helper" | "waycomposehardwarehelper" => Some((
            "WaycomposeHardwareHelper",
            "org.waycompose.hardware-helper",
        )),
        _ => None,
    }
}

/// Merge live Waycompose session infrastructure daemons into the running-apps
/// list returned by `NSWorkspace.shared.runningApplications`, deduplicating by
/// PID and avoiding duplicate entries for services already represented.
pub fn merge_session_infra_processes(
    mut base: Vec<RunningAppInfo>,
    infra: Vec<RunningAppInfo>,
) -> Vec<RunningAppInfo> {
    let mut seen_pids: HashSet<i32> = base.iter().map(|a| a.pid).collect();
    let mut seen_infra_names: HashSet<&'static str> = base
        .iter()
        .filter_map(|a| {
            classify_waycompose_infra_binary(&a.name)
                .or_else(|| {
                    restartable_service_id(&a.bundle_id, &a.name)
                        .and_then(classify_waycompose_infra_binary)
                })
                .map(|(canon, _)| canon)
        })
        .collect();

    for app in infra {
        if app.pid <= 0 || !seen_pids.insert(app.pid) {
            continue;
        }
        if let Some((canon, _)) = classify_waycompose_infra_binary(&app.name)
            && !seen_infra_names.insert(canon)
        {
            continue;
        }
        base.push(app);
    }
    base
}

/// Normalize an incoming `RestartService(service_id)` argument to one of the
/// three canonical restartable session infrastructure service IDs.
pub fn normalize_restart_service_id(service_id: &str) -> Option<&'static str> {
    let trimmed = service_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    restartable_service_id(trimmed, trimmed)
}

/// Whether `(bundle_id, name)` identifies a macOS TCC permission sheet,
/// Touch ID / Security authorization agent, or System Settings / System
/// Preferences (used to avoid stealing macOS focus away from system prompts).
pub fn is_macos_permission_or_settings_app(bundle_id: &str, name: &str) -> bool {
    let bid = bundle_id.trim();
    let n = name.trim();
    bid.eq_ignore_ascii_case("com.apple.usernotificationcenter")
        || bid.eq_ignore_ascii_case("com.apple.coreservicesuiagent")
        || bid.eq_ignore_ascii_case("com.apple.securityagent")
        || bid.eq_ignore_ascii_case("com.apple.universalaccessauthwarn")
        || bid.eq_ignore_ascii_case("com.apple.localauthentication.uiagent")
        || bid.eq_ignore_ascii_case("com.apple.localauthentication")
        || bid.eq_ignore_ascii_case("com.apple.coreauthui")
        || bid.eq_ignore_ascii_case("com.apple.systempreferences")
        || bid.eq_ignore_ascii_case("com.apple.systemsettings")
        || bid.eq_ignore_ascii_case("com.apple.controlcenter")
        || bid.eq_ignore_ascii_case("com.apple.tcc")
        || n.eq_ignore_ascii_case("UserNotificationCenter")
        || n.eq_ignore_ascii_case("CoreServicesUIAgent")
        || n.eq_ignore_ascii_case("SecurityAgent")
        || n.eq_ignore_ascii_case("UniversalAccessAuthWarn")
        || n.eq_ignore_ascii_case("LocalAuthentication.UIAgent")
        || n.eq_ignore_ascii_case("LocalAuthenticationUIAgent")
        || n.eq_ignore_ascii_case("LocalAuthentication")
        || n.eq_ignore_ascii_case("CoreAuthUI")
        || n.eq_ignore_ascii_case("System Settings")
        || n.eq_ignore_ascii_case("System Preferences")
        || n.eq_ignore_ascii_case("TCC")
        || n.eq_ignore_ascii_case("TCCAccessAlert")
        || n.eq_ignore_ascii_case("ControlCenter")
}

/// True for transient macOS TCC / Security / LocalAuthentication dialog agents
/// (excluding long-lived System Settings and ControlCenter).
pub fn is_macos_tcc_or_auth_agent(bundle_id: &str, name: &str) -> bool {
    let bid = bundle_id.trim();
    let n = name.trim();
    bid.eq_ignore_ascii_case("com.apple.usernotificationcenter")
        || bid.eq_ignore_ascii_case("com.apple.coreservicesuiagent")
        || bid.eq_ignore_ascii_case("com.apple.securityagent")
        || bid.eq_ignore_ascii_case("com.apple.universalaccessauthwarn")
        || bid.eq_ignore_ascii_case("com.apple.localauthentication.uiagent")
        || bid.eq_ignore_ascii_case("com.apple.localauthentication")
        || bid.eq_ignore_ascii_case("com.apple.coreauthui")
        || bid.eq_ignore_ascii_case("com.apple.tcc")
        || n.eq_ignore_ascii_case("UserNotificationCenter")
        || n.eq_ignore_ascii_case("CoreServicesUIAgent")
        || n.eq_ignore_ascii_case("SecurityAgent")
        || n.eq_ignore_ascii_case("UniversalAccessAuthWarn")
        || n.eq_ignore_ascii_case("LocalAuthentication.UIAgent")
        || n.eq_ignore_ascii_case("LocalAuthenticationUIAgent")
        || n.eq_ignore_ascii_case("LocalAuthentication")
        || n.eq_ignore_ascii_case("CoreAuthUI")
        || n.eq_ignore_ascii_case("TCC")
        || n.eq_ignore_ascii_case("TCCAccessAlert")
}

/// Per-bundle behavior when the last tracked proxy window of a macOS app closes
/// while the macOS process remains alive with 0 open windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppClosePolicy {
    #[default]
    Ask,
    KeepInBackground,
    QuitOnLastWindow,
}

impl AppClosePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "Ask",
            Self::KeepInBackground => "KeepInBackground",
            Self::QuitOnLastWindow => "QuitOnLastWindow",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Ask => "Ask",
            Self::KeepInBackground => "Keep",
            Self::QuitOnLastWindow => "Quit",
        }
    }

    pub fn label_key(self) -> &'static str {
        match self {
            Self::Ask => "policy.ask",
            Self::KeepInBackground => "policy.keep",
            Self::QuitOnLastWindow => "policy.quit",
        }
    }

    pub fn localized_short_label(self) -> &'static str {
        i18n::tr(self.label_key())
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "Ask" | "ask" => Some(Self::Ask),
            "KeepInBackground" | "keep" | "keep_in_background" => Some(Self::KeepInBackground),
            "QuitOnLastWindow" | "quit" | "quit_on_last_window" => Some(Self::QuitOnLastWindow),
            _ => None,
        }
    }

    pub fn next_cycle(self) -> Self {
        match self {
            Self::Ask => Self::KeepInBackground,
            Self::KeepInBackground => Self::QuitOnLastWindow,
            Self::QuitOnLastWindow => Self::Ask,
        }
    }
}

/// Persistent JSON store (`~/.config/waycompose/macos-app-close-policy.json`)
/// mapping lowercase macOS bundle IDs to [`AppClosePolicy`].
#[derive(Debug, Clone)]
pub struct AppClosePolicyStore {
    path: PathBuf,
    policies: BTreeMap<String, AppClosePolicy>,
}

impl AppClosePolicyStore {
    pub fn default_path() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("waycompose/macos-app-close-policy.json");
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        home.join(".config/waycompose/macos-app-close-policy.json")
    }

    pub fn load_default() -> Self {
        Self::load(Self::default_path())
    }

    pub fn load(path: PathBuf) -> Self {
        let mut policies = BTreeMap::new();
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(JsonValue::Object(map)) = parse_json(&raw)
        {
            for (k, v) in map {
                if let Some(s) = v.as_str()
                    && let Some(policy) = AppClosePolicy::parse(s)
                {
                    policies.insert(normalize_bundle_key(&k), policy);
                }
            }
        }
        Self { path, policies }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get(&self, bundle_id: &str) -> AppClosePolicy {
        let key = normalize_bundle_key(bundle_id);
        self.policies.get(&key).copied().unwrap_or(AppClosePolicy::Ask)
    }

    pub fn set(&mut self, bundle_id: &str, policy: AppClosePolicy) -> io::Result<()> {
        let key = normalize_bundle_key(bundle_id);
        if key.is_empty() {
            return Ok(());
        }
        if policy == AppClosePolicy::Ask {
            self.policies.remove(&key);
        } else {
            self.policies.insert(key, policy);
        }
        self.save()
    }

    pub fn cycle(&mut self, bundle_id: &str) -> io::Result<AppClosePolicy> {
        let next = self.get(bundle_id).next_cycle();
        self.set(bundle_id, next)?;
        Ok(next)
    }

    /// Return all normalized lowercase bundle IDs configured with
    /// [`AppClosePolicy::KeepInBackground`] ("KeepRunning").
    pub fn keep_in_background_bundles(&self) -> HashSet<String> {
        self.policies
            .iter()
            .filter(|(_, policy)| **policy == AppClosePolicy::KeepInBackground)
            .map(|(bundle, _)| bundle.clone())
            .collect()
    }

    pub fn save(&self) -> io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = String::from("{\n");
        for (idx, (bundle, policy)) in self.policies.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("  ");
            out.push_str(&json_escape(bundle));
            out.push_str(": ");
            out.push_str(&json_escape(policy.as_str()));
        }
        out.push_str("\n}\n");

        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

fn normalize_bundle_key(bundle_id: &str) -> String {
    bundle_id.trim().to_ascii_lowercase()
}

/// Decision produced when the last proxy window of a macOS app closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastWindowDecision {
    Quit {
        pid: i32,
    },
    Keep,
    NotifyAsk {
        pid: i32,
        bundle_id: String,
        app_name: String,
    },
}

/// Action to execute after the user clicks a button on a Waycompose desktop
/// notification (either a background-app close prompt or the startup
/// missing-permissions notification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationResolution {
    QuitApp { pid: i32 },
    KeepRunning,
    OpenPermissionSettings { permission: String },
    OpenAppsManager,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingNotifyMeta {
    BackgroundApp {
        pid: i32,
        bundle_id: String,
    },
    MissingPermissions,
}

/// Coordinates per-app close policies and pending `org.freedesktop.Notifications`
/// background-app confirmation and startup permissions prompts.
pub struct AppLifecycleManager {
    policies: AppClosePolicyStore,
    pending_by_serial: HashMap<u32, PendingNotifyMeta>,
    pending_by_notif_id: HashMap<u32, PendingNotifyMeta>,
    stashed_permissions_status: Option<TccPermissionsStatus>,
}

impl AppLifecycleManager {
    pub fn new(policies: AppClosePolicyStore) -> Self {
        Self {
            policies,
            pending_by_serial: HashMap::new(),
            pending_by_notif_id: HashMap::new(),
            stashed_permissions_status: None,
        }
    }

    /// Stash a missing-permissions snapshot so the next queued startup
    /// notification built via [`Self::create_ask_notification_call`] uses it.
    pub fn stash_startup_permissions_status(&mut self, status: TccPermissionsStatus) {
        self.stashed_permissions_status = Some(status);
    }

    pub fn load_default() -> Self {
        Self::new(AppClosePolicyStore::load_default())
    }

    pub fn policies(&self) -> &AppClosePolicyStore {
        &self.policies
    }

    pub fn policies_mut(&mut self) -> &mut AppClosePolicyStore {
        &mut self.policies
    }

    /// Evaluate what should happen after closing one window of `(bundle_id, host_pid)`.
    ///
    /// Returns `None` if other proxy windows remain or if the app is no longer
    /// running with 0 windows.
    pub fn evaluate_last_window_closed(
        &self,
        bundle_id: &str,
        host_pid: i32,
        remaining_tracked_windows_for_app: usize,
        running_apps: &[RunningAppInfo],
    ) -> Option<LastWindowDecision> {
        if remaining_tracked_windows_for_app > 0 || host_pid <= 0 {
            return None;
        }
        let alive = running_apps.iter().find(|app| {
            app.pid == host_pid
                || (!bundle_id.is_empty() && app.bundle_id.eq_ignore_ascii_case(bundle_id))
        })?;
        if alive.window_count > 0 {
            return None;
        }

        let effective_bundle = if !bundle_id.is_empty() {
            bundle_id
        } else {
            &alive.bundle_id
        };
        if is_protected_system_app(effective_bundle, &alive.name) {
            return Some(LastWindowDecision::Keep);
        }
        match self.policies.get(effective_bundle) {
            AppClosePolicy::QuitOnLastWindow => Some(LastWindowDecision::Quit { pid: alive.pid }),
            AppClosePolicy::KeepInBackground => Some(LastWindowDecision::Keep),
            AppClosePolicy::Ask => Some(LastWindowDecision::NotifyAsk {
                pid: alive.pid,
                bundle_id: effective_bundle.to_string(),
                app_name: if alive.name.is_empty() {
                    effective_bundle.to_string()
                } else {
                    alive.name.clone()
                },
            }),
        }
    }

    /// Build an `org.freedesktop.Notifications.Notify` D-Bus method call and
    /// record its outgoing serial so the `METHOD_RETURN` notification ID can be
    /// correlated with future `ActionInvoked` signals.
    pub fn create_ask_notification_call(
        &mut self,
        serial: u32,
        pid: i32,
        bundle_id: &str,
        app_name: &str,
    ) -> DbusMessage {
        if bundle_id == PERMISSIONS_NOTIFY_SENTINEL {
            let status = self
                .stashed_permissions_status
                .take()
                .unwrap_or_else(|| TccPermissionsStatus {
                    accessibility: crate::macos_ax::TccPermissionState::Denied,
                    screen_recording: crate::macos_ax::TccPermissionState::Denied,
                    location: crate::macos_ax::TccPermissionState::Unknown,
                    bluetooth: crate::macos_ax::TccPermissionState::Unknown,
                    camera: crate::macos_ax::TccPermissionState::NotDetermined,
                    helper_app_path: app_name.to_string(),
                });
            self.pending_by_serial
                .insert(serial, PendingNotifyMeta::MissingPermissions);
            return build_missing_permissions_notify_call(serial, &status);
        }
        if bundle_id == PRINT_FALLBACK_NOTIFY_SENTINEL {
            let status = self
                .stashed_permissions_status
                .take()
                .unwrap_or_else(|| TccPermissionsStatus {
                    accessibility: crate::macos_ax::TccPermissionState::Denied,
                    screen_recording: crate::macos_ax::TccPermissionState::Denied,
                    location: crate::macos_ax::TccPermissionState::Granted,
                    bluetooth: crate::macos_ax::TccPermissionState::Granted,
                    camera: crate::macos_ax::TccPermissionState::Granted,
                    helper_app_path: app_name.to_string(),
                });
            self.pending_by_serial
                .insert(serial, PendingNotifyMeta::MissingPermissions);
            return build_print_fallback_notify_call(serial, &status);
        }
        self.pending_by_serial.insert(
            serial,
            PendingNotifyMeta::BackgroundApp {
                pid,
                bundle_id: bundle_id.to_string(),
            },
        );
        build_background_app_notify_call(serial, app_name)
    }

    /// Build the one-shot startup `org.freedesktop.Notifications.Notify` call
    /// when Accessibility or Screen Recording is missing, recording its serial
    /// for `ActionInvoked` routing. Returns `None` when both are already granted.
    pub fn create_permissions_notification_call(
        &mut self,
        serial: u32,
        status: &TccPermissionsStatus,
    ) -> Option<DbusMessage> {
        if !status.missing_critical() {
            return None;
        }
        self.pending_by_serial
            .insert(serial, PendingNotifyMeta::MissingPermissions);
        Some(build_missing_permissions_notify_call(serial, status))
    }

    /// Correlate a `METHOD_RETURN` from `org.freedesktop.Notifications.Notify`
    /// with its assigned notification ID.
    pub fn on_notify_reply(&mut self, reply_serial: u32, notification_id: u32) -> bool {
        if let Some(meta) = self.pending_by_serial.remove(&reply_serial) {
            if notification_id > 0 {
                self.pending_by_notif_id.insert(notification_id, meta);
            }
            return true;
        }
        false
    }

    /// Handle an `org.freedesktop.Notifications.ActionInvoked(id, action_key)` signal.
    pub fn handle_action_invoked(
        &mut self,
        notification_id: u32,
        action_key: &str,
    ) -> Option<NotificationResolution> {
        let meta = self.pending_by_notif_id.remove(&notification_id)?;
        match meta {
            PendingNotifyMeta::BackgroundApp { pid, bundle_id } => match action_key {
                ACTION_QUIT => Some(NotificationResolution::QuitApp { pid }),
                ACTION_ALWAYS_QUIT => {
                    let _ = self
                        .policies
                        .set(&bundle_id, AppClosePolicy::QuitOnLastWindow);
                    Some(NotificationResolution::QuitApp { pid })
                }
                ACTION_KEEP => Some(NotificationResolution::KeepRunning),
                ACTION_ALWAYS_KEEP => {
                    let _ = self
                        .policies
                        .set(&bundle_id, AppClosePolicy::KeepInBackground);
                    Some(NotificationResolution::KeepRunning)
                }
                _ => None,
            },
            PendingNotifyMeta::MissingPermissions => match action_key {
                ACTION_OPEN_ACCESSIBILITY => Some(NotificationResolution::OpenPermissionSettings {
                    permission: "accessibility".to_string(),
                }),
                ACTION_OPEN_SCREEN_RECORDING => {
                    Some(NotificationResolution::OpenPermissionSettings {
                        permission: "screen_recording".to_string(),
                    })
                }
                ACTION_OPEN_LOCATION => Some(NotificationResolution::OpenPermissionSettings {
                    permission: "location".to_string(),
                }),
                ACTION_OPEN_BLUETOOTH => Some(NotificationResolution::OpenPermissionSettings {
                    permission: "bluetooth".to_string(),
                }),
                ACTION_OPEN_CAMERA => Some(NotificationResolution::OpenPermissionSettings {
                    permission: "camera".to_string(),
                }),
                ACTION_OPEN_MANAGER => Some(NotificationResolution::OpenAppsManager),
                _ => None,
            },
        }
    }

    pub fn handle_notification_closed(&mut self, notification_id: u32) {
        self.pending_by_notif_id.remove(&notification_id);
    }

    pub fn pending_notification_count(&self) -> usize {
        self.pending_by_serial.len() + self.pending_by_notif_id.len()
    }
}

/// Build an `org.freedesktop.DBus.AddMatch` call subscribing to
/// `org.freedesktop.Notifications` signals (`ActionInvoked` / `NotificationClosed`).
pub fn build_notifications_add_match_call(serial: u32) -> DbusMessage {
    let mut body = DbusWriter::new_le();
    body.put_string("type='signal',interface='org.freedesktop.Notifications'");
    DbusMessage::method_call(
        serial,
        DBUS_DAEMON_DEST,
        DBUS_DAEMON_PATH,
        DBUS_DAEMON_IFACE,
        "AddMatch",
        Some("s"),
        body.into_bytes(),
    )
}

/// Build an `org.freedesktop.Notifications.Notify` D-Bus method call asking
/// whether to quit or keep running a macOS app with 0 open windows.
pub fn build_background_app_notify_call(serial: u32, app_name: &str) -> DbusMessage {
    let summary = i18n::tr_fmt("notify.bg.summary", &[("app", app_name)]);
    let body_text = i18n::tr("notify.bg.body");
    let actions = [
        ACTION_QUIT,
        i18n::tr("notify.bg.quit_app"),
        ACTION_ALWAYS_QUIT,
        i18n::tr("notify.bg.always_quit"),
        ACTION_KEEP,
        i18n::tr("notify.bg.keep"),
        ACTION_ALWAYS_KEEP,
        i18n::tr("notify.bg.always_keep"),
    ];

    let mut body = DbusWriter::new_le();
    body.put_string("Waycompose"); // app_name
    body.put_u32(0); // replaces_id
    body.put_string("computer"); // app_icon
    body.put_string(&summary); // summary
    body.put_string(body_text); // body
    body.put_string_array(&actions); // actions
    body.put_array(8, |hints| {
        hints.put_dict_entry(|d| {
            d.put_string("urgency");
            d.put_variant_u8(1);
        });
    });
    body.put_i32(15_000); // expire_timeout (ms)

    DbusMessage::method_call(
        serial,
        NOTIFICATIONS_DEST,
        NOTIFICATIONS_PATH,
        NOTIFICATIONS_IFACE,
        "Notify",
        Some("susssasa{sv}i"),
        body.into_bytes(),
    )
}

/// Build the one-shot startup `org.freedesktop.Notifications.Notify` D-Bus call
/// listing the missing macOS TCC permissions for `WaycomposeHardwareHelper.app`
/// with clickable action buttons only for the permissions actually missing plus
/// `"Open macOS Apps Manager"`.
pub fn build_missing_permissions_notify_call(
    serial: u32,
    status: &TccPermissionsStatus,
) -> DbusMessage {
    let summary = i18n::tr("notify.perms.summary");
    let mut missing_labels: Vec<&'static str> = Vec::new();
    let mut owned_actions: Vec<String> = Vec::new();

    if !status.accessibility.is_granted() {
        let perm = i18n::tr("perm.name.accessibility");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_ACCESSIBILITY.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    if !status.screen_recording.is_granted() {
        let perm = i18n::tr("perm.name.screen_recording");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_SCREEN_RECORDING.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    if !status.location.is_granted() {
        let perm = i18n::tr("perm.name.location");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_LOCATION.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    if !status.bluetooth.is_granted() {
        let perm = i18n::tr("perm.name.bluetooth");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_BLUETOOTH.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    if !status.camera.is_granted() {
        let perm = i18n::tr("perm.name.camera");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_CAMERA.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    owned_actions.push(ACTION_OPEN_MANAGER.to_string());
    owned_actions.push(i18n::tr("notify.perms.open_manager").to_string());

    let actions: Vec<&str> = owned_actions.iter().map(String::as_str).collect();

    let helper_label = if status.helper_app_path.trim().is_empty() {
        "WaycomposeHardwareHelper.app".to_string()
    } else {
        format!("WaycomposeHardwareHelper.app ({})", status.helper_app_path)
    };
    let perms_joined = missing_labels.join(", ");
    let body_text = i18n::tr_fmt(
        "notify.perms.body",
        &[("helper", &helper_label), ("perms", &perms_joined)],
    );

    let mut body = DbusWriter::new_le();
    body.put_string("Waycompose"); // app_name
    body.put_u32(0); // replaces_id
    body.put_string("dialog-warning"); // app_icon
    body.put_string(summary); // summary
    body.put_string(&body_text); // body
    body.put_string_array(&actions); // actions
    body.put_array(8, |hints| {
        hints.put_dict_entry(|d| {
            d.put_string("urgency");
            d.put_variant_u8(1);
        });
    });
    body.put_i32(20_000); // expire_timeout (ms)

    DbusMessage::method_call(
        serial,
        NOTIFICATIONS_DEST,
        NOTIFICATIONS_PATH,
        NOTIFICATIONS_IFACE,
        "Notify",
        Some("susssasa{sv}i"),
        body.into_bytes(),
    )
}

/// Build an `org.freedesktop.Notifications.Notify` D-Bus call informing the
/// user that the Print dialog was opened natively on macOS because required
/// Screen Recording and/or Accessibility permissions are missing, with
/// clickable `[Open Settings]` action buttons.
pub fn build_print_fallback_notify_call(
    serial: u32,
    status: &TccPermissionsStatus,
) -> DbusMessage {
    let summary = format!(
        "{}: {}",
        i18n::tr("print.printer_name"),
        i18n::tr("perm.missing_header")
    );
    let mut missing_labels: Vec<&'static str> = Vec::new();
    let mut owned_actions: Vec<String> = Vec::new();

    if !status.accessibility.is_granted() {
        let perm = i18n::tr("perm.name.accessibility");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_ACCESSIBILITY.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    if !status.screen_recording.is_granted() {
        let perm = i18n::tr("perm.name.screen_recording");
        missing_labels.push(perm);
        owned_actions.push(ACTION_OPEN_SCREEN_RECORDING.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", perm)]));
    }
    if missing_labels.is_empty() {
        let acc = i18n::tr("perm.name.accessibility");
        let scr = i18n::tr("perm.name.screen_recording");
        missing_labels.push(acc);
        missing_labels.push(scr);
        owned_actions.push(ACTION_OPEN_SCREEN_RECORDING.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", scr)]));
        owned_actions.push(ACTION_OPEN_ACCESSIBILITY.to_string());
        owned_actions.push(i18n::tr_fmt("perm.open_settings", &[("perm", acc)]));
    }
    owned_actions.push(ACTION_OPEN_MANAGER.to_string());
    owned_actions.push(i18n::tr("notify.perms.open_manager").to_string());

    let actions: Vec<&str> = owned_actions.iter().map(String::as_str).collect();
    let helper_label = if status.helper_app_path.trim().is_empty() {
        "WaycomposeHardwareHelper.app".to_string()
    } else {
        format!("WaycomposeHardwareHelper.app ({})", status.helper_app_path)
    };
    let perms_joined = missing_labels.join(", ");
    let perms_body = i18n::tr_fmt(
        "notify.perms.body",
        &[("helper", &helper_label), ("perms", &perms_joined)],
    );
    let body_text = format!(
        "The Print dialog was opened natively on macOS because required permissions are missing. {perms_body}"
    );

    let mut body = DbusWriter::new_le();
    body.put_string("Waycompose");
    body.put_u32(0);
    body.put_string("printer");
    body.put_string(&summary);
    body.put_string(&body_text);
    body.put_string_array(&actions);
    body.put_array(8, |hints| {
        hints.put_dict_entry(|d| {
            d.put_string("urgency");
            d.put_variant_u8(1);
        });
    });
    body.put_i32(20_000);

    DbusMessage::method_call(
        serial,
        NOTIFICATIONS_DEST,
        NOTIFICATIONS_PATH,
        NOTIFICATIONS_IFACE,
        "Notify",
        Some("susssasa{sv}i"),
        body.into_bytes(),
    )
}

/// Decode an `org.freedesktop.Notifications.ActionInvoked(u, s)` signal.
pub fn decode_action_invoked_signal(msg: &DbusMessage) -> Option<(u32, String)> {
    if msg.msg_type != MSG_TYPE_SIGNAL
        || msg.interface.as_deref() != Some(NOTIFICATIONS_IFACE)
        || msg.member.as_deref() != Some("ActionInvoked")
    {
        return None;
    }
    let mut r = DbusReader::new(&msg.body, msg.endian);
    let id = r.get_u32().ok()?;
    let action_key = r.get_string().ok()?;
    Some((id, action_key))
}

/// Decode an `org.freedesktop.Notifications.NotificationClosed(u, u)` signal.
pub fn decode_notification_closed_signal(msg: &DbusMessage) -> Option<(u32, u32)> {
    if msg.msg_type != MSG_TYPE_SIGNAL
        || msg.interface.as_deref() != Some(NOTIFICATIONS_IFACE)
        || msg.member.as_deref() != Some("NotificationClosed")
    {
        return None;
    }
    let mut r = DbusReader::new(&msg.body, msg.endian);
    let id = r.get_u32().ok()?;
    let reason = r.get_u32().ok()?;
    Some((id, reason))
}

// ------------------------------------------------ Session Logout Cleanup ---

/// A session-launched macOS `.app` that declined graceful `terminate()` (for
/// example, because it is showing an unsaved-changes Save/Cancel sheet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingApp {
    pub pid: i32,
    pub bundle_id: String,
    pub name: String,
}

/// Summary of a completed session logout teardown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionLogoutReport {
    pub quit_pids: Vec<i32>,
    pub sigtermed_pids: Vec<i32>,
    pub sigkilled_pids: Vec<i32>,
    pub skipped_keep_running_pids: Vec<i32>,
}

/// Result of attempting to tear down session-launched macOS apps on logout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLogoutOutcome {
    /// All eligible session-launched apps exited (or `force == true` was used)
    /// and any remaining session-tagged descendant processes were cleaned up.
    Completed(SessionLogoutReport),
    /// Normal logout (`force == false`) was aborted because one or more
    /// session-launched macOS `.app`s stayed alive after graceful `terminate()`
    /// (e.g. unsaved documents). No `SIGTERM` or `SIGKILL` was sent.
    Blocked {
        blocking_apps: Vec<BlockingApp>,
        quit_pids: Vec<i32>,
    },
}

fn encode_i32_json_array(values: &[i32]) -> String {
    let mut out = String::from("[");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{v}");
    }
    out.push(']');
    out
}

impl SessionLogoutOutcome {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    /// Encode this outcome as a JSON-lines IPC reply string.
    pub fn to_json_reply(&self) -> String {
        match self {
            Self::Completed(report) => format!(
                "{{\"ok\":true,\"blocked\":false,\"quit_pids\":{},\"sigtermed_pids\":{},\"sigkilled_pids\":{},\"skipped_keep_running_pids\":{}}}\n",
                encode_i32_json_array(&report.quit_pids),
                encode_i32_json_array(&report.sigtermed_pids),
                encode_i32_json_array(&report.sigkilled_pids),
                encode_i32_json_array(&report.skipped_keep_running_pids),
            ),
            Self::Blocked {
                blocking_apps,
                quit_pids,
            } => {
                let mut apps_json = String::from("[");
                for (idx, app) in blocking_apps.iter().enumerate() {
                    if idx > 0 {
                        apps_json.push(',');
                    }
                    let _ = write!(
                        apps_json,
                        "{{\"pid\":{},\"bundle_id\":{},\"name\":{}}}",
                        app.pid,
                        json_escape(&app.bundle_id),
                        json_escape(&app.name),
                    );
                }
                apps_json.push(']');
                format!(
                    "{{\"ok\":false,\"blocked\":true,\"blocking_apps\":{apps_json},\"quit_pids\":{},\"error\":\"session logout blocked by apps with unsaved changes\"}}\n",
                    encode_i32_json_array(quit_pids),
                )
            }
        }
    }
}

/// Clean teardown coordinator for macOS apps launched inside a Waycompose
/// desktop session (tagged with `WC_SESSION_ID=<session_id>`).
///
/// Guarantees:
/// - Pre-existing macOS apps without `WC_SESSION_ID=<session_id>` are never touched.
/// - Apps with `KeepInBackground` (`KeepRunning`) policy are skipped.
/// - On normal logout (`force == false`), apps that decline graceful
///   `NSRunningApplication.terminate()` (e.g. unsaved documents) abort logout
///   cleanly, are focused so the user sees their Save dialog, and are NEVER
///   killed with `SIGTERM` or `SIGKILL`.
/// - Only after all session-launched `.app`s exit cleanly (or when `force == true`)
///   are remaining orphaned session-tagged descendant PIDs cleaned up with
///   `SIGTERM` followed by `SIGKILL` after grace.
#[derive(Debug, Clone, Copy)]
pub struct SessionLogoutCleanup {
    pub grace_wait: Duration,
    pub poll_interval: Duration,
    pub sigterm_grace_wait: Duration,
}

impl Default for SessionLogoutCleanup {
    fn default() -> Self {
        Self {
            grace_wait: Duration::from_millis(1500),
            poll_interval: Duration::from_millis(50),
            sigterm_grace_wait: Duration::from_millis(500),
        }
    }
}

impl SessionLogoutCleanup {
    pub const fn new(
        grace_wait: Duration,
        poll_interval: Duration,
        sigterm_grace_wait: Duration,
    ) -> Self {
        Self {
            grace_wait,
            poll_interval,
            sigterm_grace_wait,
        }
    }

    fn is_app_alive<M: MacWindowBackend>(backend: &M, pid: i32) -> bool {
        if backend.is_pid_alive(pid) {
            return true;
        }
        backend
            .list_running_apps()
            .is_ok_and(|apps| apps.iter().any(|a| a.pid == pid))
    }

    fn wait_for_pids_exit<M: MacWindowBackend>(
        &self,
        backend: &M,
        pids: &[i32],
        max_wait: Duration,
        check_running_apps: bool,
    ) {
        if pids.is_empty() {
            return;
        }
        let deadline = Instant::now() + max_wait;
        let step = if self.poll_interval.is_zero() {
            Duration::from_millis(5)
        } else {
            self.poll_interval
        };
        loop {
            let any_alive = pids.iter().any(|&pid| {
                if check_running_apps {
                    Self::is_app_alive(backend, pid)
                } else {
                    backend.is_pid_alive(pid)
                }
            });
            if !any_alive {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            thread::sleep(step.min(deadline - now));
        }
    }

    /// Execute session logout cleanup for `session_id`.
    pub fn logout_session<M: MacWindowBackend>(
        &self,
        backend: &mut M,
        session_id: &str,
        keep_background_bundles: &HashSet<String>,
        force: bool,
    ) -> SessionLogoutOutcome {
        let empty = HashSet::new();
        self.logout_session_with_protected_pids(
            backend,
            session_id,
            keep_background_bundles,
            &empty,
            force,
        )
    }

    /// Execute session logout cleanup for `session_id`, additionally protecting
    /// every PID in `extra_protected_pids` (such as non-GUI Waycompose session
    /// infrastructure daemons that do not appear in `NSRunningApplication`).
    pub fn logout_session_with_protected_pids<M: MacWindowBackend>(
        &self,
        backend: &mut M,
        session_id: &str,
        keep_background_bundles: &HashSet<String>,
        extra_protected_pids: &HashSet<i32>,
        force: bool,
    ) -> SessionLogoutOutcome {
        let Some(clean_session_id) = sanitize_session_id(Some(session_id)) else {
            return SessionLogoutOutcome::Completed(SessionLogoutReport::default());
        };
        let self_pid = std::process::id() as i32;
        let keep_lower: HashSet<String> = keep_background_bundles
            .iter()
            .map(|b| normalize_bundle_key(b))
            .filter(|b| !b.is_empty())
            .collect();

        let initial_session_pids: HashSet<i32> = backend
            .find_session_pids(&clean_session_id)
            .into_iter()
            .filter(|&p| p > 1 && p != self_pid && !extra_protected_pids.contains(&p))
            .collect();
        if initial_session_pids.is_empty() {
            return SessionLogoutOutcome::Completed(SessionLogoutReport::default());
        }

        let running_apps = backend.list_running_apps().unwrap_or_default();
        let mut skipped_keep_running_pids: HashSet<i32> = HashSet::new();
        let mut skipped_protected_pids: HashSet<i32> = extra_protected_pids.clone();
        let mut target_apps: Vec<RunningAppInfo> = Vec::new();
        let mut seen_app_pids: HashSet<i32> = HashSet::new();

        for app in running_apps {
            if is_protected_system_app(&app.bundle_id, &app.name) {
                skipped_protected_pids.insert(app.pid);
                continue;
            }
            if !initial_session_pids.contains(&app.pid) || !seen_app_pids.insert(app.pid) {
                continue;
            }
            let norm_bundle = normalize_bundle_key(&app.bundle_id);
            if !norm_bundle.is_empty() && keep_lower.contains(&norm_bundle) {
                skipped_keep_running_pids.insert(app.pid);
                continue;
            }
            target_apps.push(app);
        }

        // Phase 1: Terminate session-launched GUI `.app`s.
        let mut quit_pids = Vec::new();
        if !target_apps.is_empty() {
            for app in &target_apps {
                let _ = backend.quit_app(app.pid, force);
            }
            let target_pids: Vec<i32> = target_apps.iter().map(|a| a.pid).collect();
            self.wait_for_pids_exit(backend, &target_pids, self.grace_wait, true);

            let mut blocking_apps = Vec::new();
            for app in &target_apps {
                if Self::is_app_alive(backend, app.pid) {
                    blocking_apps.push(BlockingApp {
                        pid: app.pid,
                        bundle_id: app.bundle_id.clone(),
                        name: if app.name.is_empty() {
                            app.bundle_id.clone()
                        } else {
                            app.name.clone()
                        },
                    });
                } else {
                    quit_pids.push(app.pid);
                }
            }
            quit_pids.sort_unstable();
            quit_pids.dedup();

            if !force && !blocking_apps.is_empty() {
                // Bring blocking apps forward so the user sees any unsaved-changes dialog.
                // Never SIGTERM or SIGKILL when graceful logout is blocked.
                for app in blocking_apps.iter().rev() {
                    let _ = backend.activate_app(app.pid);
                }
                return SessionLogoutOutcome::Blocked {
                    blocking_apps,
                    quit_pids,
                };
            }
        }

        // Phase 2: All session-launched `.app`s exited cleanly (or `force == true`).
        // Re-scan for any remaining session-tagged descendant PIDs and terminate them cleanly.
        if let Ok(still_running) = backend.list_running_apps() {
            for app in still_running {
                if is_protected_system_app(&app.bundle_id, &app.name) {
                    skipped_protected_pids.insert(app.pid);
                    continue;
                }
                let norm_bundle = normalize_bundle_key(&app.bundle_id);
                if !norm_bundle.is_empty() && keep_lower.contains(&norm_bundle) {
                    skipped_keep_running_pids.insert(app.pid);
                }
            }
        }

        let remaining_pids: Vec<i32> = backend
            .find_session_pids(&clean_session_id)
            .into_iter()
            .filter(|&p| {
                p > 1
                    && p != self_pid
                    && !skipped_keep_running_pids.contains(&p)
                    && !skipped_protected_pids.contains(&p)
            })
            .collect();

        let mut sigtermed_pids = Vec::new();
        for pid in remaining_pids {
            if backend.signal_pid(pid, libc::SIGTERM).is_ok() {
                sigtermed_pids.push(pid);
            }
        }
        sigtermed_pids.sort_unstable();
        sigtermed_pids.dedup();

        let mut sigkilled_pids = Vec::new();
        if !sigtermed_pids.is_empty() {
            self.wait_for_pids_exit(backend, &sigtermed_pids, self.sigterm_grace_wait, false);
            for &pid in &sigtermed_pids {
                if backend.is_pid_alive(pid) && backend.signal_pid(pid, libc::SIGKILL).is_ok() {
                    sigkilled_pids.push(pid);
                }
            }
        }
        sigkilled_pids.sort_unstable();
        sigkilled_pids.dedup();

        let mut skipped_vec: Vec<i32> = skipped_keep_running_pids.into_iter().collect();
        skipped_vec.sort_unstable();

        SessionLogoutOutcome::Completed(SessionLogoutReport {
            quit_pids,
            sigtermed_pids,
            sigkilled_pids,
            skipped_keep_running_pids: skipped_vec,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_policy_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "wc-close-policy-{}-{}-{n}.json",
            std::process::id(),
            tag
        ))
    }

    fn sample_bg_app(pid: i32, bundle: &str, name: &str, windows: u32) -> RunningAppInfo {
        RunningAppInfo {
            pid,
            bundle_id: bundle.to_string(),
            name: name.to_string(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: windows,
            phys_footprint_bytes: 120 * 1024 * 1024,
            resident_bytes: 140 * 1024 * 1024,
            compressed_swap_bytes: 8 * 1024 * 1024,
            cpu_time_ns: 1_000_000_000,
        }
    }

    #[test]
    fn policy_ask_to_always_quit_and_always_keep_persists_across_reloads() {
        let path = temp_policy_path("persist");
        let _ = std::fs::remove_file(&path);

        let mut mgr = AppLifecycleManager::new(AppClosePolicyStore::load(path.clone()));
        assert_eq!(mgr.policies().get("com.apple.Safari"), AppClosePolicy::Ask);

        let apps = vec![sample_bg_app(4001, "com.apple.Safari", "Safari", 0)];
        // If another window is still tracked, do not prompt or quit.
        assert_eq!(
            mgr.evaluate_last_window_closed("com.apple.Safari", 4001, 1, &apps),
            None
        );

        // Last window closed with 0 native windows remaining -> Ask notification.
        let dec = mgr.evaluate_last_window_closed("com.apple.Safari", 4001, 0, &apps);
        assert_eq!(
            dec,
            Some(LastWindowDecision::NotifyAsk {
                pid: 4001,
                bundle_id: "com.apple.Safari".to_string(),
                app_name: "Safari".to_string(),
            })
        );

        let notify_msg = mgr.create_ask_notification_call(77, 4001, "com.apple.Safari", "Safari");
        assert_eq!(notify_msg.member.as_deref(), Some("Notify"));
        assert!(mgr.on_notify_reply(77, 900));

        // User clicks "Always Quit" -> quits app and persists QuitOnLastWindow.
        let mut sig_body = DbusWriter::new_le();
        sig_body.put_u32(900);
        sig_body.put_string(ACTION_ALWAYS_QUIT);
        let sig = DbusMessage::signal(
            88,
            NOTIFICATIONS_PATH,
            NOTIFICATIONS_IFACE,
            "ActionInvoked",
            Some("us"),
            sig_body.into_bytes(),
        );
        let (nid, key) = decode_action_invoked_signal(&sig).unwrap();
        assert_eq!(nid, 900);
        assert_eq!(key, ACTION_ALWAYS_QUIT);
        assert_eq!(
            mgr.handle_action_invoked(nid, &key),
            Some(NotificationResolution::QuitApp { pid: 4001 })
        );

        // Reload from disk and verify QuitOnLastWindow persisted.
        let mut reloaded = AppLifecycleManager::new(AppClosePolicyStore::load(path.clone()));
        assert_eq!(
            reloaded.policies().get("com.apple.Safari"),
            AppClosePolicy::QuitOnLastWindow
        );
        assert_eq!(
            reloaded.evaluate_last_window_closed("com.apple.Safari", 4001, 0, &apps),
            Some(LastWindowDecision::Quit { pid: 4001 })
        );

        // Test AlwaysKeep flow on Notes.
        let notes = vec![sample_bg_app(5002, "com.apple.Notes", "Notes", 0)];
        let _ = reloaded.create_ask_notification_call(78, 5002, "com.apple.Notes", "Notes");
        assert!(reloaded.on_notify_reply(78, 901));
        assert_eq!(
            reloaded.handle_action_invoked(901, ACTION_ALWAYS_KEEP),
            Some(NotificationResolution::KeepRunning)
        );

        let reloaded2 = AppLifecycleManager::new(AppClosePolicyStore::load(path.clone()));
        assert_eq!(
            reloaded2.policies().get("com.apple.Notes"),
            AppClosePolicy::KeepInBackground
        );
        assert_eq!(
            reloaded2.evaluate_last_window_closed("com.apple.Notes", 5002, 0, &notes),
            Some(LastWindowDecision::Keep)
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn startup_missing_permissions_notification_actions_and_routing() {
        use crate::macos_ax::TccPermissionState;

        let path = temp_policy_path("tcc-startup");
        let _ = std::fs::remove_file(&path);
        let mut mgr = AppLifecycleManager::new(AppClosePolicyStore::load(path.clone()));

        // All critical granted -> returns None (even if Location/Bluetooth/Camera are NotDetermined).
        let ok_critical = TccPermissionsStatus {
            accessibility: TccPermissionState::Granted,
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::NotDetermined,
            bluetooth: TccPermissionState::NotDetermined,
            camera: TccPermissionState::NotDetermined,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".into(),
        };
        assert!(mgr.create_permissions_notification_call(10, &ok_critical).is_none());

        // Missing Accessibility + Location (Screen Recording + Bluetooth + Camera granted).
        let missing = TccPermissionsStatus {
            accessibility: TccPermissionState::Denied,
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::NotDetermined,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::Granted,
            helper_app_path: "/Users/me/Library/Application Support/Waycompose/WaycomposeHardwareHelper.app".into(),
        };
        let msg = mgr
            .create_permissions_notification_call(11, &missing)
            .expect("must emit startup permissions notification");
        assert_eq!(msg.member.as_deref(), Some("Notify"));
        let mut r = DbusReader::new(&msg.body, msg.endian);
        assert_eq!(r.get_string().unwrap(), "Waycompose");
        assert_eq!(r.get_u32().unwrap(), 0);
        let _icon = r.get_string().unwrap();
        let summary = r.get_string().unwrap();
        let body = r.get_string().unwrap();
        let actions = r.get_string_array().unwrap();
        assert_eq!(summary, i18n::tr("notify.perms.summary"));
        assert!(body.contains("WaycomposeHardwareHelper.app"), "{body}");
        assert!(body.contains(i18n::tr("perm.name.accessibility")), "{body}");
        assert!(body.contains(i18n::tr("perm.name.location")), "{body}");
        assert!(!body.contains(i18n::tr("perm.name.screen_recording")), "{body}");
        assert_eq!(
            actions,
            vec![
                ACTION_OPEN_ACCESSIBILITY.to_string(),
                i18n::tr_fmt(
                    "perm.open_settings",
                    &[("perm", i18n::tr("perm.name.accessibility"))]
                ),
                ACTION_OPEN_LOCATION.to_string(),
                i18n::tr_fmt(
                    "perm.open_settings",
                    &[("perm", i18n::tr("perm.name.location"))]
                ),
                ACTION_OPEN_MANAGER.to_string(),
                i18n::tr("notify.perms.open_manager").to_string(),
            ]
        );

        // Route ActionInvoked for open_accessibility.
        assert!(mgr.on_notify_reply(11, 501));
        assert_eq!(
            mgr.handle_action_invoked(501, ACTION_OPEN_ACCESSIBILITY),
            Some(NotificationResolution::OpenPermissionSettings {
                permission: "accessibility".to_string(),
            })
        );

        // Route ActionInvoked for open_screen_recording and open_manager.
        let both_missing = TccPermissionsStatus {
            accessibility: TccPermissionState::Denied,
            screen_recording: TccPermissionState::Denied,
            location: TccPermissionState::Granted,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::Granted,
            helper_app_path: String::new(),
        };
        let _ = mgr
            .create_permissions_notification_call(12, &both_missing)
            .unwrap();
        assert!(mgr.on_notify_reply(12, 502));
        assert_eq!(
            mgr.handle_action_invoked(502, ACTION_OPEN_SCREEN_RECORDING),
            Some(NotificationResolution::OpenPermissionSettings {
                permission: "screen_recording".to_string(),
            })
        );

        let _ = mgr
            .create_permissions_notification_call(13, &both_missing)
            .unwrap();
        assert!(mgr.on_notify_reply(13, 503));
        assert_eq!(
            mgr.handle_action_invoked(503, ACTION_OPEN_MANAGER),
            Some(NotificationResolution::OpenAppsManager)
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn session_logout_terminates_only_session_tagged_apps_and_descendants_respecting_keep_running() {
        use crate::macos_ax::{MockMacCommand, MockMacWindowBackend};

        let mut backend = MockMacWindowBackend::new();
        // Pre-existing macOS app WITHOUT WC_SESSION_ID -> MUST NEVER be touched.
        backend
            .running_apps
            .push(sample_bg_app(2001, "com.apple.Finder", "Finder", 1));
        backend.alive_pids.insert(2001);

        // App launched in a DIFFERENT session -> MUST NEVER be touched.
        backend
            .running_apps
            .push(sample_bg_app(2002, "com.apple.Safari", "Safari", 1));
        backend.alive_pids.insert(2002);
        backend
            .session_tagged_pids
            .insert(2002, "other-session".to_string());

        // Session-launched app with KeepInBackground policy -> MUST be skipped.
        backend
            .running_apps
            .push(sample_bg_app(3001, "com.apple.Music", "Music", 0));
        backend.alive_pids.insert(3001);
        backend
            .session_tagged_pids
            .insert(3001, "sess-1".to_string());

        // Session-launched app that exits cleanly on terminate().
        backend
            .running_apps
            .push(sample_bg_app(3002, "com.apple.Terminal", "Terminal", 1));
        backend.alive_pids.insert(3002);
        backend
            .session_tagged_pids
            .insert(3002, "sess-1".to_string());

        // Orphaned non-GUI descendant process (exits on SIGTERM).
        backend.alive_pids.insert(3010);
        backend
            .session_tagged_pids
            .insert(3010, "sess-1".to_string());

        // Stubborn orphaned descendant process (ignores SIGTERM, requires SIGKILL).
        backend.alive_pids.insert(3011);
        backend
            .session_tagged_pids
            .insert(3011, "sess-1".to_string());
        backend.stubborn_sigterm_pids.insert(3011);

        let mut keep = HashSet::new();
        keep.insert("com.apple.Music".to_string());

        let cleanup = SessionLogoutCleanup::new(
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(15),
        );
        let outcome = cleanup.logout_session(&mut backend, "sess-1", &keep, false);

        assert_eq!(
            outcome,
            SessionLogoutOutcome::Completed(SessionLogoutReport {
                quit_pids: vec![3002],
                sigtermed_pids: vec![3010, 3011],
                sigkilled_pids: vec![3011],
                skipped_keep_running_pids: vec![3001],
            })
        );

        // Pre-existing app, other-session app, and KeepRunning app are all untouched and alive.
        assert!(backend.is_pid_alive(2001));
        assert!(backend.is_pid_alive(2002));
        assert!(backend.is_pid_alive(3001));
        assert!(!backend.is_pid_alive(3002));
        assert!(!backend.is_pid_alive(3010));
        assert!(!backend.is_pid_alive(3011));

        // Terminal received graceful quit_app(3002, force=false); Music/Finder/Safari never received quit or signal.
        assert!(backend.commands.contains(&MockMacCommand::QuitApp {
            pid: 3002,
            force: false,
        }));
        assert!(!backend.commands.iter().any(|c| matches!(
            c,
            MockMacCommand::QuitApp { pid, .. } | MockMacCommand::SignalPid { pid, .. }
                if *pid == 2001 || *pid == 2002 || *pid == 3001
        )));
        assert!(backend.commands.contains(&MockMacCommand::SignalPid {
            pid: 3010,
            sig: libc::SIGTERM,
        }));
        assert!(backend.commands.contains(&MockMacCommand::SignalPid {
            pid: 3011,
            sig: libc::SIGTERM,
        }));
        assert!(backend.commands.contains(&MockMacCommand::SignalPid {
            pid: 3011,
            sig: libc::SIGKILL,
        }));
    }

    #[test]
    fn session_logout_blocks_on_unsaved_changes_and_force_terminates_cleanly() {
        use crate::macos_ax::{MockMacCommand, MockMacWindowBackend};

        let mut backend = MockMacWindowBackend::new();
        // TextEdit has unsaved changes -> declines graceful terminate() (stays alive).
        backend
            .running_apps
            .push(sample_bg_app(4100, "com.apple.TextEdit", "TextEdit", 1));
        backend.alive_pids.insert(4100);
        backend
            .session_tagged_pids
            .insert(4100, "sess-unsaved".to_string());
        backend.stubborn_apps.insert(4100);

        // Another session-launched app (Calculator) exits cleanly on terminate().
        backend
            .running_apps
            .push(sample_bg_app(4101, "com.apple.calculator", "Calculator", 1));
        backend.alive_pids.insert(4101);
        backend
            .session_tagged_pids
            .insert(4101, "sess-unsaved".to_string());

        // Session-tagged helper process (must NOT be SIGTERM/SIGKILLed when logout is blocked!).
        backend.alive_pids.insert(4102);
        backend
            .session_tagged_pids
            .insert(4102, "sess-unsaved".to_string());

        let cleanup = SessionLogoutCleanup::new(
            Duration::from_millis(15),
            Duration::from_millis(5),
            Duration::from_millis(10),
        );
        let keep = HashSet::new();

        // 1. Normal logout (force=false) -> Blocked!
        let outcome = cleanup.logout_session(&mut backend, "sess-unsaved", &keep, false);
        assert_eq!(
            outcome,
            SessionLogoutOutcome::Blocked {
                blocking_apps: vec![BlockingApp {
                    pid: 4100,
                    bundle_id: "com.apple.TextEdit".to_string(),
                    name: "TextEdit".to_string(),
                }],
                quit_pids: vec![4101],
            }
        );
        assert!(outcome.is_blocked());
        let json = outcome.to_json_reply();
        assert!(json.contains("\"ok\":false"), "{json}");
        assert!(json.contains("\"blocked\":true"), "{json}");
        assert!(json.contains("\"bundle_id\":\"com.apple.TextEdit\""), "{json}");

        // Blocking app was activated/focused so the user sees its Save dialog, and NEVER received SIGTERM/SIGKILL.
        assert!(backend
            .commands
            .contains(&MockMacCommand::ActivateApp { pid: 4100 }));
        assert!(
            !backend
                .commands
                .iter()
                .any(|c| matches!(c, MockMacCommand::SignalPid { .. })),
            "blocked logout must never send SIGTERM or SIGKILL: {:?}",
            backend.commands
        );
        assert!(backend.is_pid_alive(4100));
        assert!(backend.is_pid_alive(4102));

        // 2. Explicit force logout (force=true) -> force-terminates blocking app and cleans up descendants!
        let forced = cleanup.logout_session(&mut backend, "sess-unsaved", &keep, true);
        assert_eq!(
            forced,
            SessionLogoutOutcome::Completed(SessionLogoutReport {
                quit_pids: vec![4100],
                sigtermed_pids: vec![4102],
                sigkilled_pids: vec![],
                skipped_keep_running_pids: vec![],
            })
        );
        assert!(backend.commands.contains(&MockMacCommand::QuitApp {
            pid: 4100,
            force: true,
        }));
        assert!(!backend.is_pid_alive(4100));
        assert!(!backend.is_pid_alive(4102));
    }

    #[test]
    fn protected_system_app_matches_waycompose_stack_only() {
        for (bundle, name) in [
            ("org.waycompose.hardware-helper", "WaycomposeHardwareHelper"),
            ("ORG.WAYCOMPOSE.Hardware-Helper", "Hardware Helper"),
            ("org.waycompose.hl-app.waycompose", "Waycompose"),
            ("org.waycompose.hl-app.kwin", "KDE Plasma"),
            ("org.waycompose.hl-app.gnome", "GNOME"),
            ("org.waycompose.hl-app.lepton", "Lepton"),
            ("org.waycompose.main", "Waycompose"),
            ("", "Waycompose"),
            ("", "WaycomposeHardwareHelper"),
            ("", "WaycomposeHardwareHelper.app"),
            ("", "wc-hl-face"),
            ("", "sv-guest"),
            ("com.unknown.helper", "WC-HL-Face"),
        ] {
            assert!(
                is_protected_system_app(bundle, name),
                "expected ({bundle:?}, {name:?}) to be protected"
            );
        }

        for (bundle, name) in [
            ("com.apple.Safari", "Safari"),
            ("com.apple.iCal", "Calendar"),
            ("com.apple.Finder", "Finder"),
            ("com.apple.Notes", "Notes"),
            ("org.kde.plasmashell", "KDE Plasma"),
            ("", "KDE Plasma"),
            ("org.waycompose2.other", "Other"),
        ] {
            assert!(
                !is_protected_system_app(bundle, name),
                "expected ({bundle:?}, {name:?}) NOT to be protected"
            );
        }
    }

    #[test]
    fn session_logout_and_last_window_never_terminate_protected_waycompose_apps() {
        use crate::macos_ax::{MockMacCommand, MockMacWindowBackend};

        let path = temp_policy_path("protected-policy");
        let _ = std::fs::remove_file(&path);
        let mut mgr = AppLifecycleManager::new(AppClosePolicyStore::load(path.clone()));
        mgr.policies_mut()
            .set("org.waycompose.hl-app.kwin", AppClosePolicy::QuitOnLastWindow)
            .unwrap();
        let apps = vec![sample_bg_app(
            5100,
            "org.waycompose.hl-app.kwin",
            "KDE Plasma",
            0,
        )];
        assert_eq!(
            mgr.evaluate_last_window_closed("org.waycompose.hl-app.kwin", 5100, 0, &apps),
            Some(LastWindowDecision::Keep)
        );
        let _ = std::fs::remove_file(&path);

        let mut backend = MockMacWindowBackend::new();
        backend.running_apps.push(sample_bg_app(
            5201,
            "org.waycompose.hardware-helper",
            "WaycomposeHardwareHelper",
            0,
        ));
        backend.alive_pids.insert(5201);
        backend
            .session_tagged_pids
            .insert(5201, "sess-prot".to_string());

        backend.running_apps.push(sample_bg_app(
            5202,
            "org.waycompose.hl-app.kwin",
            "KDE Plasma",
            1,
        ));
        backend.alive_pids.insert(5202);
        backend
            .session_tagged_pids
            .insert(5202, "sess-prot".to_string());

        backend
            .running_apps
            .push(sample_bg_app(5203, "com.apple.Safari", "Safari", 1));
        backend.alive_pids.insert(5203);
        backend
            .session_tagged_pids
            .insert(5203, "sess-prot".to_string());

        let cleanup = SessionLogoutCleanup::new(
            Duration::from_millis(15),
            Duration::from_millis(5),
            Duration::from_millis(10),
        );
        let keep = HashSet::new();
        let outcome = cleanup.logout_session(&mut backend, "sess-prot", &keep, true);
        assert_eq!(
            outcome,
            SessionLogoutOutcome::Completed(SessionLogoutReport {
                quit_pids: vec![5203],
                sigtermed_pids: vec![],
                sigkilled_pids: vec![],
                skipped_keep_running_pids: vec![],
            })
        );
        assert!(backend.is_pid_alive(5201));
        assert!(backend.is_pid_alive(5202));
        assert!(!backend.is_pid_alive(5203));
        assert!(!backend.commands.iter().any(|c| matches!(
            c,
            MockMacCommand::QuitApp { pid, .. } | MockMacCommand::SignalPid { pid, .. }
                if *pid == 5201 || *pid == 5202
        )));
    }

    #[test]
    fn restartable_protected_services_exclude_compositor_and_normal_apps() {
        assert!(is_protected_system_app("", "wc-compositor"));
        assert!(is_protected_system_app("", "sv-guest"));
        assert_eq!(restartable_service_id("", "wc-compositor"), None);
        assert_eq!(restartable_service_id("", "sv-guest"), None);
        assert_eq!(restartable_service_id("org.waycompose.hl-app.kwin", "KDE Plasma"), None);
        assert_eq!(restartable_service_id("com.apple.Safari", "Safari"), None);

        assert_eq!(
            restartable_service_id("", "wc-macos-window-bridge"),
            Some("wc-macos-window-bridge")
        );
        assert_eq!(
            restartable_service_id("org.waycompose.hardware-helper", "WaycomposeHardwareHelper"),
            Some("WaycomposeHardwareHelper")
        );
        assert_eq!(
            restartable_service_id("", "WaycomposeHardwareHelper.app"),
            Some("WaycomposeHardwareHelper")
        );
        assert_eq!(
            restartable_service_id("", "wc-macos-hw-dbus"),
            Some("wc-macos-hw-dbus")
        );

        assert_eq!(
            normalize_restart_service_id("wc-macos-window-bridge"),
            Some("wc-macos-window-bridge")
        );
        assert_eq!(
            normalize_restart_service_id("WaycomposeHardwareHelper"),
            Some("WaycomposeHardwareHelper")
        );
        assert_eq!(
            normalize_restart_service_id("wc-macos-hw-dbus"),
            Some("wc-macos-hw-dbus")
        );
        assert_eq!(normalize_restart_service_id("sv-guest"), None);
        assert_eq!(normalize_restart_service_id("wc-compositor"), None);
    }

    #[test]
    fn macos_permission_and_settings_app_detection() {
        assert!(is_macos_permission_or_settings_app("com.apple.systempreferences", "System Settings"));
        assert!(is_macos_permission_or_settings_app("com.apple.SystemSettings", ""));
        assert!(is_macos_permission_or_settings_app("", "System Preferences"));
        assert!(is_macos_permission_or_settings_app("com.apple.UserNotificationCenter", ""));
        assert!(is_macos_permission_or_settings_app("", "LocalAuthentication"));
        assert!(is_macos_permission_or_settings_app("", "TCC"));
        assert!(is_macos_permission_or_settings_app("", "ControlCenter"));
        assert!(!is_macos_permission_or_settings_app("com.apple.Safari", "Safari"));

        assert!(is_macos_tcc_or_auth_agent("com.apple.UserNotificationCenter", ""));
        assert!(is_macos_tcc_or_auth_agent("", "SecurityAgent"));
        assert!(!is_macos_tcc_or_auth_agent("com.apple.systempreferences", "System Settings"));
    }

    #[test]
    fn merge_session_infra_processes_adds_missing_daemons_and_deduplicates() {
        let base = vec![
            sample_bg_app(100, "com.apple.Safari", "Safari", 1),
            sample_bg_app(200, "org.waycompose.hardware-helper", "WaycomposeHardwareHelper", 0),
        ];
        let infra = vec![
            // Duplicate PID of existing WaycomposeHardwareHelper -> skipped.
            sample_bg_app(200, "org.waycompose.hardware-helper", "WaycomposeHardwareHelper", 0),
            // Different PID but same canonical WaycomposeHardwareHelper -> skipped.
            sample_bg_app(201, "org.waycompose.hardware-helper", "WaycomposeHardwareHelper", 0),
            // New infrastructure daemons -> appended.
            sample_bg_app(300, "org.waycompose.macos-window-bridge", "wc-macos-window-bridge", 0),
            sample_bg_app(301, "org.waycompose.sv-guest", "sv-guest", 0),
            sample_bg_app(302, "org.waycompose.compositor", "wc-compositor", 0),
            sample_bg_app(303, "org.waycompose.macos-hw-dbus", "wc-macos-hw-dbus", 0),
        ];
        let merged = merge_session_infra_processes(base, infra);
        let names: Vec<&str> = merged.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Safari",
                "WaycomposeHardwareHelper",
                "wc-macos-window-bridge",
                "sv-guest",
                "wc-compositor",
                "wc-macos-hw-dbus",
            ]
        );
    }
}
