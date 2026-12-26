//! Capability-gated host portal forwarding policy (`#![forbid(unsafe_code)]`).
//!
//! Controls guest access to host device and IPC socket portals when sandboxing
//! or portal enforcement is active:
//! - `--allow-vulkan-unsafe`: grants `/dev/dri/renderD*` and Vulkan socket paths
//!   (explicitly NOT a security boundary because host GPU drivers share kernel
//!   memory and command queues).
//! - `--allow-audio`: grants PipeWire (`pipewire-0`) and PulseAudio
//!   (`pulse/native`) runtime socket paths.
//! - `--allow-wayland`: grants `$WAYLAND_DISPLAY` socket path.
//! - `--allow-dbus`: grants `$DBUS_SESSION_BUS_ADDRESS` and
//!   `/run/dbus/system_bus_socket` paths.

use std::path::{Path, PathBuf};

use hypercage_abi::errno::EACCES;

/// Host portal category gated by `CapabilityPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalClass {
    /// GPU/Vulkan render nodes (`/dev/dri/renderD*`, `/dev/dri/card*`) and Vulkan sockets.
    /// NOT a security boundary.
    Vulkan,
    /// PipeWire (`pipewire-0`) and PulseAudio (`pulse/native`) runtime sockets.
    Audio,
    /// Wayland compositor runtime socket (`$WAYLAND_DISPLAY`).
    Wayland,
    /// Session D-Bus (`$DBUS_SESSION_BUS_ADDRESS`) and system D-Bus (`/run/dbus/system_bus_socket`).
    DBus,
}

impl PortalClass {
    pub const fn cli_flag(self) -> &'static str {
        match self {
            Self::Vulkan => "--allow-vulkan-unsafe",
            Self::Audio => "--allow-audio",
            Self::Wayland => "--allow-wayland",
            Self::DBus => "--allow-dbus",
        }
    }
}

/// Capability-gated host forwarding policy enforced by `JailedFs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityPolicy {
    /// When `true` (active under `--sandbox` / jailed mode or explicit opt-in),
    /// host device/socket portals are DENIED with `-EACCES` unless explicitly allowed.
    /// When `false` (default unsandboxed transparent mode), paths pass through transparently.
    pub enforce_portals: bool,
    /// Opt-in non-security-boundary Vulkan passthrough (`--allow-vulkan-unsafe`).
    /// WARNING: GPU/Vulkan passthrough is NOT a security boundary.
    pub allow_vulkan_unsafe: bool,
    /// Opt-in PipeWire (`pipewire-0`) and PulseAudio (`pulse/native`) forwarding (`--allow-audio`).
    pub allow_audio: bool,
    /// Opt-in Wayland (`$WAYLAND_DISPLAY`) socket forwarding (`--allow-wayland`).
    pub allow_wayland: bool,
    /// Opt-in D-Bus (`$DBUS_SESSION_BUS_ADDRESS`, `/run/dbus/system_bus_socket`) forwarding (`--allow-dbus`).
    pub allow_dbus: bool,
    /// Runtime directory used for matching user sockets (defaults to `$XDG_RUNTIME_DIR`).
    pub xdg_runtime_dir: Option<PathBuf>,
    /// Wayland display socket name or absolute path (defaults to `$WAYLAND_DISPLAY`).
    pub wayland_display: Option<String>,
    /// Session D-Bus Unix socket path parsed from `$DBUS_SESSION_BUS_ADDRESS`.
    pub dbus_session_socket: Option<PathBuf>,
}

impl Default for CapabilityPolicy {
    fn default() -> Self {
        Self::transparent_default()
    }
}

impl CapabilityPolicy {
    /// Default unsandboxed transparent policy: regular paths and host portals pass
    /// through transparently unless `enforce_portals` is enabled.
    pub fn transparent_default() -> Self {
        Self::from_host_env(false)
    }

    /// Default sandbox policy: all 4 host portal classes (`Vulkan`, `Audio`,
    /// `Wayland`, `DBus`) are DENIED with `-EACCES` unless explicitly granted.
    pub fn sandbox_default() -> Self {
        Self::from_host_env(true)
    }

    fn from_host_env(enforce_portals: bool) -> Self {
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let wayland_display = std::env::var("WAYLAND_DISPLAY")
            .ok()
            .filter(|v| !v.is_empty());
        let dbus_session_socket = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .and_then(|addr| parse_dbus_unix_path(&addr));

        Self {
            enforce_portals,
            allow_vulkan_unsafe: false,
            allow_audio: false,
            allow_wayland: false,
            allow_dbus: false,
            xdg_runtime_dir,
            wayland_display,
            dbus_session_socket,
        }
    }

    /// Parse and set `dbus_session_socket` from a `DBUS_SESSION_BUS_ADDRESS` string.
    pub fn set_dbus_address(&mut self, addr: &str) {
        self.dbus_session_socket = parse_dbus_unix_path(addr);
    }

    /// Returns whether a specific portal class is granted.
    pub const fn allows(&self, class: PortalClass) -> bool {
        match class {
            PortalClass::Vulkan => self.allow_vulkan_unsafe,
            PortalClass::Audio => self.allow_audio,
            PortalClass::Wayland => self.allow_wayland,
            PortalClass::DBus => self.allow_dbus,
        }
    }

    /// Classify a normalized virtual path (starting with `/`) into a host portal
    /// category if it refers to a Vulkan, Audio, Wayland, or D-Bus device/socket.
    pub fn classify_portal_path(&self, vpath: &Path) -> Option<PortalClass> {
        let s = vpath.to_str()?;

        // 1. Vulkan / DRI render nodes, Vulkan IPC sockets, and shared-vulkan `/dev/shm/sv.*`/`sv-*`.
        if s == "/dev/dri"
            || s.starts_with("/dev/dri/")
            || s.starts_with("/dev/nvidia")
            || s.starts_with("/dev/shm/sv-")
            || s.starts_with("/dev/shm/sv.")
            || is_vulkan_socket_path(s)
        {
            return Some(PortalClass::Vulkan);
        }

        // 2. Audio: PipeWire (`pipewire-0`) and PulseAudio (`pulse/native`).
        if self.matches_audio_path(vpath, s) {
            return Some(PortalClass::Audio);
        }

        // 3. Wayland: `$WAYLAND_DISPLAY` socket path (or standard `wayland-*` under runtime dir).
        if self.matches_wayland_path(vpath, s) {
            return Some(PortalClass::Wayland);
        }

        // 4. D-Bus: `$DBUS_SESSION_BUS_ADDRESS` and `/run/dbus/system_bus_socket`.
        if self.matches_dbus_path(vpath, s) {
            return Some(PortalClass::DBus);
        }

        None
    }

    /// Enforce capability portal gating on `vpath`.
    /// Returns `Ok(())` if allowed (or if `enforce_portals` is false, or `vpath` is
    /// not a portal path), or `Err(EACCES)` if the portal class is not granted.
    pub fn check_path(&self, vpath: &Path) -> Result<(), i32> {
        if !self.enforce_portals {
            return Ok(());
        }
        if let Some(class) = self.classify_portal_path(vpath) {
            if !self.allows(class) {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    /// Collect concrete host paths that should be exposed into a jailed sandbox
    /// (and permitted by initial host Landlock) for explicitly granted capabilities.
    pub fn granted_host_portal_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut push_existing = |p: PathBuf| {
            if p.exists() && !out.contains(&p) {
                out.push(p);
            }
        };

        if self.allow_vulkan_unsafe {
            let dri = Path::new("/dev/dri");
            if let Ok(rd) = std::fs::read_dir(dri) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    if name.to_string_lossy().starts_with("renderD") {
                        push_existing(entry.path());
                    }
                }
            }
            if let Some(ref rt) = self.xdg_runtime_dir {
                for name in ["vulkan.sock", "vulkan-0.sock", "vulkan-icd.sock", "sv-gpu.sock"] {
                    push_existing(rt.join(name));
                }
            }
            if let Ok(sv_sock) = std::env::var("SV_SOCKET") {
                if sv_sock.starts_with('/') {
                    push_existing(PathBuf::from(sv_sock));
                }
            }
            push_existing(PathBuf::from("/dev/shm"));
        }

        if self.allow_audio {
            if let Some(ref rt) = self.xdg_runtime_dir {
                push_existing(rt.join("pipewire-0"));
                push_existing(rt.join("pipewire-0-manager"));
                push_existing(rt.join("pulse").join("native"));
            }
            push_existing(PathBuf::from("/run/pulse/native"));
        }

        if self.allow_wayland {
            if let Some(wl_path) = self.resolved_wayland_socket_path() {
                push_existing(wl_path);
            }
        }

        if self.allow_dbus {
            if let Some(ref bus) = self.dbus_session_socket {
                push_existing(bus.clone());
            } else if let Some(ref rt) = self.xdg_runtime_dir {
                push_existing(rt.join("bus"));
            }
            push_existing(PathBuf::from("/run/dbus/system_bus_socket"));
        }

        out
    }

    /// Resolve the configured `$WAYLAND_DISPLAY` socket path if available.
    pub fn resolved_wayland_socket_path(&self) -> Option<PathBuf> {
        let display = self.wayland_display.as_deref().unwrap_or("wayland-0");
        let p = Path::new(display);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else {
            self.xdg_runtime_dir.as_ref().map(|rt| rt.join(display))
        }
    }

    fn matches_audio_path(&self, vpath: &Path, s: &str) -> bool {
        if let Some(ref rt) = self.xdg_runtime_dir {
            if vpath == rt.join("pipewire-0")
                || vpath == rt.join("pipewire-0-manager")
                || vpath == rt.join("pulse/native")
                || vpath == rt.join("pulse")
            {
                return true;
            }
        }
        if s == "/run/pulse/native" || s == "/var/run/pulse/native" {
            return true;
        }
        if let Some(rest) = strip_run_user_prefix(s) {
            if rest == "pipewire-0"
                || rest.starts_with("pipewire-")
                || rest == "pulse"
                || rest == "pulse/native"
            {
                return true;
            }
        }
        false
    }

    fn matches_wayland_path(&self, vpath: &Path, s: &str) -> bool {
        if let Some(wl) = self.resolved_wayland_socket_path() {
            if vpath == wl {
                return true;
            }
        }
        if let Some(ref rt) = self.xdg_runtime_dir {
            if let Ok(rel) = vpath.strip_prefix(rt) {
                if let Some(name) = rel.to_str() {
                    if name.starts_with("wayland-") && !name.contains('/') {
                        return true;
                    }
                }
            }
        }
        if let Some(rest) = strip_run_user_prefix(s) {
            if rest.starts_with("wayland-") && !rest.contains('/') {
                return true;
            }
        }
        false
    }

    fn matches_dbus_path(&self, vpath: &Path, s: &str) -> bool {
        if let Some(ref bus) = self.dbus_session_socket {
            if vpath == bus {
                return true;
            }
        }
        if let Some(ref rt) = self.xdg_runtime_dir {
            if vpath == rt.join("bus") {
                return true;
            }
        }
        if s == "/run/dbus/system_bus_socket" || s == "/var/run/dbus/system_bus_socket" {
            return true;
        }
        if let Some(rest) = strip_run_user_prefix(s) {
            if rest == "bus" {
                return true;
            }
        }
        false
    }
}

/// Extract the Unix socket filesystem path from a Linux `DBUS_SESSION_BUS_ADDRESS`
/// string such as `unix:path=/run/user/1000/bus` or `unix:path=/run/user/1000/bus,guid=...`.
pub fn parse_dbus_unix_path(addr: &str) -> Option<PathBuf> {
    for entry in addr.split(';') {
        let Some(rest) = entry.strip_prefix("unix:") else {
            continue;
        };
        for kv in rest.split(',') {
            if let Some(raw_path) = kv.strip_prefix("path=") {
                if !raw_path.is_empty() {
                    return Some(PathBuf::from(raw_path));
                }
            }
        }
    }
    None
}

fn strip_run_user_prefix(s: &str) -> Option<&str> {
    let rest = s
        .strip_prefix("/run/user/")
        .or_else(|| s.strip_prefix("/var/run/user/"))?;
    let (uid, tail) = rest.split_once('/')?;
    if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
        Some(tail)
    } else {
        None
    }
}

fn is_vulkan_socket_path(s: &str) -> bool {
    if let Some(name) = Path::new(s).file_name().and_then(|n| n.to_str()) {
        if ((name.starts_with("vulkan") || name.starts_with("sv-gpu")) && name.ends_with(".sock"))
            || name == "vulkan-icd.sock"
            || name.ends_with(".sv-gpu.sock")
        {
            return true;
        }
    }
    if let Ok(sv_sock) = std::env::var("SV_SOCKET") {
        if sv_sock.starts_with('/') && s == sv_sock {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sandbox_policy() -> CapabilityPolicy {
        let mut p = CapabilityPolicy::sandbox_default();
        p.xdg_runtime_dir = Some(PathBuf::from("/run/user/1000"));
        p.wayland_display = Some("wayland-1".to_string());
        p.set_dbus_address("unix:path=/run/user/1000/custom-dbus,guid=deadbeef");
        p
    }

    #[test]
    fn parse_dbus_address_variants() {
        assert_eq!(
            parse_dbus_unix_path("unix:path=/run/user/1000/bus"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(
            parse_dbus_unix_path("unix:path=/run/user/1000/bus,guid=1234"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(parse_dbus_unix_path("unix:abstract=/tmp/dbus-abc"), None);
    }

    #[test]
    fn sandbox_default_denies_all_four_portals_and_allows_regular_paths() {
        let p = test_sandbox_policy();
        assert_eq!(
            p.check_path(Path::new("/dev/dri/renderD128")),
            Err(EACCES)
        );
        assert_eq!(
            p.check_path(Path::new("/run/user/1000/vulkan.sock")),
            Err(EACCES)
        );
        assert_eq!(
            p.check_path(Path::new("/run/user/1000/pipewire-0")),
            Err(EACCES)
        );
        assert_eq!(
            p.check_path(Path::new("/run/user/1000/pulse/native")),
            Err(EACCES)
        );
        assert_eq!(
            p.check_path(Path::new("/run/user/1000/wayland-1")),
            Err(EACCES)
        );
        assert_eq!(
            p.check_path(Path::new("/run/user/1000/custom-dbus")),
            Err(EACCES)
        );
        assert_eq!(
            p.check_path(Path::new("/run/dbus/system_bus_socket")),
            Err(EACCES)
        );
        // Regular non-portal paths remain allowed by CapabilityPolicy.
        assert_eq!(p.check_path(Path::new("/tmp/regular.txt")), Ok(()));
        assert_eq!(p.check_path(Path::new("/etc/hosts")), Ok(()));
    }

    #[test]
    fn explicit_opt_in_grants_only_requested_portal_class() {
        let mut p = test_sandbox_policy();
        p.allow_vulkan_unsafe = true;
        assert_eq!(p.check_path(Path::new("/dev/dri/renderD128")), Ok(()));
        assert_eq!(p.check_path(Path::new("/run/user/1000/vulkan.sock")), Ok(()));
        assert_eq!(p.check_path(Path::new("/run/user/1000/pipewire-0")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/user/1000/wayland-1")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/dbus/system_bus_socket")), Err(EACCES));

        let mut p = test_sandbox_policy();
        p.allow_audio = true;
        assert_eq!(p.check_path(Path::new("/run/user/1000/pipewire-0")), Ok(()));
        assert_eq!(p.check_path(Path::new("/run/user/1000/pulse/native")), Ok(()));
        assert_eq!(p.check_path(Path::new("/dev/dri/renderD128")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/user/1000/wayland-1")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/dbus/system_bus_socket")), Err(EACCES));

        let mut p = test_sandbox_policy();
        p.allow_wayland = true;
        assert_eq!(p.check_path(Path::new("/run/user/1000/wayland-1")), Ok(()));
        assert_eq!(p.check_path(Path::new("/dev/dri/renderD128")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/user/1000/pipewire-0")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/dbus/system_bus_socket")), Err(EACCES));

        let mut p = test_sandbox_policy();
        p.allow_dbus = true;
        assert_eq!(p.check_path(Path::new("/run/user/1000/custom-dbus")), Ok(()));
        assert_eq!(p.check_path(Path::new("/run/dbus/system_bus_socket")), Ok(()));
        assert_eq!(p.check_path(Path::new("/dev/dri/renderD128")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/user/1000/pipewire-0")), Err(EACCES));
        assert_eq!(p.check_path(Path::new("/run/user/1000/wayland-1")), Err(EACCES));
    }

    #[test]
    fn transparent_default_passes_through_without_enforcing_portals() {
        let p = CapabilityPolicy::transparent_default();
        assert!(!p.enforce_portals);
        assert_eq!(p.check_path(Path::new("/dev/dri/renderD128")), Ok(()));
        assert_eq!(p.check_path(Path::new("/run/dbus/system_bus_socket")), Ok(()));
    }
}
