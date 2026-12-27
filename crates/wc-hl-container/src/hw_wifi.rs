//! Native Wi-Fi (`org.freedesktop.NetworkManager`) backend and pure-Rust D-Bus service.
//!
//! Architecture:
//! - Platform-neutral types ([`WifiState`], [`AccessPointInfo`], [`SavedProfile`],
//!   [`NetworkConnectivity`], [`WifiEvent`], [`WifiBackend`]) plus [`MockWifiBackend`]
//!   for deterministic unit testing on Linux and headless hosts.
//! - macOS event-driven backend (`#[cfg(target_os = "macos")]` [`MacOsWifiBackend`])
//!   using dynamically loaded `CoreWLAN` (`CWWiFiClient`, `CWInterface`, `CWEventDelegate`),
//!   `SCDynamicStore`, and `Network.framework` `NWPathMonitor` with 0 Hz idle polling.
//! - Pure-Rust `org.freedesktop.NetworkManager` D-Bus v1 binary protocol service
//!   ([`NetworkManagerService`]) handling GNOME `libnm` and KDE `plasma-nm` calls
//!   (`GetDevices`, `GetAllDevices`, `ActivateConnection`, `AddAndActivateConnection`,
//!   `DeactivateConnection`, `CheckConnectivity`, `Device.Wireless.RequestScan`,
//!   `Settings.ListConnections`, `Properties.Get/GetAll/Set`, `ObjectManager`, and
//!   `PropertiesChanged` / `AccessPointAdded` / `AccessPointRemoved` signals).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RETIRED_AP_GRACE_TTL: Duration = Duration::from_secs(30);

/// Environment variable pointing to the shared Waycompose rfkill JSON state file.
pub const RFKILL_STATE_FILE_ENV: &str = "WC_RFKILL_STATE_FILE";
/// Default shared rfkill state path inside a container session.
pub const DEFAULT_RFKILL_STATE_PATH: &str = "/run/waycompose-rfkill.json";

/// Shared JSON state synchronized between Linux `/dev/rfkill` + `/sys/class/rfkill`
/// and `org.freedesktop.NetworkManager` (`WirelessEnabled` / `NetworkingEnabled` / `Enable`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RfkillState {
    pub wifi_soft_blocked: bool,
    pub bluetooth_soft_blocked: bool,
    pub updated_ms: u64,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn env_flag_true(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Returns `true` when live radio power hooks should be skipped in favour of
/// state-file-only dry-run updates (e.g. headless/CI tests).
pub fn is_rfkill_dry_run_env() -> bool {
    env_flag_true("WC_HEADLESS_TEST") || env_flag_true("WC_RFKILL_DRY_RUN")
}

/// Resolve the shared rfkill JSON state path (`WC_RFKILL_STATE_FILE`, else
/// `$XDG_RUNTIME_DIR/waycompose-rfkill.json`, else `/run/waycompose-rfkill.json`).
pub fn rfkill_state_file_path() -> PathBuf {
    if let Some(raw) = std::env::var_os(RFKILL_STATE_FILE_ENV)
        && !raw.is_empty()
    {
        return PathBuf::from(raw);
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("waycompose-rfkill.json");
    }
    PathBuf::from(DEFAULT_RFKILL_STATE_PATH)
}

fn json_extract_bool(raw: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let start = raw.find(&needle)? + needle.len();
    let rest = raw[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_extract_u64(raw: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let start = raw.find(&needle)? + needle.len();
    let rest = raw[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Parse `{"wifi_soft_blocked":false,"bluetooth_soft_blocked":false,"updated_ms":0}`.
pub fn parse_rfkill_state_json(raw: &str) -> Option<RfkillState> {
    let wifi_soft_blocked = json_extract_bool(raw, "wifi_soft_blocked")?;
    let bluetooth_soft_blocked = json_extract_bool(raw, "bluetooth_soft_blocked").unwrap_or(false);
    let updated_ms = json_extract_u64(raw, "updated_ms").unwrap_or(0);
    Some(RfkillState {
        wifi_soft_blocked,
        bluetooth_soft_blocked,
        updated_ms,
    })
}

/// Format [`RfkillState`] in the canonical shared JSON schema.
pub fn format_rfkill_state_json(state: RfkillState) -> String {
    format!(
        "{{\"wifi_soft_blocked\":{},\"bluetooth_soft_blocked\":{},\"updated_ms\":{}}}\n",
        state.wifi_soft_blocked, state.bluetooth_soft_blocked, state.updated_ms
    )
}

/// Read [`RfkillState`] from `path`, returning `None` if missing or malformed.
pub fn read_rfkill_state(path: &Path) -> Option<RfkillState> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_rfkill_state_json(&raw)
}

/// Atomically persist [`RfkillState`] to `path`.
pub fn write_rfkill_state(path: &Path, state: RfkillState) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let payload = format_rfkill_state_json(state);
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    if std::fs::write(&tmp, payload.as_bytes()).is_ok()
        && std::fs::rename(&tmp, path).is_ok()
    {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(path, payload.as_bytes())
}

// ------------------------------------------------ NetworkManager constants ---

pub const NM_SERVICE: &str = "org.freedesktop.NetworkManager";
pub const NM_PATH: &str = "/org/freedesktop/NetworkManager";
pub const NM_IFACE: &str = "org.freedesktop.NetworkManager";
pub const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
pub const NM_WIRELESS_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
pub const NM_WIRED_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wired";
pub const NM_TUN_IFACE: &str = "org.freedesktop.NetworkManager.Device.Tun";
pub const NM_AP_IFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";
pub const NM_SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
pub const NM_SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
pub const NM_SETTINGS_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
pub const NM_ACTIVE_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
pub const NM_VPN_CONN_IFACE: &str = "org.freedesktop.NetworkManager.VPN.Connection";
pub const NM_IP4_CONFIG_IFACE: &str = "org.freedesktop.NetworkManager.IP4Config";
pub const NM_AGENT_MGR_PATH: &str = "/org/freedesktop/NetworkManager/AgentManager";
pub const NM_AGENT_MGR_IFACE: &str = "org.freedesktop.NetworkManager.AgentManager";
pub const NM_DNS_MGR_PATH: &str = "/org/freedesktop/NetworkManager/DnsManager";
pub const NM_DNS_MGR_IFACE: &str = "org.freedesktop.NetworkManager.DnsManager";

pub const NM_WIFI_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/1";
pub const NM_ETH_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/2";
pub const NM_VPN_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/3";
pub const NM_WIFI_IP4_CONFIG_PATH: &str = "/org/freedesktop/NetworkManager/IP4Config/1";

pub const NM_VPN_CONNECTION_STATE_ACTIVATED: u32 = 5;

pub const NM_DEVICE_CAP_NM_SUPPORTED: u32 = 0x0000_0001;

pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
pub const DBUS_OBJMGR_IFACE: &str = "org.freedesktop.DBus.ObjectManager";

// NMConnectivityState
pub const NM_CONNECTIVITY_UNKNOWN: u32 = 0;
pub const NM_CONNECTIVITY_NONE: u32 = 1;
pub const NM_CONNECTIVITY_PORTAL: u32 = 2;
pub const NM_CONNECTIVITY_LIMITED: u32 = 3;
pub const NM_CONNECTIVITY_FULL: u32 = 4;

// NMDeviceType
pub const NM_DEVICE_TYPE_ETHERNET: u32 = 1;
pub const NM_DEVICE_TYPE_WIFI: u32 = 2;
pub const NM_DEVICE_TYPE_TUN: u32 = 16;

// NM80211Mode
pub const NM_802_11_MODE_UNKNOWN: u32 = 0;
pub const NM_802_11_MODE_ADHOC: u32 = 1;
pub const NM_802_11_MODE_INFRA: u32 = 2;
pub const NM_802_11_MODE_AP: u32 = 3;

// NM80211ApFlags
pub const NM_802_11_AP_FLAGS_NONE: u32 = 0x0000_0000;
pub const NM_802_11_AP_FLAGS_PRIVACY: u32 = 0x0000_0001;
pub const NM_802_11_AP_FLAGS_WPS: u32 = 0x0000_0002;

// NM80211ApSecurityFlags
pub const NM_802_11_AP_SEC_NONE: u32 = 0x0000_0000;
pub const NM_802_11_AP_SEC_PAIR_WEP40: u32 = 0x0000_0001;
pub const NM_802_11_AP_SEC_PAIR_WEP104: u32 = 0x0000_0002;
pub const NM_802_11_AP_SEC_PAIR_TKIP: u32 = 0x0000_0004;
pub const NM_802_11_AP_SEC_PAIR_CCMP: u32 = 0x0000_0008;
pub const NM_802_11_AP_SEC_GROUP_WEP40: u32 = 0x0000_0010;
pub const NM_802_11_AP_SEC_GROUP_WEP104: u32 = 0x0000_0020;
pub const NM_802_11_AP_SEC_GROUP_TKIP: u32 = 0x0000_0040;
pub const NM_802_11_AP_SEC_GROUP_CCMP: u32 = 0x0000_0080;
pub const NM_802_11_AP_SEC_KEY_MGMT_PSK: u32 = 0x0000_0100;
pub const NM_802_11_AP_SEC_KEY_MGMT_802_1X: u32 = 0x0000_0200;
pub const NM_802_11_AP_SEC_KEY_MGMT_SAE: u32 = 0x0000_0400;

// NMDeviceWifiCapabilities
pub const NM_WIFI_DEVICE_CAP_CIPHER_WEP40: u32 = 0x0000_0001;
pub const NM_WIFI_DEVICE_CAP_CIPHER_WEP104: u32 = 0x0000_0002;
pub const NM_WIFI_DEVICE_CAP_CIPHER_TKIP: u32 = 0x0000_0004;
pub const NM_WIFI_DEVICE_CAP_CIPHER_CCMP: u32 = 0x0000_0008;
pub const NM_WIFI_DEVICE_CAP_WPA: u32 = 0x0000_0010;
pub const NM_WIFI_DEVICE_CAP_RSN: u32 = 0x0000_0020;
pub const NM_WIFI_DEVICE_CAP_FREQ_2GHZ: u32 = 0x0000_0400;
pub const NM_WIFI_DEVICE_CAP_FREQ_5GHZ: u32 = 0x0000_0800;

// NMActiveConnectionState
pub const NM_ACTIVE_CONNECTION_STATE_UNKNOWN: u32 = 0;
pub const NM_ACTIVE_CONNECTION_STATE_ACTIVATING: u32 = 1;
pub const NM_ACTIVE_CONNECTION_STATE_ACTIVATED: u32 = 2;
pub const NM_ACTIVE_CONNECTION_STATE_DEACTIVATING: u32 = 3;
pub const NM_ACTIVE_CONNECTION_STATE_DEACTIVATED: u32 = 4;

// NMActivationStateFlags
pub const NM_ACTIVATION_STATE_FLAG_LAYER2_READY: u32 = 0x0000_0004;
pub const NM_ACTIVATION_STATE_FLAG_IP4_READY: u32 = 0x0000_0008;

// D-Bus errors
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";
const ERR_PERMISSION_DENIED: &str = "org.freedesktop.NetworkManager.PermissionDenied";
const ERR_FAILED: &str = "org.freedesktop.NetworkManager.Failed";
const ERR_AUTH_FAILED: &str = "org.freedesktop.NetworkManager.Connection.Failed";

// -------------------------------------------------- Platform-neutral types ---

/// NetworkManager connectivity state (`NMConnectivityState`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkConnectivity {
    #[default]
    Unknown = NM_CONNECTIVITY_UNKNOWN,
    None = NM_CONNECTIVITY_NONE,
    Portal = NM_CONNECTIVITY_PORTAL,
    Limited = NM_CONNECTIVITY_LIMITED,
    Full = NM_CONNECTIVITY_FULL,
}

impl NetworkConnectivity {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn from_u32(v: u32) -> Self {
        match v {
            NM_CONNECTIVITY_NONE => Self::None,
            NM_CONNECTIVITY_PORTAL => Self::Portal,
            NM_CONNECTIVITY_LIMITED => Self::Limited,
            NM_CONNECTIVITY_FULL => Self::Full,
            _ => Self::Unknown,
        }
    }
}

/// NetworkManager overall daemon state (`NMState`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NmState {
    #[default]
    Unknown = 0,
    Asleep = 10,
    Disconnected = 20,
    Disconnecting = 30,
    Connecting = 40,
    ConnectedLocal = 50,
    ConnectedSite = 60,
    ConnectedGlobal = 70,
}

impl NmState {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// NetworkManager device state (`NMDeviceState`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NmDeviceState {
    #[default]
    Unknown = 0,
    Unmanaged = 10,
    Unavailable = 20,
    Disconnected = 30,
    Prepare = 40,
    Config = 50,
    NeedAuth = 60,
    IpConfig = 70,
    IpCheck = 80,
    Secondaries = 90,
    Activated = 100,
    Deactivating = 110,
    Failed = 120,
}

impl NmDeviceState {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Wi-Fi security classification mapped cleanly between CoreWLAN `CWSecurity` and NetworkManager flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WifiSecurity {
    #[default]
    Open,
    Wep,
    WpaPsk,
    Wpa2Psk,
    Wpa3Sae,
    Wpa2Wpa3Transition,
    Enterprise,
}

impl WifiSecurity {
    /// Convert to `(NM80211ApFlags, wpa_flags, rsn_flags)` matching NetworkManager's specification.
    pub const fn to_nm_flags(self) -> (u32, u32, u32) {
        match self {
            Self::Open => (
                NM_802_11_AP_FLAGS_NONE,
                NM_802_11_AP_SEC_NONE,
                NM_802_11_AP_SEC_NONE,
            ),
            Self::Wep => (
                NM_802_11_AP_FLAGS_PRIVACY,
                NM_802_11_AP_SEC_PAIR_WEP40
                    | NM_802_11_AP_SEC_PAIR_WEP104
                    | NM_802_11_AP_SEC_GROUP_WEP40
                    | NM_802_11_AP_SEC_GROUP_WEP104,
                NM_802_11_AP_SEC_NONE,
            ),
            Self::WpaPsk => (
                NM_802_11_AP_FLAGS_PRIVACY,
                NM_802_11_AP_SEC_PAIR_TKIP
                    | NM_802_11_AP_SEC_GROUP_TKIP
                    | NM_802_11_AP_SEC_KEY_MGMT_PSK,
                NM_802_11_AP_SEC_NONE,
            ),
            Self::Wpa2Psk => (
                NM_802_11_AP_FLAGS_PRIVACY,
                NM_802_11_AP_SEC_NONE,
                NM_802_11_AP_SEC_PAIR_CCMP
                    | NM_802_11_AP_SEC_GROUP_CCMP
                    | NM_802_11_AP_SEC_KEY_MGMT_PSK,
            ),
            Self::Wpa3Sae => (
                NM_802_11_AP_FLAGS_PRIVACY,
                NM_802_11_AP_SEC_NONE,
                NM_802_11_AP_SEC_PAIR_CCMP
                    | NM_802_11_AP_SEC_GROUP_CCMP
                    | NM_802_11_AP_SEC_KEY_MGMT_SAE,
            ),
            Self::Wpa2Wpa3Transition => (
                NM_802_11_AP_FLAGS_PRIVACY,
                NM_802_11_AP_SEC_NONE,
                NM_802_11_AP_SEC_PAIR_CCMP
                    | NM_802_11_AP_SEC_GROUP_CCMP
                    | NM_802_11_AP_SEC_KEY_MGMT_PSK
                    | NM_802_11_AP_SEC_KEY_MGMT_SAE,
            ),
            Self::Enterprise => (
                NM_802_11_AP_FLAGS_PRIVACY,
                NM_802_11_AP_SEC_NONE,
                NM_802_11_AP_SEC_PAIR_CCMP
                    | NM_802_11_AP_SEC_GROUP_CCMP
                    | NM_802_11_AP_SEC_KEY_MGMT_802_1X,
            ),
        }
    }

    pub const fn nm_key_mgmt(self) -> Option<&'static str> {
        match self {
            Self::Open => None,
            Self::Wep => Some("none"),
            Self::WpaPsk | Self::Wpa2Psk | Self::Wpa2Wpa3Transition => Some("wpa-psk"),
            Self::Wpa3Sae => Some("sae"),
            Self::Enterprise => Some("wpa-eap"),
        }
    }
}

/// Minimum Wi-Fi signal strength percentage delta (10% = 5 dBm) required before
/// emitting an asynchronous `WifiEvent::LinkQualityChanged` update, suppressing
/// 1-4 dBm RF jitter and instantaneous MCS `transmitRate` flicker during idle.
pub const LINK_QUALITY_STRENGTH_DEADBAND: u8 = 10;

/// Returns `true` when an asynchronous link-quality reading changed enough to notify clients.
pub const fn should_emit_link_quality(prev_strength: Option<u8>, next_strength: u8) -> bool {
    match prev_strength {
        None => true,
        Some(prev) => prev.abs_diff(next_strength) >= LINK_QUALITY_STRENGTH_DEADBAND,
    }
}

/// Convert RSSI in dBm (`-100..-50 dBm`) to NetworkManager signal strength (`0..=100`).
pub fn rssi_to_strength(rssi_dbm: i32) -> u8 {
    if rssi_dbm <= -100 {
        0
    } else if rssi_dbm >= -50 {
        100
    } else {
        ((rssi_dbm + 100) * 2) as u8
    }
}

/// Returns true when `addr` is a non-link-local, non-loopback, non-unspecified IPv4 address.
pub fn is_routable_ipv4(addr: &str) -> bool {
    addr.trim()
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| !ip.is_link_local() && !ip.is_loopback() && !ip.is_unspecified())
}

/// Classify macOS `SCDynamicStore` interface state into `(connectivity, ethernet_connected,
/// tailscale_vpn_active, wifi_is_primary)`.
///
/// Only counts a non-Wi-Fi `en*` interface as `ethernet_connected` when it has a non-link-local
/// IPv4 address (ignoring `169.254.x.x`), and marks `wifi_is_primary = true` when macOS
/// `PrimaryInterface` equals `wifi_bsd_name`.
pub fn classify_sc_connectivity(
    primary_iface: Option<&str>,
    wifi_bsd_name: Option<&str>,
    other_en_ipv4_addrs: &[Vec<String>],
    has_utun: bool,
) -> (NetworkConnectivity, bool, bool, bool) {
    let ethernet_connected = other_en_ipv4_addrs
        .iter()
        .any(|addrs| addrs.iter().any(|ip| is_routable_ipv4(ip)));
    let wifi_is_primary = primary_iface.is_some() && primary_iface == wifi_bsd_name;
    let connectivity = if primary_iface.is_some() {
        NetworkConnectivity::Full
    } else if ethernet_connected || has_utun {
        NetworkConnectivity::Limited
    } else {
        NetworkConnectivity::None
    };
    (connectivity, ethernet_connected, has_utun, wifi_is_primary)
}

/// Map Wi-Fi channel number (2.4 / 5 / 6 GHz) to center frequency in MHz.
pub const fn channel_to_freq_mhz(channel: i64) -> u32 {
    if channel >= 1 && channel <= 13 {
        (2407 + channel * 5) as u32
    } else if channel == 14 {
        2484
    } else if channel >= 32 && channel <= 177 {
        (5000 + channel * 5) as u32
    } else {
        2412
    }
}

/// Map Wi-Fi channel number with an optional CoreWLAN band hint (`1` = 2.4 GHz, `2` = 5 GHz, `3` = 6 GHz).
pub const fn channel_to_freq_mhz_with_band(channel: i64, band_hint: Option<u8>) -> u32 {
    if matches!(band_hint, Some(3)) && channel >= 1 && channel <= 233 {
        (5950 + channel * 5) as u32
    } else {
        channel_to_freq_mhz(channel)
    }
}

/// Convert a dotted-quad IPv4 address string to NetworkManager's host-endian `in_addr.s_addr` `u32`.
pub fn ipv4_to_nm_u32(addr: &str) -> Option<u32> {
    let ip: std::net::Ipv4Addr = addr.trim().parse().ok()?;
    Some(u32::from_ne_bytes(ip.octets()))
}

/// Convert a dotted-quad IPv4 netmask (e.g. `"255.255.255.0"`) to a CIDR prefix length (`24`).
pub fn netmask_to_prefix(mask: &str) -> u32 {
    mask.trim()
        .parse::<std::net::Ipv4Addr>()
        .map(|ip| u32::from(ip).leading_ones())
        .unwrap_or(24)
}

/// Active IPv4 configuration exposed via `org.freedesktop.NetworkManager.IP4Config`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ip4ConfigInfo {
    pub address: String,
    pub prefix: u32,
    pub gateway: String,
    pub nameservers: Vec<String>,
    pub domains: Vec<String>,
}

/// Deterministic UUID string derived from an SSID for stable `Settings.Connection` identities.
pub fn deterministic_uuid_for_ssid(ssid: &str) -> String {
    // FNV-1a 128-bit hash formatted as RFC 4122 v5-like UUID (no external crates).
    const FNV_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const FNV_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut h = FNV_OFFSET;
    for &b in b"waycompose.nm.wifi:" {
        h ^= u128::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    for &b in ssid.as_bytes() {
        h ^= u128::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    let mut bytes = h.to_be_bytes();
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Single visible Wi-Fi access point from an on-demand scan or current association.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessPointInfo {
    pub ssid: String,
    pub bssid: String,
    pub rssi_dbm: i32,
    pub strength: u8,
    pub frequency_mhz: u32,
    pub max_bitrate_kbps: u32,
    pub security: WifiSecurity,
    pub flags: u32,
    pub wpa_flags: u32,
    pub rsn_flags: u32,
    pub mode: u32,
}

impl AccessPointInfo {
    pub fn new(
        ssid: impl Into<String>,
        bssid: impl Into<String>,
        rssi_dbm: i32,
        frequency_mhz: u32,
        max_bitrate_kbps: u32,
        security: WifiSecurity,
    ) -> Self {
        let (flags, wpa_flags, rsn_flags) = security.to_nm_flags();
        Self {
            ssid: ssid.into(),
            bssid: bssid.into(),
            rssi_dbm,
            strength: rssi_to_strength(rssi_dbm),
            frequency_mhz,
            max_bitrate_kbps,
            security,
            flags,
            wpa_flags,
            rsn_flags,
            mode: NM_802_11_MODE_INFRA,
        }
    }
}

/// Saved Wi-Fi network profile (backed by macOS `CWConfiguration.networkProfiles` / Keychain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedProfile {
    pub uuid: String,
    pub id: String,
    pub ssid: String,
    pub security: WifiSecurity,
    pub autoconnect: bool,
    pub keychain_backed: bool,
}

impl SavedProfile {
    pub fn new(ssid: impl Into<String>, security: WifiSecurity) -> Self {
        let ssid = ssid.into();
        let uuid = deterministic_uuid_for_ssid(&ssid);
        Self {
            uuid,
            id: ssid.clone(),
            ssid,
            security,
            autoconnect: true,
            keychain_backed: true,
        }
    }
}

/// Snapshot of host Wi-Fi and uplink connectivity state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiState {
    pub interface_name: String,
    pub hw_address: String,
    pub wireless_enabled: bool,
    pub wireless_hardware_enabled: bool,
    pub connectivity: NetworkConnectivity,
    pub nm_state: NmState,
    pub device_state: NmDeviceState,
    pub bitrate_kbps: u32,
    pub active_ssid: Option<String>,
    pub active_bssid: Option<String>,
    pub ip4_config: Option<Ip4ConfigInfo>,
    pub ethernet_connected: bool,
    pub wifi_is_primary: bool,
    pub tailscale_vpn_active: bool,
    pub access_points: Vec<AccessPointInfo>,
    pub saved_profiles: Vec<SavedProfile>,
}

impl Default for WifiState {
    fn default() -> Self {
        Self {
            interface_name: "wlan0".to_string(),
            hw_address: "00:00:00:00:00:00".to_string(),
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::None,
            nm_state: NmState::Disconnected,
            device_state: NmDeviceState::Disconnected,
            bitrate_kbps: 0,
            active_ssid: None,
            active_bssid: None,
            ip4_config: None,
            ethernet_connected: false,
            wifi_is_primary: false,
            tailscale_vpn_active: false,
            access_points: Vec::new(),
            saved_profiles: Vec::new(),
        }
    }
}

impl WifiState {
    /// Recompute `nm_state` and `device_state` consistently from power, association, and uplinks.
    pub fn recompute_derived_states(&mut self) {
        if !self.wireless_enabled || !self.wireless_hardware_enabled {
            self.device_state = NmDeviceState::Unavailable;
            self.active_ssid = None;
            self.active_bssid = None;
            self.ip4_config = None;
            self.bitrate_kbps = 0;
        } else if self.active_ssid.is_some() {
            self.device_state = NmDeviceState::Activated;
        } else {
            self.device_state = NmDeviceState::Disconnected;
            self.ip4_config = None;
        }

        let any_link =
            self.active_ssid.is_some() || self.ethernet_connected || self.tailscale_vpn_active;
        if !any_link {
            self.nm_state = NmState::Disconnected;
            if self.connectivity == NetworkConnectivity::Full {
                self.connectivity = NetworkConnectivity::None;
            }
        } else {
            self.nm_state = match self.connectivity {
                NetworkConnectivity::Full => NmState::ConnectedGlobal,
                NetworkConnectivity::Portal | NetworkConnectivity::Limited => {
                    NmState::ConnectedSite
                }
                NetworkConnectivity::None | NetworkConnectivity::Unknown => NmState::ConnectedLocal,
            };
        }
    }
}

/// Asynchronous event pushed from the host backend (0 Hz idle polling).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WifiEvent {
    StateChanged(Box<WifiState>),
    ScanCompleted(Vec<AccessPointInfo>),
    PowerChanged(bool),
    SsidChanged(Option<String>),
    BssidChanged(Option<String>),
    LinkQualityChanged {
        rssi_dbm: i32,
        strength: u8,
        bitrate_kbps: u32,
    },
    ConnectivityChanged {
        connectivity: NetworkConnectivity,
        ethernet_connected: bool,
        tailscale_vpn_active: bool,
        wifi_is_primary: bool,
    },
}

/// Backend errors mapped to D-Bus errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WifiError {
    Disabled,
    NotFound(String),
    AuthFailed(String),
    InvalidArgs(String),
    PermissionDenied(String),
    Unsupported(String),
    Backend(String),
}

impl WifiError {
    pub const fn dbus_error_name(&self) -> &'static str {
        match self {
            Self::InvalidArgs(_) => ERR_INVALID_ARGS,
            Self::AuthFailed(_) => ERR_AUTH_FAILED,
            Self::PermissionDenied(_) => ERR_PERMISSION_DENIED,
            _ => ERR_FAILED,
        }
    }

    pub fn into_io_error(self) -> io::Error {
        match &self {
            Self::PermissionDenied(_) => {
                io::Error::new(io::ErrorKind::PermissionDenied, self.to_string())
            }
            Self::Unsupported(_) => io::Error::new(io::ErrorKind::Unsupported, self.to_string()),
            Self::InvalidArgs(_) => io::Error::new(io::ErrorKind::InvalidInput, self.to_string()),
            Self::NotFound(_) => io::Error::new(io::ErrorKind::NotFound, self.to_string()),
            Self::Disabled | Self::AuthFailed(_) | Self::Backend(_) => {
                io::Error::other(self.to_string())
            }
        }
    }
}

impl fmt::Display for WifiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "Wi-Fi is disabled"),
            Self::NotFound(s) => write!(f, "network not found: {s}"),
            Self::AuthFailed(s) => write!(f, "authentication failed: {s}"),
            Self::InvalidArgs(s) => write!(f, "invalid arguments: {s}"),
            Self::PermissionDenied(s) => write!(f, "permission denied: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported operation: {s}"),
            Self::Backend(s) => write!(f, "wifi backend error: {s}"),
        }
    }
}

impl std::error::Error for WifiError {}

/// Guard that stops background event observation when dropped.
pub struct WifiObserverGuard {
    stop_flag: Arc<AtomicBool>,
    stop_fn: Option<Box<dyn FnOnce() + Send>>,
}

impl WifiObserverGuard {
    pub fn noop() -> Self {
        Self {
            stop_flag: Arc::new(AtomicBool::new(false)),
            stop_fn: None,
        }
    }

    pub fn new(stop_flag: Arc<AtomicBool>, stop_fn: Box<dyn FnOnce() + Send>) -> Self {
        Self {
            stop_flag,
            stop_fn: Some(stop_fn),
        }
    }
}

impl Drop for WifiObserverGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(f) = self.stop_fn.take() {
            f();
        }
    }
}

/// Platform-neutral Wi-Fi backend interface.
pub trait WifiBackend: Send + Sync {
    fn snapshot(&self) -> WifiState;
    fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError>;
    /// Initiate a Wi-Fi scan without blocking the D-Bus event loop.
    ///
    /// Returns `Ok(Some(aps))` when scan results are ready immediately (in-memory mocks),
    /// or `Ok(None)` when the scan is dispatched onto a background worker that will emit
    /// [`WifiEvent::ScanCompleted`] / [`WifiEvent::StateChanged`] upon completion.
    fn request_scan_async(&self) -> Result<Option<Vec<AccessPointInfo>>, WifiError> {
        self.request_scan().map(Some)
    }
    fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError>;
    /// Toggle Wi-Fi radio power, returning a standard [`io::Result`] (`PermissionDenied`
    /// when blocked by `WC_DISABLE_LIVE_RADIO_TOGGLE`, `Unsupported` if unavailable).
    fn set_wifi_power(&self, enabled: bool) -> io::Result<()> {
        self.set_wireless_enabled(enabled)
            .map(|_| ())
            .map_err(WifiError::into_io_error)
    }
    fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError>;
    fn disassociate(&self) -> Result<WifiState, WifiError>;
    fn saved_profiles(&self) -> Vec<SavedProfile>;
    fn check_connectivity(&self) -> NetworkConnectivity;
    fn start_observing(&self, tx: mpsc::Sender<WifiEvent>) -> Result<WifiObserverGuard, WifiError>;
}

// -------------------------------------------------- Linux / test mock backend ---

#[derive(Default)]
struct MockWifiInner {
    state: WifiState,
    scan_catalog: Vec<AccessPointInfo>,
    passwords: BTreeMap<String, String>,
    keychain_ssids: BTreeMap<String, String>,
    subscribers: Vec<mpsc::Sender<WifiEvent>>,
    scan_count: u32,
    power_toggle_calls: Vec<bool>,
}

/// Deterministic in-memory Wi-Fi backend for Linux unit tests and headless runs.
pub struct MockWifiBackend {
    inner: Mutex<MockWifiInner>,
}

impl MockWifiBackend {
    pub fn new(initial: WifiState) -> Self {
        let scan_catalog = initial.access_points.clone();
        Self {
            inner: Mutex::new(MockWifiInner {
                state: initial,
                scan_catalog,
                passwords: BTreeMap::new(),
                keychain_ssids: BTreeMap::new(),
                subscribers: Vec::new(),
                scan_count: 0,
                power_toggle_calls: Vec::new(),
            }),
        }
    }

    pub fn with_sample_environment() -> Self {
        let ap1 = AccessPointInfo::new(
            "HomeNet-5G",
            "AA:BB:CC:11:22:33",
            -52,
            5180,
            866_700,
            WifiSecurity::Wpa2Psk,
        );
        let ap2 = AccessPointInfo::new(
            "Office-WPA3",
            "AA:BB:CC:44:55:66",
            -65,
            5745,
            1_201_000,
            WifiSecurity::Wpa3Sae,
        );
        let ap3 = AccessPointInfo::new(
            "CoffeeShop",
            "AA:BB:CC:77:88:99",
            -78,
            2437,
            144_400,
            WifiSecurity::Open,
        );
        let mut state = WifiState {
            interface_name: "wlan0".to_string(),
            hw_address: "D0:11:22:33:44:55".to_string(),
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::Full,
            nm_state: NmState::ConnectedGlobal,
            device_state: NmDeviceState::Activated,
            bitrate_kbps: 866_700,
            active_ssid: Some("HomeNet-5G".to_string()),
            active_bssid: Some("AA:BB:CC:11:22:33".to_string()),
            ip4_config: Some(Ip4ConfigInfo {
                address: "192.168.1.42".to_string(),
                prefix: 24,
                gateway: "192.168.1.1".to_string(),
                nameservers: vec!["1.1.1.1".to_string()],
                domains: Vec::new(),
            }),
            ethernet_connected: false,
            wifi_is_primary: true,
            tailscale_vpn_active: false,
            access_points: vec![ap1.clone()],
            saved_profiles: vec![SavedProfile::new("HomeNet-5G", WifiSecurity::Wpa2Psk)],
        };
        state.recompute_derived_states();
        let backend = Self::new(state);
        backend.set_scan_catalog(vec![ap1, ap2, ap3]);
        backend.set_network_password("HomeNet-5G", "correct-horse");
        backend.add_keychain_network("HomeNet-5G", "correct-horse");
        backend.set_network_password("Office-WPA3", "ultra-secret-wpa3");
        backend
    }

    pub fn set_scan_catalog(&self, aps: Vec<AccessPointInfo>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scan_catalog = aps;
    }

    pub fn set_network_password(&self, ssid: &str, password: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .passwords
            .insert(ssid.to_string(), password.to_string());
    }

    pub fn add_keychain_network(&self, ssid: &str, password: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.keychain_ssids
            .insert(ssid.to_string(), password.to_string());
        if !g.state.saved_profiles.iter().any(|p| p.ssid == ssid) {
            g.state
                .saved_profiles
                .push(SavedProfile::new(ssid, WifiSecurity::Wpa2Psk));
        }
    }

    pub fn scan_count(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scan_count
    }

    pub fn power_toggle_calls(&self) -> Vec<bool> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .power_toggle_calls
            .clone()
    }

    pub fn inject_connectivity(
        &self,
        connectivity: NetworkConnectivity,
        ethernet_connected: bool,
        tailscale_vpn_active: bool,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.state.connectivity = connectivity;
        g.state.ethernet_connected = ethernet_connected;
        g.state.wifi_is_primary = !ethernet_connected && g.state.active_ssid.is_some();
        g.state.tailscale_vpn_active = tailscale_vpn_active;
        g.state.recompute_derived_states();
        let evt = WifiEvent::ConnectivityChanged {
            connectivity: g.state.connectivity,
            ethernet_connected,
            tailscale_vpn_active,
            wifi_is_primary: g.state.wifi_is_primary,
        };
        Self::broadcast(&mut g, evt);
    }

    pub fn inject_rssi(&self, rssi_dbm: i32, bitrate_kbps: u32) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let strength = rssi_to_strength(rssi_dbm);
        g.state.bitrate_kbps = bitrate_kbps;
        if let Some(ref active) = g.state.active_ssid.clone() {
            for ap in &mut g.state.access_points {
                if &ap.ssid == active {
                    ap.rssi_dbm = rssi_dbm;
                    ap.strength = strength;
                }
            }
        }
        Self::broadcast(
            &mut g,
            WifiEvent::LinkQualityChanged {
                rssi_dbm,
                strength,
                bitrate_kbps,
            },
        );
    }

    fn broadcast(inner: &mut MockWifiInner, evt: WifiEvent) {
        inner.subscribers.retain(|tx| tx.send(evt.clone()).is_ok());
    }
}

impl WifiBackend for MockWifiBackend {
    fn snapshot(&self) -> WifiState {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }

    fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.state.wireless_enabled {
            return Err(WifiError::Disabled);
        }
        g.scan_count += 1;
        let aps = g.scan_catalog.clone();
        g.state.access_points = aps.clone();
        Self::broadcast(&mut g, WifiEvent::ScanCompleted(aps.clone()));
        Ok(aps)
    }

    fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.power_toggle_calls.push(enabled);
        g.state.wireless_enabled = enabled;
        if !enabled {
            g.state.active_ssid = None;
            g.state.active_bssid = None;
            g.state.access_points.clear();
            g.state.bitrate_kbps = 0;
        }
        g.state.recompute_derived_states();
        Self::broadcast(&mut g, WifiEvent::PowerChanged(enabled));
        let snap = g.state.clone();
        Self::broadcast(&mut g, WifiEvent::StateChanged(Box::new(snap)));
        Ok(enabled)
    }

    fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.state.wireless_enabled {
            return Err(WifiError::Disabled);
        }
        let ap = g
            .state
            .access_points
            .iter()
            .chain(g.scan_catalog.iter())
            .find(|ap| ap.ssid == ssid)
            .cloned()
            .ok_or_else(|| WifiError::NotFound(ssid.to_string()))?;

        if ap.security != WifiSecurity::Open {
            let expected = g.passwords.get(ssid).cloned();
            let provided = match password {
                Some(p) => Some(p.to_string()),
                None => g.keychain_ssids.get(ssid).cloned(),
            };
            match (expected, provided) {
                (Some(exp), Some(got)) if exp == got => {}
                (None, Some(_)) => {}
                _ => return Err(WifiError::AuthFailed(ssid.to_string())),
            }
            if let Some(p) = password {
                g.keychain_ssids.insert(ssid.to_string(), p.to_string());
            }
        }

        if !g.state.access_points.iter().any(|x| x.bssid == ap.bssid) {
            g.state.access_points.push(ap.clone());
        }
        if !g.state.saved_profiles.iter().any(|p| p.ssid == ssid) {
            g.state
                .saved_profiles
                .push(SavedProfile::new(ssid, ap.security));
        }
        g.state.active_ssid = Some(ap.ssid.clone());
        g.state.active_bssid = Some(ap.bssid.clone());
        g.state.bitrate_kbps = ap.max_bitrate_kbps;
        if g.state.ip4_config.is_none() {
            g.state.ip4_config = Some(Ip4ConfigInfo {
                address: "192.168.1.42".to_string(),
                prefix: 24,
                gateway: "192.168.1.1".to_string(),
                nameservers: vec!["1.1.1.1".to_string()],
                domains: Vec::new(),
            });
        }
        g.state.connectivity = NetworkConnectivity::Full;
        g.state.recompute_derived_states();

        let snap = g.state.clone();
        Self::broadcast(&mut g, WifiEvent::SsidChanged(Some(ap.ssid)));
        Self::broadcast(&mut g, WifiEvent::BssidChanged(Some(ap.bssid)));
        Self::broadcast(&mut g, WifiEvent::StateChanged(Box::new(snap.clone())));
        Ok(snap)
    }

    fn disassociate(&self) -> Result<WifiState, WifiError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.state.active_ssid = None;
        g.state.active_bssid = None;
        g.state.ip4_config = None;
        g.state.bitrate_kbps = 0;
        if !g.state.ethernet_connected && !g.state.tailscale_vpn_active {
            g.state.connectivity = NetworkConnectivity::None;
        }
        g.state.recompute_derived_states();
        let snap = g.state.clone();
        Self::broadcast(&mut g, WifiEvent::SsidChanged(None));
        Self::broadcast(&mut g, WifiEvent::StateChanged(Box::new(snap.clone())));
        Ok(snap)
    }

    fn saved_profiles(&self) -> Vec<SavedProfile> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .saved_profiles
            .clone()
    }

    fn check_connectivity(&self) -> NetworkConnectivity {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .connectivity
    }

    fn start_observing(&self, tx: mpsc::Sender<WifiEvent>) -> Result<WifiObserverGuard, WifiError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .subscribers
            .push(tx);
        Ok(WifiObserverGuard::noop())
    }
}

// ------------------------------ macOS redaction-resilient Wi-Fi parsing ---

/// Returns true when macOS Location Services redacted or omitted an SSID/BSSID value.
pub fn is_redacted_wifi_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "<redacted>" | "redacted" | "(null)" | "null" | "none" | "00:00:00:00:00:00"
    )
}

/// Returns true when `ssid` is a synthetic fallback label synthesized because macOS
/// Location Services redacted the real Wi-Fi network name.
pub fn is_synthetic_fallback_ssid(ssid: &str) -> bool {
    let trimmed = ssid.trim();
    trimmed.starts_with("Android Hotspot (") || trimmed.starts_with("Connected Wi-Fi (")
}

/// Generate a deterministic, valid, locally-administered unicast MAC address for redacted BSSIDs.
pub fn synthetic_bssid(tag: &str) -> String {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = FNV_OFFSET;
    for &b in tag.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    let mut octets = [
        ((h >> 40) as u8 | 0x02) & 0xfe,
        (h >> 32) as u8,
        (h >> 24) as u8,
        (h >> 16) as u8,
        (h >> 8) as u8,
        h as u8,
    ];
    if octets == [0, 0, 0, 0, 0, 0] {
        octets[0] = 0x02;
        octets[5] = 0x01;
    }
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    )
}

/// Format a human-readable label for a scanned AP whose SSID was redacted by macOS Location Services.
pub fn format_redacted_ap_label(
    channel: i64,
    band_hint: Option<u8>,
    disambiguator: Option<&str>,
) -> String {
    let band = if matches!(band_hint, Some(3)) || channel > 177 {
        "6 GHz"
    } else if matches!(band_hint, Some(2)) || (32..=177).contains(&channel) {
        "5 GHz"
    } else if matches!(band_hint, Some(1)) || (1..=14).contains(&channel) {
        "2.4 GHz"
    } else {
        "Wi-Fi"
    };
    let base = if channel > 0 {
        format!("Hidden/Redacted Wi-Fi (Ch {channel}, {band})")
    } else {
        "Hidden/Redacted Wi-Fi".to_string()
    };
    match disambiguator {
        Some(tag) if !tag.is_empty() => format!("{base} #{tag}"),
        _ => base,
    }
}

/// Construct an [`AccessPointInfo`] from raw `CWNetwork` getters without dropping Location-redacted APs.
#[allow(clippy::too_many_arguments)]
pub fn make_cw_network_ap(
    ssid: Option<String>,
    bssid: Option<String>,
    rssi_dbm: i32,
    channel: i64,
    band_hint: Option<u8>,
    security: WifiSecurity,
    max_bitrate_kbps: u32,
    index: usize,
) -> AccessPointInfo {
    let clean_bssid = bssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(|s| s.to_ascii_uppercase());
    let clean_ssid = ssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(str::to_string);

    let disambig = clean_bssid
        .as_deref()
        .and_then(|mac| mac.get(mac.len().saturating_sub(5)..))
        .map(str::to_string)
        .unwrap_or_else(|| (index + 1).to_string());

    let final_ssid = clean_ssid.unwrap_or_else(|| {
        format_redacted_ap_label(channel, band_hint, Some(&disambig))
    });
    let final_bssid = clean_bssid.unwrap_or_else(|| {
        synthetic_bssid(&format!(
            "scan:{final_ssid}:{channel}:{rssi_dbm}:{index}"
        ))
    });
    let freq_mhz = if channel > 0 {
        channel_to_freq_mhz_with_band(channel, band_hint)
    } else {
        2412
    };
    AccessPointInfo::new(
        final_ssid,
        final_bssid,
        if rssi_dbm != 0 { rssi_dbm } else { -70 },
        freq_mhz,
        max_bitrate_kbps.max(54_000),
        security,
    )
}

/// Parsed fields from macOS `ipconfig getsummary <bsd_iface>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpconfigSummary {
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub security: Option<WifiSecurity>,
    pub link_active: bool,
    pub is_android_hotspot: bool,
    pub ipv4_address: Option<String>,
    pub ipv4_prefix: Option<u32>,
    pub ipv4_gateway: Option<String>,
    pub nameservers: Vec<String>,
    pub domains: Vec<String>,
}

fn parse_wifi_security_str(raw: &str) -> Option<WifiSecurity> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || is_redacted_wifi_value(&lower) {
        return None;
    }
    if lower.contains("enterprise") || lower.contains("8021x") || lower.contains("eap") {
        Some(WifiSecurity::Enterprise)
    } else if lower.contains("wpa2") && lower.contains("wpa3") || lower.contains("transition") {
        Some(WifiSecurity::Wpa2Wpa3Transition)
    } else if lower.contains("wpa3") || lower.contains("sae") {
        Some(WifiSecurity::Wpa3Sae)
    } else if lower.contains("wpa2") || lower.contains("personal") || lower.contains("psk") {
        Some(WifiSecurity::Wpa2Psk)
    } else if lower.contains("wpa") {
        Some(WifiSecurity::WpaPsk)
    } else if lower.contains("wep") {
        Some(WifiSecurity::Wep)
    } else if lower.contains("none") || lower.contains("open") {
        Some(WifiSecurity::Open)
    } else {
        None
    }
}

fn extract_ipv4_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in raw.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if tok.parse::<std::net::Ipv4Addr>().is_ok() && !out.iter().any(|x| x == tok) {
            out.push(tok.to_string());
        }
    }
    out
}

/// Parse macOS `ipconfig getsummary <ifname>` output for Wi-Fi SSID/BSSID, link status, and IPv4/DNS.
pub fn parse_ipconfig_getsummary(text: &str) -> IpconfigSummary {
    let mut summary = IpconfigSummary::default();
    if text.to_ascii_uppercase().contains("ANDROID_METERED") {
        summary.is_android_hotspot = true;
    }

    enum Section {
        None,
        Addresses,
        SubnetMasks,
        Dns,
    }
    let mut section = Section::None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "}" {
            section = Section::None;
            continue;
        }
        if let Some(val) = line.strip_prefix("SSID :") {
            let v = val.trim();
            if !is_redacted_wifi_value(v) {
                summary.ssid = Some(v.to_string());
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("BSSID :") {
            let v = val.trim();
            if !is_redacted_wifi_value(v) {
                summary.bssid = Some(v.to_ascii_uppercase());
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("Security :") {
            if let Some(sec) = parse_wifi_security_str(val) {
                summary.security = Some(sec);
            }
            continue;
        }
        if let Some(val) = line
            .strip_prefix("LinkStatusActive :")
            .or_else(|| line.strip_prefix("Active :"))
        {
            if val.trim().eq_ignore_ascii_case("true") {
                summary.link_active = true;
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("yiaddr =") {
            if let Some(ip) = extract_ipv4_tokens(val).into_iter().next() {
                summary.ipv4_address = Some(ip);
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("subnet_mask (ip):") {
            if let Some(mask) = extract_ipv4_tokens(val).into_iter().next() {
                summary.ipv4_prefix = Some(netmask_to_prefix(&mask));
            }
            continue;
        }
        if let Some(val) = line
            .strip_prefix("router (ip_mult):")
            .or_else(|| line.strip_prefix("Router :"))
        {
            if let Some(gw) = extract_ipv4_tokens(val).into_iter().next() {
                summary.ipv4_gateway = Some(gw);
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("domain_name_server (ip_mult):") {
            for ip in extract_ipv4_tokens(val) {
                if !summary.nameservers.contains(&ip) {
                    summary.nameservers.push(ip);
                }
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("domain_name (string):") {
            let d = val.trim();
            if !d.is_empty() && !summary.domains.iter().any(|x| x == d) {
                summary.domains.push(d.to_string());
            }
            continue;
        }
        if line.starts_with("Addresses :") {
            if let Some(ip) = extract_ipv4_tokens(line).into_iter().next() {
                summary.ipv4_address.get_or_insert(ip);
            }
            if line.contains('{') && !line.contains('}') {
                section = Section::Addresses;
            }
            continue;
        }
        if line.starts_with("SubnetMasks :") {
            if let Some(mask) = extract_ipv4_tokens(line).into_iter().next() {
                summary.ipv4_prefix.get_or_insert(netmask_to_prefix(&mask));
            }
            if line.contains('{') && !line.contains('}') {
                section = Section::SubnetMasks;
            }
            continue;
        }
        if line.starts_with("ServerAddresses :") {
            for ip in extract_ipv4_tokens(line) {
                if !summary.nameservers.contains(&ip) {
                    summary.nameservers.push(ip);
                }
            }
            if line.contains('{') && !line.contains('}') {
                section = Section::Dns;
            }
            continue;
        }

        match section {
            Section::Addresses => {
                if let Some(ip) = extract_ipv4_tokens(line).into_iter().next() {
                    summary.ipv4_address.get_or_insert(ip);
                }
            }
            Section::SubnetMasks => {
                if let Some(mask) = extract_ipv4_tokens(line).into_iter().next() {
                    summary.ipv4_prefix.get_or_insert(netmask_to_prefix(&mask));
                }
            }
            Section::Dns => {
                for ip in extract_ipv4_tokens(line) {
                    if !summary.nameservers.contains(&ip) {
                        summary.nameservers.push(ip);
                    }
                }
            }
            Section::None => {}
        }
    }

    summary
}

/// Parsed fields from `/usr/sbin/system_profiler SPAirPortDataType -json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpAirPortSnapshot {
    pub interface_name: Option<String>,
    pub hw_address: Option<String>,
    pub connected: bool,
    pub current_ssid: Option<String>,
    pub current_bssid: Option<String>,
    pub current_channel: Option<i64>,
    pub current_band_hint: Option<u8>,
    pub current_rssi_dbm: Option<i32>,
    pub current_bitrate_kbps: Option<u32>,
    pub current_security: Option<WifiSecurity>,
    pub nearby_networks: Vec<AccessPointInfo>,
}

fn parse_sp_channel_and_band(val: Option<&crate::hw_bluetooth::mini_json::JsonValue>) -> (Option<i64>, Option<u8>) {
    let Some(v) = val else {
        return (None, None);
    };
    if let Some(n) = v.as_i64() {
        return (Some(n), None);
    }
    let Some(s) = v.as_str() else {
        return (None, None);
    };
    let lower = s.to_ascii_lowercase();
    let band = if lower.contains("6ghz") || lower.contains("6 ghz") {
        Some(3)
    } else if lower.contains("5ghz") || lower.contains("5 ghz") {
        Some(2)
    } else if lower.contains("2ghz") || lower.contains("2.4ghz") || lower.contains("2.4 ghz") {
        Some(1)
    } else {
        None
    };
    let ch = s
        .split(|c: char| !c.is_ascii_digit())
        .find(|tok| !tok.is_empty())
        .and_then(|tok| tok.parse::<i64>().ok());
    (ch, band)
}

fn parse_sp_signal_dbm(val: Option<&crate::hw_bluetooth::mini_json::JsonValue>) -> Option<i32> {
    let v = val?;
    if let Some(n) = v.as_i64() {
        return (n < 0).then_some(n as i32);
    }
    let s = v.as_str()?;
    let first = s.split('/').next()?.trim();
    let num_tok = first
        .split_whitespace()
        .next()?
        .trim_end_matches("dBm")
        .trim();
    num_tok.parse::<i32>().ok()
}

fn parse_sp_bitrate_kbps(val: Option<&crate::hw_bluetooth::mini_json::JsonValue>) -> Option<u32> {
    let v = val?;
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f > 0.0
    {
        return Some((f * 1000.0).round() as u32);
    }
    let s = v.as_str()?;
    let first = s.split_whitespace().next()?;
    let mbps: f64 = first.parse().ok()?;
    (mbps.is_finite() && mbps > 0.0).then_some((mbps * 1000.0).round() as u32)
}

/// Parse `/usr/sbin/system_profiler SPAirPortDataType -json` output into a [`SpAirPortSnapshot`].
pub fn parse_sp_airport_json(json: &str) -> Option<SpAirPortSnapshot> {
    let root = crate::hw_bluetooth::mini_json::parse(json)?;
    let arr = root.get("SPAirPortDataType")?.as_array()?;
    let top = arr.first()?;
    let ifaces = top.get("spairport_airport_interfaces")?.as_array()?;
    let iface = ifaces.first()?;

    let mut snap = SpAirPortSnapshot {
        interface_name: iface.get("_name").and_then(|v| v.as_str()).map(str::to_string),
        hw_address: iface
            .get("spairport_wireless_mac_address")
            .and_then(|v| v.as_str())
            .filter(|s| !is_redacted_wifi_value(s))
            .map(|s| s.to_ascii_uppercase()),
        connected: iface
            .get("spairport_status_information")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.to_ascii_lowercase().contains("connected")),
        ..SpAirPortSnapshot::default()
    };

    if let Some(curr) = iface.get("spairport_current_network_information") {
        snap.connected = true;
        snap.current_ssid = curr
            .get("_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !is_redacted_wifi_value(s))
            .map(str::to_string);
        snap.current_bssid = curr
            .get("spairport_network_bssid")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !is_redacted_wifi_value(s))
            .map(|s| s.to_ascii_uppercase());
        let (ch, band) = parse_sp_channel_and_band(curr.get("spairport_network_channel"));
        snap.current_channel = ch;
        snap.current_band_hint = band;
        snap.current_rssi_dbm = parse_sp_signal_dbm(curr.get("spairport_signal_noise"));
        snap.current_bitrate_kbps = parse_sp_bitrate_kbps(curr.get("spairport_network_rate"));
        snap.current_security = curr
            .get("spairport_security_mode")
            .and_then(|v| v.as_str())
            .and_then(parse_wifi_security_str);
    }

    if let Some(others) = iface
        .get("spairport_airport_other_local_wireless_networks")
        .and_then(|v| v.as_array())
    {
        for (idx, net) in others.iter().enumerate() {
            let raw_ssid = net.get("_name").and_then(|v| v.as_str()).map(str::to_string);
            let raw_bssid = net
                .get("spairport_network_bssid")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let (ch, band) = parse_sp_channel_and_band(net.get("spairport_network_channel"));
            let rssi = parse_sp_signal_dbm(net.get("spairport_signal_noise")).unwrap_or(-72);
            let sec = net
                .get("spairport_security_mode")
                .and_then(|v| v.as_str())
                .and_then(parse_wifi_security_str)
                .unwrap_or(WifiSecurity::Wpa2Psk);
            let bitrate =
                parse_sp_bitrate_kbps(net.get("spairport_network_rate")).unwrap_or(866_700);
            snap.nearby_networks.push(make_cw_network_ap(
                raw_ssid,
                raw_bssid,
                rssi,
                ch.unwrap_or(0),
                band,
                sec,
                bitrate,
                idx,
            ));
        }
    }

    Some(snap)
}

/// Raw synchronous snapshot from a macOS `CWInterface`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CwInterfaceReading {
    pub bsd_name: Option<String>,
    pub hw_address: String,
    pub power_on: bool,
    pub service_active: bool,
    pub interface_mode: isize,
    pub has_wlan_channel: bool,
    pub channel: i64,
    pub channel_band: Option<u8>,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: i32,
    pub bitrate_kbps: u32,
    pub security: WifiSecurity,
}

/// Parse `/usr/sbin/networksetup -listpreferredwirelessnetworks <bsd>` output into saved profiles.
pub fn parse_networksetup_preferred_networks(text: &str) -> Vec<SavedProfile> {
    let mut out: Vec<SavedProfile> = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("preferred networks on ")
            || lower.starts_with("there are no preferred networks")
            || lower.starts_with("error:")
            || (trimmed.ends_with(':')
                && !raw_line.starts_with('\t')
                && !raw_line.starts_with("  "))
        {
            continue;
        }
        if is_redacted_wifi_value(trimmed) {
            continue;
        }
        if !out.iter().any(|p| p.ssid == trimmed) {
            out.push(SavedProfile::new(trimmed, WifiSecurity::Wpa2Psk));
        }
    }
    out
}

fn is_redacted_ap(ap: &AccessPointInfo) -> bool {
    ap.ssid.starts_with("Hidden/Redacted Wi-Fi")
}

/// Merge CoreWLAN scanned APs with `system_profiler` nearby APs and the active AP.
///
/// Suppresses redacted channel-ID placeholders (`Hidden/Redacted Wi-Fi ...`) so the UI never
/// floods with synthetic channel entries when macOS Location Services is not yet granted.
pub fn merge_scan_access_points(
    cw_aps: Vec<AccessPointInfo>,
    sp_aps: &[AccessPointInfo],
    active_ap: Option<&AccessPointInfo>,
) -> Vec<AccessPointInfo> {
    let cw_named: Vec<AccessPointInfo> = cw_aps
        .into_iter()
        .filter(|ap| !is_redacted_ap(ap) && !is_synthetic_fallback_ssid(&ap.ssid))
        .collect();
    let sp_named: Vec<AccessPointInfo> = sp_aps
        .iter()
        .filter(|ap| !is_redacted_ap(ap) && !is_synthetic_fallback_ssid(&ap.ssid))
        .cloned()
        .collect();

    let mut merged: Vec<AccessPointInfo> = if !cw_named.is_empty() {
        let mut list = cw_named;
        for ap in sp_named {
            if !list
                .iter()
                .any(|e| e.ssid == ap.ssid || e.bssid.eq_ignore_ascii_case(&ap.bssid))
            {
                list.push(ap);
            }
        }
        list
    } else {
        sp_named
    };

    if let Some(active) = active_ap {
        if let Some(existing) = merged
            .iter_mut()
            .find(|a| a.bssid.eq_ignore_ascii_case(&active.bssid) || a.ssid == active.ssid)
        {
            *existing = active.clone();
        } else {
            merged.insert(0, active.clone());
        }
    }

    merged
}

/// Build an authoritative [`WifiState`] from CoreWLAN readings + `ipconfig` + `system_profiler`
/// without dropping active connections when macOS Location Services redacts `ssid()`/`bssid()`.
#[allow(clippy::too_many_arguments)]
pub fn build_wifi_snapshot(
    cw: &CwInterfaceReading,
    ipconfig: Option<&IpconfigSummary>,
    sp: Option<&SpAirPortSnapshot>,
    cached_aps: Vec<AccessPointInfo>,
    mut saved_profiles: Vec<SavedProfile>,
    mut connectivity: NetworkConnectivity,
    ethernet_connected: bool,
    tailscale_vpn_active: bool,
) -> WifiState {
    let cw_clean_ssid = cw
        .ssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(str::to_string);
    let cw_clean_bssid = cw
        .bssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(|s| s.to_ascii_uppercase());

    let is_associated = cw.power_on
        && (cw_clean_ssid.is_some()
            || cw.service_active
            || cw.has_wlan_channel
            || cw.bitrate_kbps > 0
            || cw.rssi_dbm != 0
            || cw.interface_mode != 0
            || ipconfig.is_some_and(|ic| ic.link_active || ic.ipv4_address.is_some())
            || sp.is_some_and(|s| s.connected));

    let bsd_label = cw
        .bsd_name
        .as_deref()
        .or_else(|| sp.and_then(|s| s.interface_name.as_deref()))
        .unwrap_or("en0");

    let hw_address = if !is_redacted_wifi_value(&cw.hw_address) {
        cw.hw_address.to_ascii_uppercase()
    } else if let Some(mac) = sp.and_then(|s| s.hw_address.as_ref()) {
        mac.clone()
    } else {
        "00:00:00:00:00:00".to_string()
    };

    let mut active_ssid = None;
    let mut active_bssid = None;
    let mut active_ap = None;
    let mut ip4_config = None;
    let mut bitrate_kbps = cw
        .bitrate_kbps
        .max(sp.and_then(|s| s.current_bitrate_kbps).unwrap_or(0));

    if is_associated {
        let resolved_ssid = cw_clean_ssid
            .or_else(|| sp.and_then(|s| s.current_ssid.clone()))
            .or_else(|| ipconfig.and_then(|ic| ic.ssid.clone()))
            .unwrap_or_else(|| {
                if ipconfig.is_some_and(|ic| ic.is_android_hotspot) {
                    format!("Android Hotspot ({bsd_label})")
                } else {
                    format!("Connected Wi-Fi ({bsd_label})")
                }
            });
        let resolved_bssid = cw_clean_bssid
            .or_else(|| sp.and_then(|s| s.current_bssid.clone()))
            .or_else(|| ipconfig.and_then(|ic| ic.bssid.clone()))
            .unwrap_or_else(|| synthetic_bssid(&format!("active:{bsd_label}:{resolved_ssid}")));

        let rssi = if cw.rssi_dbm != 0 {
            cw.rssi_dbm
        } else {
            sp.and_then(|s| s.current_rssi_dbm).unwrap_or(-55)
        };
        let channel = if cw.channel > 0 {
            cw.channel
        } else {
            sp.and_then(|s| s.current_channel).unwrap_or(36)
        };
        let band = cw
            .channel_band
            .or_else(|| sp.and_then(|s| s.current_band_hint));
        let freq = channel_to_freq_mhz_with_band(channel, band);
        let security = if cw.security != WifiSecurity::Open {
            cw.security
        } else {
            sp.and_then(|s| s.current_security)
                .or_else(|| ipconfig.and_then(|ic| ic.security))
                .unwrap_or(cw.security)
        };

        if bitrate_kbps == 0 {
            bitrate_kbps = 54_000;
        }
        let ap = AccessPointInfo::new(
            resolved_ssid.clone(),
            resolved_bssid.clone(),
            rssi,
            freq,
            bitrate_kbps,
            security,
        );
        if !saved_profiles.iter().any(|p| p.ssid == resolved_ssid) {
            saved_profiles.push(SavedProfile::new(resolved_ssid.clone(), security));
        }

        if let Some(ic) = ipconfig
            && let Some(ref addr) = ic.ipv4_address
        {
            ip4_config = Some(Ip4ConfigInfo {
                address: addr.clone(),
                prefix: ic.ipv4_prefix.unwrap_or(24),
                gateway: ic.ipv4_gateway.clone().unwrap_or_default(),
                nameservers: ic.nameservers.clone(),
                domains: ic.domains.clone(),
            });
            if matches!(
                connectivity,
                NetworkConnectivity::None | NetworkConnectivity::Unknown
            ) {
                connectivity = if ic.ipv4_gateway.is_some() {
                    NetworkConnectivity::Full
                } else {
                    NetworkConnectivity::Limited
                };
            }
        }

        active_ssid = Some(resolved_ssid);
        active_bssid = Some(resolved_bssid);
        active_ap = Some(ap);
    } else {
        bitrate_kbps = 0;
    }

    let sp_nearby = sp.map_or(&[][..], |s| s.nearby_networks.as_slice());
    let access_points = if cw.power_on {
        merge_scan_access_points(cached_aps, sp_nearby, active_ap.as_ref())
    } else {
        Vec::new()
    };

    let wifi_is_primary = !ethernet_connected && active_ssid.is_some();
    let mut state = WifiState {
        interface_name: "wlan0".to_string(),
        hw_address,
        wireless_enabled: cw.power_on,
        wireless_hardware_enabled: true,
        connectivity,
        nm_state: NmState::Disconnected,
        device_state: NmDeviceState::Disconnected,
        bitrate_kbps,
        active_ssid,
        active_bssid,
        ip4_config,
        ethernet_connected,
        wifi_is_primary,
        tailscale_vpn_active,
        access_points,
        saved_profiles,
    };
    state.recompute_derived_states();
    state
}

// ----------------------------------------- macOS CoreWLAN + SCDynamicStore ---

#[cfg(target_os = "macos")]
pub mod macos {
    //! Event-driven macOS Wi-Fi backend using dynamically loaded `CoreWLAN`,
    //! `SCDynamicStore`, and `Network.framework` (`NWPathMonitor`).
    //!
    //! Zero external Cargo crates and 0 Hz idle polling:
    //! - `CWEventDelegate` subclass registered dynamically via Objective-C runtime.
    //! - `SCDynamicStore` run loop source watching global IPv4/IPv6 + Ethernet/Tailscale `utun`.
    //! - `NWPathMonitor` on a serial dispatch queue for secondary path reachability.

    use super::*;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type SCDynamicStoreRef = *mut c_void;
    type DispatchQueueRef = *mut c_void;
    type NwPathMonitorRef = *mut c_void;
    type NwPathRef = *mut c_void;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    // CWEventType values from CoreWLAN/CoreWLANTypes.h
    const CW_EVENT_POWER_DID_CHANGE: isize = 1;
    const CW_EVENT_SSID_DID_CHANGE: isize = 2;
    const CW_EVENT_BSSID_DID_CHANGE: isize = 3;
    const CW_EVENT_LINK_DID_CHANGE: isize = 5;
    const CW_EVENT_LINK_QUALITY_DID_CHANGE: isize = 6;

    // CWSecurity values from CoreWLAN/CoreWLANTypes.h
    const CW_SECURITY_NONE: isize = 0;
    const CW_SECURITY_WEP: isize = 1;
    const CW_SECURITY_WPA_PERSONAL: isize = 2;
    const CW_SECURITY_WPA_PERSONAL_MIXED: isize = 3;
    const CW_SECURITY_WPA2_PERSONAL: isize = 4;
    const CW_SECURITY_PERSONAL: isize = 5;
    const CW_SECURITY_DYNAMIC_WEP: isize = 6;
    const CW_SECURITY_WPA_ENTERPRISE: isize = 7;
    const CW_SECURITY_WPA_ENTERPRISE_MIXED: isize = 8;
    const CW_SECURITY_WPA2_ENTERPRISE: isize = 9;
    const CW_SECURITY_ENTERPRISE: isize = 10;
    const CW_SECURITY_WPA3_SAE: isize = 11;
    const CW_SECURITY_WPA3_TRANSITION: isize = 12;
    const CW_SECURITY_WPA3_ENTERPRISE: isize = 13;

    // nw_path_status_t
    const NW_PATH_STATUS_SATISFIED: c_int = 1;
    // nw_interface_type_t
    const NW_INTERFACE_TYPE_WIRED: c_int = 2;
    const NW_INTERFACE_TYPE_OTHER: c_int = 0;

    #[repr(C)]
    struct SCDynamicStoreContext {
        version: isize,
        info: *mut c_void,
        retain: Option<extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<extern "C" fn(*const c_void)>,
        copy_description: Option<extern "C" fn(*const c_void) -> CFStringRef>,
    }

    unsafe fn open_lib(path: &CStr) -> *mut c_void {
        // SAFETY: The caller supplies a trusted framework path as a NUL-terminated C string.
        unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) }
    }

    unsafe fn sym<T>(handle: *mut c_void, name: &CStr) -> Option<T> {
        // SAFETY: The caller keeps the image loaded and name is NUL-terminated.
        let p = unsafe { dlsym(handle, name.as_ptr()) };
        if p.is_null() {
            None
        } else {
            // SAFETY: The caller selects the matching pointer-sized function type for this symbol.
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }
    }

    fn cw_security_to_wifi_security(sec: isize) -> WifiSecurity {
        match sec {
            CW_SECURITY_NONE => WifiSecurity::Open,
            CW_SECURITY_WEP | CW_SECURITY_DYNAMIC_WEP => WifiSecurity::Wep,
            CW_SECURITY_WPA_PERSONAL | CW_SECURITY_WPA_PERSONAL_MIXED => WifiSecurity::WpaPsk,
            CW_SECURITY_WPA2_PERSONAL | CW_SECURITY_PERSONAL => WifiSecurity::Wpa2Psk,
            CW_SECURITY_WPA3_SAE => WifiSecurity::Wpa3Sae,
            CW_SECURITY_WPA3_TRANSITION => WifiSecurity::Wpa2Wpa3Transition,
            CW_SECURITY_WPA_ENTERPRISE
            | CW_SECURITY_WPA_ENTERPRISE_MIXED
            | CW_SECURITY_WPA2_ENTERPRISE
            | CW_SECURITY_ENTERPRISE
            | CW_SECURITY_WPA3_ENTERPRISE => WifiSecurity::Enterprise,
            _ => WifiSecurity::Wpa2Psk,
        }
    }

    struct CoreWlanApi {
        _objc: *mut c_void,
        _foundation: *mut c_void,
        _corewlan: *mut c_void,
        _cf: *mut c_void,
        _sc: *mut c_void,
        _network: *mut c_void,
        _dispatch: *mut c_void,
        objc_get_class: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        objc_allocate_class_pair:
            unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> *mut c_void,
        objc_register_class_pair: unsafe extern "C" fn(*mut c_void),
        class_add_method: unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            *const c_void,
            *const c_char,
        ) -> i8,
        objc_set_associated_object:
            unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void, usize),
        sel_register_name: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        objc_msg_send: *mut c_void,
        // CoreFoundation
        cf_release: unsafe extern "C" fn(CFTypeRef),
        cf_string_create: unsafe extern "C" fn(*const c_void, *const c_char, u32) -> CFStringRef,
        cf_string_get_cstring: unsafe extern "C" fn(CFStringRef, *mut c_char, isize, u32) -> u8,
        cf_array_create:
            unsafe extern "C" fn(*const c_void, *const *const c_void, isize, *const c_void)
                -> CFArrayRef,
        cf_array_get_count: unsafe extern "C" fn(CFArrayRef) -> isize,
        cf_array_get_value_at_index: unsafe extern "C" fn(CFArrayRef, isize) -> *const c_void,
        cf_dictionary_get_value:
            unsafe extern "C" fn(CFDictionaryRef, *const c_void) -> *const c_void,
        cf_get_type_id: unsafe extern "C" fn(CFTypeRef) -> usize,
        cf_string_get_type_id: unsafe extern "C" fn() -> usize,
        cf_array_get_type_id: unsafe extern "C" fn() -> usize,
        cf_dictionary_get_type_id: unsafe extern "C" fn() -> usize,
        cf_run_loop_get_current: unsafe extern "C" fn() -> CFRunLoopRef,
        cf_run_loop_add_source:
            unsafe extern "C" fn(CFRunLoopRef, CFRunLoopSourceRef, CFStringRef),
        cf_run_loop_run: unsafe extern "C" fn(),
        cf_run_loop_stop: unsafe extern "C" fn(CFRunLoopRef),
        k_cf_run_loop_default_mode: CFStringRef,
        k_cf_type_array_callbacks: *const c_void,
        // SystemConfiguration
        sc_store_create: unsafe extern "C" fn(
            *const c_void,
            CFStringRef,
            Option<extern "C" fn(SCDynamicStoreRef, CFArrayRef, *mut c_void)>,
            *mut SCDynamicStoreContext,
        ) -> SCDynamicStoreRef,
        sc_store_copy_value: unsafe extern "C" fn(SCDynamicStoreRef, CFStringRef) -> CFTypeRef,
        sc_store_copy_key_list: unsafe extern "C" fn(SCDynamicStoreRef, CFStringRef) -> CFArrayRef,
        sc_store_set_notification_keys:
            unsafe extern "C" fn(SCDynamicStoreRef, CFArrayRef, CFArrayRef) -> u8,
        sc_store_create_run_loop_source:
            unsafe extern "C" fn(*const c_void, SCDynamicStoreRef, isize) -> CFRunLoopSourceRef,
        // Optional Network.framework NWPathMonitor
        nw_path_monitor_create: Option<unsafe extern "C" fn() -> NwPathMonitorRef>,
        nw_path_monitor_set_queue: Option<unsafe extern "C" fn(NwPathMonitorRef, DispatchQueueRef)>,
        nw_path_monitor_start: Option<unsafe extern "C" fn(NwPathMonitorRef)>,
        nw_path_monitor_cancel: Option<unsafe extern "C" fn(NwPathMonitorRef)>,
        nw_path_get_status: Option<unsafe extern "C" fn(NwPathRef) -> c_int>,
        nw_path_uses_interface_type: Option<unsafe extern "C" fn(NwPathRef, c_int) -> bool>,
        nw_release: Option<unsafe extern "C" fn(*mut c_void)>,
        dispatch_queue_create: Option<unsafe extern "C" fn(*const c_char, *const c_void) -> DispatchQueueRef>,
        dispatch_release: Option<unsafe extern "C" fn(DispatchQueueRef)>,
    }

    // SAFETY: Function pointers and immutable framework handles are thread-safe to share.
    unsafe impl Send for CoreWlanApi {}
    // SAFETY: Shared access only reads immutable symbols from process-lifetime images.
    unsafe impl Sync for CoreWlanApi {}

    impl CoreWlanApi {
        fn load() -> Option<Self> {
            // SAFETY: Only system frameworks are opened. The table stores their exact C signatures and keeps the images loaded.
            unsafe {
                let objc = open_lib(c"/usr/lib/libobjc.A.dylib");
                let foundation =
                    open_lib(c"/System/Library/Frameworks/Foundation.framework/Foundation");
                let corewlan =
                    open_lib(c"/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN");
                let cf = open_lib(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                );
                let sc = open_lib(
                    c"/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
                );
                let network =
                    open_lib(c"/System/Library/Frameworks/Network.framework/Network");
                let dispatch = open_lib(c"/usr/lib/system/libdispatch.dylib");
                if objc.is_null() || corewlan.is_null() || cf.is_null() || sc.is_null() {
                    return None;
                }
                let objc_msg_send = dlsym(objc, c"objc_msgSend".as_ptr());
                if objc_msg_send.is_null() {
                    return None;
                }
                let mode_sym: *const CFStringRef =
                    dlsym(cf, c"kCFRunLoopDefaultMode".as_ptr()).cast();
                if mode_sym.is_null() {
                    return None;
                }
                let array_cb = dlsym(cf, c"kCFTypeArrayCallBacks".as_ptr());

                Some(Self {
                    _objc: objc,
                    _foundation: foundation,
                    _corewlan: corewlan,
                    _cf: cf,
                    _sc: sc,
                    _network: network,
                    _dispatch: dispatch,
                    objc_get_class: sym(objc, c"objc_getClass")?,
                    objc_allocate_class_pair: sym(objc, c"objc_allocateClassPair")?,
                    objc_register_class_pair: sym(objc, c"objc_registerClassPair")?,
                    class_add_method: sym(objc, c"class_addMethod")?,
                    objc_set_associated_object: sym(objc, c"objc_setAssociatedObject")?,
                    sel_register_name: sym(objc, c"sel_registerName")?,
                    objc_msg_send,
                    cf_release: sym(cf, c"CFRelease")?,
                    cf_string_create: sym(cf, c"CFStringCreateWithCString")?,
                    cf_string_get_cstring: sym(cf, c"CFStringGetCString")?,
                    cf_array_create: sym(cf, c"CFArrayCreate")?,
                    cf_array_get_count: sym(cf, c"CFArrayGetCount")?,
                    cf_array_get_value_at_index: sym(cf, c"CFArrayGetValueAtIndex")?,
                    cf_dictionary_get_value: sym(cf, c"CFDictionaryGetValue")?,
                    cf_get_type_id: sym(cf, c"CFGetTypeID")?,
                    cf_string_get_type_id: sym(cf, c"CFStringGetTypeID")?,
                    cf_array_get_type_id: sym(cf, c"CFArrayGetTypeID")?,
                    cf_dictionary_get_type_id: sym(cf, c"CFDictionaryGetTypeID")?,
                    cf_run_loop_get_current: sym(cf, c"CFRunLoopGetCurrent")?,
                    cf_run_loop_add_source: sym(cf, c"CFRunLoopAddSource")?,
                    cf_run_loop_run: sym(cf, c"CFRunLoopRun")?,
                    cf_run_loop_stop: sym(cf, c"CFRunLoopStop")?,
                    k_cf_run_loop_default_mode: *mode_sym,
                    k_cf_type_array_callbacks: array_cb,
                    sc_store_create: sym(sc, c"SCDynamicStoreCreate")?,
                    sc_store_copy_value: sym(sc, c"SCDynamicStoreCopyValue")?,
                    sc_store_copy_key_list: sym(sc, c"SCDynamicStoreCopyKeyList")?,
                    sc_store_set_notification_keys: sym(sc, c"SCDynamicStoreSetNotificationKeys")?,
                    sc_store_create_run_loop_source: sym(sc, c"SCDynamicStoreCreateRunLoopSource")?,
                    nw_path_monitor_create: if !network.is_null() {
                        sym(network, c"nw_path_monitor_create")
                    } else {
                        None
                    },
                    nw_path_monitor_set_queue: if !network.is_null() {
                        sym(network, c"nw_path_monitor_set_queue")
                    } else {
                        None
                    },
                    nw_path_monitor_start: if !network.is_null() {
                        sym(network, c"nw_path_monitor_start")
                    } else {
                        None
                    },
                    nw_path_monitor_cancel: if !network.is_null() {
                        sym(network, c"nw_path_monitor_cancel")
                    } else {
                        None
                    },
                    nw_path_get_status: if !network.is_null() {
                        sym(network, c"nw_path_get_status")
                    } else {
                        None
                    },
                    nw_path_uses_interface_type: if !network.is_null() {
                        sym(network, c"nw_path_uses_interface_type")
                    } else {
                        None
                    },
                    nw_release: if !network.is_null() {
                        sym(network, c"nw_release")
                    } else {
                        None
                    },
                    dispatch_queue_create: if !dispatch.is_null() {
                        sym(dispatch, c"dispatch_queue_create")
                    } else {
                        None
                    },
                    dispatch_release: if !dispatch.is_null() {
                        sym(dispatch, c"dispatch_release")
                    } else {
                        None
                    },
                })
            }
        }

        unsafe fn msg0_ptr(&self, obj: *mut c_void, sel: &CStr) -> *mut c_void {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_void(&self, obj: *mut c_void, sel: &CStr) {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()));
            }
        }

        unsafe fn msg0_bool(&self, obj: *mut c_void, sel: &CStr) -> bool {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr())) != 0
            }
        }

        unsafe fn msg0_isize(&self, obj: *mut c_void, sel: &CStr) -> isize {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_f64(&self, obj: *mut c_void, sel: &CStr) -> f64 {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg1_ptr(&self, obj: *mut c_void, sel: &CStr, a1: *mut c_void) -> *mut c_void {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), a1)
            }
        }

        unsafe fn msg1_usize_ptr(&self, obj: *mut c_void, sel: &CStr, a1: usize) -> *mut c_void {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), a1)
            }
        }

        unsafe fn msg1_isize_bool(&self, obj: *mut c_void, sel: &CStr, a1: isize) -> bool {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), a1) != 0
            }
        }

        unsafe fn cf_str(&self, s: &str) -> CFStringRef {
            let Ok(cs) = CString::new(s) else {
                return ptr::null();
            };
            // SAFETY: cs is a live NUL-terminated UTF-8 string and null selects the default allocator.
            unsafe { (self.cf_string_create)(ptr::null(), cs.as_ptr(), K_CF_STRING_ENCODING_UTF8) }
        }

        unsafe fn cf_string_to_rust(&self, s: CFStringRef) -> Option<String> {
            if s.is_null() {
                return None;
            }
            // SAFETY: The CF type is checked before copying into a bounded UTF-8 buffer.
            unsafe {
                if (self.cf_get_type_id)(s) != (self.cf_string_get_type_id)() {
                    return None;
                }
                let mut buf = [0u8; 512];
                if (self.cf_string_get_cstring)(
                    s,
                    buf.as_mut_ptr().cast(),
                    buf.len() as isize,
                    K_CF_STRING_ENCODING_UTF8,
                ) != 0
                {
                    let cs = CStr::from_ptr(buf.as_ptr().cast());
                    Some(cs.to_string_lossy().into_owned())
                } else {
                    None
                }
            }
        }

        unsafe fn ns_string_to_rust(&self, obj: *mut c_void) -> Option<String> {
            if obj.is_null() {
                return None;
            }
            // SAFETY: The caller lends an NSString and UTF8String is copied before the borrow ends.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char =
                    std::mem::transmute(self.objc_msg_send);
                let ptr = f(obj, (self.sel_register_name)(c"UTF8String".as_ptr()));
                if ptr.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
                }
            }
        }

        unsafe fn make_ns_string(&self, s: &str) -> *mut c_void {
            let Ok(cs) = CString::new(s) else {
                return ptr::null_mut();
            };
            // SAFETY: The NSString factory copies the NUL-terminated bytes during this call.
            unsafe {
                let cls = (self.objc_get_class)(c"NSString".as_ptr());
                if cls.is_null() {
                    return ptr::null_mut();
                }
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void =
                    std::mem::transmute(self.objc_msg_send);
                f(
                    cls,
                    (self.sel_register_name)(c"stringWithUTF8String:".as_ptr()),
                    cs.as_ptr(),
                )
            }
        }

        unsafe fn shared_wifi_client(&self) -> *mut c_void {
            // SAFETY: CWWiFiClient responds to sharedWiFiClient with a borrowed object.
            unsafe {
                let cls = (self.objc_get_class)(c"CWWiFiClient".as_ptr());
                if cls.is_null() {
                    return ptr::null_mut();
                }
                self.msg0_ptr(cls, c"sharedWiFiClient")
            }
        }

        unsafe fn default_interface(&self) -> *mut c_void {
            // SAFETY: The shared client remains live while its interface selector is invoked.
            unsafe {
                let client = self.shared_wifi_client();
                if client.is_null() {
                    return ptr::null_mut();
                }
                self.msg0_ptr(client, c"interface")
            }
        }

        unsafe fn parse_cw_network(&self, net: *mut c_void, index: usize) -> Option<AccessPointInfo> {
            if net.is_null() {
                return None;
            }
            // SAFETY: The caller lends a CWNetwork and each getter uses its declared return type.
            unsafe {
                let ssid = self.ns_string_to_rust(self.msg0_ptr(net, c"ssid"));
                let bssid = self.ns_string_to_rust(self.msg0_ptr(net, c"bssid"));
                let rssi = self.msg0_isize(net, c"rssiValue") as i32;
                let chan_obj = self.msg0_ptr(net, c"wlanChannel");
                let (ch_num, band_hint) = if !chan_obj.is_null() {
                    let ch = self.msg0_isize(chan_obj, c"channelNumber") as i64;
                    let band_raw = self.msg0_isize(chan_obj, c"channelBand");
                    let band = match band_raw {
                        1 => Some(1u8),
                        2 => Some(2u8),
                        3 => Some(3u8),
                        _ => None,
                    };
                    (ch, band)
                } else {
                    (0, None)
                };

                // Probe security from strongest to weakest using `supportsSecurity:`.
                let security = if self.msg1_isize_bool(
                    net,
                    c"supportsSecurity:",
                    CW_SECURITY_WPA3_TRANSITION,
                ) {
                    WifiSecurity::Wpa2Wpa3Transition
                } else if self.msg1_isize_bool(net, c"supportsSecurity:", CW_SECURITY_WPA3_SAE) {
                    WifiSecurity::Wpa3Sae
                } else if self.msg1_isize_bool(
                    net,
                    c"supportsSecurity:",
                    CW_SECURITY_WPA2_ENTERPRISE,
                ) || self.msg1_isize_bool(
                    net,
                    c"supportsSecurity:",
                    CW_SECURITY_WPA3_ENTERPRISE,
                ) || self.msg1_isize_bool(net, c"supportsSecurity:", CW_SECURITY_ENTERPRISE)
                {
                    WifiSecurity::Enterprise
                } else if self.msg1_isize_bool(
                    net,
                    c"supportsSecurity:",
                    CW_SECURITY_WPA2_PERSONAL,
                ) || self.msg1_isize_bool(net, c"supportsSecurity:", CW_SECURITY_PERSONAL)
                {
                    WifiSecurity::Wpa2Psk
                } else if self.msg1_isize_bool(
                    net,
                    c"supportsSecurity:",
                    CW_SECURITY_WPA_PERSONAL,
                ) {
                    WifiSecurity::WpaPsk
                } else if self.msg1_isize_bool(net, c"supportsSecurity:", CW_SECURITY_WEP) {
                    WifiSecurity::Wep
                } else {
                    WifiSecurity::Open
                };

                Some(make_cw_network_ap(
                    ssid,
                    bssid,
                    rssi,
                    ch_num,
                    band_hint,
                    security,
                    866_700,
                    index,
                ))
            }
        }

        unsafe fn read_cached_scan_results(&self, iface: *mut c_void) -> Vec<AccessPointInfo> {
            if iface.is_null() {
                return Vec::new();
            }
            // SAFETY: The borrowed CWInterface owns cachedScanResults while objects are read.
            unsafe {
                let cached = self.msg0_ptr(iface, c"cachedScanResults");
                if cached.is_null() {
                    return Vec::new();
                }
                let arr = self.msg0_ptr(cached, c"allObjects");
                if arr.is_null() {
                    return Vec::new();
                }
                let count = self.msg0_isize(arr, c"count") as usize;
                let mut aps = Vec::with_capacity(count);
                for i in 0..count {
                    let net = self.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                    if let Some(ap) = self.parse_cw_network(net, i) {
                        aps.push(ap);
                    }
                }
                aps
            }
        }

        unsafe fn read_cw_interface_reading(&self, iface: *mut c_void) -> CwInterfaceReading {
            // SAFETY: The caller lends a non-null CWInterface whose properties are copied synchronously.
            unsafe {
                let bsd_name = self.ns_string_to_rust(self.msg0_ptr(iface, c"interfaceName"));
                let hw_address = self
                    .ns_string_to_rust(self.msg0_ptr(iface, c"hardwareAddress"))
                    .unwrap_or_else(|| "00:00:00:00:00:00".to_string());
                let power_on = self.msg0_bool(iface, c"powerOn");
                let service_active = self.msg0_bool(iface, c"serviceActive");
                let interface_mode = self.msg0_isize(iface, c"interfaceMode");
                let ssid = self.ns_string_to_rust(self.msg0_ptr(iface, c"ssid"));
                let bssid = self.ns_string_to_rust(self.msg0_ptr(iface, c"bssid"));
                let rssi_dbm = self.msg0_isize(iface, c"rssiValue") as i32;
                let tx_rate = self.msg0_f64(iface, c"transmitRate");
                let bitrate_kbps = if tx_rate.is_finite() && tx_rate > 0.0 {
                    (tx_rate * 1000.0).round() as u32
                } else {
                    0
                };
                let chan_obj = self.msg0_ptr(iface, c"wlanChannel");
                let (has_wlan_channel, channel, channel_band) = if !chan_obj.is_null() {
                    let ch = self.msg0_isize(chan_obj, c"channelNumber") as i64;
                    let band_raw = self.msg0_isize(chan_obj, c"channelBand");
                    let band = match band_raw {
                        1 => Some(1u8),
                        2 => Some(2u8),
                        3 => Some(3u8),
                        _ => None,
                    };
                    (true, ch, band)
                } else {
                    (false, 0, None)
                };
                let security = cw_security_to_wifi_security(self.msg0_isize(iface, c"security"));
                CwInterfaceReading {
                    bsd_name,
                    hw_address,
                    power_on,
                    service_active,
                    interface_mode,
                    has_wlan_channel,
                    channel,
                    channel_band,
                    ssid,
                    bssid,
                    rssi_dbm,
                    bitrate_kbps,
                    security,
                }
            }
        }

        /// Query `SCDynamicStore` for global IPv4/IPv6 reachability, wired Ethernet, `utun` VPN/Tailscale,
        /// and whether macOS `PrimaryInterface` is the Wi-Fi interface.
        unsafe fn query_sc_connectivity(
            &self,
            wifi_bsd_name: Option<&str>,
        ) -> (NetworkConnectivity, bool, bool, bool) {
            // SAFETY: The store borrows a live CFString name and its creation reference is released here.
            unsafe {
                let name = self.cf_str("waycompose-wifi-connectivity");
                let store = (self.sc_store_create)(ptr::null(), name, None, ptr::null_mut());
                if !name.is_null() {
                    (self.cf_release)(name);
                }
                if store.is_null() {
                    return (NetworkConnectivity::Unknown, false, false, false);
                }
                let res = self.query_sc_connectivity_with_store(store, wifi_bsd_name);
                (self.cf_release)(store);
                res
            }
        }

        unsafe fn query_sc_connectivity_with_store(
            &self,
            store: SCDynamicStoreRef,
            wifi_bsd_name: Option<&str>,
        ) -> (NetworkConnectivity, bool, bool, bool) {
            // SAFETY: The store remains live for all queries and copied CF values are released after use.
            unsafe {
                let mut primary_iface: Option<String> = None;
                for key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
                    let k = self.cf_str(key);
                    let val = (self.sc_store_copy_value)(store, k);
                    if !k.is_null() {
                        (self.cf_release)(k);
                    }
                    if !val.is_null() {
                        if (self.cf_get_type_id)(val) == (self.cf_dictionary_get_type_id)() {
                            let pk = self.cf_str("PrimaryInterface");
                            let iface_val = self.sc_store_dict_value_str(val, pk);
                            if !pk.is_null() {
                                (self.cf_release)(pk);
                            }
                            if primary_iface.is_none()
                                && let Some(name) = iface_val
                                && !name.is_empty()
                            {
                                primary_iface = Some(name);
                            }
                        }
                        (self.cf_release)(val);
                    }
                }

                let mut other_en_ipv4_addrs: Vec<Vec<String>> = Vec::new();
                let mut has_utun = false;

                let pattern = self.cf_str("State:/Network/Interface/[^/]+/IPv4");
                let keys = (self.sc_store_copy_key_list)(store, pattern);
                if !pattern.is_null() {
                    (self.cf_release)(pattern);
                }
                if !keys.is_null() {
                    let addrs_key = self.cf_str("Addresses");
                    let count = (self.cf_array_get_count)(keys);
                    for i in 0..count {
                        let item = (self.cf_array_get_value_at_index)(keys, i);
                        if let Some(kstr) = self.cf_string_to_rust(item) {
                            // Format: State:/Network/Interface/<bsd_name>/IPv4
                            let parts: Vec<&str> = kstr.split('/').collect();
                            if parts.len() >= 5 {
                                let bsd = parts[3];
                                if bsd.starts_with("utun") {
                                    has_utun = true;
                                } else if bsd.starts_with("en")
                                    && Some(bsd) != wifi_bsd_name
                                {
                                    let val = (self.sc_store_copy_value)(store, item);
                                    if !val.is_null() {
                                        if (self.cf_get_type_id)(val)
                                            == (self.cf_dictionary_get_type_id)()
                                        {
                                            let arr = (self.cf_dictionary_get_value)(val, addrs_key);
                                            if !arr.is_null()
                                                && (self.cf_get_type_id)(arr)
                                                    == (self.cf_array_get_type_id)()
                                            {
                                                let n = (self.cf_array_get_count)(arr);
                                                let mut ips = Vec::new();
                                                for j in 0..n {
                                                    let ip_cf =
                                                        (self.cf_array_get_value_at_index)(arr, j);
                                                    if let Some(ip) = self.cf_string_to_rust(ip_cf) {
                                                        ips.push(ip);
                                                    }
                                                }
                                                if !ips.is_empty() {
                                                    other_en_ipv4_addrs.push(ips);
                                                }
                                            }
                                        }
                                        (self.cf_release)(val);
                                    }
                                }
                            }
                        }
                    }
                    if !addrs_key.is_null() {
                        (self.cf_release)(addrs_key);
                    }
                    (self.cf_release)(keys);
                }

                classify_sc_connectivity(
                    primary_iface.as_deref(),
                    wifi_bsd_name,
                    &other_en_ipv4_addrs,
                    has_utun,
                )
            }
        }

        unsafe fn sc_store_dict_value_str(
            &self,
            dict: CFDictionaryRef,
            key: CFStringRef,
        ) -> Option<String> {
            // SAFETY: Caller verified `dict` is a valid CFDictionaryRef and `key` is a valid CFStringRef.
            unsafe {
                let raw = (self.cf_dictionary_get_value)(dict, key);
                self.cf_string_to_rust(raw)
            }
        }
    }

    static DELEGATE_CTX_KEY: u8 = 0;

    struct ObserverCtx {
        api: Arc<CoreWlanApi>,
        tx: mpsc::Sender<WifiEvent>,
        wifi_bsd_name: Option<String>,
        cached_aps: Arc<Mutex<Vec<AccessPointInfo>>>,
        snapshot_cache: Arc<Mutex<Option<(Instant, WifiState)>>>,
        last_link_strength: Mutex<Option<u8>>,
    }

    fn broadcast_wifi_event(
        subscribers: &Mutex<Vec<mpsc::Sender<WifiEvent>>>,
        evt: WifiEvent,
    ) {
        subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|tx| tx.send(evt.clone()).is_ok());
    }

    struct FlagGuard(Arc<AtomicBool>);

    impl Drop for FlagGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    extern "C" fn sc_store_callback(
        store: SCDynamicStoreRef,
        _changed_keys: CFArrayRef,
        info: *mut c_void,
    ) {
        if info.is_null() {
            return;
        }
        // SAFETY: `info` is an `ObserverCtx` owned by the observer thread while the run loop runs.
        let ctx = unsafe { &*(info as *const ObserverCtx) };
        *ctx.snapshot_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        // SAFETY: SystemConfiguration supplies the live store registered with this context.
        let (connectivity, ethernet_connected, tailscale_vpn_active, wifi_is_primary) = unsafe {
            ctx.api
                .query_sc_connectivity_with_store(store, ctx.wifi_bsd_name.as_deref())
        };
        let _ = ctx.tx.send(WifiEvent::ConnectivityChanged {
            connectivity,
            ethernet_connected,
            tailscale_vpn_active,
            wifi_is_primary,
        });
    }

    extern "C" fn cw_delegate_power_changed(
        this: *mut c_void,
        _cmd: *mut c_void,
        _iface_name: *mut c_void,
    ) {
        // SAFETY: The delegate callback borrows the registered client and reads the current interface synchronously.
        dispatch_cw_event(this, |ctx| unsafe {
            *ctx.snapshot_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *ctx.last_link_strength
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let iface = ctx.api.default_interface();
            if !iface.is_null() {
                let on = ctx.api.msg0_bool(iface, c"powerOn");
                let _ = ctx.tx.send(WifiEvent::PowerChanged(on));
            }
        });
    }

    extern "C" fn cw_delegate_ssid_changed(
        this: *mut c_void,
        _cmd: *mut c_void,
        _iface_name: *mut c_void,
    ) {
        // SAFETY: The delegate callback borrows the registered client and reads the current interface synchronously.
        dispatch_cw_event(this, |ctx| unsafe {
            *ctx.snapshot_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *ctx.last_link_strength
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let iface = ctx.api.default_interface();
            if !iface.is_null() {
                let cw = ctx.api.read_cw_interface_reading(iface);
                let bsd = cw.bsd_name.as_deref().unwrap_or("en0");
                let ipcfg = run_ipconfig_getsummary(bsd);
                let (conn, eth, vpn, wifi_is_primary) =
                    ctx.api.query_sc_connectivity(cw.bsd_name.as_deref());
                let aps = ctx
                    .cached_aps
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let mut st = build_wifi_snapshot(
                    &cw,
                    ipcfg.as_ref(),
                    None,
                    aps,
                    Vec::new(),
                    conn,
                    eth,
                    vpn,
                );
                st.wifi_is_primary = wifi_is_primary;
                let _ = ctx.tx.send(WifiEvent::StateChanged(Box::new(st)));
            }
        });
    }

    extern "C" fn cw_delegate_bssid_changed(
        this: *mut c_void,
        _cmd: *mut c_void,
        _iface_name: *mut c_void,
    ) {
        // SAFETY: The delegate callback borrows the registered client and reads the current interface synchronously.
        dispatch_cw_event(this, |ctx| unsafe {
            *ctx.snapshot_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let iface = ctx.api.default_interface();
            if !iface.is_null() {
                let bssid = ctx
                    .api
                    .ns_string_to_rust(ctx.api.msg0_ptr(iface, c"bssid"))
                    .filter(|s| !is_redacted_wifi_value(s));
                if bssid.is_some() {
                    let _ = ctx.tx.send(WifiEvent::BssidChanged(bssid));
                }
            }
        });
    }

    extern "C" fn cw_delegate_link_quality_changed(
        this: *mut c_void,
        _cmd: *mut c_void,
        _iface_name: *mut c_void,
        rssi: isize,
        transmit_rate: f64,
    ) {
        dispatch_cw_event(this, |ctx| {
            let rssi_dbm = rssi as i32;
            let strength = rssi_to_strength(rssi_dbm);
            {
                let mut prev = ctx
                    .last_link_strength
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !should_emit_link_quality(*prev, strength) {
                    return;
                }
                *prev = Some(strength);
            }
            *ctx.snapshot_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let bitrate_kbps = if transmit_rate.is_finite() && transmit_rate > 0.0 {
                (transmit_rate * 1000.0).round() as u32
            } else {
                0
            };
            let _ = ctx.tx.send(WifiEvent::LinkQualityChanged {
                rssi_dbm,
                strength,
                bitrate_kbps,
            });
        });
    }

    fn dispatch_cw_event(this: *mut c_void, f: impl FnOnce(&ObserverCtx)) {
        if this.is_null() {
            return;
        }
        type GetAssocFn = unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void;
        static GET_ASSOC: std::sync::OnceLock<Option<GetAssocFn>> = std::sync::OnceLock::new();
        let Some(get_assoc) = *GET_ASSOC.get_or_init(|| {
            // SAFETY: libobjc is loaded once and stays mapped for process lifetime.
            unsafe {
                let objc = open_lib(c"/usr/lib/libobjc.A.dylib");
                if objc.is_null() {
                    None
                } else {
                    sym(objc, c"objc_getAssociatedObject")
                }
            }
        }) else {
            return;
        };
        // Drain temporary Objective-C objects created inside CoreWLAN delegate callbacks.
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: The delegate stores its ObserverCtx under DELEGATE_CTX_KEY for its callback lifetime.
            unsafe {
                let ptr = get_assoc(this, (&raw const DELEGATE_CTX_KEY).cast());
                if ptr.is_null() {
                    return;
                }
                let ctx = &*(ptr as *const ObserverCtx);
                f(ctx);
            }
        });
    }

    fn run_ipconfig_getsummary(bsd_iface: &str) -> Option<IpconfigSummary> {
        let output = Command::new("/usr/sbin/ipconfig")
            .args(["getsummary", bsd_iface])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        Some(parse_ipconfig_getsummary(text))
    }

    fn run_system_profiler_airport() -> Option<SpAirPortSnapshot> {
        let output = Command::new("/usr/sbin/system_profiler")
            .args(["SPAirPortDataType", "-json"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_sp_airport_json(text)
    }

    fn run_networksetup_preferred_networks(bsd_iface: &str) -> Vec<SavedProfile> {
        let Ok(output) = Command::new("/usr/sbin/networksetup")
            .args(["-listpreferredwirelessnetworks", bsd_iface])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        std::str::from_utf8(&output.stdout)
            .map(parse_networksetup_preferred_networks)
            .unwrap_or_default()
    }

    static SHARED_CW_API: std::sync::OnceLock<Option<CoreWlanApi>> = std::sync::OnceLock::new();

    fn shared_cw_api() -> Option<&'static CoreWlanApi> {
        SHARED_CW_API.get_or_init(CoreWlanApi::load).as_ref()
    }

    /// Query raw CoreWLAN interface reading + cached scan results directly in the current process
    /// (used by the `.app` TCC sidecar `wc-macos-hw-helper` where Location Services is granted).
    pub fn helper_wifi_snapshot() -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), WifiError> {
        let api = shared_cw_api().ok_or_else(|| {
            WifiError::Unsupported("CoreWLAN / SystemConfiguration unavailable".to_string())
        })?;
        // SAFETY: Framework handles remain live for process lifetime and borrowed objects stay within autoreleasepool.
        objc2::rc::autoreleasepool(|_| unsafe {
            let iface = api.default_interface();
            if iface.is_null() {
                return Err(WifiError::Unsupported("no default CWInterface".to_string()));
            }
            let cw = api.read_cw_interface_reading(iface);
            let aps = if cw.power_on {
                api.read_cached_scan_results(iface)
            } else {
                Vec::new()
            };
            Ok((cw, aps))
        })
    }

    /// Perform an on-demand CoreWLAN scan directly in the current process
    /// (used by the `.app` TCC sidecar `wc-macos-hw-helper`).
    pub fn helper_wifi_scan() -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), WifiError> {
        let api = shared_cw_api().ok_or_else(|| {
            WifiError::Unsupported("CoreWLAN / SystemConfiguration unavailable".to_string())
        })?;
        // SAFETY: Framework handles remain live for process lifetime and borrowed objects stay within autoreleasepool.
        objc2::rc::autoreleasepool(|_| unsafe {
            let iface = api.default_interface();
            if iface.is_null() {
                return Err(WifiError::Unsupported("no default CWInterface".to_string()));
            }
            if !api.msg0_bool(iface, c"powerOn") {
                return Err(WifiError::Disabled);
            }
            let scan_fn: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(api.objc_msg_send);
            let mut err: *mut c_void = ptr::null_mut();
            let set = scan_fn(
                iface,
                (api.sel_register_name)(c"scanForNetworksWithName:error:".as_ptr()),
                ptr::null_mut(),
                &mut err,
            );
            let mut cw_aps = Vec::new();
            if !set.is_null() {
                let arr = api.msg0_ptr(set, c"allObjects");
                if !arr.is_null() {
                    let count = api.msg0_isize(arr, c"count") as usize;
                    cw_aps.reserve(count);
                    for i in 0..count {
                        let net = api.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                        if let Some(ap) = api.parse_cw_network(net, i) {
                            cw_aps.push(ap);
                        }
                    }
                }
            }
            if cw_aps.is_empty() {
                cw_aps = api.read_cached_scan_results(iface);
            }
            let cw = api.read_cw_interface_reading(iface);
            Ok((cw, cw_aps))
        })
    }

    const SNAPSHOT_CACHE_TTL: Duration = Duration::from_secs(1);
    const IPCONFIG_CACHE_TTL: Duration = Duration::from_secs(5);
    const SP_AIRPORT_CACHE_TTL: Duration = Duration::from_secs(30);

    /// Event-driven native macOS Wi-Fi backend (`CoreWLAN` + `SCDynamicStore` + `ipconfig` + `system_profiler`).
    pub struct MacOsWifiBackend {
        api: Arc<CoreWlanApi>,
        cached_aps: Arc<Mutex<Vec<AccessPointInfo>>>,
        ipconfig_cache: Arc<Mutex<Option<(Instant, Option<IpconfigSummary>)>>>,
        sp_airport_cache: Arc<Mutex<Option<(Instant, Option<SpAirPortSnapshot>)>>>,
        snapshot_cache: Arc<Mutex<Option<(Instant, WifiState)>>>,
        subscribers: Arc<Mutex<Vec<mpsc::Sender<WifiEvent>>>>,
        scan_in_flight: Arc<AtomicBool>,
        sp_refresh_in_flight: Arc<AtomicBool>,
        sidecar_active: Arc<AtomicBool>,
    }

    impl MacOsWifiBackend {
        pub fn new() -> Result<Self, WifiError> {
            let api = CoreWlanApi::load().ok_or_else(|| {
                WifiError::Unsupported("CoreWLAN / SystemConfiguration unavailable".to_string())
            })?;
            Ok(Self {
                api: Arc::new(api),
                cached_aps: Arc::new(Mutex::new(Vec::new())),
                ipconfig_cache: Arc::new(Mutex::new(None)),
                sp_airport_cache: Arc::new(Mutex::new(None)),
                snapshot_cache: Arc::new(Mutex::new(None)),
                subscribers: Arc::new(Mutex::new(Vec::new())),
                scan_in_flight: Arc::new(AtomicBool::new(false)),
                sp_refresh_in_flight: Arc::new(AtomicBool::new(false)),
                sidecar_active: Arc::new(AtomicBool::new(false)),
            })
        }

        /// Opt out of background `system_profiler` CLI refreshes when wrapped by
        /// `SidecarWifiBackend`, which supplies authoritative unredacted SSIDs.
        pub fn set_sidecar_active(&self, active: bool) {
            self.sidecar_active.store(active, Ordering::Release);
        }

        /// Returns whether an external sidecar backend is currently wrapping this backend.
        pub fn is_sidecar_active(&self) -> bool {
            self.sidecar_active.load(Ordering::Acquire)
        }

        fn invalidate_caches(&self) {
            *self
                .ipconfig_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *self
                .sp_airport_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *self
                .snapshot_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }

        fn read_ipconfig_cached(&self, bsd_iface: &str, force: bool) -> Option<IpconfigSummary> {
            if !force {
                let guard = self
                    .ipconfig_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((ts, ref cached)) = *guard
                    && ts.elapsed() < IPCONFIG_CACHE_TTL
                {
                    return cached.clone();
                }
            }
            let fresh = run_ipconfig_getsummary(bsd_iface);
            *self
                .ipconfig_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), fresh.clone()));
            fresh
        }

        fn read_sp_airport_cached_nonblocking(&self) -> (Option<SpAirPortSnapshot>, bool) {
            let guard = self
                .sp_airport_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *guard {
                Some((ts, ref cached)) => (cached.clone(), ts.elapsed() >= SP_AIRPORT_CACHE_TTL),
                None => (None, true),
            }
        }

        fn read_saved_profiles_with_api(api: &CoreWlanApi) -> Vec<SavedProfile> {
            // SAFETY: The interface owns its configuration while the profile collection is enumerated.
            let (mut out, bsd_name) = unsafe {
                let iface = api.default_interface();
                if iface.is_null() {
                    return run_networksetup_preferred_networks("en0");
                }
                let bsd = api
                    .ns_string_to_rust(api.msg0_ptr(iface, c"interfaceName"))
                    .unwrap_or_else(|| "en0".to_string());
                let cfg = api.msg0_ptr(iface, c"configuration");
                if cfg.is_null() {
                    return run_networksetup_preferred_networks(&bsd);
                }
                let profiles_set = api.msg0_ptr(cfg, c"networkProfiles");
                if profiles_set.is_null() {
                    return run_networksetup_preferred_networks(&bsd);
                }
                let arr = api.msg0_ptr(profiles_set, c"array");
                if arr.is_null() {
                    return run_networksetup_preferred_networks(&bsd);
                }
                let count = api.msg0_isize(arr, c"count") as usize;
                let mut out = Vec::with_capacity(count);
                for i in 0..count {
                    let p = api.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                    if p.is_null() {
                        continue;
                    }
                    if let Some(ssid) = api
                        .ns_string_to_rust(api.msg0_ptr(p, c"ssid"))
                        .filter(|s| !is_redacted_wifi_value(s))
                    {
                        let sec = cw_security_to_wifi_security(api.msg0_isize(p, c"security"));
                        out.push(SavedProfile::new(ssid, sec));
                    }
                }
                (out, bsd)
            };
            if out.is_empty() {
                out = run_networksetup_preferred_networks(&bsd_name);
            }
            out
        }

        fn read_saved_profiles_inner(&self) -> Vec<SavedProfile> {
            Self::read_saved_profiles_with_api(&self.api)
        }

        /// Spawn a coalesced one-shot background refresh of `system_profiler SPAirPortDataType`
        /// so `snapshot()` never blocks the D-Bus poll loop for 3-6 seconds on macOS.
        fn spawn_sp_refresh(&self) {
            if self.sidecar_active.load(Ordering::Acquire) {
                return;
            }
            if self.sp_refresh_in_flight.swap(true, Ordering::AcqRel) {
                return;
            }
            let api = Arc::clone(&self.api);
            let cached_aps = Arc::clone(&self.cached_aps);
            let ipconfig_cache = Arc::clone(&self.ipconfig_cache);
            let sp_airport_cache = Arc::clone(&self.sp_airport_cache);
            let snapshot_cache = Arc::clone(&self.snapshot_cache);
            let subscribers = Arc::clone(&self.subscribers);
            let in_flight = Arc::clone(&self.sp_refresh_in_flight);
            let sidecar_active = Arc::clone(&self.sidecar_active);

            let spawned = thread::Builder::new()
                .name("wc-wifi-sp-refresh".to_string())
                .spawn(move || {
                    let _guard = FlagGuard(in_flight);
                    objc2::rc::autoreleasepool(|_| {
                        let sp = run_system_profiler_airport();
                        if sidecar_active.load(Ordering::Acquire) {
                            return;
                        }
                        *sp_airport_cache
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), sp.clone()));

                        // SAFETY: Framework handles remain live for process lifetime and borrowed objects stay within this autorelease pool.
                        let fresh_state = unsafe {
                            let iface = api.default_interface();
                            if iface.is_null() {
                                return;
                            }
                            let cw = api.read_cw_interface_reading(iface);
                            let bsd = cw.bsd_name.as_deref().unwrap_or("en0");
                            let ipconfig = run_ipconfig_getsummary(bsd);
                            *ipconfig_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some((Instant::now(), ipconfig.clone()));
                            let (connectivity, eth, vpn, wifi_is_primary) =
                                api.query_sc_connectivity(cw.bsd_name.as_deref());
                            let aps = cached_aps
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            let mut st = build_wifi_snapshot(
                                &cw,
                                ipconfig.as_ref(),
                                sp.as_ref(),
                                aps,
                                Self::read_saved_profiles_with_api(&api),
                                connectivity,
                                eth,
                                vpn,
                            );
                            st.wifi_is_primary = wifi_is_primary;
                            st
                        };
                        *cached_aps.lock().unwrap_or_else(|e| e.into_inner()) =
                            fresh_state.access_points.clone();
                        *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((Instant::now(), fresh_state.clone()));
                        broadcast_wifi_event(
                            &subscribers,
                            WifiEvent::StateChanged(Box::new(fresh_state)),
                        );
                    });
                });
            if spawned.is_err() {
                self.sp_refresh_in_flight.store(false, Ordering::Release);
            }
        }

        fn run_blocking_scan(
            api: &CoreWlanApi,
            cached_aps: &Mutex<Vec<AccessPointInfo>>,
            ipconfig_cache: &Mutex<Option<(Instant, Option<IpconfigSummary>)>>,
            sp_airport_cache: &Mutex<Option<(Instant, Option<SpAirPortSnapshot>)>>,
            snapshot_cache: &Mutex<Option<(Instant, WifiState)>>,
        ) -> Result<WifiState, WifiError> {
            // SAFETY: The live CoreWLAN interface receives a nullable SSID and writable NSError slot.
            unsafe {
                let iface = api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                if !api.msg0_bool(iface, c"powerOn") {
                    return Err(WifiError::Disabled);
                }

                let scan_fn: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> *mut c_void = std::mem::transmute(api.objc_msg_send);
                let mut err: *mut c_void = ptr::null_mut();
                let set = scan_fn(
                    iface,
                    (api.sel_register_name)(c"scanForNetworksWithName:error:".as_ptr()),
                    ptr::null_mut(),
                    &mut err,
                );
                let mut cw_aps = Vec::new();
                if !set.is_null() {
                    let arr = api.msg0_ptr(set, c"allObjects");
                    if !arr.is_null() {
                        let count = api.msg0_isize(arr, c"count") as usize;
                        cw_aps.reserve(count);
                        for i in 0..count {
                            let net = api.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                            if let Some(ap) = api.parse_cw_network(net, i) {
                                cw_aps.push(ap);
                            }
                        }
                    }
                }
                if cw_aps.is_empty() {
                    cw_aps = api.read_cached_scan_results(iface);
                }

                let all_redacted_or_empty = cw_aps
                    .iter()
                    .all(|ap| ap.ssid.starts_with("Hidden/Redacted Wi-Fi"));
                let sp = if all_redacted_or_empty {
                    let fresh = run_system_profiler_airport();
                    *sp_airport_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some((Instant::now(), fresh.clone()));
                    fresh
                } else {
                    None
                };

                let cw = api.read_cw_interface_reading(iface);
                let bsd = cw.bsd_name.as_deref().unwrap_or("en0");
                let ipconfig = run_ipconfig_getsummary(bsd);
                *ipconfig_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Instant::now(), ipconfig.clone()));
                let (connectivity, eth, vpn, wifi_is_primary) =
                    api.query_sc_connectivity(cw.bsd_name.as_deref());
                let mut st = build_wifi_snapshot(
                    &cw,
                    ipconfig.as_ref(),
                    sp.as_ref(),
                    cw_aps,
                    Self::read_saved_profiles_with_api(api),
                    connectivity,
                    eth,
                    vpn,
                );
                st.wifi_is_primary = wifi_is_primary;
                *cached_aps.lock().unwrap_or_else(|e| e.into_inner()) = st.access_points.clone();
                *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Instant::now(), st.clone()));
                Ok(st)
            }
        }
    }

    impl WifiBackend for MacOsWifiBackend {
        fn snapshot(&self) -> WifiState {
            {
                let guard = self
                    .snapshot_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((ts, ref cached)) = *guard
                    && ts.elapsed() < SNAPSHOT_CACHE_TTL
                {
                    return cached.clone();
                }
            }

            // SAFETY: The backend owns the framework table and copies borrowed device properties before returning.
            let state = objc2::rc::autoreleasepool(|_| unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    let (connectivity, eth, vpn, wifi_is_primary) =
                        self.api.query_sc_connectivity(None);
                    let mut st = WifiState {
                        wireless_enabled: false,
                        wireless_hardware_enabled: false,
                        connectivity,
                        ethernet_connected: eth,
                        wifi_is_primary,
                        tailscale_vpn_active: vpn,
                        ..WifiState::default()
                    };
                    st.recompute_derived_states();
                    st
                } else {
                    let cw = self.api.read_cw_interface_reading(iface);
                    let bsd = cw.bsd_name.as_deref().unwrap_or("en0");
                    let (connectivity, ethernet_connected, tailscale_vpn_active, wifi_is_primary) =
                        self.api.query_sc_connectivity(cw.bsd_name.as_deref());
                    let ipconfig = self.read_ipconfig_cached(bsd, false);

                    let mut aps = self
                        .cached_aps
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if aps.is_empty() && cw.power_on {
                        let from_cache = self.api.read_cached_scan_results(iface);
                        if !from_cache.is_empty() {
                            *self.cached_aps.lock().unwrap_or_else(|e| e.into_inner()) =
                                from_cache.clone();
                            aps = from_cache;
                        }
                    }

                    let ssid_redacted = cw
                        .ssid
                        .as_deref()
                        .is_none_or(is_redacted_wifi_value);
                    let sidecar_active = self.sidecar_active.load(Ordering::Acquire);
                    let sp = if !sidecar_active && cw.power_on && (ssid_redacted || aps.is_empty()) {
                        let (cached_sp, needs_refresh) = self.read_sp_airport_cached_nonblocking();
                        if needs_refresh {
                            self.spawn_sp_refresh();
                        }
                        cached_sp
                    } else {
                        None
                    };

                    let mut st = build_wifi_snapshot(
                        &cw,
                        ipconfig.as_ref(),
                        sp.as_ref(),
                        aps,
                        self.read_saved_profiles_inner(),
                        connectivity,
                        ethernet_connected,
                        tailscale_vpn_active,
                    );
                    st.wifi_is_primary = wifi_is_primary;
                    st
                }
            });
            *self
                .snapshot_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), state.clone()));
            state
        }

        fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
            self.invalidate_caches();
            objc2::rc::autoreleasepool(|_| {
                Self::run_blocking_scan(
                    &self.api,
                    &self.cached_aps,
                    &self.ipconfig_cache,
                    &self.sp_airport_cache,
                    &self.snapshot_cache,
                )
                .map(|st| st.access_points)
            })
        }

        fn request_scan_async(&self) -> Result<Option<Vec<AccessPointInfo>>, WifiError> {
            // Fast power check only; never block the D-Bus poll loop on a 4-12s Wi-Fi hardware scan.
            // SAFETY: The shared CoreWLAN interface is queried for powerOn synchronously.
            objc2::rc::autoreleasepool(|_| unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                if !self.api.msg0_bool(iface, c"powerOn") {
                    return Err(WifiError::Disabled);
                }
                Ok(())
            })?;
            if self.scan_in_flight.swap(true, Ordering::AcqRel) {
                return Ok(None);
            }
            let api = Arc::clone(&self.api);
            let cached_aps = Arc::clone(&self.cached_aps);
            let ipconfig_cache = Arc::clone(&self.ipconfig_cache);
            let sp_airport_cache = Arc::clone(&self.sp_airport_cache);
            let snapshot_cache = Arc::clone(&self.snapshot_cache);
            let subscribers = Arc::clone(&self.subscribers);
            let in_flight = Arc::clone(&self.scan_in_flight);

            let spawned = thread::Builder::new()
                .name("wc-wifi-scan".to_string())
                .spawn(move || {
                    let _guard = FlagGuard(in_flight);
                    objc2::rc::autoreleasepool(|_| {
                        if let Ok(st) = Self::run_blocking_scan(
                            &api,
                            &cached_aps,
                            &ipconfig_cache,
                            &sp_airport_cache,
                            &snapshot_cache,
                        ) {
                            let aps = st.access_points.clone();
                            broadcast_wifi_event(&subscribers, WifiEvent::StateChanged(Box::new(st)));
                            broadcast_wifi_event(&subscribers, WifiEvent::ScanCompleted(aps));
                        }
                    });
                });
            if let Err(e) = spawned {
                self.scan_in_flight.store(false, Ordering::Release);
                return Err(WifiError::Backend(format!("spawn wifi scan thread: {e}")));
            }
            Ok(None)
        }

        fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError> {
            if std::env::var_os("WC_DISABLE_LIVE_RADIO_TOGGLE").is_some() {
                return Err(WifiError::PermissionDenied(
                    "live Wi-Fi radio toggle disabled via WC_DISABLE_LIVE_RADIO_TOGGLE".to_string(),
                ));
            }
            // SAFETY: The interface receives a BOOL and writable NSError output with the setPower:error: ABI.
            objc2::rc::autoreleasepool(|_| unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                let set_power: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    i8,
                    *mut *mut c_void,
                ) -> i8 = std::mem::transmute(self.api.objc_msg_send);
                let mut err: *mut c_void = ptr::null_mut();
                let ok = set_power(
                    iface,
                    (self.api.sel_register_name)(c"setPower:error:".as_ptr()),
                    i8::from(enabled),
                    &mut err,
                ) != 0;
                if ok {
                    self.invalidate_caches();
                    if !enabled {
                        self.cached_aps
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                    }
                    Ok(enabled)
                } else {
                    Err(WifiError::Backend(
                        "CWInterface setPower:error: failed".to_string(),
                    ))
                }
            })
        }

        fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError> {
            // SAFETY: The chosen CWNetwork and password remain live until the association selector returns.
            objc2::rc::autoreleasepool(|_| unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                if !self.api.msg0_bool(iface, c"powerOn") {
                    return Err(WifiError::Disabled);
                }
                let ns_ssid = self.api.make_ns_string(ssid);
                let scan_fn: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> *mut c_void = std::mem::transmute(self.api.objc_msg_send);
                let mut err: *mut c_void = ptr::null_mut();
                let set = scan_fn(
                    iface,
                    (self.api.sel_register_name)(c"scanForNetworksWithName:error:".as_ptr()),
                    ns_ssid,
                    &mut err,
                );
                if set.is_null() {
                    return Err(WifiError::NotFound(ssid.to_string()));
                }
                let net = self.api.msg0_ptr(set, c"anyObject");
                if net.is_null() {
                    return Err(WifiError::NotFound(ssid.to_string()));
                }
                // Passing nil lets CoreWLAN resolve saved passwords from macOS Keychain.
                let ns_pw = match password {
                    Some(pw) => self.api.make_ns_string(pw),
                    None => ptr::null_mut(),
                };
                let assoc_fn: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> i8 = std::mem::transmute(self.api.objc_msg_send);
                let ok = assoc_fn(
                    iface,
                    (self.api.sel_register_name)(
                        c"associateToNetwork:password:error:".as_ptr(),
                    ),
                    net,
                    ns_pw,
                    &mut err,
                ) != 0;
                if !ok {
                    return Err(WifiError::AuthFailed(ssid.to_string()));
                }
                self.invalidate_caches();
                Ok(self.snapshot())
            })
        }

        fn disassociate(&self) -> Result<WifiState, WifiError> {
            // SAFETY: The borrowed CWInterface implements the no-argument disassociate selector.
            objc2::rc::autoreleasepool(|_| unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                self.api.msg0_void(iface, c"disassociate");
                self.invalidate_caches();
                Ok(self.snapshot())
            })
        }

        fn saved_profiles(&self) -> Vec<SavedProfile> {
            objc2::rc::autoreleasepool(|_| self.read_saved_profiles_inner())
        }

        fn check_connectivity(&self) -> NetworkConnectivity {
            // SAFETY: The interface and framework table remain live through the synchronous store query.
            objc2::rc::autoreleasepool(|_| unsafe {
                let iface = self.api.default_interface();
                let bsd = if iface.is_null() {
                    None
                } else {
                    self.api
                        .ns_string_to_rust(self.api.msg0_ptr(iface, c"interfaceName"))
                };
                self.api.query_sc_connectivity(bsd.as_deref()).0
            })
        }

        fn start_observing(
            &self,
            tx: mpsc::Sender<WifiEvent>,
        ) -> Result<WifiObserverGuard, WifiError> {
            self.subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(tx.clone());
            let api = Arc::clone(&self.api);
            let cached_aps = Arc::clone(&self.cached_aps);
            let snapshot_cache = Arc::clone(&self.snapshot_cache);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let rl_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
            let rl_slot_bg = Arc::clone(&rl_slot);
            let api_stop = Arc::clone(&self.api);

            thread::Builder::new()
                .name("wc-wifi-observer".to_string())
                // SAFETY: The observer thread owns the context and registrations until its run loop stops.
                .spawn(move || objc2::rc::autoreleasepool(|_| unsafe {
                    let iface = api.default_interface();
                    let wifi_bsd_name = if iface.is_null() {
                        None
                    } else {
                        api.ns_string_to_rust(api.msg0_ptr(iface, c"interfaceName"))
                    };

                    let initial_strength = if iface.is_null() {
                        None
                    } else {
                        let rssi = api.msg0_isize(iface, c"rssiValue") as i32;
                        (rssi < 0).then(|| rssi_to_strength(rssi))
                    };
                    let ctx = Box::new(ObserverCtx {
                        api: Arc::clone(&api),
                        tx,
                        wifi_bsd_name,
                        cached_aps,
                        snapshot_cache,
                        last_link_strength: Mutex::new(initial_strength),
                    });
                    let ctx_ptr = Box::into_raw(ctx);

                    // 1. Register dynamic ObjC CWEventDelegate subclass once.
                    let delegate_cls_name = c"WcCoreWlanEventDelegate";
                    let mut cls = (api.objc_get_class)(delegate_cls_name.as_ptr());
                    if cls.is_null() {
                        let ns_object = (api.objc_get_class)(c"NSObject".as_ptr());
                        cls = (api.objc_allocate_class_pair)(
                            ns_object,
                            delegate_cls_name.as_ptr(),
                            0,
                        );
                        if !cls.is_null() {
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(
                                    c"powerStateDidChangeForWiFiInterfaceWithName:".as_ptr(),
                                ),
                                cw_delegate_power_changed as *const c_void,
                                c"v@:@".as_ptr(),
                            );
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(
                                    c"ssidDidChangeForWiFiInterfaceWithName:".as_ptr(),
                                ),
                                cw_delegate_ssid_changed as *const c_void,
                                c"v@:@".as_ptr(),
                            );
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(
                                    c"bssidDidChangeForWiFiInterfaceWithName:".as_ptr(),
                                ),
                                cw_delegate_bssid_changed as *const c_void,
                                c"v@:@".as_ptr(),
                            );
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(
                                    c"linkQualityDidChangeForWiFiInterfaceWithName:rssi:transmitRate:".as_ptr(),
                                ),
                                cw_delegate_link_quality_changed as *const c_void,
                                c"v@:@qd".as_ptr(),
                            );
                            (api.objc_register_class_pair)(cls);
                        }
                    }

                    let client = api.shared_wifi_client();
                    let mut delegate_obj: *mut c_void = ptr::null_mut();
                    if !cls.is_null() && !client.is_null() {
                        delegate_obj = api.msg0_ptr(api.msg0_ptr(cls, c"alloc"), c"init");
                        if !delegate_obj.is_null() {
                            // OBJC_ASSOCIATION_ASSIGN = 0
                            (api.objc_set_associated_object)(
                                delegate_obj,
                                (&raw const DELEGATE_CTX_KEY).cast(),
                                ctx_ptr.cast(),
                                0,
                            );
                            let _ = api.msg1_ptr(client, c"setDelegate:", delegate_obj);
                            let start_mon: unsafe extern "C" fn(
                                *mut c_void,
                                *mut c_void,
                                isize,
                                *mut *mut c_void,
                            ) -> i8 = std::mem::transmute(api.objc_msg_send);
                            let mut err: *mut c_void = ptr::null_mut();
                            for ev in [
                                CW_EVENT_POWER_DID_CHANGE,
                                CW_EVENT_SSID_DID_CHANGE,
                                CW_EVENT_BSSID_DID_CHANGE,
                                CW_EVENT_LINK_DID_CHANGE,
                                CW_EVENT_LINK_QUALITY_DID_CHANGE,
                            ] {
                                let _ = start_mon(
                                    client,
                                    (api.sel_register_name)(
                                        c"startMonitoringEventWithType:error:".as_ptr(),
                                    ),
                                    ev,
                                    &mut err,
                                );
                            }
                        }
                    }

                    // 2. Attach SCDynamicStore notification run-loop source (0 Hz polling).
                    let mut sc_ctx = SCDynamicStoreContext {
                        version: 0,
                        info: ctx_ptr.cast(),
                        retain: None,
                        release: None,
                        copy_description: None,
                    };
                    let store_name = api.cf_str("waycompose-wifi-observer");
                    let store = (api.sc_store_create)(
                        ptr::null(),
                        store_name,
                        Some(sc_store_callback),
                        &mut sc_ctx,
                    );
                    if !store_name.is_null() {
                        (api.cf_release)(store_name);
                    }

                    let rl = (api.cf_run_loop_get_current)();
                    *rl_slot_bg.lock().unwrap_or_else(|e| e.into_inner()) = rl as usize;

                    let mut rl_source: CFRunLoopSourceRef = ptr::null_mut();
                    if !store.is_null() {
                        let k_v4 = api.cf_str("State:/Network/Global/IPv4");
                        let k_v6 = api.cf_str("State:/Network/Global/IPv6");
                        let keys_raw = [k_v4, k_v6];
                        let keys_arr = (api.cf_array_create)(
                            ptr::null(),
                            keys_raw.as_ptr(),
                            2,
                            api.k_cf_type_array_callbacks,
                        );
                        let pat = api.cf_str("State:/Network/Interface/[^/]+/(IPv4|IPv6|Link)");
                        let pats_raw = [pat];
                        let pats_arr = (api.cf_array_create)(
                            ptr::null(),
                            pats_raw.as_ptr(),
                            1,
                            api.k_cf_type_array_callbacks,
                        );
                        let _ = (api.sc_store_set_notification_keys)(store, keys_arr, pats_arr);
                        rl_source = (api.sc_store_create_run_loop_source)(ptr::null(), store, 0);
                        if !rl_source.is_null() {
                            (api.cf_run_loop_add_source)(
                                rl,
                                rl_source,
                                api.k_cf_run_loop_default_mode,
                            );
                        }
                        if !keys_arr.is_null() {
                            (api.cf_release)(keys_arr);
                        }
                        if !pats_arr.is_null() {
                            (api.cf_release)(pats_arr);
                        }
                        if !k_v4.is_null() {
                            (api.cf_release)(k_v4);
                        }
                        if !k_v6.is_null() {
                            (api.cf_release)(k_v6);
                        }
                        if !pat.is_null() {
                            (api.cf_release)(pat);
                        }
                    }

                    // 3. Optional NWPathMonitor initialization (kept alive until stop).
                    let mut nw_mon: NwPathMonitorRef = ptr::null_mut();
                    if let (Some(create), Some(set_q), Some(start), Some(q_create)) = (
                        api.nw_path_monitor_create,
                        api.nw_path_monitor_set_queue,
                        api.nw_path_monitor_start,
                        api.dispatch_queue_create,
                    ) {
                        nw_mon = create();
                        if !nw_mon.is_null() {
                            let q = q_create(c"org.waycompose.wifi.nwpath".as_ptr(), ptr::null());
                            if !q.is_null() {
                                set_q(nw_mon, q);
                                if let Some(rel_q) = api.dispatch_release {
                                    rel_q(q);
                                }
                                start(nw_mon);
                            }
                        }
                    }

                    // Block cleanly at 0 Hz until CFRunLoopStop is called on guard drop.
                    (api.cf_run_loop_run)();

                    if !nw_mon.is_null() {
                        if let Some(cancel) = api.nw_path_monitor_cancel {
                            cancel(nw_mon);
                        }
                        if let Some(rel) = api.nw_release {
                            rel(nw_mon);
                        }
                    }
                    if !client.is_null() && !delegate_obj.is_null() {
                        let _ = api.msg1_ptr(client, c"setDelegate:", ptr::null_mut());
                        api.msg0_void(delegate_obj, c"release");
                    }
                    if !rl_source.is_null() {
                        (api.cf_release)(rl_source);
                    }
                    if !store.is_null() {
                        (api.cf_release)(store);
                    }
                    drop(Box::from_raw(ctx_ptr));
                }))
                .map_err(|e| WifiError::Backend(format!("spawn wifi observer thread: {e}")))?;

            Ok(WifiObserverGuard::new(
                stop_flag,
                Box::new(move || {
                    let rl = *rl_slot.lock().unwrap_or_else(|e| e.into_inner());
                    if rl != 0 {
                        // SAFETY: The observer publishes the run loop while it is live and CFRunLoopStop is thread-safe.
                        unsafe {
                            (api_stop.cf_run_loop_stop)(rl as CFRunLoopRef);
                        }
                    }
                }),
            ))
        }
    }

    #[allow(dead_code)]
    fn _nw_path_connectivity(api: &CoreWlanApi, path: NwPathRef) -> (NetworkConnectivity, bool, bool) {
        let (Some(get_st), Some(uses_type)) =
            (api.nw_path_get_status, api.nw_path_uses_interface_type)
        else {
            return (NetworkConnectivity::Unknown, false, false);
        };
        // SAFETY: The caller lends an nw_path and both resolved getters use the Network framework ABI.
        unsafe {
            let satisfied = get_st(path) == NW_PATH_STATUS_SATISFIED;
            let wired = uses_type(path, NW_INTERFACE_TYPE_WIRED);
            let vpn = uses_type(path, NW_INTERFACE_TYPE_OTHER);
            let conn = if satisfied {
                NetworkConnectivity::Full
            } else {
                NetworkConnectivity::None
            };
            (conn, wired, vpn)
        }
    }
}

// --------------------------------------------------- Pure-Rust D-Bus v1 codec ---

pub const MSG_TYPE_METHOD_CALL: u8 = 1;
pub const MSG_TYPE_METHOD_RETURN: u8 = 2;
pub const MSG_TYPE_ERROR: u8 = 3;
pub const MSG_TYPE_SIGNAL: u8 = 4;

const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbusEndian {
    Little,
    Big,
}

impl DbusEndian {
    fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid D-Bus endian byte 0x{b:02x}"),
            )),
        }
    }

    const fn to_byte(self) -> u8 {
        match self {
            Self::Little => b'l',
            Self::Big => b'B',
        }
    }

    fn u32_from_bytes(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }

    fn u32_to_bytes(self, v: u32) -> [u8; 4] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    fn i64_from_bytes(self, b: [u8; 8]) -> i64 {
        match self {
            Self::Little => i64::from_le_bytes(b),
            Self::Big => i64::from_be_bytes(b),
        }
    }

    fn i64_to_bytes(self, v: i64) -> [u8; 8] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    fn u64_from_bytes(self, b: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(b),
            Self::Big => u64::from_be_bytes(b),
        }
    }

    fn u64_to_bytes(self, v: u64) -> [u8; 8] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    fn f64_from_bytes(self, b: [u8; 8]) -> f64 {
        match self {
            Self::Little => f64::from_le_bytes(b),
            Self::Big => f64::from_be_bytes(b),
        }
    }

    fn f64_to_bytes(self, v: f64) -> [u8; 8] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }
}

#[inline]
const fn align_up(pos: usize, align: usize) -> usize {
    (pos + align - 1) & !(align - 1)
}

#[derive(Clone, Debug)]
pub struct DbusWriter {
    buf: Vec<u8>,
    endian: DbusEndian,
}

impl DbusWriter {
    pub fn new_le() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            endian: DbusEndian::Little,
        }
    }

    fn align(&mut self, align: usize) {
        let target = align_up(self.buf.len(), align);
        self.buf.resize(target, 0);
    }

    pub fn align_to(&mut self, align: usize) {
        self.align(align);
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&self.endian.u32_to_bytes(v));
    }

    pub fn put_i64(&mut self, v: i64) {
        self.align(8);
        self.buf.extend_from_slice(&self.endian.i64_to_bytes(v));
    }

    pub fn put_u64(&mut self, v: u64) {
        self.align(8);
        self.buf.extend_from_slice(&self.endian.u64_to_bytes(v));
    }

    pub fn put_f64(&mut self, v: f64) {
        self.align(8);
        self.buf.extend_from_slice(&self.endian.f64_to_bytes(v));
    }

    pub fn put_bool(&mut self, v: bool) {
        self.put_u32(u32::from(v));
    }

    pub fn put_str(&mut self, s: &str) {
        self.put_u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    pub fn put_obj_path(&mut self, p: &str) {
        self.put_str(p);
    }

    pub fn put_sig(&mut self, sig: &str) {
        self.put_u8(sig.len() as u8);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn put_array<F>(&mut self, elem_align: usize, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&[0u8; 4]);
        self.align(elem_align);
        let start = self.buf.len();
        f(self);
        // The callback can replace the writer, invalidating the reserved length field.
        if let Some(byte_len) = self.buf.len().checked_sub(start)
            && let Some(field) = self.buf.get_mut(len_pos..len_pos + 4)
        {
            field.copy_from_slice(&self.endian.u32_to_bytes(byte_len as u32));
        }
    }

    pub fn put_dict_entry_sv<F>(&mut self, key: &str, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(8);
        self.put_str(key);
        f(self);
    }

    pub fn put_variant_u8(&mut self, v: u8) {
        self.put_sig("y");
        self.put_u8(v);
    }

    // libnm derives NMDevice.state from the first member of StateReason.
    fn put_state_reason(&mut self, state: NmDeviceState) {
        self.put_sig("(uu)");
        self.align(8);
        self.put_u32(state.as_u32());
        self.put_u32(0);
    }

    pub fn put_variant_bool(&mut self, v: bool) {
        self.put_sig("b");
        self.put_bool(v);
    }

    pub fn put_variant_u32(&mut self, v: u32) {
        self.put_sig("u");
        self.put_u32(v);
    }

    pub fn put_variant_i32(&mut self, v: i32) {
        self.put_sig("i");
        self.put_u32(v as u32);
    }

    pub fn put_variant_i64(&mut self, v: i64) {
        self.put_sig("x");
        self.put_i64(v);
    }

    pub fn put_variant_u64(&mut self, v: u64) {
        self.put_sig("t");
        self.put_u64(v);
    }

    pub fn put_variant_f64(&mut self, v: f64) {
        self.put_sig("d");
        self.put_f64(v);
    }

    pub fn put_variant_u64_pair(&mut self, a: u64, b: u64) {
        self.put_sig("(tt)");
        self.align(8);
        self.put_u64(a);
        self.put_u64(b);
    }

    pub fn put_variant_u32_array(&mut self, items: &[u32]) {
        self.put_sig("au");
        self.put_array(4, |w| {
            for &v in items {
                w.put_u32(v);
            }
        });
    }

    pub fn put_variant_empty_dict(&mut self) {
        self.put_sig("a{sv}");
        self.put_array(8, |_| {});
    }

    pub fn put_variant_str_array(&mut self, items: &[String]) {
        self.put_sig("as");
        self.put_array(4, |w| {
            for s in items {
                w.put_str(s);
            }
        });
    }

    pub fn put_variant_str(&mut self, s: &str) {
        self.put_sig("s");
        self.put_str(s);
    }

    pub fn put_variant_obj_path(&mut self, p: &str) {
        self.put_sig("o");
        self.put_obj_path(p);
    }

    pub fn put_variant_bytes(&mut self, bytes: &[u8]) {
        self.put_sig("ay");
        self.put_bytes(bytes);
    }

    pub fn put_variant_obj_path_array(&mut self, paths: &[String]) {
        self.put_sig("ao");
        self.put_array(4, |w| {
            for p in paths {
                w.put_obj_path(p);
            }
        });
    }

    fn put_header_field(&mut self, code: u8, sig: &str, f: impl FnOnce(&mut Self)) {
        self.align(8);
        self.put_u8(code);
        self.put_sig(sig);
        f(self);
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct DbusReader<'a> {
    buf: &'a [u8],
    pos: usize,
    endian: DbusEndian,
}

impl<'a> DbusReader<'a> {
    pub fn new(buf: &'a [u8], endian: DbusEndian) -> Self {
        Self {
            buf,
            pos: 0,
            endian,
        }
    }

    fn align(&mut self, align: usize) -> io::Result<()> {
        let target = align_up(self.pos, align);
        if target > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus alignment padding",
            ));
        }
        self.pos = target;
        Ok(())
    }

    pub fn align_to(&mut self, align: usize) -> io::Result<()> {
        self.align(align)
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus payload",
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn get_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn get_u32(&mut self) -> io::Result<u32> {
        self.align(4)?;
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(self.endian.u32_from_bytes(b))
    }

    pub fn get_u64(&mut self) -> io::Result<u64> {
        self.align(8)?;
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(self.endian.u64_from_bytes(b))
    }

    pub fn get_f64(&mut self) -> io::Result<f64> {
        self.align(8)?;
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(self.endian.f64_from_bytes(b))
    }

    pub fn get_bool(&mut self) -> io::Result<bool> {
        Ok(self.get_u32()? != 0)
    }

    pub fn get_str(&mut self) -> io::Result<String> {
        let len = self.get_u32()? as usize;
        let bytes = self.take(len)?;
        let nul = self.get_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus string missing NUL",
            ));
        }
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn get_bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.get_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    pub fn get_sig(&mut self) -> io::Result<String> {
        let len = self.get_u8()? as usize;
        let bytes = self.take(len)?;
        let nul = self.get_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus signature missing NUL",
            ));
        }
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn read_array<T, F>(&mut self, elem_align: usize, mut f: F) -> io::Result<Vec<T>>
    where
        F: FnMut(&mut Self) -> io::Result<T>,
    {
        let byte_len = self.get_u32()? as usize;
        self.align(elem_align)?;
        let end = self.pos.checked_add(byte_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "D-Bus array length overflow")
        })?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus array",
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(f(self)?);
        }
        Ok(out)
    }

    /// Read a D-Bus variant value into a dynamic [`DbusVal`].
    pub fn get_variant(&mut self) -> io::Result<DbusVal> {
        let sig = self.get_sig()?;
        self.get_typed(&sig)
    }

    fn get_typed(&mut self, sig: &str) -> io::Result<DbusVal> {
        match sig {
            "y" => Ok(DbusVal::Byte(self.get_u8()?)),
            "b" => Ok(DbusVal::Bool(self.get_bool()?)),
            "u" | "h" => Ok(DbusVal::U32(self.get_u32()?)),
            "(uu)" => {
                self.align(8)?;
                Ok(DbusVal::U32Pair(self.get_u32()?, self.get_u32()?))
            }
            "i" => Ok(DbusVal::I32(self.get_u32()? as i32)),
            "s" => Ok(DbusVal::Str(self.get_str()?)),
            "o" => Ok(DbusVal::ObjPath(self.get_str()?)),
            "ay" => Ok(DbusVal::Bytes(self.get_bytes()?)),
            "ao" => Ok(DbusVal::ObjPaths(self.read_array(4, |r| r.get_str())?)),
            "as" => Ok(DbusVal::Strings(self.read_array(4, |r| r.get_str())?)),
            "au" => {
                let _ = self.read_array(4, |r| r.get_u32())?;
                Ok(DbusVal::Ignored)
            }
            "aau" => {
                let _ = self.read_array(4, |r| r.read_array(4, |r2| r2.get_u32()))?;
                Ok(DbusVal::Ignored)
            }
            "aa{sv}" => {
                let dicts = self.read_array(4, |r| {
                    let entries = r.read_array(8, |r2| {
                        r2.align(8)?;
                        let k = r2.get_str()?;
                        let v = r2.get_variant()?;
                        Ok((k, v))
                    })?;
                    Ok(entries.into_iter().collect())
                })?;
                Ok(DbusVal::DictList(dicts))
            }
            "a{sv}" => {
                let entries = self.read_array(8, |r| {
                    r.align(8)?;
                    let k = r.get_str()?;
                    let v = r.get_variant()?;
                    Ok((k, v))
                })?;
                Ok(DbusVal::Dict(entries.into_iter().collect()))
            }
            "n" | "q" => {
                self.align(2)?;
                let _ = self.take(2)?;
                Ok(DbusVal::Ignored)
            }
            "x" => {
                self.align(8)?;
                let b: [u8; 8] = self
                    .take(8)?
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                Ok(DbusVal::I64(self.endian.i64_from_bytes(b)))
            }
            "t" | "d" => {
                self.align(8)?;
                let _ = self.take(8)?;
                Ok(DbusVal::Ignored)
            }
            "g" => {
                let _ = self.get_sig()?;
                Ok(DbusVal::Ignored)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported D-Bus signature '{sig}'"),
            )),
        }
    }

    /// Read a nested `a{sa{sv}}` connection settings dictionary.
    pub fn get_nested_settings(&mut self) -> io::Result<BTreeMap<String, BTreeMap<String, DbusVal>>> {
        let sections = self.read_array(8, |r| {
            r.align(8)?;
            let sec_name = r.get_str()?;
            let entries = r.read_array(8, |r2| {
                r2.align(8)?;
                let k = r2.get_str()?;
                let v = r2.get_variant()?;
                Ok((k, v))
            })?;
            Ok((sec_name, entries.into_iter().collect()))
        })?;
        Ok(sections.into_iter().collect())
    }
}

/// Dynamic D-Bus variant payload for parsing `Set` and `AddAndActivateConnection`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbusVal {
    Byte(u8),
    Bool(bool),
    U32(u32),
    U32Pair(u32, u32),
    I32(i32),
    I64(i64),
    Str(String),
    ObjPath(String),
    Bytes(Vec<u8>),
    Strings(Vec<String>),
    ObjPaths(Vec<String>),
    Dict(BTreeMap<String, DbusVal>),
    DictList(Vec<BTreeMap<String, DbusVal>>),
    Ignored,
}

/// Decoded D-Bus v1 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbusMessage {
    pub endian: DbusEndian,
    pub msg_type: u8,
    pub flags: u8,
    pub serial: u32,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    pub signature: Option<String>,
    pub body: Vec<u8>,
}

impl DbusMessage {
    pub fn method_call(
        serial: u32,
        path: &str,
        interface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(interface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(NM_SERVICE.to_string()),
            sender: Some(":1.42".to_string()),
            signature: signature.map(str::to_string),
            body,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = DbusWriter::new_le();
        w.put_u8(DbusEndian::Little.to_byte());
        w.put_u8(self.msg_type);
        w.put_u8(self.flags);
        w.put_u8(1);
        w.put_u32(self.body.len() as u32);
        w.put_u32(self.serial);

        w.put_array(8, |w| {
            if let Some(ref p) = self.path {
                w.put_header_field(FIELD_PATH, "o", |w| w.put_obj_path(p));
            }
            if let Some(ref iface) = self.interface {
                w.put_header_field(FIELD_INTERFACE, "s", |w| w.put_str(iface));
            }
            if let Some(ref m) = self.member {
                w.put_header_field(FIELD_MEMBER, "s", |w| w.put_str(m));
            }
            if let Some(ref e) = self.error_name {
                w.put_header_field(FIELD_ERROR_NAME, "s", |w| w.put_str(e));
            }
            if let Some(rs) = self.reply_serial {
                w.put_header_field(FIELD_REPLY_SERIAL, "u", |w| w.put_u32(rs));
            }
            if let Some(ref d) = self.destination {
                w.put_header_field(FIELD_DESTINATION, "s", |w| w.put_str(d));
            }
            if let Some(ref s) = self.sender {
                w.put_header_field(FIELD_SENDER, "s", |w| w.put_str(s));
            }
            if let Some(ref sig) = self.signature {
                w.put_header_field(FIELD_SIGNATURE, "g", |w| w.put_sig(sig));
            }
        });
        w.align(8);
        w.buf.extend_from_slice(&self.body);
        w.finish()
    }

    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "D-Bus header shorter than 16 bytes",
            ));
        }
        let endian = DbusEndian::from_byte(raw[0])?;
        let msg_type = raw[1];
        let flags = raw[2];
        let body_len = endian.u32_from_bytes(
            raw[4..8]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ) as usize;
        let serial = endian.u32_from_bytes(
            raw[8..12]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let fields_len = endian.u32_from_bytes(
            raw[12..16]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ) as usize;
        let fields_end = 16 + fields_len;
        let body_start = align_up(fields_end, 8);
        let total = body_start + body_len;
        if raw.len() < total {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus message body",
            ));
        }

        let mut r = DbusReader::new(&raw[16..fields_end], endian);
        let mut path = None;
        let mut interface = None;
        let mut member = None;
        let mut error_name = None;
        let mut reply_serial = None;
        let mut destination = None;
        let mut sender = None;
        let mut signature = None;

        while r.pos < fields_len {
            r.align(8)?;
            if r.pos >= fields_len {
                break;
            }
            let code = r.get_u8()?;
            let sig = r.get_sig()?;
            match code {
                FIELD_PATH => path = Some(r.get_str()?),
                FIELD_INTERFACE => interface = Some(r.get_str()?),
                FIELD_MEMBER => member = Some(r.get_str()?),
                FIELD_ERROR_NAME => error_name = Some(r.get_str()?),
                FIELD_REPLY_SERIAL => reply_serial = Some(r.get_u32()?),
                FIELD_DESTINATION => destination = Some(r.get_str()?),
                FIELD_SENDER => sender = Some(r.get_str()?),
                FIELD_SIGNATURE => signature = Some(r.get_sig()?),
                _ => {
                    let _ = r.get_typed(&sig)?;
                }
            }
        }

        Ok(Self {
            endian,
            msg_type,
            flags,
            serial,
            path,
            interface,
            member,
            error_name,
            reply_serial,
            destination,
            sender,
            signature,
            body: raw[body_start..total].to_vec(),
        })
    }
}

/// Synthesize a D-Bus `ERROR` wire frame for a raw `METHOD_CALL` frame whose full decode failed,
/// ensuring the caller receives an immediate error instead of hanging for the 25-second D-Bus timeout.
pub fn error_reply_for_raw_call(raw: &[u8], err_name: &str, text: &str) -> Option<Vec<u8>> {
    if raw.len() < 16 || raw[1] != MSG_TYPE_METHOD_CALL || (raw[2] & FLAG_NO_REPLY_EXPECTED) != 0 {
        return None;
    }
    let endian = DbusEndian::from_byte(raw[0]).ok()?;
    let serial = endian.u32_from_bytes(raw[8..12].try_into().ok()?);
    let fields_len = endian.u32_from_bytes(raw[12..16].try_into().ok()?) as usize;
    let mut destination = None;
    if let Some(fields_slice) = raw.get(16..16 + fields_len) {
        let mut r = DbusReader::new(fields_slice, endian);
        while r.pos < fields_slice.len() {
            if r.align(8).is_err() || r.pos >= fields_slice.len() {
                break;
            }
            let Ok(code) = r.get_u8() else {
                break;
            };
            let Ok(sig) = r.get_sig() else {
                break;
            };
            if code == FIELD_SENDER {
                destination = r.get_str().ok();
                break;
            }
            if r.get_typed(&sig).is_err() {
                break;
            }
        }
    }
    let mut w = DbusWriter::new_le();
    w.put_str(text);
    let reply = DbusMessage {
        endian: DbusEndian::Little,
        msg_type: MSG_TYPE_ERROR,
        flags: 0,
        serial: serial.wrapping_add(1).max(1),
        path: None,
        interface: None,
        member: None,
        error_name: Some(err_name.to_string()),
        reply_serial: Some(serial),
        destination,
        sender: None,
        signature: Some("s".to_string()),
        body: w.finish(),
    };
    Some(reply.encode())
}

// ----------------------------------------- NetworkManager D-Bus service ---

enum SettingsConnKind<'a> {
    Wifi(&'a SavedProfile),
    Ethernet { id: &'static str, uuid: String },
    TailscaleVpn { id: &'static str, uuid: String },
}

/// Pure-Rust `org.freedesktop.NetworkManager` D-Bus service backed by any [`WifiBackend`].
pub struct NetworkManagerService<B: WifiBackend> {
    backend: Arc<B>,
    state: WifiState,
    next_serial: u32,
    next_ap_id: u32,
    next_settings_id: u32,
    next_active_id: u32,
    /// Map BSSID (or SSID fallback) -> `/org/freedesktop/NetworkManager/AccessPoint/<N>`.
    ap_paths: BTreeMap<String, String>,
    /// Short-lived tombstones for recently removed AccessPoint paths so concurrent
    /// `Properties.Get`/`GetAll` enumeration never fails with `UnknownObject`.
    retired_aps: BTreeMap<String, (AccessPointInfo, Instant)>,
    /// Map saved Wi-Fi profile UUID -> `/org/freedesktop/NetworkManager/Settings/<N>`.
    settings_paths: BTreeMap<String, String>,
    /// Settings.Connection object path for active Wired Ethernet (if connected).
    eth_settings_path: Option<String>,
    /// Settings.Connection object path for active Tailscale/VPN (if connected).
    vpn_settings_path: Option<String>,
    /// Active Wi-Fi connection object path (if connected).
    active_wifi_conn_path: Option<String>,
    /// Active Ethernet connection object path (if connected).
    active_eth_conn_path: Option<String>,
    /// Active Tailscale/VPN connection object path (if connected).
    active_vpn_conn_path: Option<String>,
    /// Whether `/org/freedesktop/NetworkManager/IP4Config/1` is currently published.
    ip4_config_published: bool,
    /// Monotonic scan timestamp exposed as `Device.Wireless.LastScan`.
    last_scan_ms: i64,
    /// Writable `org.freedesktop.NetworkManager.NetworkingEnabled` state (Airplane Mode).
    networking_enabled: bool,
    /// Last known Bluetooth soft-block bit persisted alongside Wi-Fi in the rfkill state file.
    bluetooth_soft_blocked: bool,
    /// Shared rfkill JSON state file path (`WC_RFKILL_STATE_FILE`).
    rfkill_state_path: Option<PathBuf>,
    /// Last `updated_ms` observed or written in `rfkill_state_path`.
    last_rfkill_updated_ms: u64,
    /// Optional dry-run override for unit tests (`None` reads `WC_HEADLESS_TEST` / `WC_RFKILL_DRY_RUN`).
    rfkill_dry_run_override: Option<bool>,
    /// Optional host Bluetooth power toggle callback invoked when Airplane Mode (`Enable(bool)`) changes.
    bt_power_hook: Option<Arc<dyn Fn(bool) -> io::Result<()> + Send + Sync>>,
}

impl<B: WifiBackend> NetworkManagerService<B> {
    pub fn new(backend: Arc<B>) -> Self {
        let state = backend.snapshot();
        let rfkill_state_path = std::env::var_os(RFKILL_STATE_FILE_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| (!cfg!(test)).then(rfkill_state_file_path));
        let mut svc = Self {
            backend,
            state: WifiState::default(),
            next_serial: 1,
            next_ap_id: 1,
            next_settings_id: 1,
            next_active_id: 1,
            ap_paths: BTreeMap::new(),
            retired_aps: BTreeMap::new(),
            settings_paths: BTreeMap::new(),
            eth_settings_path: None,
            vpn_settings_path: None,
            active_wifi_conn_path: None,
            active_eth_conn_path: None,
            active_vpn_conn_path: None,
            ip4_config_published: false,
            last_scan_ms: 0,
            networking_enabled: true,
            bluetooth_soft_blocked: false,
            rfkill_state_path,
            last_rfkill_updated_ms: 0,
            rfkill_dry_run_override: None,
            bt_power_hook: None,
        };
        let _ = svc.apply_state(state);
        let _ = svc.sync_from_rfkill_file();
        svc
    }

    pub fn set_rfkill_state_path(&mut self, path: Option<PathBuf>) {
        self.rfkill_state_path = path;
        self.last_rfkill_updated_ms = 0;
        let _ = self.sync_from_rfkill_file();
    }

    pub fn set_rfkill_dry_run(&mut self, dry_run: Option<bool>) {
        self.rfkill_dry_run_override = dry_run;
    }

    pub fn set_bluetooth_power_hook(
        &mut self,
        hook: Arc<dyn Fn(bool) -> io::Result<()> + Send + Sync>,
    ) {
        self.bt_power_hook = Some(hook);
    }

    pub const fn networking_enabled(&self) -> bool {
        self.networking_enabled
    }

    fn is_dry_run(&self) -> bool {
        self.rfkill_dry_run_override
            .unwrap_or_else(is_rfkill_dry_run_env)
    }

    fn persist_rfkill_state(&mut self, wifi_soft_blocked: bool, bluetooth_soft_blocked: bool) {
        self.bluetooth_soft_blocked = bluetooth_soft_blocked;
        let ts = now_epoch_ms().max(self.last_rfkill_updated_ms.saturating_add(1));
        self.last_rfkill_updated_ms = ts;
        if let Some(ref path) = self.rfkill_state_path {
            let _ = write_rfkill_state(
                path,
                RfkillState {
                    wifi_soft_blocked,
                    bluetooth_soft_blocked,
                    updated_ms: ts,
                },
            );
        }
    }

    /// Re-read the shared rfkill JSON state file if it changed externally
    /// (e.g. via `/dev/rfkill` or `/sys/class/rfkill` Airplane Mode toggle),
    /// returning any `PropertiesChanged` / `StateChanged` signals to emit.
    pub fn sync_from_rfkill_file(&mut self) -> Vec<DbusMessage> {
        let Some(ref path) = self.rfkill_state_path else {
            return Vec::new();
        };
        let Some(rf) = read_rfkill_state(path) else {
            return Vec::new();
        };
        if rf.updated_ms != 0 && rf.updated_ms <= self.last_rfkill_updated_ms {
            return Vec::new();
        }
        let next_wifi = !rf.wifi_soft_blocked;
        let next_net = !(rf.wifi_soft_blocked && rf.bluetooth_soft_blocked);
        if rf.updated_ms == 0
            && next_wifi == self.state.wireless_enabled
            && next_net == self.networking_enabled
            && rf.bluetooth_soft_blocked == self.bluetooth_soft_blocked
        {
            return Vec::new();
        }
        self.last_rfkill_updated_ms = rf.updated_ms;
        self.bluetooth_soft_blocked = rf.bluetooth_soft_blocked;

        let prev_net = self.networking_enabled;
        let prev_wifi = self.state.wireless_enabled;
        self.networking_enabled = next_net;

        if !self.is_dry_run() {
            if next_wifi != prev_wifi {
                let _ = self.backend.set_wifi_power(next_wifi);
            }
            if let Some(ref hook) = self.bt_power_hook {
                let _ = hook(!rf.bluetooth_soft_blocked);
            }
        }

        let mut next = self.state.clone();
        next.wireless_enabled = next_wifi;
        next.recompute_derived_states();
        if !self.networking_enabled {
            next.nm_state = NmState::Asleep;
            next.connectivity = NetworkConnectivity::None;
        }
        let mut sigs = self.apply_state(next);
        if prev_net != self.networking_enabled && !Self::has_manager_props_changed(&sigs) {
            sigs.push(self.sig_manager_props_changed());
        }
        sigs
    }

    fn has_manager_props_changed(sigs: &[DbusMessage]) -> bool {
        sigs.iter().any(|s| {
            s.path.as_deref() == Some(NM_PATH)
                && s.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                && s.member.as_deref() == Some("PropertiesChanged")
        })
    }

    pub fn state(&self) -> &WifiState {
        &self.state
    }

    fn ap_last_seen_sec(&self) -> i32 {
        self.last_scan_ms.clamp(1, i32::MAX as i64) as i32
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn ap_key(ap: &AccessPointInfo) -> String {
        if !ap.bssid.is_empty() && ap.bssid != "00:00:00:00:00:00" {
            ap.bssid.to_ascii_uppercase()
        } else {
            format!("ssid:{}", ap.ssid)
        }
    }

    fn all_settings_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.settings_paths.values().cloned().collect();
        if let Some(ref p) = self.eth_settings_path {
            paths.push(p.clone());
        }
        if let Some(ref p) = self.vpn_settings_path {
            paths.push(p.clone());
        }
        paths
    }

    /// Return only saved Wi-Fi connection paths whose SSID is currently visible in
    /// `access_points` or equals `active_ssid`, matching NetworkManager's
    /// `Device.AvailableConnections` semantics so out-of-range saved networks are
    /// not shown as connectable in KDE `plasma-nm` or GNOME.
    fn available_wifi_connection_paths(&self) -> Vec<String> {
        self.settings_paths
            .iter()
            .filter_map(|(uuid, path)| {
                let prof = self.state.saved_profiles.iter().find(|p| p.uuid == *uuid)?;
                let in_range = self.state.access_points.iter().any(|ap| ap.ssid == prof.ssid)
                    || self.state.active_ssid.as_deref() == Some(prof.ssid.as_str());
                in_range.then(|| path.clone())
            })
            .collect()
    }

    fn find_settings_path_by_uuid(&self, uuid: &str) -> Option<&str> {
        if let Some(p) = self.settings_paths.get(uuid) {
            return Some(p.as_str());
        }
        if let Some(ref p) = self.eth_settings_path
            && uuid == deterministic_uuid_for_ssid("wired-ethernet")
        {
            return Some(p.as_str());
        }
        if let Some(ref p) = self.vpn_settings_path
            && uuid == deterministic_uuid_for_ssid("tailscale-vpn")
        {
            return Some(p.as_str());
        }
        None
    }

    fn find_settings_conn_by_path(&self, path: &str) -> Option<SettingsConnKind<'_>> {
        if self.eth_settings_path.as_deref() == Some(path) {
            return Some(SettingsConnKind::Ethernet {
                id: "Wired Ethernet",
                uuid: deterministic_uuid_for_ssid("wired-ethernet"),
            });
        }
        if self.vpn_settings_path.as_deref() == Some(path) {
            return Some(SettingsConnKind::TailscaleVpn {
                id: "Tailscale",
                uuid: deterministic_uuid_for_ssid("tailscale-vpn"),
            });
        }
        self.find_profile_by_path(path).map(SettingsConnKind::Wifi)
    }

    fn device_paths(&self) -> Vec<String> {
        let mut paths = vec![NM_WIFI_DEVICE_PATH.to_string()];
        if self.state.ethernet_connected {
            paths.push(NM_ETH_DEVICE_PATH.to_string());
        }
        if self.state.tailscale_vpn_active {
            paths.push(NM_VPN_DEVICE_PATH.to_string());
        }
        paths
    }

    fn active_connection_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        if let Some(ref p) = self.active_wifi_conn_path {
            paths.push(p.clone());
        }
        if let Some(ref p) = self.active_eth_conn_path {
            paths.push(p.clone());
        }
        if let Some(ref p) = self.active_vpn_conn_path {
            paths.push(p.clone());
        }
        paths
    }

    fn primary_connection_path(&self) -> String {
        if self.state.wifi_is_primary {
            self.active_wifi_conn_path
                .clone()
                .or_else(|| self.active_eth_conn_path.clone())
                .or_else(|| self.active_vpn_conn_path.clone())
                .unwrap_or_else(|| "/".to_string())
        } else {
            self.active_eth_conn_path
                .clone()
                .or_else(|| self.active_wifi_conn_path.clone())
                .or_else(|| self.active_vpn_conn_path.clone())
                .unwrap_or_else(|| "/".to_string())
        }
    }

    fn primary_connection_type(&self) -> &'static str {
        if self.state.wifi_is_primary && self.active_wifi_conn_path.is_some() {
            "802-11-wireless"
        } else if self.active_eth_conn_path.is_some() {
            "802-3-ethernet"
        } else if self.active_wifi_conn_path.is_some() {
            "802-11-wireless"
        } else if self.active_vpn_conn_path.is_some() {
            "tun"
        } else {
            ""
        }
    }

    fn wifi_active_state_flags(&self) -> u32 {
        if self.state.ip4_config.is_some() {
            NM_ACTIVATION_STATE_FLAG_LAYER2_READY | NM_ACTIVATION_STATE_FLAG_IP4_READY
        } else {
            NM_ACTIVATION_STATE_FLAG_LAYER2_READY
        }
    }

    fn wifi_is_default_active(&self) -> bool {
        self.state.wifi_is_primary || !self.state.ethernet_connected
    }

    fn active_ap_path(&self) -> String {
        if let Some(ref bssid) = self.state.active_bssid {
            let upper = bssid.to_ascii_uppercase();
            if let Some(p) = self.ap_paths.get(&upper) {
                return p.clone();
            }
        }
        if let Some(ref ssid) = self.state.active_ssid
            && let Some(ap) = self.state.access_points.iter().find(|a| &a.ssid == ssid)
            && let Some(p) = self.ap_paths.get(&Self::ap_key(ap))
        {
            return p.clone();
        }
        "/".to_string()
    }

    fn wifi_ip4_config_path(&self) -> &'static str {
        if self.state.device_state == NmDeviceState::Activated && self.state.ip4_config.is_some() {
            NM_WIFI_IP4_CONFIG_PATH
        } else {
            "/"
        }
    }

    fn wifi_ip4_address_u32(&self) -> u32 {
        if self.state.device_state == NmDeviceState::Activated
            && let Some(ref cfg) = self.state.ip4_config
        {
            ipv4_to_nm_u32(&cfg.address).unwrap_or(0)
        } else {
            0
        }
    }

    /// Synchronize internal object paths against a new [`WifiState`] and emit signals.
    fn apply_state(&mut self, mut new_state: WifiState) -> Vec<DbusMessage> {
        new_state.recompute_derived_states();
        if !self.networking_enabled {
            new_state.wireless_enabled = false;
            new_state.recompute_derived_states();
            new_state.nm_state = NmState::Asleep;
            new_state.connectivity = NetworkConnectivity::None;
        }
        // Strip synthetic fallback labels ("Android Hotspot (en0)", "Connected Wi-Fi (en0)")
        // whenever Wi-Fi is disconnected or associated with a real unredacted SSID.
        let keep_synthetic = new_state
            .active_ssid
            .as_deref()
            .is_some_and(is_synthetic_fallback_ssid);
        if !keep_synthetic {
            new_state
                .saved_profiles
                .retain(|p| !is_synthetic_fallback_ssid(&p.ssid));
            new_state
                .access_points
                .retain(|ap| !is_synthetic_fallback_ssid(&ap.ssid));
        }

        // Ensure active Wi-Fi always has both an AccessPoint object and a Settings.Connection profile
        // so plasma-nm and libnm never see ActiveAccessPoint="/" or ActiveConnection.Connection="/".
        if let Some(ref ssid) = new_state.active_ssid {
            let has_ap = new_state.access_points.iter().any(|ap| {
                ap.ssid == *ssid
                    || new_state
                        .active_bssid
                        .as_deref()
                        .is_some_and(|b| ap.bssid.eq_ignore_ascii_case(b))
            });
            if !has_ap {
                let bssid = new_state
                    .active_bssid
                    .as_deref()
                    .map(str::to_ascii_uppercase)
                    .unwrap_or_else(|| synthetic_bssid(&format!("active:{ssid}")));
                new_state.active_bssid = Some(bssid.clone());
                new_state.access_points.insert(
                    0,
                    AccessPointInfo::new(
                        ssid.clone(),
                        bssid,
                        -55,
                        5180,
                        new_state.bitrate_kbps.max(54_000),
                        WifiSecurity::Wpa2Psk,
                    ),
                );
            }
            if !new_state.saved_profiles.iter().any(|p| p.ssid == *ssid) {
                let sec = new_state
                    .active_bssid
                    .as_deref()
                    .and_then(|b| {
                        new_state
                            .access_points
                            .iter()
                            .find(|ap| ap.ssid == *ssid && ap.bssid.eq_ignore_ascii_case(b))
                    })
                    .or_else(|| new_state.access_points.iter().find(|ap| ap.ssid == *ssid))
                    .map_or(WifiSecurity::Wpa2Psk, |ap| ap.security);
                new_state
                    .saved_profiles
                    .push(SavedProfile::new(ssid.clone(), sec));
            }
        }

        // Sync every saved profile's security against matching live APs (preferring the active
        // BSSID when associated, else the strongest visible AP) so profiles imported via
        // `networksetup` (which default to Wpa2Psk) upgrade cleanly to live Wpa3Sae/Open flags.
        let active_ssid_ref = new_state.active_ssid.as_deref();
        let active_bssid_ref = new_state.active_bssid.as_deref();
        for prof in &mut new_state.saved_profiles {
            let matched_ap = if active_ssid_ref == Some(prof.ssid.as_str()) {
                active_bssid_ref
                    .and_then(|b| {
                        new_state
                            .access_points
                            .iter()
                            .find(|ap| ap.ssid == prof.ssid && ap.bssid.eq_ignore_ascii_case(b))
                    })
                    .or_else(|| {
                        new_state
                            .access_points
                            .iter()
                            .filter(|ap| ap.ssid == prof.ssid)
                            .max_by_key(|ap| ap.strength)
                    })
            } else {
                new_state
                    .access_points
                    .iter()
                    .filter(|ap| ap.ssid == prof.ssid)
                    .max_by_key(|ap| ap.strength)
            };
            if let Some(ap) = matched_ap {
                prof.security = ap.security;
            }
        }

        let old_active_ap = self.active_ap_path();
        let old_wifi_ip4 = self.wifi_ip4_config_path();
        let old_wifi_conn_path = self.active_wifi_conn_path.clone();
        let old_vpn_conn_path = self.active_vpn_conn_path.clone();
        let old_wifi_default = self.wifi_is_default_active();
        let old_wifi_flags = self.wifi_active_state_flags();
        let prev_available = self.available_wifi_connection_paths();
        let old = std::mem::replace(&mut self.state, new_state);
        let mut signals = Vec::new();
        let now = Instant::now();

        // Opportunistically prune expired AP tombstones (zero timers / zero polling).
        self.retired_aps
            .retain(|_, (_, retired_at)| now.saturating_duration_since(*retired_at) < RETIRED_AP_GRACE_TTL);

        // Sync AccessPoint paths and emit PropertiesChanged for retained APs whose properties changed.
        let mut new_keys = BTreeMap::new();
        let mut added_aps: Vec<(String, AccessPointInfo)> = Vec::new();
        let mut updated_aps: Vec<(String, AccessPointInfo, AccessPointInfo)> = Vec::new();
        for ap in &self.state.access_points {
            let key = Self::ap_key(ap);
            if new_keys.contains_key(&key) {
                continue;
            }
            let path = if let Some(existing) = self.ap_paths.get(&key) {
                if let Some(old_ap) = old.access_points.iter().find(|a| Self::ap_key(a) == key)
                    && (old_ap.strength != ap.strength
                        || old_ap.ssid != ap.ssid
                        || old_ap.frequency_mhz != ap.frequency_mhz
                        || old_ap.max_bitrate_kbps != ap.max_bitrate_kbps
                        || old_ap.security != ap.security
                        || old_ap.mode != ap.mode)
                {
                    updated_aps.push((existing.clone(), old_ap.clone(), ap.clone()));
                }
                existing.clone()
            } else if let Some(reused_path) = self
                .retired_aps
                .iter()
                .find_map(|(p, (ret_ap, _))| (Self::ap_key(ret_ap) == key).then(|| p.clone()))
            {
                self.retired_aps.remove(&reused_path);
                added_aps.push((reused_path.clone(), ap.clone()));
                reused_path
            } else {
                let id = self.next_ap_id;
                self.next_ap_id += 1;
                let path = format!("/org/freedesktop/NetworkManager/AccessPoint/{id}");
                added_aps.push((path.clone(), ap.clone()));
                path
            };
            self.retired_aps.remove(&path);
            new_keys.insert(key, path);
        }
        let mut removed_paths: Vec<String> = Vec::new();
        for (old_k, old_p) in &self.ap_paths {
            if !new_keys.contains_key(old_k) {
                removed_paths.push(old_p.clone());
                if let Some(old_ap) = old.access_points.iter().find(|a| Self::ap_key(a) == *old_k) {
                    self.retired_aps
                        .insert(old_p.clone(), (old_ap.clone(), now));
                }
            }
        }
        self.ap_paths = new_keys;

        for (path, ap) in &added_aps {
            signals.push(self.sig_ap_added(path));
            signals.push(self.sig_interfaces_added_ap(path, ap));
        }
        for (path, old_ap, ap) in &updated_aps {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_AP_IFACE);
            w.put_array(8, |w| {
                if old_ap.ssid != ap.ssid {
                    w.put_dict_entry_sv("Ssid", |w| w.put_variant_bytes(ap.ssid.as_bytes()));
                }
                if old_ap.strength != ap.strength {
                    w.put_dict_entry_sv("Strength", |w| w.put_variant_u8(ap.strength));
                }
                if old_ap.frequency_mhz != ap.frequency_mhz {
                    w.put_dict_entry_sv("Frequency", |w| w.put_variant_u32(ap.frequency_mhz));
                }
                if old_ap.max_bitrate_kbps != ap.max_bitrate_kbps {
                    w.put_dict_entry_sv("MaxBitrate", |w| w.put_variant_u32(ap.max_bitrate_kbps));
                }
                if old_ap.security != ap.security {
                    w.put_dict_entry_sv("Flags", |w| w.put_variant_u32(ap.flags));
                    w.put_dict_entry_sv("WpaFlags", |w| w.put_variant_u32(ap.wpa_flags));
                    w.put_dict_entry_sv("RsnFlags", |w| w.put_variant_u32(ap.rsn_flags));
                }
                if old_ap.mode != ap.mode {
                    w.put_dict_entry_sv("Mode", |w| w.put_variant_u32(ap.mode));
                }
            });
            w.put_array(4, |_| {});
            signals.push(self.make_signal(
                path,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }
        for old_p in &removed_paths {
            signals.push(self.sig_ap_removed(old_p));
            signals.push(self.sig_interfaces_removed(old_p, &[NM_AP_IFACE]));
        }

        // Sync Settings paths (Wi-Fi + active Ethernet + active Tailscale/VPN) and announce
        // newly created Settings.Connection objects BEFORE publishing ActiveConnections.
        let mut added_settings: Vec<String> = Vec::new();
        let mut updated_settings: Vec<String> = Vec::new();
        let mut removed_settings: Vec<String> = Vec::new();
        for prof in &self.state.saved_profiles {
            if let Some(existing_path) = self.settings_paths.get(&prof.uuid) {
                if let Some(old_prof) = old.saved_profiles.iter().find(|p| p.uuid == prof.uuid)
                    && old_prof.security != prof.security
                {
                    updated_settings.push(existing_path.clone());
                }
            } else {
                let id = self.next_settings_id;
                self.next_settings_id += 1;
                let path = format!("/org/freedesktop/NetworkManager/Settings/{id}");
                self.settings_paths.insert(prof.uuid.clone(), path.clone());
                added_settings.push(path);
            }
        }
        let stale_uuids: Vec<String> = self
            .settings_paths
            .keys()
            .filter(|uuid| !self.state.saved_profiles.iter().any(|p| &p.uuid == *uuid))
            .cloned()
            .collect();
        for uuid in stale_uuids {
            if let Some(old_p) = self.settings_paths.remove(&uuid) {
                removed_settings.push(old_p);
            }
        }
        if self.state.ethernet_connected {
            if self.eth_settings_path.is_none() {
                let id = self.next_settings_id;
                self.next_settings_id += 1;
                let path = format!("/org/freedesktop/NetworkManager/Settings/{id}");
                self.eth_settings_path = Some(path.clone());
                added_settings.push(path);
            }
        } else if let Some(old_p) = self.eth_settings_path.take() {
            removed_settings.push(old_p);
        }
        if self.state.tailscale_vpn_active {
            if self.vpn_settings_path.is_none() {
                let id = self.next_settings_id;
                self.next_settings_id += 1;
                let path = format!("/org/freedesktop/NetworkManager/Settings/{id}");
                self.vpn_settings_path = Some(path.clone());
                added_settings.push(path);
            }
        } else if let Some(old_p) = self.vpn_settings_path.take() {
            removed_settings.push(old_p);
        }
        for path in &added_settings {
            let mut w = DbusWriter::new_le();
            w.put_obj_path(path);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(NM_SETTINGS_CONN_IFACE);
                Self::write_settings_conn_props(w);
            });
            signals.push(self.make_signal(
                "/org/freedesktop",
                DBUS_OBJMGR_IFACE,
                "InterfacesAdded",
                "oa{sa{sv}}",
                w.finish(),
            ));
        }
        for path in &updated_settings {
            signals.push(self.make_signal(
                path,
                NM_SETTINGS_CONN_IFACE,
                "Updated",
                "",
                Vec::new(),
            ));
        }
        if !added_settings.is_empty() {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_SETTINGS_IFACE);
            self.write_settings_props(&mut w);
            w.put_array(4, |_| {});
            signals.push(self.make_signal(
                NM_SETTINGS_PATH,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }

        // Sync IP4Config object before publishing Device / ActiveConnection updates.
        let has_ip4 = self.state.device_state == NmDeviceState::Activated
            && self.state.ip4_config.is_some();
        if has_ip4 && !self.ip4_config_published {
            self.ip4_config_published = true;
            if let Some(ref cfg) = self.state.ip4_config {
                let mut w = DbusWriter::new_le();
                Self::write_ip4_config_object(&mut w, cfg);
                signals.push(self.make_signal(
                    "/org/freedesktop",
                    DBUS_OBJMGR_IFACE,
                    "InterfacesAdded",
                    "oa{sa{sv}}",
                    w.finish(),
                ));
            }
        } else if !has_ip4 && self.ip4_config_published {
            self.ip4_config_published = false;
            signals.push(self.sig_interfaces_removed(NM_WIFI_IP4_CONFIG_PATH, &[NM_IP4_CONFIG_IFACE]));
        } else if has_ip4 && old.ip4_config != self.state.ip4_config
            && let Some(ref cfg) = self.state.ip4_config
        {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_IP4_CONFIG_IFACE);
            Self::write_ip4_config_props(&mut w, cfg);
            w.put_array(4, |_| {});
            signals.push(self.make_signal(
                NM_WIFI_IP4_CONFIG_PATH,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }

        // Sync ActiveConnection paths.
        let previous_active = self.active_connection_paths();
        if self.state.active_ssid.is_some() {
            if self.active_wifi_conn_path.is_none() || old.active_ssid != self.state.active_ssid {
                let id = self.next_active_id;
                self.next_active_id += 1;
                self.active_wifi_conn_path =
                    Some(format!("/org/freedesktop/NetworkManager/ActiveConnection/{id}"));
            }
        } else {
            self.active_wifi_conn_path = None;
        }

        if self.state.ethernet_connected {
            if self.active_eth_conn_path.is_none() {
                let id = self.next_active_id;
                self.next_active_id += 1;
                self.active_eth_conn_path =
                    Some(format!("/org/freedesktop/NetworkManager/ActiveConnection/{id}"));
            }
        } else {
            self.active_eth_conn_path = None;
        }

        if self.state.tailscale_vpn_active {
            if self.active_vpn_conn_path.is_none() {
                let id = self.next_active_id;
                self.next_active_id += 1;
                self.active_vpn_conn_path =
                    Some(format!("/org/freedesktop/NetworkManager/ActiveConnection/{id}"));
            }
        } else {
            self.active_vpn_conn_path = None;
        }

        // Publish objects before libnm sees the new ActiveConnections property.
        let active = self.active_connection_paths();
        for path in &active {
            if !previous_active.contains(path) {
                let mut w = DbusWriter::new_le();
                self.write_active_object(&mut w, path);
                signals.push(self.make_signal(
                    "/org/freedesktop",
                    DBUS_OBJMGR_IFACE,
                    "InterfacesAdded",
                    "oa{sa{sv}}",
                    w.finish(),
                ));
            }
        }
        for path in previous_active {
            if !active.contains(&path) {
                if old_vpn_conn_path.as_deref() == Some(path.as_str()) {
                    signals.push(
                        self.sig_interfaces_removed(&path, &[NM_ACTIVE_CONN_IFACE, NM_VPN_CONN_IFACE]),
                    );
                } else {
                    signals.push(self.sig_interfaces_removed(&path, &[NM_ACTIVE_CONN_IFACE]));
                }
            }
        }
        for path in &removed_settings {
            signals.push(self.sig_connection_removed(path));
            signals.push(self.sig_interfaces_removed(path, &[NM_SETTINGS_CONN_IFACE]));
        }
        if !removed_settings.is_empty() {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_SETTINGS_IFACE);
            self.write_settings_props(&mut w);
            w.put_array(4, |_| {});
            signals.push(self.make_signal(
                NM_SETTINGS_PATH,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }

        // Emit ActiveConnection PropertiesChanged when SpecificObject, Ip4Config, Default, or StateFlags changed.
        if let Some(ref wifi_path) = self.active_wifi_conn_path
            && old_wifi_conn_path.as_deref() == Some(wifi_path.as_str())
            && (old_active_ap != self.active_ap_path()
                || old_wifi_ip4 != self.wifi_ip4_config_path()
                || old_wifi_default != self.wifi_is_default_active()
                || old_wifi_flags != self.wifi_active_state_flags())
        {
            let wifi_path = wifi_path.clone();
            let mut w = DbusWriter::new_le();
            w.put_str(NM_ACTIVE_CONN_IFACE);
            self.write_active_conn_props(&mut w, &wifi_path);
            w.put_array(4, |_| {});
            signals.push(self.make_signal(
                &wifi_path,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }

        // Emit manager PropertiesChanged if top-level state changed.
        if old.wireless_enabled != self.state.wireless_enabled
            || old.wireless_hardware_enabled != self.state.wireless_hardware_enabled
            || old.connectivity != self.state.connectivity
            || old.nm_state != self.state.nm_state
            || old.active_ssid != self.state.active_ssid
            || old.ethernet_connected != self.state.ethernet_connected
            || old.wifi_is_primary != self.state.wifi_is_primary
            || old.tailscale_vpn_active != self.state.tailscale_vpn_active
        {
            signals.push(self.sig_manager_props_changed());
            if old.nm_state != self.state.nm_state {
                signals.push(self.sig_nm_state_changed(self.state.nm_state.as_u32()));
            }
        }

        let new_available = self.available_wifi_connection_paths();
        if old.device_state != self.state.device_state
            || old.active_ssid != self.state.active_ssid
            || old.ip4_config != self.state.ip4_config
            || prev_available != new_available
        {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_DEVICE_IFACE);
            self.write_wifi_device_props(&mut w);
            w.put_array(4, |_| {});
            signals.push(self.make_signal(
                NM_WIFI_DEVICE_PATH,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
            if old.device_state != self.state.device_state {
                signals.push(self.sig_device_state_changed(
                    NM_WIFI_DEVICE_PATH,
                    self.state.device_state.as_u32(),
                    old.device_state.as_u32(),
                ));
            }
        }

        // Emit wireless device PropertiesChanged with ONLY the properties that actually changed,
        // so transient Bitrate fluctuations never falsely trigger AccessPoints/ActiveAccessPoint
        // re-enumeration in clients like cosmic-applet-network.
        let new_active_ap = self.active_ap_path();
        let hw_addr_changed = old.hw_address != self.state.hw_address;
        let bitrate_changed = old.bitrate_kbps != self.state.bitrate_kbps;
        let ap_list_changed = !added_aps.is_empty() || !removed_paths.is_empty();
        let active_ap_changed = old_active_ap != new_active_ap;
        if hw_addr_changed || bitrate_changed || ap_list_changed || active_ap_changed {
            signals.push(self.sig_wireless_props_changed_subset(
                hw_addr_changed,
                bitrate_changed,
                ap_list_changed,
                active_ap_changed,
                false,
            ));
        }

        signals
    }

    /// Process a raw D-Bus wire frame and return encoded reply + signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        let mut out = self.sync_from_rfkill_file();
        if matches!(
            msg.member.as_deref(),
            Some(
                "GetManagedObjects"
                    | "Get"
                    | "GetAll"
                    | "GetDevices"
                    | "GetAllDevices"
                    | "GetAccessPoints"
                    | "GetAllAccessPoints",
            )
        ) {
            let mut snap = self.backend.snapshot();
            if !self.networking_enabled {
                snap.wireless_enabled = false;
                snap.recompute_derived_states();
                snap.nm_state = NmState::Asleep;
                snap.connectivity = NetworkConnectivity::None;
            } else if self.is_dry_run() && self.last_rfkill_updated_ms > 0 {
                snap.wireless_enabled = self.state.wireless_enabled;
                snap.recompute_derived_states();
            }
            out.extend(self.apply_state(snap));
        }
        out.extend(self.handle_message(&msg));
        Ok(out.into_iter().map(|m| m.encode()).collect())
    }

    /// Process an asynchronous backend event and return D-Bus signals to emit.
    pub fn handle_backend_event(&mut self, event: WifiEvent) -> Vec<DbusMessage> {
        let mut next = self.state.clone();
        let is_scan_completed = matches!(event, WifiEvent::ScanCompleted(_));
        match event {
            WifiEvent::StateChanged(s) => next = *s,
            WifiEvent::ScanCompleted(aps) => {
                self.last_scan_ms = self.last_scan_ms.saturating_add(1).max(1);
                next.access_points = aps;
            }
            WifiEvent::PowerChanged(on) => next.wireless_enabled = on,
            WifiEvent::SsidChanged(ssid) => next.active_ssid = ssid,
            WifiEvent::BssidChanged(bssid) => next.active_bssid = bssid,
            WifiEvent::LinkQualityChanged {
                rssi_dbm,
                strength,
                bitrate_kbps,
            } => {
                next.bitrate_kbps = bitrate_kbps;
                if let Some(ref ssid) = next.active_ssid {
                    for ap in &mut next.access_points {
                        if &ap.ssid == ssid {
                            ap.rssi_dbm = rssi_dbm;
                            ap.strength = strength;
                        }
                    }
                }
            }
            WifiEvent::ConnectivityChanged {
                connectivity,
                ethernet_connected,
                tailscale_vpn_active,
                wifi_is_primary,
            } => {
                next.connectivity = connectivity;
                next.ethernet_connected = ethernet_connected;
                next.wifi_is_primary = wifi_is_primary;
                next.tailscale_vpn_active = tailscale_vpn_active;
            }
        }
        let mut sigs = self.apply_state(next);
        if is_scan_completed {
            sigs.push(self.sig_wireless_props_changed_subset(false, false, false, false, true));
        }
        sigs
    }

    /// Handle one decoded D-Bus method call and return reply + any emitted signals.
    pub fn handle_message(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Vec::new();
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        // Standard D-Bus utility interfaces
        if iface == DBUS_PEER_IFACE {
            return match member {
                "Ping" => self.reply_empty(msg),
                "GetMachineId" => {
                    let mut w = DbusWriter::new_le();
                    w.put_str("waycompose-macos-wifi");
                    self.reply_ok(msg, "s", w.finish())
                }
                _ => self.reply_err(msg, ERR_UNKNOWN_METHOD, member),
            };
        }

        if iface == DBUS_INTROSPECT_IFACE && member == "Introspect" {
            let mut w = DbusWriter::new_le();
            w.put_str(&self.introspect_xml(path));
            return self.reply_ok(msg, "s", w.finish());
        }

        if iface == DBUS_OBJMGR_IFACE && member == "GetManagedObjects" {
            let mut w = DbusWriter::new_le();
            self.write_managed_objects(&mut w);
            return self.reply_ok(msg, "a{oa{sa{sv}}}", w.finish());
        }

        if iface == DBUS_PROPS_IFACE {
            return match member {
                "Get" => self.handle_props_get(msg, path),
                "GetAll" => self.handle_props_get_all(msg, path),
                "Set" => self.handle_props_set(msg, path),
                _ => self.reply_err(msg, ERR_UNKNOWN_METHOD, member),
            };
        }

        match (path, iface, member) {
            (NM_PATH, NM_IFACE | "", "GetPermissions") => {
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    for permission in ["enable-disable-wifi", "wifi.scan", "network-control"] {
                        w.align(8);
                        w.put_str(&format!("{NM_IFACE}.{permission}"));
                        w.put_str("yes");
                    }
                });
                self.reply_ok(msg, "a{ss}", w.finish())
            }
            (NM_PATH, NM_IFACE | "", "GetDevices" | "GetAllDevices") => {
                let devices = self.device_paths();
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    for d in &devices {
                        w.put_obj_path(d);
                    }
                });
                self.reply_ok(msg, "ao", w.finish())
            }
            (NM_PATH, NM_IFACE | "", "GetDeviceByIpIface") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(ifname) = r.get_str() else {
                    return self.reply_err(msg, ERR_INVALID_ARGS, "expected interface string");
                };
                let dev = match ifname.as_str() {
                    "wlan0" => Some(NM_WIFI_DEVICE_PATH),
                    "eth0" if self.state.ethernet_connected => Some(NM_ETH_DEVICE_PATH),
                    "tailscale0" if self.state.tailscale_vpn_active => Some(NM_VPN_DEVICE_PATH),
                    _ => None,
                };
                match dev {
                    Some(p) => {
                        let mut w = DbusWriter::new_le();
                        w.put_obj_path(p);
                        self.reply_ok(msg, "o", w.finish())
                    }
                    None => self.reply_err(msg, ERR_UNKNOWN_OBJECT, &ifname),
                }
            }
            (NM_PATH, NM_IFACE | "", "CheckConnectivity") => {
                let conn = self.backend.check_connectivity();
                let mut next = self.state.clone();
                next.connectivity = conn;
                let mut out = self.apply_state(next);
                let mut w = DbusWriter::new_le();
                w.put_u32(conn.as_u32());
                let mut res = self.reply_ok(msg, "u", w.finish());
                res.append(&mut out);
                res
            }
            (NM_PATH, NM_IFACE | "", "state") => {
                let mut w = DbusWriter::new_le();
                w.put_u32(self.state.nm_state.as_u32());
                self.reply_ok(msg, "u", w.finish())
            }
            (NM_PATH, NM_IFACE | "", "ActivateConnection") => {
                self.handle_activate_connection(msg)
            }
            (NM_PATH, NM_IFACE | "", "AddAndActivateConnection") => {
                self.handle_add_and_activate_connection_inner(msg, false)
            }
            (NM_PATH, NM_IFACE | "", "AddAndActivateConnection2") => {
                self.handle_add_and_activate_connection_inner(msg, true)
            }
            (NM_PATH, NM_IFACE | "", "DeactivateConnection") => {
                self.handle_deactivate_connection(msg)
            }
            (NM_PATH, NM_IFACE | "", "Enable") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(enabled) = r.get_bool() else {
                    return self.reply_err(msg, ERR_INVALID_ARGS, "Enable requires boolean");
                };
                self.handle_set_networking_enabled(msg, enabled)
            }
            (NM_PATH, NM_IFACE | "", "Sleep" | "Reload" | "SetLogging") => {
                self.reply_empty(msg)
            }
            (NM_PATH, NM_IFACE | "", "GetLogging") => {
                let mut w = DbusWriter::new_le();
                w.put_str("INFO");
                w.put_str("DEFAULT");
                self.reply_ok(msg, "ss", w.finish())
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE | "", "RequestScan") => {
                match self.backend.request_scan_async() {
                    Ok(Some(aps)) => {
                        self.last_scan_ms = self.last_scan_ms.saturating_add(1).max(1);
                        let mut next = self.state.clone();
                        next.access_points = aps;
                        let mut sigs = self.apply_state(next);
                        sigs.push(self.sig_wireless_props_changed_subset(
                            false, false, false, false, true,
                        ));
                        let mut res = self.reply_empty(msg);
                        res.append(&mut sigs);
                        res
                    }
                    Ok(None) => self.reply_empty(msg),
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                }
            }
            (
                NM_WIFI_DEVICE_PATH,
                NM_WIRELESS_IFACE | "",
                "GetAccessPoints" | "GetAllAccessPoints",
            ) => {
                let paths: Vec<String> = self.ap_paths.values().cloned().collect();
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    for p in &paths {
                        w.put_obj_path(p);
                    }
                });
                self.reply_ok(msg, "ao", w.finish())
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE | "", "Disconnect") => {
                match self.backend.disassociate() {
                    Ok(st) => {
                        let mut sigs = self.apply_state(st);
                        let mut res = self.reply_empty(msg);
                        res.append(&mut sigs);
                        res
                    }
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                }
            }
            (NM_ETH_DEVICE_PATH, NM_DEVICE_IFACE | "", "Disconnect")
                if self.state.ethernet_connected =>
            {
                self.reply_err(msg, ERR_FAILED, "Ethernet interface is managed by macOS")
            }
            (NM_VPN_DEVICE_PATH, NM_DEVICE_IFACE | "", "Disconnect")
                if self.state.tailscale_vpn_active =>
            {
                self.reply_err(msg, ERR_FAILED, "VPN interface is managed by macOS")
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE | "", "ListConnections") => {
                let profiles = self.backend.saved_profiles();
                let mut next = self.state.clone();
                next.saved_profiles = profiles;
                let _ = self.apply_state(next);
                let paths = self.all_settings_paths();
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    for p in &paths {
                        w.put_obj_path(p);
                    }
                });
                self.reply_ok(msg, "ao", w.finish())
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE | "", "GetConnectionByUuid") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(uuid) = r.get_str() else {
                    return self.reply_err(msg, ERR_INVALID_ARGS, "expected uuid string");
                };
                match self.find_settings_path_by_uuid(&uuid) {
                    Some(p) => {
                        let mut w = DbusWriter::new_le();
                        w.put_obj_path(p);
                        self.reply_ok(msg, "o", w.finish())
                    }
                    None => self.reply_err(msg, ERR_UNKNOWN_OBJECT, &uuid),
                }
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE | "", "SaveHostname") => self.reply_empty(msg),
            (
                NM_AGENT_MGR_PATH,
                NM_AGENT_MGR_IFACE | "",
                "Register" | "RegisterWithCapabilities" | "Unregister",
            ) => self.reply_empty(msg),
            (p, NM_SETTINGS_CONN_IFACE | "", "GetSettings")
                if p.starts_with("/org/freedesktop/NetworkManager/Settings/") =>
            {
                match self.find_settings_conn_by_path(p) {
                    Some(SettingsConnKind::Wifi(prof)) => {
                        let mut w = DbusWriter::new_le();
                        Self::write_connection_settings(&mut w, prof);
                        self.reply_ok(msg, "a{sa{sv}}", w.finish())
                    }
                    Some(SettingsConnKind::Ethernet { id, uuid }) => {
                        let mut w = DbusWriter::new_le();
                        Self::write_ethernet_connection_settings(&mut w, id, &uuid);
                        self.reply_ok(msg, "a{sa{sv}}", w.finish())
                    }
                    Some(SettingsConnKind::TailscaleVpn { id, uuid }) => {
                        let mut w = DbusWriter::new_le();
                        Self::write_tun_connection_settings(&mut w, id, &uuid);
                        self.reply_ok(msg, "a{sa{sv}}", w.finish())
                    }
                    None => self.reply_err(msg, ERR_UNKNOWN_OBJECT, p),
                }
            }
            (p, NM_SETTINGS_CONN_IFACE | "", "GetSecrets")
                if p.starts_with("/org/freedesktop/NetworkManager/Settings/") =>
            {
                if self.find_settings_conn_by_path(p).is_some() {
                    let mut w = DbusWriter::new_le();
                    w.put_array(8, |_| {});
                    self.reply_ok(msg, "a{sa{sv}}", w.finish())
                } else {
                    self.reply_err(msg, ERR_UNKNOWN_OBJECT, p)
                }
            }
            (
                p,
                NM_SETTINGS_CONN_IFACE | "",
                "ClearSecrets" | "Update" | "UpdateUnsaved" | "Save" | "Delete",
            ) if p.starts_with("/org/freedesktop/NetworkManager/Settings/") => {
                if self.find_settings_conn_by_path(p).is_some() {
                    self.reply_empty(msg)
                } else {
                    self.reply_err(msg, ERR_UNKNOWN_OBJECT, p)
                }
            }
            _ => self.reply_err(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("unknown method {iface}.{member} on {path}"),
            ),
        }
    }

    fn handle_activate_connection(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(conn_path) = r.get_str() else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "missing connection object path");
        };
        let _device_path = r.get_str().unwrap_or_default();
        let specific_object = r.get_str().unwrap_or_default();

        // Resolve target SSID either from the Settings path or from the specific AccessPoint path.
        let ssid = self
            .find_profile_by_path(&conn_path)
            .map(|p| p.ssid.clone())
            .or_else(|| self.find_ap_by_path(&specific_object).map(|a| a.ssid.clone()));

        let Some(ssid) = ssid else {
            return self.reply_err(msg, ERR_UNKNOWN_OBJECT, "unknown connection or access point");
        };

        // Pass password = None so CoreWLAN uses macOS Keychain for saved networks.
        match self.backend.associate(&ssid, None) {
            Ok(st) => {
                let mut sigs = self.apply_state(st);
                let active_path = self
                    .active_wifi_conn_path
                    .clone()
                    .unwrap_or_else(|| "/".to_string());
                let mut w = DbusWriter::new_le();
                w.put_obj_path(&active_path);
                let mut res = self.reply_ok(msg, "o", w.finish());
                res.append(&mut sigs);
                res
            }
            Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
        }
    }

    fn handle_add_and_activate_connection_inner(
        &mut self,
        msg: &DbusMessage,
        include_result_dict: bool,
    ) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(settings) = r.get_nested_settings() else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "invalid connection settings dict");
        };
        let _device_path = r.get_str().unwrap_or_default();
        let specific_object = r.get_str().unwrap_or_default();

        let ssid = settings
            .get("802-11-wireless")
            .and_then(|s| s.get("ssid"))
            .and_then(|v| match v {
                DbusVal::Bytes(b) => std::str::from_utf8(b).ok().map(str::to_string),
                DbusVal::Str(s) => Some(s.clone()),
                _ => None,
            })
            .or_else(|| {
                settings
                    .get("connection")
                    .and_then(|c| c.get("id"))
                    .and_then(|v| match v {
                        DbusVal::Str(s) => Some(s.clone()),
                        _ => None,
                    })
            })
            .or_else(|| self.find_ap_by_path(&specific_object).map(|a| a.ssid.clone()));

        let Some(ssid) = ssid else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "missing Wi-Fi SSID");
        };

        let password = settings
            .get("802-11-wireless-security")
            .and_then(|sec| sec.get("psk").or_else(|| sec.get("wep-key0")))
            .and_then(|v| match v {
                DbusVal::Str(s) => Some(s.clone()),
                _ => None,
            });

        match self.backend.associate(&ssid, password.as_deref()) {
            Ok(st) => {
                let mut sigs = self.apply_state(st);
                let uuid = deterministic_uuid_for_ssid(&ssid);
                let settings_path = self
                    .settings_paths
                    .get(&uuid)
                    .cloned()
                    .unwrap_or_else(|| "/org/freedesktop/NetworkManager/Settings/1".to_string());
                let active_path = self
                    .active_wifi_conn_path
                    .clone()
                    .unwrap_or_else(|| "/".to_string());
                let mut w = DbusWriter::new_le();
                w.put_obj_path(&settings_path);
                w.put_obj_path(&active_path);
                let sig = if include_result_dict {
                    w.put_array(8, |_| {});
                    "ooa{sv}"
                } else {
                    "oo"
                };
                let mut res = self.reply_ok(msg, sig, w.finish());
                res.append(&mut sigs);
                res
            }
            Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
        }
    }

    fn handle_deactivate_connection(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(active_path) = r.get_str() else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "missing active connection path");
        };
        if self.active_wifi_conn_path.as_deref() == Some(active_path.as_str()) {
            match self.backend.disassociate() {
                Ok(st) => {
                    let mut sigs = self.apply_state(st);
                    let mut res = self.reply_empty(msg);
                    res.append(&mut sigs);
                    res
                }
                Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
            }
        } else {
            self.reply_err(msg, ERR_UNKNOWN_OBJECT, &active_path)
        }
    }

    fn handle_props_get(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(iface), Ok(prop)) = (r.get_str(), r.get_str()) else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected (iface, prop)");
        };
        let mut w = DbusWriter::new_le();
        match (path, iface.as_str(), prop.as_str()) {
            (NM_PATH, NM_IFACE, "WirelessEnabled") => {
                w.put_variant_bool(self.state.wireless_enabled)
            }
            (NM_PATH, NM_IFACE, "WirelessHardwareEnabled") => {
                w.put_variant_bool(self.state.wireless_hardware_enabled)
            }
            (NM_PATH, NM_IFACE, "NetworkingEnabled") => {
                w.put_variant_bool(self.networking_enabled)
            }
            (NM_PATH, NM_IFACE, "WwanEnabled" | "WwanHardwareEnabled" | "Startup") => {
                w.put_variant_bool(false)
            }
            (NM_PATH, NM_IFACE, "WimaxEnabled" | "WimaxHardwareEnabled") => {
                w.put_variant_bool(false)
            }
            (
                NM_PATH,
                NM_IFACE,
                "ConnectivityCheckAvailable" | "ConnectivityCheckEnabled",
            ) => w.put_variant_bool(true),
            (NM_PATH, NM_IFACE, "State") => w.put_variant_u32(self.state.nm_state.as_u32()),
            (NM_PATH, NM_IFACE, "Connectivity") => {
                w.put_variant_u32(self.state.connectivity.as_u32())
            }
            (NM_PATH, NM_IFACE, "Metered") => w.put_variant_u32(0),
            (NM_PATH, NM_IFACE, "Devices" | "AllDevices") => {
                let d = self.device_paths();
                w.put_variant_obj_path_array(&d);
            }
            (NM_PATH, NM_IFACE, "ActiveConnections") => {
                let a = self.active_connection_paths();
                w.put_variant_obj_path_array(&a);
            }
            (NM_PATH, NM_IFACE, "PrimaryConnection") => {
                w.put_variant_obj_path(&self.primary_connection_path());
            }
            (NM_PATH, NM_IFACE, "PrimaryConnectionType") => {
                w.put_variant_str(self.primary_connection_type());
            }
            (NM_PATH, NM_IFACE, "ActivatingConnection") => w.put_variant_obj_path("/"),
            (NM_PATH, NM_IFACE, "Checkpoints") => w.put_variant_obj_path_array(&[]),
            (NM_PATH, NM_IFACE, "Capabilities") => w.put_variant_u32_array(&[]),
            (NM_PATH, NM_IFACE, "ConnectivityCheckUri") => w.put_variant_str(""),
            (NM_PATH, NM_IFACE, "GlobalDnsConfiguration") => w.put_variant_empty_dict(),
            (NM_PATH, NM_IFACE, "Version") => w.put_variant_str("1.46.0"),
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Udi") => {
                w.put_variant_str("/sys/devices/virtual/net/wlan0");
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Interface" | "IpInterface") => {
                w.put_variant_str(&self.state.interface_name);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "HwAddress") => {
                w.put_variant_str(&self.state.hw_address);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Driver") => w.put_variant_str("corewlan"),
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "DriverVersion") => w.put_variant_str("1.0"),
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Capabilities") => {
                w.put_variant_u32(NM_DEVICE_CAP_NM_SUPPORTED);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "DeviceType") => {
                w.put_variant_u32(NM_DEVICE_TYPE_WIFI);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "State") => {
                w.put_variant_u32(self.state.device_state.as_u32());
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "StateReason") => {
                w.put_state_reason(self.state.device_state);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "ActiveConnection") => {
                w.put_variant_obj_path(
                    self.active_wifi_conn_path.as_deref().unwrap_or("/"),
                );
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Ip4Config") => {
                w.put_variant_obj_path(self.wifi_ip4_config_path());
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Ip4Address") => {
                w.put_variant_u32(self.wifi_ip4_address_u32());
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Dhcp4Config" | "Ip6Config" | "Dhcp6Config") => {
                w.put_variant_obj_path("/");
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "AvailableConnections") => {
                let conns = self.available_wifi_connection_paths();
                w.put_variant_obj_path_array(&conns);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Managed" | "Autoconnect" | "Real") => {
                w.put_variant_bool(true);
            }
            (
                NM_WIFI_DEVICE_PATH,
                NM_DEVICE_IFACE,
                "FirmwareMissing" | "NmPluginMissing",
            ) => {
                w.put_variant_bool(false);
            }
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Metered") => w.put_variant_u32(0),
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Mtu") => w.put_variant_u32(1500),
            (NM_ETH_DEVICE_PATH, NM_DEVICE_IFACE, prop) if self.state.ethernet_connected => {
                if !self.write_virtual_device_single_prop(
                    &mut w,
                    "eth0",
                    "macos-bridge",
                    NM_DEVICE_TYPE_ETHERNET,
                    self.active_eth_conn_path.as_deref(),
                    self.eth_settings_path.as_deref(),
                    prop,
                ) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            (NM_ETH_DEVICE_PATH, NM_WIRED_IFACE, prop) if self.state.ethernet_connected => {
                if !Self::write_wired_single_prop(&mut w, prop) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            (NM_VPN_DEVICE_PATH, NM_DEVICE_IFACE, prop) if self.state.tailscale_vpn_active => {
                if !self.write_virtual_device_single_prop(
                    &mut w,
                    "tailscale0",
                    "utun",
                    NM_DEVICE_TYPE_TUN,
                    self.active_vpn_conn_path.as_deref(),
                    self.vpn_settings_path.as_deref(),
                    prop,
                ) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            (NM_VPN_DEVICE_PATH, NM_TUN_IFACE, prop) if self.state.tailscale_vpn_active => {
                if !Self::write_tun_single_prop(&mut w, prop) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "HwAddress" | "PermHwAddress") => {
                w.put_variant_str(&self.state.hw_address);
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "Mode") => {
                w.put_variant_u32(NM_802_11_MODE_INFRA);
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "Bitrate") => {
                w.put_variant_u32(self.state.bitrate_kbps);
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "AccessPoints") => {
                let aps: Vec<String> = self.ap_paths.values().cloned().collect();
                w.put_variant_obj_path_array(&aps);
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "ActiveAccessPoint") => {
                w.put_variant_obj_path(&self.active_ap_path());
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "LastScan") => {
                w.put_variant_i64(self.last_scan_ms);
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE, "WirelessCapabilities") => {
                w.put_variant_u32(
                    NM_WIFI_DEVICE_CAP_CIPHER_WEP40
                        | NM_WIFI_DEVICE_CAP_CIPHER_WEP104
                        | NM_WIFI_DEVICE_CAP_CIPHER_TKIP
                        | NM_WIFI_DEVICE_CAP_CIPHER_CCMP
                        | NM_WIFI_DEVICE_CAP_WPA
                        | NM_WIFI_DEVICE_CAP_RSN
                        | NM_WIFI_DEVICE_CAP_FREQ_2GHZ
                        | NM_WIFI_DEVICE_CAP_FREQ_5GHZ,
                );
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE, "Connections") => {
                let c = self.all_settings_paths();
                w.put_variant_obj_path_array(&c);
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE, "Hostname") => w.put_variant_str("localhost"),
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE, "CanModify") => w.put_variant_bool(true),
            (NM_DNS_MGR_PATH, NM_DNS_MGR_IFACE, prop) => {
                if !Self::write_dns_mgr_single_prop(&mut w, prop) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            (p, NM_SETTINGS_CONN_IFACE, prop)
                if p.starts_with("/org/freedesktop/NetworkManager/Settings/") =>
            {
                if self.find_settings_conn_by_path(p).is_none() {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                }
                match prop {
                    "Unsaved" => w.put_variant_bool(false),
                    "Flags" => w.put_variant_u32(0),
                    "Filename" => w.put_variant_str(""),
                    _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop),
                }
            }
            (p, NM_AP_IFACE, prop) if p.starts_with("/org/freedesktop/NetworkManager/AccessPoint/") => {
                let last_seen = self.ap_last_seen_sec();
                let Some(ap) = self.find_ap_by_path(p) else {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                };
                match prop {
                    "Ssid" => w.put_variant_bytes(ap.ssid.as_bytes()),
                    "HwAddress" => w.put_variant_str(&ap.bssid),
                    "Strength" => w.put_variant_u8(ap.strength),
                    "Frequency" => w.put_variant_u32(ap.frequency_mhz),
                    "MaxBitrate" => w.put_variant_u32(ap.max_bitrate_kbps),
                    "Flags" => w.put_variant_u32(ap.flags),
                    "WpaFlags" => w.put_variant_u32(ap.wpa_flags),
                    "RsnFlags" => w.put_variant_u32(ap.rsn_flags),
                    "Mode" => w.put_variant_u32(ap.mode),
                    "LastSeen" => w.put_variant_i32(last_seen),
                    _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop),
                }
            }
            (p, NM_ACTIVE_CONN_IFACE, prop)
                if p.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/") =>
            {
                if !self.write_active_conn_single_prop(&mut w, p, prop) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            (p, NM_VPN_CONN_IFACE, prop)
                if self.active_vpn_conn_path.as_deref() == Some(p) =>
            {
                match prop {
                    "VpnState" => w.put_variant_u32(NM_VPN_CONNECTION_STATE_ACTIVATED),
                    "Banner" => w.put_variant_str(""),
                    _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop),
                }
            }
            (NM_WIFI_IP4_CONFIG_PATH, NM_IP4_CONFIG_IFACE, prop) => {
                let Some(ref cfg) = self.state.ip4_config else {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, path);
                };
                if !Self::write_ip4_config_single_prop(&mut w, cfg, prop) {
                    return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop);
                }
            }
            _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, &format!("{iface}.{prop}")),
        }
        self.reply_ok(msg, "v", w.finish())
    }

    fn handle_props_get_all(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(iface) = r.get_str() else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected interface string");
        };
        let mut w = DbusWriter::new_le();
        match (path, iface.as_str()) {
            (NM_PATH, NM_IFACE) => self.write_manager_props(&mut w),
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE) => self.write_wifi_device_props(&mut w),
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE) => self.write_wireless_props(&mut w),
            (NM_ETH_DEVICE_PATH, NM_DEVICE_IFACE) if self.state.ethernet_connected => {
                self.write_virtual_device_props(
                    &mut w,
                    "eth0",
                    "macos-bridge",
                    NM_DEVICE_TYPE_ETHERNET,
                    self.active_eth_conn_path.as_deref(),
                    self.eth_settings_path.as_deref(),
                );
            }
            (NM_ETH_DEVICE_PATH, NM_WIRED_IFACE) if self.state.ethernet_connected => {
                Self::write_wired_props(&mut w);
            }
            (NM_VPN_DEVICE_PATH, NM_DEVICE_IFACE) if self.state.tailscale_vpn_active => {
                self.write_virtual_device_props(
                    &mut w,
                    "tailscale0",
                    "utun",
                    NM_DEVICE_TYPE_TUN,
                    self.active_vpn_conn_path.as_deref(),
                    self.vpn_settings_path.as_deref(),
                );
            }
            (NM_VPN_DEVICE_PATH, NM_TUN_IFACE) if self.state.tailscale_vpn_active => {
                Self::write_tun_props(&mut w);
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE) => self.write_settings_props(&mut w),
            (NM_DNS_MGR_PATH, NM_DNS_MGR_IFACE) => Self::write_dns_mgr_props(&mut w),
            (p, NM_SETTINGS_CONN_IFACE)
                if p.starts_with("/org/freedesktop/NetworkManager/Settings/") =>
            {
                if self.find_settings_conn_by_path(p).is_none() {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                }
                Self::write_settings_conn_props(&mut w);
            }
            (p, NM_AP_IFACE) if p.starts_with("/org/freedesktop/NetworkManager/AccessPoint/") => {
                let last_seen = self.ap_last_seen_sec();
                let Some(ap) = self.find_ap_by_path(p) else {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                };
                Self::write_ap_props(&mut w, ap, last_seen);
            }
            (p, NM_ACTIVE_CONN_IFACE)
                if p.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/") =>
            {
                if !self.write_active_conn_props(&mut w, p) {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                }
            }
            (p, NM_VPN_CONN_IFACE) if self.active_vpn_conn_path.as_deref() == Some(p) => {
                Self::write_vpn_conn_props(&mut w);
            }
            (NM_WIFI_IP4_CONFIG_PATH, NM_IP4_CONFIG_IFACE) => {
                let Some(ref cfg) = self.state.ip4_config else {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, path);
                };
                Self::write_ip4_config_props(&mut w, cfg);
            }
            _ => return self.reply_err(msg, ERR_UNKNOWN_INTERFACE, &iface),
        }
        self.reply_ok(msg, "a{sv}", w.finish())
    }

    fn handle_set_networking_enabled(
        &mut self,
        msg: &DbusMessage,
        enabled: bool,
    ) -> Vec<DbusMessage> {
        if !self.is_dry_run() {
            if let Err(e) = self.backend.set_wifi_power(enabled) {
                let err_name = match e.kind() {
                    io::ErrorKind::PermissionDenied => ERR_PERMISSION_DENIED,
                    io::ErrorKind::InvalidInput => ERR_INVALID_ARGS,
                    _ => ERR_FAILED,
                };
                return self.reply_err(msg, err_name, &e.to_string());
            }
            if let Some(ref hook) = self.bt_power_hook {
                let _ = hook(enabled);
            }
        }
        let prev_net = self.networking_enabled;
        self.networking_enabled = enabled;
        self.persist_rfkill_state(!enabled, !enabled);

        let mut st = if self.is_dry_run() {
            self.state.clone()
        } else {
            self.backend.snapshot()
        };
        st.wireless_enabled = enabled;
        st.wireless_hardware_enabled = true;
        st.recompute_derived_states();
        if !enabled {
            st.nm_state = NmState::Asleep;
            st.connectivity = NetworkConnectivity::None;
        }
        let mut sigs = self.apply_state(st);
        if prev_net != self.networking_enabled && !Self::has_manager_props_changed(&sigs) {
            sigs.push(self.sig_manager_props_changed());
        }
        let mut res = self.reply_empty(msg);
        res.append(&mut sigs);
        res
    }

    fn handle_props_set(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(iface), Ok(prop), Ok(val)) = (r.get_str(), r.get_str(), r.get_variant()) else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected (iface, prop, variant)");
        };
        match (path, iface.as_str(), prop.as_str(), val) {
            (NM_PATH, NM_IFACE, "WirelessEnabled", DbusVal::Bool(enabled)) => {
                if !self.is_dry_run()
                    && let Err(e) = self.backend.set_wifi_power(enabled)
                {
                    let err_name = match e.kind() {
                        io::ErrorKind::PermissionDenied => ERR_PERMISSION_DENIED,
                        io::ErrorKind::InvalidInput => ERR_INVALID_ARGS,
                        _ => ERR_FAILED,
                    };
                    return self.reply_err(msg, err_name, &e.to_string());
                }
                let prev_net = self.networking_enabled;
                if enabled {
                    self.networking_enabled = true;
                }
                let bt_blocked = self.bluetooth_soft_blocked;
                self.persist_rfkill_state(!enabled, bt_blocked);

                let mut st = if self.is_dry_run() {
                    self.state.clone()
                } else {
                    self.backend.snapshot()
                };
                st.wireless_enabled = enabled;
                st.wireless_hardware_enabled = true;
                st.recompute_derived_states();
                let mut sigs = self.apply_state(st);
                if prev_net != self.networking_enabled && !Self::has_manager_props_changed(&sigs) {
                    sigs.push(self.sig_manager_props_changed());
                }
                let mut res = self.reply_empty(msg);
                res.append(&mut sigs);
                res
            }
            (NM_PATH, NM_IFACE, "WirelessEnabled", _) => {
                self.reply_err(msg, ERR_INVALID_ARGS, "WirelessEnabled requires boolean")
            }
            (NM_PATH, NM_IFACE, "NetworkingEnabled", DbusVal::Bool(enabled)) => {
                self.handle_set_networking_enabled(msg, enabled)
            }
            (NM_PATH, NM_IFACE, "NetworkingEnabled", _) => {
                self.reply_err(msg, ERR_INVALID_ARGS, "NetworkingEnabled requires boolean")
            }
            _ => self.reply_err(msg, ERR_PROPERTY_READ_ONLY, &prop),
        }
    }

    fn find_ap_by_path(&self, path: &str) -> Option<&AccessPointInfo> {
        if let Some(key) = self
            .ap_paths
            .iter()
            .find_map(|(k, v)| (v == path).then_some(k))
            && let Some(ap) = self
                .state
                .access_points
                .iter()
                .find(|ap| Self::ap_key(ap) == *key)
        {
            return Some(ap);
        }
        self.retired_aps
            .get(path)
            .and_then(|(ap, retired_at)| (retired_at.elapsed() < RETIRED_AP_GRACE_TTL).then_some(ap))
    }

    fn find_profile_by_path(&self, path: &str) -> Option<&SavedProfile> {
        let uuid = self
            .settings_paths
            .iter()
            .find_map(|(k, v)| (v == path).then_some(k))?;
        self.state.saved_profiles.iter().find(|p| &p.uuid == uuid)
    }

    fn write_manager_props(&self, w: &mut DbusWriter) {
        let devices = self.device_paths();
        let active = self.active_connection_paths();
        let primary = self.primary_connection_path();
        let primary_type = self.primary_connection_type();
        w.put_array(8, |w| {
            w.put_dict_entry_sv("WirelessEnabled", |w| {
                w.put_variant_bool(self.state.wireless_enabled)
            });
            w.put_dict_entry_sv("WirelessHardwareEnabled", |w| {
                w.put_variant_bool(self.state.wireless_hardware_enabled)
            });
            w.put_dict_entry_sv("NetworkingEnabled", |w| {
                w.put_variant_bool(self.networking_enabled)
            });
            w.put_dict_entry_sv("WwanEnabled", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("WwanHardwareEnabled", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("WimaxEnabled", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("WimaxHardwareEnabled", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("Startup", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("ConnectivityCheckAvailable", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("ConnectivityCheckEnabled", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("ConnectivityCheckUri", |w| w.put_variant_str(""));
            w.put_dict_entry_sv("State", |w| w.put_variant_u32(self.state.nm_state.as_u32()));
            w.put_dict_entry_sv("Connectivity", |w| {
                w.put_variant_u32(self.state.connectivity.as_u32())
            });
            w.put_dict_entry_sv("Metered", |w| w.put_variant_u32(0));
            w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devices));
            w.put_dict_entry_sv("AllDevices", |w| w.put_variant_obj_path_array(&devices));
            w.put_dict_entry_sv("ActiveConnections", |w| w.put_variant_obj_path_array(&active));
            w.put_dict_entry_sv("PrimaryConnection", |w| w.put_variant_obj_path(&primary));
            w.put_dict_entry_sv("PrimaryConnectionType", |w| w.put_variant_str(primary_type));
            w.put_dict_entry_sv("ActivatingConnection", |w| w.put_variant_obj_path("/"));
            w.put_dict_entry_sv("Checkpoints", |w| w.put_variant_obj_path_array(&[]));
            w.put_dict_entry_sv("Capabilities", |w| w.put_variant_u32_array(&[]));
            w.put_dict_entry_sv("GlobalDnsConfiguration", |w| w.put_variant_empty_dict());
            w.put_dict_entry_sv("Version", |w| w.put_variant_str("1.46.0"));
        });
    }

    fn write_wifi_device_props(&self, w: &mut DbusWriter) {
        let active = self.active_wifi_conn_path.as_deref().unwrap_or("/");
        let ip4_path = self.wifi_ip4_config_path();
        let ip4_addr = self.wifi_ip4_address_u32();
        let avail_conns = self.available_wifi_connection_paths();
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Udi", |w| {
                w.put_variant_str("/sys/devices/virtual/net/wlan0")
            });
            w.put_dict_entry_sv("Interface", |w| w.put_variant_str(&self.state.interface_name));
            w.put_dict_entry_sv("IpInterface", |w| w.put_variant_str(&self.state.interface_name));
            w.put_dict_entry_sv("HwAddress", |w| w.put_variant_str(&self.state.hw_address));
            w.put_dict_entry_sv("Driver", |w| w.put_variant_str("corewlan"));
            w.put_dict_entry_sv("DriverVersion", |w| w.put_variant_str("1.0"));
            w.put_dict_entry_sv("Capabilities", |w| {
                w.put_variant_u32(NM_DEVICE_CAP_NM_SUPPORTED)
            });
            w.put_dict_entry_sv("DeviceType", |w| w.put_variant_u32(NM_DEVICE_TYPE_WIFI));
            w.put_dict_entry_sv("State", |w| {
                w.put_variant_u32(self.state.device_state.as_u32())
            });
            w.put_dict_entry_sv("StateReason", |w| w.put_state_reason(self.state.device_state));
            w.put_dict_entry_sv("ActiveConnection", |w| w.put_variant_obj_path(active));
            w.put_dict_entry_sv("Ip4Config", |w| w.put_variant_obj_path(ip4_path));
            w.put_dict_entry_sv("Ip4Address", |w| w.put_variant_u32(ip4_addr));
            w.put_dict_entry_sv("Dhcp4Config", |w| w.put_variant_obj_path("/"));
            w.put_dict_entry_sv("Ip6Config", |w| w.put_variant_obj_path("/"));
            w.put_dict_entry_sv("Dhcp6Config", |w| w.put_variant_obj_path("/"));
            w.put_dict_entry_sv("AvailableConnections", |w| {
                w.put_variant_obj_path_array(&avail_conns)
            });
            w.put_dict_entry_sv("Managed", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("Autoconnect", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("Real", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("FirmwareMissing", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("NmPluginMissing", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("Metered", |w| w.put_variant_u32(0));
            w.put_dict_entry_sv("Mtu", |w| w.put_variant_u32(1500));
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn write_virtual_device_single_prop(
        &self,
        w: &mut DbusWriter,
        ifname: &str,
        driver: &str,
        dev_type: u32,
        active: Option<&str>,
        avail_conn: Option<&str>,
        prop: &str,
    ) -> bool {
        match prop {
            "Udi" => w.put_variant_str(&format!("/sys/devices/virtual/net/{ifname}")),
            "Interface" | "IpInterface" => w.put_variant_str(ifname),
            "HwAddress" => {
                let addr = if dev_type == NM_DEVICE_TYPE_ETHERNET {
                    "02:00:00:00:00:02"
                } else {
                    ""
                };
                w.put_variant_str(addr);
            }
            "Driver" => w.put_variant_str(driver),
            "DriverVersion" => w.put_variant_str("1.0"),
            "Capabilities" => w.put_variant_u32(NM_DEVICE_CAP_NM_SUPPORTED),
            "DeviceType" => w.put_variant_u32(dev_type),
            "State" => w.put_variant_u32(NmDeviceState::Activated.as_u32()),
            "StateReason" => w.put_state_reason(NmDeviceState::Activated),
            "ActiveConnection" => w.put_variant_obj_path(active.unwrap_or("/")),
            "Ip4Config" | "Dhcp4Config" | "Ip6Config" | "Dhcp6Config" => {
                w.put_variant_obj_path("/")
            }
            "Ip4Address" | "Metered" => w.put_variant_u32(0),
            "Mtu" => w.put_variant_u32(1500),
            "AvailableConnections" => {
                let conns: Vec<String> = avail_conn.map(str::to_string).into_iter().collect();
                w.put_variant_obj_path_array(&conns);
            }
            "Managed" | "Autoconnect" | "Real" => w.put_variant_bool(true),
            "FirmwareMissing" | "NmPluginMissing" => w.put_variant_bool(false),
            _ => return false,
        }
        true
    }

    fn write_virtual_device_props(
        &self,
        w: &mut DbusWriter,
        ifname: &str,
        driver: &str,
        dev_type: u32,
        active: Option<&str>,
        avail_conn: Option<&str>,
    ) {
        w.put_array(8, |w| {
            for prop in [
                "Udi",
                "Interface",
                "IpInterface",
                "HwAddress",
                "Driver",
                "DriverVersion",
                "Capabilities",
                "DeviceType",
                "State",
                "StateReason",
                "ActiveConnection",
                "Ip4Config",
                "Ip4Address",
                "Dhcp4Config",
                "Ip6Config",
                "Dhcp6Config",
                "AvailableConnections",
                "Managed",
                "Autoconnect",
                "Real",
                "FirmwareMissing",
                "NmPluginMissing",
                "Metered",
                "Mtu",
            ] {
                w.put_dict_entry_sv(prop, |w| {
                    let _ = self.write_virtual_device_single_prop(
                        w, ifname, driver, dev_type, active, avail_conn, prop,
                    );
                });
            }
        });
    }

    fn write_wired_single_prop(w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "HwAddress" | "PermHwAddress" => w.put_variant_str("02:00:00:00:00:02"),
            "Speed" => w.put_variant_u32(1000),
            "Carrier" => w.put_variant_bool(true),
            "S390Subchannels" => w.put_variant_str_array(&[]),
            _ => return false,
        }
        true
    }

    fn write_wired_props(w: &mut DbusWriter) {
        w.put_array(8, |w| {
            for prop in ["HwAddress", "PermHwAddress", "Speed", "Carrier", "S390Subchannels"] {
                w.put_dict_entry_sv(prop, |w| {
                    let _ = Self::write_wired_single_prop(w, prop);
                });
            }
        });
    }

    fn write_tun_single_prop(w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "Owner" | "Group" => w.put_variant_i64(-1),
            "Mode" => w.put_variant_str("tun"),
            "NoPi" | "VnetHdr" | "MultiQueue" => w.put_variant_bool(false),
            "HwAddress" => w.put_variant_str(""),
            _ => return false,
        }
        true
    }

    fn write_tun_props(w: &mut DbusWriter) {
        w.put_array(8, |w| {
            for prop in [
                "Owner",
                "Group",
                "Mode",
                "NoPi",
                "VnetHdr",
                "MultiQueue",
                "HwAddress",
            ] {
                w.put_dict_entry_sv(prop, |w| {
                    let _ = Self::write_tun_single_prop(w, prop);
                });
            }
        });
    }

    fn write_vpn_conn_props(w: &mut DbusWriter) {
        w.put_array(8, |w| {
            w.put_dict_entry_sv("VpnState", |w| {
                w.put_variant_u32(NM_VPN_CONNECTION_STATE_ACTIVATED)
            });
            w.put_dict_entry_sv("Banner", |w| w.put_variant_str(""));
        });
    }

    fn write_dns_mgr_single_prop(w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "Mode" => w.put_variant_str("default"),
            "RcManager" => w.put_variant_str("unmanaged"),
            "Configuration" => {
                w.put_sig("aa{sv}");
                w.put_array(4, |_| {});
            }
            _ => return false,
        }
        true
    }

    fn write_dns_mgr_props(w: &mut DbusWriter) {
        w.put_array(8, |w| {
            for prop in ["Mode", "RcManager", "Configuration"] {
                w.put_dict_entry_sv(prop, |w| {
                    let _ = Self::write_dns_mgr_single_prop(w, prop);
                });
            }
        });
    }

    fn write_wireless_props(&self, w: &mut DbusWriter) {
        let aps: Vec<String> = self.ap_paths.values().cloned().collect();
        let active_ap = self.active_ap_path();
        w.put_array(8, |w| {
            w.put_dict_entry_sv("HwAddress", |w| w.put_variant_str(&self.state.hw_address));
            w.put_dict_entry_sv("PermHwAddress", |w| w.put_variant_str(&self.state.hw_address));
            w.put_dict_entry_sv("Mode", |w| w.put_variant_u32(NM_802_11_MODE_INFRA));
            w.put_dict_entry_sv("Bitrate", |w| w.put_variant_u32(self.state.bitrate_kbps));
            w.put_dict_entry_sv("AccessPoints", |w| w.put_variant_obj_path_array(&aps));
            w.put_dict_entry_sv("ActiveAccessPoint", |w| w.put_variant_obj_path(&active_ap));
            w.put_dict_entry_sv("LastScan", |w| w.put_variant_i64(self.last_scan_ms));
            w.put_dict_entry_sv("WirelessCapabilities", |w| {
                w.put_variant_u32(
                    NM_WIFI_DEVICE_CAP_CIPHER_WEP40
                        | NM_WIFI_DEVICE_CAP_CIPHER_WEP104
                        | NM_WIFI_DEVICE_CAP_CIPHER_TKIP
                        | NM_WIFI_DEVICE_CAP_CIPHER_CCMP
                        | NM_WIFI_DEVICE_CAP_WPA
                        | NM_WIFI_DEVICE_CAP_RSN
                        | NM_WIFI_DEVICE_CAP_FREQ_2GHZ
                        | NM_WIFI_DEVICE_CAP_FREQ_5GHZ,
                )
            });
        });
    }

    fn write_ap_props(w: &mut DbusWriter, ap: &AccessPointInfo, last_seen: i32) {
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Ssid", |w| w.put_variant_bytes(ap.ssid.as_bytes()));
            w.put_dict_entry_sv("HwAddress", |w| w.put_variant_str(&ap.bssid));
            w.put_dict_entry_sv("Strength", |w| w.put_variant_u8(ap.strength));
            w.put_dict_entry_sv("Frequency", |w| w.put_variant_u32(ap.frequency_mhz));
            w.put_dict_entry_sv("MaxBitrate", |w| w.put_variant_u32(ap.max_bitrate_kbps));
            w.put_dict_entry_sv("Flags", |w| w.put_variant_u32(ap.flags));
            w.put_dict_entry_sv("WpaFlags", |w| w.put_variant_u32(ap.wpa_flags));
            w.put_dict_entry_sv("RsnFlags", |w| w.put_variant_u32(ap.rsn_flags));
            w.put_dict_entry_sv("Mode", |w| w.put_variant_u32(ap.mode));
            w.put_dict_entry_sv("LastSeen", |w| w.put_variant_i32(last_seen));
        });
    }

    fn write_settings_props(&self, w: &mut DbusWriter) {
        let conns = self.all_settings_paths();
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Connections", |w| w.put_variant_obj_path_array(&conns));
            w.put_dict_entry_sv("Hostname", |w| w.put_variant_str("localhost"));
            w.put_dict_entry_sv("CanModify", |w| w.put_variant_bool(true));
        });
    }

    fn write_settings_conn_props(w: &mut DbusWriter) {
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Unsaved", |w| w.put_variant_bool(false));
            w.put_dict_entry_sv("Flags", |w| w.put_variant_u32(0));
            w.put_dict_entry_sv("Filename", |w| w.put_variant_str(""));
        });
    }

    fn write_ip4_config_single_prop(
        w: &mut DbusWriter,
        cfg: &Ip4ConfigInfo,
        prop: &str,
    ) -> bool {
        match prop {
            "AddressData" => {
                w.put_sig("aa{sv}");
                w.put_array(4, |w| {
                    if !cfg.address.is_empty() {
                        w.put_array(8, |w| {
                            w.put_dict_entry_sv("address", |w| w.put_variant_str(&cfg.address));
                            w.put_dict_entry_sv("prefix", |w| w.put_variant_u32(cfg.prefix));
                        });
                    }
                });
                true
            }
            "Addresses" => {
                w.put_sig("aau");
                w.put_array(4, |w| {
                    if let Some(ip) = ipv4_to_nm_u32(&cfg.address) {
                        let gw = ipv4_to_nm_u32(&cfg.gateway).unwrap_or(0);
                        w.put_array(4, |w| {
                            w.put_u32(ip);
                            w.put_u32(cfg.prefix);
                            w.put_u32(gw);
                        });
                    }
                });
                true
            }
            "Gateway" => {
                w.put_variant_str(&cfg.gateway);
                true
            }
            "NameserverData" => {
                w.put_sig("aa{sv}");
                w.put_array(4, |w| {
                    for ns in &cfg.nameservers {
                        w.put_array(8, |w| {
                            w.put_dict_entry_sv("address", |w| w.put_variant_str(ns));
                        });
                    }
                });
                true
            }
            "Nameservers" => {
                w.put_sig("au");
                w.put_array(4, |w| {
                    for ns in &cfg.nameservers {
                        if let Some(ip) = ipv4_to_nm_u32(ns) {
                            w.put_u32(ip);
                        }
                    }
                });
                true
            }
            "Domains" => {
                w.put_variant_str_array(&cfg.domains);
                true
            }
            "Searches" | "DnsOptions" | "WinsServerData" => {
                w.put_variant_str_array(&[]);
                true
            }
            "DnsPriority" => {
                w.put_variant_i32(0);
                true
            }
            "WinsServers" => {
                w.put_variant_u32_array(&[]);
                true
            }
            "RouteData" => {
                w.put_sig("aa{sv}");
                w.put_array(4, |_| {});
                true
            }
            "Routes" => {
                w.put_sig("aau");
                w.put_array(4, |_| {});
                true
            }
            _ => false,
        }
    }

    fn write_ip4_config_props(w: &mut DbusWriter, cfg: &Ip4ConfigInfo) {
        w.put_array(8, |w| {
            for prop in [
                "AddressData",
                "Addresses",
                "Gateway",
                "NameserverData",
                "Nameservers",
                "Domains",
                "Searches",
                "DnsOptions",
                "DnsPriority",
                "WinsServerData",
                "WinsServers",
                "RouteData",
                "Routes",
            ] {
                w.put_dict_entry_sv(prop, |w| {
                    let _ = Self::write_ip4_config_single_prop(w, cfg, prop);
                });
            }
        });
    }

    fn write_ip4_config_object(w: &mut DbusWriter, cfg: &Ip4ConfigInfo) {
        w.put_obj_path(NM_WIFI_IP4_CONFIG_PATH);
        w.put_array(8, |w| {
            w.align(8);
            w.put_str(NM_IP4_CONFIG_IFACE);
            Self::write_ip4_config_props(w, cfg);
        });
    }

    fn write_connection_settings(w: &mut DbusWriter, prof: &SavedProfile) {
        w.put_array(8, |w| {
            w.align(8);
            w.put_str("connection");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("id", |w| w.put_variant_str(&prof.id));
                w.put_dict_entry_sv("uuid", |w| w.put_variant_str(&prof.uuid));
                w.put_dict_entry_sv("type", |w| w.put_variant_str("802-11-wireless"));
                w.put_dict_entry_sv("autoconnect", |w| w.put_variant_bool(prof.autoconnect));
            });

            w.align(8);
            w.put_str("802-11-wireless");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("ssid", |w| w.put_variant_bytes(prof.ssid.as_bytes()));
                w.put_dict_entry_sv("mode", |w| w.put_variant_str("infrastructure"));
            });

            if let Some(km) = prof.security.nm_key_mgmt() {
                w.align(8);
                w.put_str("802-11-wireless-security");
                w.put_array(8, |w| {
                    w.put_dict_entry_sv("key-mgmt", |w| w.put_variant_str(km));
                });
            }

            w.align(8);
            w.put_str("ipv4");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("method", |w| w.put_variant_str("auto"));
            });

            w.align(8);
            w.put_str("ipv6");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("method", |w| w.put_variant_str("auto"));
            });
        });
    }

    fn write_ethernet_connection_settings(w: &mut DbusWriter, id: &str, uuid: &str) {
        w.put_array(8, |w| {
            w.align(8);
            w.put_str("connection");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("id", |w| w.put_variant_str(id));
                w.put_dict_entry_sv("uuid", |w| w.put_variant_str(uuid));
                w.put_dict_entry_sv("type", |w| w.put_variant_str("802-3-ethernet"));
                w.put_dict_entry_sv("autoconnect", |w| w.put_variant_bool(true));
            });

            w.align(8);
            w.put_str("802-3-ethernet");
            w.put_array(8, |_| {});

            w.align(8);
            w.put_str("ipv4");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("method", |w| w.put_variant_str("auto"));
            });

            w.align(8);
            w.put_str("ipv6");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("method", |w| w.put_variant_str("auto"));
            });
        });
    }

    fn write_tun_connection_settings(w: &mut DbusWriter, id: &str, uuid: &str) {
        w.put_array(8, |w| {
            w.align(8);
            w.put_str("connection");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("id", |w| w.put_variant_str(id));
                w.put_dict_entry_sv("uuid", |w| w.put_variant_str(uuid));
                w.put_dict_entry_sv("type", |w| w.put_variant_str("tun"));
                w.put_dict_entry_sv("autoconnect", |w| w.put_variant_bool(true));
                w.put_dict_entry_sv("interface-name", |w| w.put_variant_str("tailscale0"));
            });

            w.align(8);
            w.put_str("tun");
            w.put_array(8, |w| {
                // NM_SETTING_TUN_MODE_TUN = 1
                w.put_dict_entry_sv("mode", |w| w.put_variant_u32(1));
            });

            w.align(8);
            w.put_str("ipv4");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("method", |w| w.put_variant_str("auto"));
            });

            w.align(8);
            w.put_str("ipv6");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("method", |w| w.put_variant_str("auto"));
            });
        });
    }

    fn write_active_conn_single_prop(&self, w: &mut DbusWriter, path: &str, prop: &str) -> bool {
        if self.active_wifi_conn_path.as_deref() == Some(path) {
            let ssid = self.state.active_ssid.as_deref().unwrap_or("");
            let uuid = deterministic_uuid_for_ssid(ssid);
            let conn_path = self
                .settings_paths
                .get(&uuid)
                .map(String::as_str)
                .unwrap_or("/");
            let active_ap = self.active_ap_path();
            let ip4_path = self.wifi_ip4_config_path();
            let devs = vec![NM_WIFI_DEVICE_PATH.to_string()];
            match prop {
                "Connection" => w.put_variant_obj_path(conn_path),
                "Id" => w.put_variant_str(ssid),
                "Uuid" => w.put_variant_str(&uuid),
                "Type" => w.put_variant_str("802-11-wireless"),
                "State" => w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED),
                "Default" => w.put_variant_bool(self.wifi_is_default_active()),
                "Default6" | "Vpn" => w.put_variant_bool(false),
                "Devices" => w.put_variant_obj_path_array(&devs),
                "SpecificObject" => w.put_variant_obj_path(&active_ap),
                "Ip4Config" => w.put_variant_obj_path(ip4_path),
                "Dhcp4Config" | "Ip6Config" | "Dhcp6Config" | "Master" => {
                    w.put_variant_obj_path("/")
                }
                "StateFlags" => w.put_variant_u32(self.wifi_active_state_flags()),
                _ => return false,
            }
            return true;
        }
        if self.active_eth_conn_path.as_deref() == Some(path) {
            let devs = vec![NM_ETH_DEVICE_PATH.to_string()];
            let eth_default = !(self.state.wifi_is_primary && self.active_wifi_conn_path.is_some());
            let conn_path = self.eth_settings_path.as_deref().unwrap_or("/");
            match prop {
                "Connection" => w.put_variant_obj_path(conn_path),
                "SpecificObject" | "Ip4Config" | "Dhcp4Config" | "Ip6Config" | "Dhcp6Config"
                | "Master" => w.put_variant_obj_path("/"),
                "Id" => w.put_variant_str("Wired Ethernet"),
                "Uuid" => w.put_variant_str(&deterministic_uuid_for_ssid("wired-ethernet")),
                "Type" => w.put_variant_str("802-3-ethernet"),
                "State" => w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED),
                "StateFlags" => w.put_variant_u32(
                    NM_ACTIVATION_STATE_FLAG_LAYER2_READY | NM_ACTIVATION_STATE_FLAG_IP4_READY,
                ),
                "Default" => w.put_variant_bool(eth_default),
                "Default6" | "Vpn" => w.put_variant_bool(false),
                "Devices" => w.put_variant_obj_path_array(&devs),
                _ => return false,
            }
            return true;
        }
        if self.active_vpn_conn_path.as_deref() == Some(path) {
            let devs = vec![NM_VPN_DEVICE_PATH.to_string()];
            let conn_path = self.vpn_settings_path.as_deref().unwrap_or("/");
            match prop {
                "Connection" => w.put_variant_obj_path(conn_path),
                "SpecificObject" | "Ip4Config" | "Dhcp4Config" | "Ip6Config" | "Dhcp6Config"
                | "Master" => w.put_variant_obj_path("/"),
                "Id" => w.put_variant_str("Tailscale"),
                "Uuid" => w.put_variant_str(&deterministic_uuid_for_ssid("tailscale-vpn")),
                "Type" => w.put_variant_str("tun"),
                "State" => w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED),
                "StateFlags" => w.put_variant_u32(0),
                "Default" | "Default6" => w.put_variant_bool(false),
                "Vpn" => w.put_variant_bool(true),
                "Devices" => w.put_variant_obj_path_array(&devs),
                _ => return false,
            }
            return true;
        }
        false
    }

    fn write_active_conn_props(&self, w: &mut DbusWriter, path: &str) -> bool {
        if self.active_wifi_conn_path.as_deref() == Some(path) {
            let ssid = self.state.active_ssid.as_deref().unwrap_or("");
            let uuid = deterministic_uuid_for_ssid(ssid);
            let conn_path = self
                .settings_paths
                .get(&uuid)
                .map(String::as_str)
                .unwrap_or("/");
            let active_ap = self.active_ap_path();
            let ip4_path = self.wifi_ip4_config_path();
            let devs = vec![NM_WIFI_DEVICE_PATH.to_string()];
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Connection", |w| w.put_variant_obj_path(conn_path));
                w.put_dict_entry_sv("Id", |w| w.put_variant_str(ssid));
                w.put_dict_entry_sv("Uuid", |w| w.put_variant_str(&uuid));
                w.put_dict_entry_sv("Type", |w| w.put_variant_str("802-11-wireless"));
                w.put_dict_entry_sv("State", |w| {
                    w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
                });
                w.put_dict_entry_sv("StateFlags", |w| {
                    w.put_variant_u32(self.wifi_active_state_flags())
                });
                w.put_dict_entry_sv("Default", |w| {
                    w.put_variant_bool(self.wifi_is_default_active())
                });
                w.put_dict_entry_sv("Default6", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Vpn", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devs));
                w.put_dict_entry_sv("SpecificObject", |w| w.put_variant_obj_path(&active_ap));
                w.put_dict_entry_sv("Ip4Config", |w| w.put_variant_obj_path(ip4_path));
                w.put_dict_entry_sv("Dhcp4Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Ip6Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Dhcp6Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Master", |w| w.put_variant_obj_path("/"));
            });
            return true;
        }
        if self.active_eth_conn_path.as_deref() == Some(path) {
            let devs = vec![NM_ETH_DEVICE_PATH.to_string()];
            let eth_default = !(self.state.wifi_is_primary && self.active_wifi_conn_path.is_some());
            let conn_path = self.eth_settings_path.as_deref().unwrap_or("/");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Connection", |w| w.put_variant_obj_path(conn_path));
                w.put_dict_entry_sv("Id", |w| w.put_variant_str("Wired Ethernet"));
                w.put_dict_entry_sv("Uuid", |w| {
                    w.put_variant_str(&deterministic_uuid_for_ssid("wired-ethernet"))
                });
                w.put_dict_entry_sv("Type", |w| w.put_variant_str("802-3-ethernet"));
                w.put_dict_entry_sv("State", |w| {
                    w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
                });
                w.put_dict_entry_sv("StateFlags", |w| {
                    w.put_variant_u32(
                        NM_ACTIVATION_STATE_FLAG_LAYER2_READY | NM_ACTIVATION_STATE_FLAG_IP4_READY,
                    )
                });
                w.put_dict_entry_sv("Default", |w| w.put_variant_bool(eth_default));
                w.put_dict_entry_sv("Default6", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Vpn", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devs));
                w.put_dict_entry_sv("SpecificObject", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Ip4Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Dhcp4Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Ip6Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Dhcp6Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Master", |w| w.put_variant_obj_path("/"));
            });
            return true;
        }
        if self.active_vpn_conn_path.as_deref() == Some(path) {
            let devs = vec![NM_VPN_DEVICE_PATH.to_string()];
            let conn_path = self.vpn_settings_path.as_deref().unwrap_or("/");
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Connection", |w| w.put_variant_obj_path(conn_path));
                w.put_dict_entry_sv("Id", |w| w.put_variant_str("Tailscale"));
                w.put_dict_entry_sv("Uuid", |w| {
                    w.put_variant_str(&deterministic_uuid_for_ssid("tailscale-vpn"))
                });
                w.put_dict_entry_sv("Type", |w| w.put_variant_str("tun"));
                w.put_dict_entry_sv("State", |w| {
                    w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
                });
                w.put_dict_entry_sv("StateFlags", |w| w.put_variant_u32(0));
                w.put_dict_entry_sv("Default", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Default6", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Vpn", |w| w.put_variant_bool(true));
                w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devs));
                w.put_dict_entry_sv("SpecificObject", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Ip4Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Dhcp4Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Ip6Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Dhcp6Config", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Master", |w| w.put_variant_obj_path("/"));
            });
            return true;
        }
        false
    }

    fn write_managed_objects(&self, w: &mut DbusWriter) {
        w.put_array(8, |w| {
            // /org/freedesktop/NetworkManager
            w.align(8);
            w.put_obj_path(NM_PATH);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(NM_IFACE);
                self.write_manager_props(w);
            });

            // /org/freedesktop/NetworkManager/Devices/1 (wlan0)
            w.align(8);
            w.put_obj_path(NM_WIFI_DEVICE_PATH);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(NM_DEVICE_IFACE);
                self.write_wifi_device_props(w);
                w.align(8);
                w.put_str(NM_WIRELESS_IFACE);
                self.write_wireless_props(w);
            });

            if self.state.ethernet_connected {
                w.align(8);
                w.put_obj_path(NM_ETH_DEVICE_PATH);
                w.put_array(8, |w| {
                    w.align(8);
                    w.put_str(NM_DEVICE_IFACE);
                    self.write_virtual_device_props(
                        w,
                        "eth0",
                        "macos-bridge",
                        NM_DEVICE_TYPE_ETHERNET,
                        self.active_eth_conn_path.as_deref(),
                        self.eth_settings_path.as_deref(),
                    );
                    w.align(8);
                    w.put_str(NM_WIRED_IFACE);
                    Self::write_wired_props(w);
                });
            }

            if self.state.tailscale_vpn_active {
                w.align(8);
                w.put_obj_path(NM_VPN_DEVICE_PATH);
                w.put_array(8, |w| {
                    w.align(8);
                    w.put_str(NM_DEVICE_IFACE);
                    self.write_virtual_device_props(
                        w,
                        "tailscale0",
                        "utun",
                        NM_DEVICE_TYPE_TUN,
                        self.active_vpn_conn_path.as_deref(),
                        self.vpn_settings_path.as_deref(),
                    );
                    w.align(8);
                    w.put_str(NM_TUN_IFACE);
                    Self::write_tun_props(w);
                });
            }

            // AccessPoints
            let last_seen = self.ap_last_seen_sec();
            for ap in &self.state.access_points {
                if let Some(path) = self.ap_paths.get(&Self::ap_key(ap)) {
                    w.align(8);
                    w.put_obj_path(path);
                    w.put_array(8, |w| {
                        w.align(8);
                        w.put_str(NM_AP_IFACE);
                        Self::write_ap_props(w, ap, last_seen);
                    });
                }
            }

            // Settings
            w.align(8);
            w.put_obj_path(NM_SETTINGS_PATH);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(NM_SETTINGS_IFACE);
                self.write_settings_props(w);
            });

            // DnsManager
            w.align(8);
            w.put_obj_path(NM_DNS_MGR_PATH);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(NM_DNS_MGR_IFACE);
                Self::write_dns_mgr_props(w);
            });

            // AgentManager
            w.align(8);
            w.put_obj_path(NM_AGENT_MGR_PATH);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(NM_AGENT_MGR_IFACE);
                w.put_array(8, |_| {});
            });

            // libnm waits for every referenced Settings.Connection before
            // completing NMClient initialization.
            for path in self.all_settings_paths() {
                w.align(8);
                w.put_obj_path(&path);
                w.put_array(8, |w| {
                    w.align(8);
                    w.put_str(NM_SETTINGS_CONN_IFACE);
                    Self::write_settings_conn_props(w);
                });
            }

            // IP4Config
            if self.state.device_state == NmDeviceState::Activated
                && let Some(ref cfg) = self.state.ip4_config
            {
                w.align(8);
                Self::write_ip4_config_object(w, cfg);
            }

            // ActiveConnections
            for path in self.active_connection_paths() {
                w.align(8);
                self.write_active_object(w, &path);
            }
        });
    }

    fn write_active_object(&self, w: &mut DbusWriter, path: &str) {
        w.put_obj_path(path);
        w.put_array(8, |w| {
            w.align(8);
            w.put_str(NM_ACTIVE_CONN_IFACE);
            self.write_active_conn_props(w, path);
            if self.active_vpn_conn_path.as_deref() == Some(path) {
                w.align(8);
                w.put_str(NM_VPN_CONN_IFACE);
                Self::write_vpn_conn_props(w);
            }
        });
    }

    fn introspect_xml(&self, path: &str) -> String {
        match path {
            "/" => r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="org"/>
</node>"#
                .to_string(),
            "/org" => r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="freedesktop"/>
</node>"#
                .to_string(),
            "/org/freedesktop" => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{DBUS_OBJMGR_IFACE}">
    <method name="GetManagedObjects"><arg name="objects" type="a{{oa{{sa{{sv}}}}}}" direction="out"/></method>
  </interface>
  <node name="NetworkManager"/>
</node>"#
            ),
            NM_PATH => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{DBUS_OBJMGR_IFACE}">
    <method name="GetManagedObjects"><arg name="objects" type="a{{oa{{sa{{sv}}}}}}" direction="out"/></method>
  </interface>
  <interface name="{NM_IFACE}">
    <method name="GetPermissions"><arg name="permissions" type="a{{ss}}" direction="out"/></method>
    <method name="GetDevices"><arg name="devices" type="ao" direction="out"/></method>
    <method name="GetAllDevices"><arg name="devices" type="ao" direction="out"/></method>
    <method name="GetDeviceByIpIface"><arg name="iface" type="s" direction="in"/><arg name="device" type="o" direction="out"/></method>
    <method name="ActivateConnection">
      <arg name="connection" type="o" direction="in"/>
      <arg name="device" type="o" direction="in"/>
      <arg name="specific_object" type="o" direction="in"/>
      <arg name="active_connection" type="o" direction="out"/>
    </method>
    <method name="AddAndActivateConnection">
      <arg name="connection" type="a{{sa{{sv}}}}" direction="in"/>
      <arg name="device" type="o" direction="in"/>
      <arg name="specific_object" type="o" direction="in"/>
      <arg name="path" type="o" direction="out"/>
      <arg name="active_connection" type="o" direction="out"/>
    </method>
    <method name="AddAndActivateConnection2">
      <arg name="connection" type="a{{sa{{sv}}}}" direction="in"/>
      <arg name="device" type="o" direction="in"/>
      <arg name="specific_object" type="o" direction="in"/>
      <arg name="options" type="a{{sv}}" direction="in"/>
      <arg name="path" type="o" direction="out"/>
      <arg name="active_connection" type="o" direction="out"/>
      <arg name="result" type="a{{sv}}" direction="out"/>
    </method>
    <method name="Enable"><arg name="enable" type="b" direction="in"/></method>
    <method name="DeactivateConnection"><arg name="active_connection" type="o" direction="in"/></method>
    <method name="CheckConnectivity"><arg name="connectivity" type="u" direction="out"/></method>
    <method name="state"><arg name="state" type="u" direction="out"/></method>
    <property name="WirelessEnabled" type="b" access="readwrite"/>
    <property name="WirelessHardwareEnabled" type="b" access="read"/>
    <property name="NetworkingEnabled" type="b" access="readwrite"/>
    <property name="State" type="u" access="read"/>
    <property name="Connectivity" type="u" access="read"/>
    <property name="Devices" type="ao" access="read"/>
    <property name="AllDevices" type="ao" access="read"/>
    <property name="ActiveConnections" type="ao" access="read"/>
    <property name="PrimaryConnection" type="o" access="read"/>
    <property name="PrimaryConnectionType" type="s" access="read"/>
    <property name="Version" type="s" access="read"/>
  </interface>
  <node name="Devices"/>
  <node name="Settings"/>
  <node name="AccessPoint"/>
  <node name="ActiveConnection"/>
  <node name="IP4Config"/>
  <node name="AgentManager"/>
  <node name="DnsManager"/>
</node>"#
            ),
            NM_WIFI_DEVICE_PATH => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_DEVICE_IFACE}">
    <method name="Disconnect"/>
    <property name="Interface" type="s" access="read"/>
    <property name="HwAddress" type="s" access="read"/>
    <property name="DeviceType" type="u" access="read"/>
    <property name="State" type="u" access="read"/>
    <property name="Ip4Config" type="o" access="read"/>
    <property name="ActiveConnection" type="o" access="read"/>
  </interface>
  <interface name="{NM_WIRELESS_IFACE}">
    <method name="RequestScan"><arg name="options" type="a{{sv}}" direction="in"/></method>
    <method name="GetAccessPoints"><arg name="access_points" type="ao" direction="out"/></method>
    <method name="GetAllAccessPoints"><arg name="access_points" type="ao" direction="out"/></method>
    <property name="HwAddress" type="s" access="read"/>
    <property name="Bitrate" type="u" access="read"/>
    <property name="AccessPoints" type="ao" access="read"/>
    <property name="ActiveAccessPoint" type="o" access="read"/>
    <property name="LastScan" type="x" access="read"/>
  </interface>
</node>"#
            ),
            NM_ETH_DEVICE_PATH if self.state.ethernet_connected => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_DEVICE_IFACE}">
    <method name="Disconnect"/>
    <property name="Interface" type="s" access="read"/>
    <property name="HwAddress" type="s" access="read"/>
    <property name="DeviceType" type="u" access="read"/>
    <property name="State" type="u" access="read"/>
  </interface>
  <interface name="{NM_WIRED_IFACE}">
    <property name="HwAddress" type="s" access="read"/>
    <property name="Speed" type="u" access="read"/>
    <property name="Carrier" type="b" access="read"/>
  </interface>
</node>"#
            ),
            NM_VPN_DEVICE_PATH if self.state.tailscale_vpn_active => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_DEVICE_IFACE}">
    <method name="Disconnect"/>
    <property name="Interface" type="s" access="read"/>
    <property name="HwAddress" type="s" access="read"/>
    <property name="DeviceType" type="u" access="read"/>
    <property name="State" type="u" access="read"/>
  </interface>
  <interface name="{NM_TUN_IFACE}">
    <property name="Mode" type="s" access="read"/>
    <property name="Owner" type="x" access="read"/>
    <property name="Group" type="x" access="read"/>
  </interface>
</node>"#
            ),
            NM_SETTINGS_PATH => {
                let mut children = String::new();
                for p in self.all_settings_paths() {
                    if let Some(id) = p.rsplit('/').next() {
                        children.push_str(&format!("  <node name=\"{id}\"/>\n"));
                    }
                }
                format!(
                    r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_SETTINGS_IFACE}">
    <method name="ListConnections"><arg name="connections" type="ao" direction="out"/></method>
    <method name="GetConnectionByUuid"><arg name="uuid" type="s" direction="in"/><arg name="connection" type="o" direction="out"/></method>
    <method name="SaveHostname"><arg name="hostname" type="s" direction="in"/></method>
    <property name="Connections" type="ao" access="read"/>
    <property name="Hostname" type="s" access="read"/>
    <property name="CanModify" type="b" access="read"/>
  </interface>
{children}</node>"#
                )
            }
            NM_AGENT_MGR_PATH => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_AGENT_MGR_IFACE}">
    <method name="Register"><arg name="identifier" type="s" direction="in"/></method>
    <method name="RegisterWithCapabilities"><arg name="identifier" type="s" direction="in"/><arg name="capabilities" type="u" direction="in"/></method>
    <method name="Unregister"/>
  </interface>
</node>"#
            ),
            NM_DNS_MGR_PATH => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_DNS_MGR_IFACE}">
    <property name="Mode" type="s" access="read"/>
    <property name="RcManager" type="s" access="read"/>
    <property name="Configuration" type="aa{{sv}}" access="read"/>
  </interface>
</node>"#
            ),
            NM_WIFI_IP4_CONFIG_PATH => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_IP4_CONFIG_IFACE}">
    <property name="AddressData" type="aa{{sv}}" access="read"/>
    <property name="Addresses" type="aau" access="read"/>
    <property name="Gateway" type="s" access="read"/>
    <property name="Nameservers" type="au" access="read"/>
    <property name="Domains" type="as" access="read"/>
    <property name="Searches" type="as" access="read"/>
    <property name="DnsOptions" type="as" access="read"/>
    <property name="Routes" type="aau" access="read"/>
  </interface>
</node>"#
            ),
            p if p.starts_with("/org/freedesktop/NetworkManager/Settings/")
                && self.find_settings_conn_by_path(p).is_some() =>
            {
                format!(
                    r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_SETTINGS_CONN_IFACE}">
    <method name="GetSettings"><arg name="settings" type="a{{sa{{sv}}}}" direction="out"/></method>
    <method name="GetSecrets"><arg name="setting_name" type="s" direction="in"/><arg name="secrets" type="a{{sa{{sv}}}}" direction="out"/></method>
    <method name="ClearSecrets"/>
    <method name="Save"/>
    <method name="Delete"/>
    <property name="Unsaved" type="b" access="read"/>
    <property name="Flags" type="u" access="read"/>
    <property name="Filename" type="s" access="read"/>
  </interface>
</node>"#
                )
            }
            p if p.starts_with("/org/freedesktop/NetworkManager/AccessPoint/")
                && self.find_ap_by_path(p).is_some() =>
            {
                format!(
                    r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_AP_IFACE}">
    <property name="Ssid" type="ay" access="read"/>
    <property name="HwAddress" type="s" access="read"/>
    <property name="Strength" type="y" access="read"/>
    <property name="Frequency" type="u" access="read"/>
    <property name="MaxBitrate" type="u" access="read"/>
    <property name="Flags" type="u" access="read"/>
    <property name="WpaFlags" type="u" access="read"/>
    <property name="RsnFlags" type="u" access="read"/>
    <property name="Mode" type="u" access="read"/>
    <property name="LastSeen" type="i" access="read"/>
  </interface>
</node>"#
                )
            }
            p if p.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/")
                && self.active_connection_paths().iter().any(|a| a == p) =>
            {
                let vpn_iface = if self.active_vpn_conn_path.as_deref() == Some(p) {
                    format!(
                        r#"  <interface name="{NM_VPN_CONN_IFACE}">
    <property name="VpnState" type="u" access="read"/>
    <property name="Banner" type="s" access="read"/>
  </interface>
"#
                    )
                } else {
                    String::new()
                };
                format!(
                    r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{NM_ACTIVE_CONN_IFACE}">
    <property name="Connection" type="o" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Uuid" type="s" access="read"/>
    <property name="Type" type="s" access="read"/>
    <property name="State" type="u" access="read"/>
    <property name="Default" type="b" access="read"/>
    <property name="Vpn" type="b" access="read"/>
    <property name="Devices" type="ao" access="read"/>
    <property name="SpecificObject" type="o" access="read"/>
    <property name="Ip4Config" type="o" access="read"/>
  </interface>
{vpn_iface}</node>"#
                )
            }
            _ => "<node/>".to_string(),
        }
    }

    // --------------------------------------------------------- Signal helpers ---

    fn make_signal(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: self.alloc_serial(),
            path: Some(path.to_string()),
            interface: Some(interface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: if signature.is_empty() {
                None
            } else {
                Some(signature.to_string())
            },
            body,
        }
    }

    fn sig_manager_props_changed(&mut self) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(NM_IFACE);
        self.write_manager_props(&mut w);
        w.put_array(4, |_| {});
        self.make_signal(
            NM_PATH,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            "sa{sv}as",
            w.finish(),
        )
    }

    fn sig_wireless_props_changed_subset(
        &mut self,
        hw_addr: bool,
        bitrate: bool,
        access_points: bool,
        active_ap: bool,
        last_scan: bool,
    ) -> DbusMessage {
        let aps: Vec<String> = if access_points {
            self.ap_paths.values().cloned().collect()
        } else {
            Vec::new()
        };
        let active_ap_path = if active_ap {
            self.active_ap_path()
        } else {
            String::new()
        };
        let mut w = DbusWriter::new_le();
        w.put_str(NM_WIRELESS_IFACE);
        w.put_array(8, |w| {
            if hw_addr {
                w.put_dict_entry_sv("HwAddress", |w| w.put_variant_str(&self.state.hw_address));
                w.put_dict_entry_sv("PermHwAddress", |w| w.put_variant_str(&self.state.hw_address));
            }
            if bitrate {
                w.put_dict_entry_sv("Bitrate", |w| w.put_variant_u32(self.state.bitrate_kbps));
            }
            if access_points {
                w.put_dict_entry_sv("AccessPoints", |w| w.put_variant_obj_path_array(&aps));
            }
            if active_ap {
                w.put_dict_entry_sv("ActiveAccessPoint", |w| {
                    w.put_variant_obj_path(&active_ap_path)
                });
            }
            if last_scan {
                w.put_dict_entry_sv("LastScan", |w| w.put_variant_i64(self.last_scan_ms));
            }
        });
        w.put_array(4, |_| {});
        self.make_signal(
            NM_WIFI_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            "sa{sv}as",
            w.finish(),
        )
    }

    fn sig_nm_state_changed(&mut self, state: u32) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_u32(state);
        self.make_signal(NM_PATH, NM_IFACE, "StateChanged", "u", w.finish())
    }

    fn sig_device_state_changed(
        &mut self,
        path: &str,
        new_state: u32,
        old_state: u32,
    ) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_u32(new_state);
        w.put_u32(old_state);
        w.put_u32(0);
        self.make_signal(path, NM_DEVICE_IFACE, "StateChanged", "uuu", w.finish())
    }

    fn sig_ap_added(&mut self, path: &str) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_obj_path(path);
        self.make_signal(
            NM_WIFI_DEVICE_PATH,
            NM_WIRELESS_IFACE,
            "AccessPointAdded",
            "o",
            w.finish(),
        )
    }

    fn sig_ap_removed(&mut self, path: &str) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_obj_path(path);
        self.make_signal(
            NM_WIFI_DEVICE_PATH,
            NM_WIRELESS_IFACE,
            "AccessPointRemoved",
            "o",
            w.finish(),
        )
    }

    fn sig_connection_removed(&mut self, path: &str) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_obj_path(path);
        self.make_signal(
            NM_SETTINGS_PATH,
            NM_SETTINGS_IFACE,
            "ConnectionRemoved",
            "o",
            w.finish(),
        )
    }

    fn sig_interfaces_added_ap(&mut self, path: &str, ap: &AccessPointInfo) -> DbusMessage {
        let last_seen = self.ap_last_seen_sec();
        let mut w = DbusWriter::new_le();
        w.put_obj_path(path);
        w.put_array(8, |w| {
            w.align(8);
            w.put_str(NM_AP_IFACE);
            Self::write_ap_props(w, ap, last_seen);
        });
        self.make_signal(
            "/org/freedesktop",
            DBUS_OBJMGR_IFACE,
            "InterfacesAdded",
            "oa{sa{sv}}",
            w.finish(),
        )
    }

    fn sig_interfaces_removed(&mut self, path: &str, ifaces: &[&str]) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_obj_path(path);
        w.put_array(4, |w| {
            for i in ifaces {
                w.put_str(i);
            }
        });
        self.make_signal(
            "/org/freedesktop",
            DBUS_OBJMGR_IFACE,
            "InterfacesRemoved",
            "oas",
            w.finish(),
        )
    }

    fn reply_empty(&mut self, req: &DbusMessage) -> Vec<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return Vec::new();
        }
        vec![DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_METHOD_RETURN,
            flags: 0,
            serial: self.alloc_serial(),
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(req.serial),
            destination: req.sender.clone(),
            sender: None,
            signature: None,
            body: Vec::new(),
        }]
    }

    fn reply_ok(&mut self, req: &DbusMessage, sig: &str, body: Vec<u8>) -> Vec<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return Vec::new();
        }
        vec![DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_METHOD_RETURN,
            flags: 0,
            serial: self.alloc_serial(),
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(req.serial),
            destination: req.sender.clone(),
            sender: None,
            signature: Some(sig.to_string()),
            body,
        }]
    }

    fn reply_err(&mut self, req: &DbusMessage, err_name: &str, text: &str) -> Vec<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return Vec::new();
        }
        let mut w = DbusWriter::new_le();
        w.put_str(text);
        vec![DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_ERROR,
            flags: 0,
            serial: self.alloc_serial(),
            path: None,
            interface: None,
            member: None,
            error_name: Some(err_name.to_string()),
            reply_serial: Some(req.serial),
            destination: req.sender.clone(),
            sender: None,
            signature: Some("s".to_string()),
            body: w.finish(),
        }]
    }
}

// ------------------------------------------------------------------ Tests ---

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rssi_to_strength_clamps_and_maps_linearly() {
        assert_eq!(rssi_to_strength(-110), 0);
        assert_eq!(rssi_to_strength(-100), 0);
        assert_eq!(rssi_to_strength(-75), 50);
        assert_eq!(rssi_to_strength(-65), 70);
        assert_eq!(rssi_to_strength(-50), 100);
        assert_eq!(rssi_to_strength(-20), 100);
    }

    #[test]
    fn security_flags_cover_open_wpa2_wpa3_and_transition() {
        let (f, w, r) = WifiSecurity::Open.to_nm_flags();
        assert_eq!((f, w, r), (0, 0, 0));

        let (f2, w2, r2) = WifiSecurity::Wpa2Psk.to_nm_flags();
        assert_eq!(f2, NM_802_11_AP_FLAGS_PRIVACY);
        assert_eq!(w2, 0);
        assert_ne!(r2 & NM_802_11_AP_SEC_KEY_MGMT_PSK, 0);
        assert_ne!(r2 & NM_802_11_AP_SEC_PAIR_CCMP, 0);
        assert_eq!(r2 & NM_802_11_AP_SEC_KEY_MGMT_SAE, 0);

        let (f3, _, r3) = WifiSecurity::Wpa3Sae.to_nm_flags();
        assert_eq!(f3, NM_802_11_AP_FLAGS_PRIVACY);
        assert_ne!(r3 & NM_802_11_AP_SEC_KEY_MGMT_SAE, 0);
        assert_eq!(r3 & NM_802_11_AP_SEC_KEY_MGMT_PSK, 0);

        let (_, _, rt) = WifiSecurity::Wpa2Wpa3Transition.to_nm_flags();
        assert_ne!(rt & NM_802_11_AP_SEC_KEY_MGMT_PSK, 0);
        assert_ne!(rt & NM_802_11_AP_SEC_KEY_MGMT_SAE, 0);
    }

    #[test]
    fn state_snapshot_and_connectivity_full_with_ethernet_and_tailscale() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        // Initial connectivity is NM_CONNECTIVITY_FULL.
        let req = DbusMessage::method_call(1, NM_PATH, NM_IFACE, "CheckConnectivity", None, vec![]);
        let replies = svc.handle_message(&req);
        assert_eq!(replies[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let mut r = DbusReader::new(&replies[0].body, replies[0].endian);
        assert_eq!(r.get_u32().unwrap(), NM_CONNECTIVITY_FULL);

        // Inject Ethernet + Tailscale VPN and verify GetDevices includes eth0 + tailscale0.
        let (tx, rx) = mpsc::channel();
        let _guard = backend.start_observing(tx).unwrap();
        backend.inject_connectivity(NetworkConnectivity::Full, true, true);
        let evt = rx.recv().unwrap();
        let sigs = svc.handle_backend_event(evt);
        assert!(sigs.iter().any(|s| s.member.as_deref() == Some("PropertiesChanged")));

        let get_dev = DbusMessage::method_call(2, NM_PATH, NM_IFACE, "GetDevices", None, vec![]);
        let dev_reply = svc.handle_message(&get_dev);
        let mut r = DbusReader::new(&dev_reply[0].body, dev_reply[0].endian);
        let devices = r.read_array(4, |r| r.get_str()).unwrap();
        assert_eq!(
            devices,
            vec![NM_WIFI_DEVICE_PATH, NM_ETH_DEVICE_PATH, NM_VPN_DEVICE_PATH]
        );
    }

    #[test]
    fn request_scan_add_and_activate_and_deactivate_flow() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        // 1. On-demand RequestScan populates Office-WPA3 and CoffeeShop and emits AccessPointAdded.
        let mut scan_body = DbusWriter::new_le();
        scan_body.put_array(8, |_| {});
        let scan_req = DbusMessage::method_call(
            10,
            NM_WIFI_DEVICE_PATH,
            NM_WIRELESS_IFACE,
            "RequestScan",
            Some("a{sv}"),
            scan_body.finish(),
        );
        let scan_out = svc.handle_message(&scan_req);
        assert_eq!(scan_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(backend.scan_count(), 1);
        assert!(
            scan_out
                .iter()
                .any(|m| m.member.as_deref() == Some("AccessPointAdded"))
        );

        // 2. AddAndActivateConnection with wrong password fails with error.
        let build_add_act = |ssid: &str, psk: &str| {
            let mut w = DbusWriter::new_le();
            w.put_array(8, |w| {
                w.align(8);
                w.put_str("802-11-wireless");
                w.put_array(8, |w| {
                    w.put_dict_entry_sv("ssid", |w| w.put_variant_bytes(ssid.as_bytes()));
                });
                w.align(8);
                w.put_str("802-11-wireless-security");
                w.put_array(8, |w| {
                    w.put_dict_entry_sv("psk", |w| w.put_variant_str(psk));
                });
            });
            w.put_obj_path(NM_WIFI_DEVICE_PATH);
            w.put_obj_path("/");
            w.finish()
        };

        let bad_req = DbusMessage::method_call(
            11,
            NM_PATH,
            NM_IFACE,
            "AddAndActivateConnection",
            Some("a{sa{sv}}oo"),
            build_add_act("Office-WPA3", "wrong-pass"),
        );
        let bad_out = svc.handle_message(&bad_req);
        assert_eq!(bad_out[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(bad_out[0].error_name.as_deref(), Some(ERR_AUTH_FAILED));

        // 3. AddAndActivateConnection with correct password succeeds and returns (settings_path, active_path).
        let ok_req = DbusMessage::method_call(
            12,
            NM_PATH,
            NM_IFACE,
            "AddAndActivateConnection",
            Some("a{sa{sv}}oo"),
            build_add_act("Office-WPA3", "ultra-secret-wpa3"),
        );
        let ok_out = svc.handle_message(&ok_req);
        assert_eq!(ok_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let mut r = DbusReader::new(&ok_out[0].body, ok_out[0].endian);
        let settings_path = r.get_str().unwrap();
        let active_path = r.get_str().unwrap();
        assert!(settings_path.starts_with("/org/freedesktop/NetworkManager/Settings/"));
        assert!(active_path.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/"));
        assert_eq!(svc.state().active_ssid.as_deref(), Some("Office-WPA3"));

        // 4. DeactivateConnection disassociates cleanly.
        let mut deact_w = DbusWriter::new_le();
        deact_w.put_obj_path(&active_path);
        let deact_req = DbusMessage::method_call(
            13,
            NM_PATH,
            NM_IFACE,
            "DeactivateConnection",
            Some("o"),
            deact_w.finish(),
        );
        let deact_out = svc.handle_message(&deact_req);
        assert_eq!(deact_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(svc.state().active_ssid, None);
        assert_eq!(svc.state().device_state, NmDeviceState::Disconnected);

        // 5. ActivateConnection on saved Settings path reconnects via Keychain (password = None).
        let list_req = DbusMessage::method_call(
            14,
            NM_SETTINGS_PATH,
            NM_SETTINGS_IFACE,
            "ListConnections",
            None,
            vec![],
        );
        let list_out = svc.handle_message(&list_req);
        let mut r = DbusReader::new(&list_out[0].body, list_out[0].endian);
        let conns = r.read_array(4, |r| r.get_str()).unwrap();
        assert!(conns.len() >= 2);

        let mut act_w = DbusWriter::new_le();
        act_w.put_obj_path(&conns[0]);
        act_w.put_obj_path(NM_WIFI_DEVICE_PATH);
        act_w.put_obj_path("/");
        let act_req = DbusMessage::method_call(
            15,
            NM_PATH,
            NM_IFACE,
            "ActivateConnection",
            Some("ooo"),
            act_w.finish(),
        );
        let act_out = svc.handle_message(&act_req);
        assert_eq!(act_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(svc.state().active_ssid.is_some());
    }

    #[test]
    fn properties_set_wireless_enabled_and_object_manager_roundtrip() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        // Disable Wi-Fi via Properties.Set on WirelessEnabled.
        let mut set_w = DbusWriter::new_le();
        set_w.put_str(NM_IFACE);
        set_w.put_str("WirelessEnabled");
        set_w.put_variant_bool(false);
        let set_msg = DbusMessage::method_call(
            20,
            NM_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_w.finish(),
        );
        let encoded = set_msg.encode();
        let raw_replies = svc.handle_raw(&encoded).unwrap();
        assert!(!raw_replies.is_empty());
        let decoded_reply = DbusMessage::decode(&raw_replies[0]).unwrap();
        assert_eq!(decoded_reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(!svc.state().wireless_enabled);
        assert_eq!(svc.state().device_state, NmDeviceState::Unavailable);

        // Re-enable Wi-Fi and verify ObjectManager GetManagedObjects encodes cleanly.
        let mut set_on = DbusWriter::new_le();
        set_on.put_str(NM_IFACE);
        set_on.put_str("WirelessEnabled");
        set_on.put_variant_bool(true);
        let on_msg = DbusMessage::method_call(
            21,
            NM_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_on.finish(),
        );
        let _ = svc.handle_message(&on_msg);
        assert!(svc.state().wireless_enabled);

        let om_req = DbusMessage::method_call(
            22,
            "/org/freedesktop",
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        let om_out = svc.handle_message(&om_req);
        assert_eq!(om_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(om_out[0].signature.as_deref(), Some("a{oa{sa{sv}}}"));
        let mut r = DbusReader::new(&om_out[0].body, om_out[0].endian);
        let objects = r
            .read_array(8, |r| {
                r.align(8)?;
                let path = r.get_str()?;
                let ifaces = r.read_array(8, |r2| {
                    r2.align(8)?;
                    let iface = r2.get_str()?;
                    let _props = r2.get_typed("a{sv}")?;
                    Ok(iface)
                })?;
                Ok((path, ifaces))
            })
            .unwrap();
        assert!(objects.iter().any(|(p, _)| p == NM_PATH));
        assert!(objects.iter().any(|(p, _)| p == NM_WIFI_DEVICE_PATH));
        assert!(objects.iter().any(|(p, _)| p == NM_SETTINGS_PATH));
        assert!(!svc.settings_paths.is_empty());
        for path in svc.settings_paths.values() {
            assert!(objects.iter().any(|(p, interfaces)| {
                p == path && interfaces.iter().any(|i| i == NM_SETTINGS_CONN_IFACE)
            }));
        }
    }

    const TSNEO_IPCONFIG_SUMMARY: &str = r#"<dictionary> {
  Active : TRUE
  BSSID : <redacted>
  LinkStatusActive : TRUE
  SSID : <redacted>
  Security : WPA2_PSK
  DHCP : <dictionary> {
    yiaddr = 172.19.158.50
    subnet_mask (ip): 255.255.255.0
    router (ip_mult): {172.19.158.124}
    domain_name_server (ip_mult): {172.19.158.124}
    vendor_specific (opaque): ANDROID_METERED
  }
}"#;

    #[test]
    fn redacted_cw_ssid_with_active_link_reports_activated_ap_and_ip4_config() {
        let ipcfg = parse_ipconfig_getsummary(TSNEO_IPCONFIG_SUMMARY);
        assert!(ipcfg.link_active);
        assert!(ipcfg.is_android_hotspot);
        assert_eq!(ipcfg.ssid, None);
        assert_eq!(ipcfg.bssid, None);
        assert_eq!(ipcfg.ipv4_address.as_deref(), Some("172.19.158.50"));
        assert_eq!(ipcfg.ipv4_prefix, Some(24));
        assert_eq!(ipcfg.ipv4_gateway.as_deref(), Some("172.19.158.124"));
        assert_eq!(ipcfg.nameservers, vec!["172.19.158.124"]);

        // Simulate Wave 49 CoreWLAN state: powerOn=true, transmitRate=432 Mbps, ssid=None, bssid=None.
        let cw = CwInterfaceReading {
            bsd_name: Some("en0".to_string()),
            hw_address: "7c:d1:ad:72:b9:0d".to_string(),
            power_on: true,
            service_active: true,
            interface_mode: 1,
            has_wlan_channel: true,
            channel: 36,
            channel_band: Some(2),
            ssid: None,
            bssid: None,
            rssi_dbm: -54,
            bitrate_kbps: 432_000,
            security: WifiSecurity::Wpa2Psk,
        };
        let state = build_wifi_snapshot(
            &cw,
            Some(&ipcfg),
            None,
            Vec::new(),
            Vec::new(),
            NetworkConnectivity::Full,
            false,
            false,
        );
        assert_eq!(state.device_state, NmDeviceState::Activated);
        assert_eq!(state.nm_state, NmState::ConnectedGlobal);
        assert_eq!(state.connectivity, NetworkConnectivity::Full);
        assert_eq!(state.active_ssid.as_deref(), Some("Android Hotspot (en0)"));
        assert!(state.active_bssid.as_deref().is_some_and(|b| b != "00:00:00:00:00:00"));
        assert_eq!(state.access_points.len(), 1);
        assert_eq!(state.access_points[0].frequency_mhz, 5180);
        assert_eq!(state.access_points[0].max_bitrate_kbps, 432_000);
        assert_eq!(state.access_points[0].strength, rssi_to_strength(-54));
        assert!(state.ip4_config.is_some());

        let backend = Arc::new(MockWifiBackend::new(state));
        let mut svc = NetworkManagerService::new(backend);

        // Verify Device.State = 100 (Activated) and Device.Ip4Config = /org/freedesktop/NetworkManager/IP4Config/1.
        let get_prop = |svc: &mut NetworkManagerService<MockWifiBackend>,
                        serial: u32,
                        path: &str,
                        iface: &str,
                        prop: &str| {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            w.put_str(prop);
            let req = DbusMessage::method_call(
                serial,
                path,
                DBUS_PROPS_IFACE,
                "Get",
                Some("ss"),
                w.finish(),
            );
            let reply = svc.handle_message(&req).remove(0);
            assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN, "failed {path} {iface}.{prop}");
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.get_variant().unwrap()
        };

        assert_eq!(
            get_prop(&mut svc, 1, NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "State"),
            DbusVal::U32(NmDeviceState::Activated.as_u32())
        );
        assert_eq!(
            get_prop(&mut svc, 2, NM_PATH, NM_IFACE, "State"),
            DbusVal::U32(NmState::ConnectedGlobal.as_u32())
        );
        assert_eq!(
            get_prop(&mut svc, 3, NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Ip4Config"),
            DbusVal::ObjPath(NM_WIFI_IP4_CONFIG_PATH.to_string())
        );
        let active_ap = get_prop(
            &mut svc,
            4,
            NM_WIFI_DEVICE_PATH,
            NM_WIRELESS_IFACE,
            "ActiveAccessPoint",
        );
        assert_eq!(
            active_ap,
            DbusVal::ObjPath("/org/freedesktop/NetworkManager/AccessPoint/1".to_string())
        );
        let active_conns = get_prop(&mut svc, 5, NM_PATH, NM_IFACE, "ActiveConnections");
        let active_conn_path = match active_conns {
            DbusVal::ObjPaths(paths) => {
                assert_eq!(paths.len(), 1);
                paths[0].clone()
            }
            other => panic!("expected ObjPaths, got {other:?}"),
        };
        assert_eq!(
            get_prop(&mut svc, 6, &active_conn_path, NM_ACTIVE_CONN_IFACE, "Id"),
            DbusVal::Str("Android Hotspot (en0)".to_string())
        );
        assert_eq!(
            get_prop(
                &mut svc,
                7,
                &active_conn_path,
                NM_ACTIVE_CONN_IFACE,
                "Ip4Config"
            ),
            DbusVal::ObjPath(NM_WIFI_IP4_CONFIG_PATH.to_string())
        );
        assert_eq!(
            get_prop(
                &mut svc,
                8,
                NM_WIFI_IP4_CONFIG_PATH,
                NM_IP4_CONFIG_IFACE,
                "Gateway"
            ),
            DbusVal::Str("172.19.158.124".to_string())
        );
        match get_prop(
            &mut svc,
            9,
            NM_WIFI_IP4_CONFIG_PATH,
            NM_IP4_CONFIG_IFACE,
            "AddressData",
        ) {
            DbusVal::DictList(list) => {
                assert_eq!(list.len(), 1);
                assert_eq!(
                    list[0].get("address"),
                    Some(&DbusVal::Str("172.19.158.50".to_string()))
                );
                assert_eq!(list[0].get("prefix"), Some(&DbusVal::U32(24)));
            }
            other => panic!("expected DictList, got {other:?}"),
        }

        // Verify GetManagedObjects includes IP4Config, ActiveConnection, AccessPoint, and Settings.Connection.
        let om_req = DbusMessage::method_call(
            10,
            "/org/freedesktop",
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        let om_reply = svc.handle_message(&om_req).remove(0);
        let mut r = DbusReader::new(&om_reply.body, om_reply.endian);
        let objects = r
            .read_array(8, |r| {
                r.align(8)?;
                let path = r.get_str()?;
                let ifaces = r.read_array(8, |r2| {
                    r2.align(8)?;
                    let iface = r2.get_str()?;
                    let _props = r2.get_typed("a{sv}")?;
                    Ok(iface)
                })?;
                Ok((path, ifaces))
            })
            .unwrap();
        assert!(objects.iter().any(|(p, i)| {
            p == NM_WIFI_IP4_CONFIG_PATH && i.iter().any(|x| x == NM_IP4_CONFIG_IFACE)
        }));
        assert!(objects.iter().any(|(p, i)| {
            p == &active_conn_path && i.iter().any(|x| x == NM_ACTIVE_CONN_IFACE)
        }));
        assert!(objects.iter().any(|(p, i)| {
            p == "/org/freedesktop/NetworkManager/AccessPoint/1"
                && i.iter().any(|x| x == NM_AP_IFACE)
        }));
    }

    #[test]
    fn wifi_scan_parsing_handles_both_unredacted_and_redacted_networks() {
        // 1. CoreWLAN redacted CWNetwork must NOT be dropped.
        let redacted_cw = make_cw_network_ap(
            None,
            None,
            -62,
            36,
            Some(2),
            WifiSecurity::Wpa2Psk,
            866_700,
            0,
        );
        assert_eq!(redacted_cw.ssid, "Hidden/Redacted Wi-Fi (Ch 36, 5 GHz) #1");
        assert_ne!(redacted_cw.bssid, "00:00:00:00:00:00");
        assert_eq!(redacted_cw.frequency_mhz, 5180);
        assert_eq!(redacted_cw.strength, rssi_to_strength(-62));

        // 2. Unredacted CoreWLAN CWNetwork preserves real SSID and BSSID.
        let named_cw = make_cw_network_ap(
            Some("CafeGuest".to_string()),
            Some("aa:bb:cc:dd:ee:11".to_string()),
            -70,
            6,
            Some(1),
            WifiSecurity::Open,
            144_400,
            1,
        );
        assert_eq!(named_cw.ssid, "CafeGuest");
        assert_eq!(named_cw.bssid, "AA:BB:CC:DD:EE:11");
        assert_eq!(named_cw.frequency_mhz, 2437);

        // 3. system_profiler SPAirPortDataType JSON with mix of unredacted + redacted nearby networks.
        let sp_json = r#"{
  "SPAirPortDataType" : [
    {
      "spairport_airport_interfaces" : [
        {
          "_name" : "en0",
          "spairport_wireless_mac_address" : "7c:d1:ad:72:b9:0d",
          "spairport_status_information" : "spairport_status_connected",
          "spairport_current_network_information" : {
            "_name" : "PixelHotspot",
            "spairport_network_bssid" : "02:1a:11:f0:22:33",
            "spairport_network_channel" : "36 (5GHz, 80MHz)",
            "spairport_signal_noise" : "-50 dBm / -92 dBm",
            "spairport_network_rate" : 432,
            "spairport_security_mode" : "spairport_security_mode_wpa2_wpa3_personal"
          },
          "spairport_airport_other_local_wireless_networks" : [
            {
              "_name" : "Neighbor-5G",
              "spairport_network_channel" : "149 (5GHz, 80MHz)",
              "spairport_signal_noise" : "-68 dBm / -94 dBm",
              "spairport_security_mode" : "spairport_security_mode_wpa3_personal"
            },
            {
              "_name" : "<redacted>",
              "spairport_network_channel" : "11 (2GHz, 20MHz)",
              "spairport_signal_noise" : "-75 dBm / -95 dBm",
              "spairport_security_mode" : "spairport_security_mode_wpa2_personal"
            }
          ]
        }
      ]
    }
  ]
}"#;
        let sp = parse_sp_airport_json(sp_json).unwrap();
        assert!(sp.connected);
        assert_eq!(sp.current_ssid.as_deref(), Some("PixelHotspot"));
        assert_eq!(sp.current_bssid.as_deref(), Some("02:1A:11:F0:22:33"));
        assert_eq!(sp.current_channel, Some(36));
        assert_eq!(sp.current_rssi_dbm, Some(-50));
        assert_eq!(sp.current_bitrate_kbps, Some(432_000));
        assert_eq!(sp.current_security, Some(WifiSecurity::Wpa2Wpa3Transition));
        assert_eq!(sp.nearby_networks.len(), 2);
        assert_eq!(sp.nearby_networks[0].ssid, "Neighbor-5G");
        assert_eq!(sp.nearby_networks[0].security, WifiSecurity::Wpa3Sae);
        assert!(sp.nearby_networks[1].ssid.starts_with("Hidden/Redacted Wi-Fi (Ch 11, 2.4 GHz)"));

        // 4. Merging redacted CW scan with unredacted SP scan prefers SP's named APs and suppresses redacted placeholders.
        let merged = merge_scan_access_points(vec![redacted_cw], &sp.nearby_networks, None);
        assert!(merged.iter().any(|a| a.ssid == "Neighbor-5G"));
        assert!(
            !merged.iter().any(|a| a.ssid.starts_with("Hidden/Redacted Wi-Fi")),
            "redacted channel-ID placeholders must be suppressed"
        );
    }

    #[test]
    fn networkmanager_qt_and_kcm_startup_calls_complete_with_zero_errors() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        backend.inject_connectivity(NetworkConnectivity::Full, true, true);
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));
        let mut serial = 100u32;
        let mut next_serial = || {
            serial += 1;
            serial
        };

        let call_ok = |svc: &mut NetworkManagerService<MockWifiBackend>,
                       s: u32,
                       path: &str,
                       iface: &str,
                       member: &str,
                       sig: Option<&str>,
                       body: Vec<u8>| {
            let req = DbusMessage::method_call(s, path, iface, member, sig, body);
            let replies = svc.handle_message(&req);
            assert!(
                !replies.is_empty(),
                "dropped reply for {path} {iface}.{member}"
            );
            assert_eq!(
                replies[0].msg_type, MSG_TYPE_METHOD_RETURN,
                "unexpected error for {path} {iface}.{member}: {:?}",
                replies[0].error_name
            );
            assert_eq!(replies[0].reply_serial, Some(s));
            replies.into_iter().next().unwrap()
        };

        // 1. Manager init: Version, GetAll, Devices, GetPermissions, CheckConnectivity, GetManagedObjects.
        let get_all = |svc: &mut NetworkManagerService<MockWifiBackend>,
                       s: u32,
                       path: &str,
                       iface: &str| {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            let r = call_ok(svc, s, path, DBUS_PROPS_IFACE, "GetAll", Some("s"), w.finish());
            let mut dr = DbusReader::new(&r.body, r.endian);
            match dr.get_typed("a{sv}").unwrap() {
                DbusVal::Dict(map) => map,
                other => panic!("expected a{{sv}} for {path} {iface}, got {other:?}"),
            }
        };

        let get_one = |svc: &mut NetworkManagerService<MockWifiBackend>,
                       s: u32,
                       path: &str,
                       iface: &str,
                       prop: &str| {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            w.put_str(prop);
            let r = call_ok(svc, s, path, DBUS_PROPS_IFACE, "Get", Some("ss"), w.finish());
            let mut dr = DbusReader::new(&r.body, r.endian);
            dr.get_variant().unwrap()
        };

        assert_eq!(
            get_one(&mut svc, next_serial(), NM_PATH, NM_IFACE, "Version"),
            DbusVal::Str("1.46.0".to_string())
        );
        let mgr_props = get_all(&mut svc, next_serial(), NM_PATH, NM_IFACE);
        assert!(mgr_props.contains_key("ActiveConnections"));
        assert!(mgr_props.contains_key("ActivatingConnection"));
        assert!(mgr_props.contains_key("GlobalDnsConfiguration"));

        let perms = call_ok(
            &mut svc,
            next_serial(),
            NM_PATH,
            NM_IFACE,
            "GetPermissions",
            None,
            vec![],
        );
        assert_eq!(perms.signature.as_deref(), Some("a{ss}"));

        let om = call_ok(
            &mut svc,
            next_serial(),
            "/org/freedesktop",
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        assert_eq!(om.signature.as_deref(), Some("a{oa{sa{sv}}}"));

        // 2. All 3 devices (Wi-Fi, Ethernet, Tailscale TUN): DeviceType, Device GetAll, type-specific GetAll.
        for (dev_path, expected_type, sub_iface) in [
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_TYPE_WIFI, NM_WIRELESS_IFACE),
            (NM_ETH_DEVICE_PATH, NM_DEVICE_TYPE_ETHERNET, NM_WIRED_IFACE),
            (NM_VPN_DEVICE_PATH, NM_DEVICE_TYPE_TUN, NM_TUN_IFACE),
        ] {
            assert_eq!(
                get_one(&mut svc, next_serial(), dev_path, NM_DEVICE_IFACE, "DeviceType"),
                DbusVal::U32(expected_type)
            );
            let _ = get_one(&mut svc, next_serial(), dev_path, NM_DEVICE_IFACE, "Ip4Config");
            let _ = get_one(&mut svc, next_serial(), dev_path, NM_DEVICE_IFACE, "Ip6Config");
            let dev_props = get_all(&mut svc, next_serial(), dev_path, NM_DEVICE_IFACE);
            assert!(dev_props.contains_key("Interface"));
            assert!(dev_props.contains_key("StateReason"));
            let sub_props = get_all(&mut svc, next_serial(), dev_path, sub_iface);
            assert!(!sub_props.is_empty(), "empty GetAll for {dev_path} {sub_iface}");
        }

        // 3. AccessPoint, ActiveConnections (including VPN.Connection), and IP4Config (including Searches/DnsOptions).
        let ap_props = get_all(
            &mut svc,
            next_serial(),
            "/org/freedesktop/NetworkManager/AccessPoint/1",
            NM_AP_IFACE,
        );
        assert!(ap_props.contains_key("Ssid"));

        let active_paths = match get_one(&mut svc, next_serial(), NM_PATH, NM_IFACE, "ActiveConnections")
        {
            DbusVal::ObjPaths(p) => p,
            other => panic!("expected ObjPaths, got {other:?}"),
        };
        assert_eq!(active_paths.len(), 3);
        for ac in &active_paths {
            let ac_props = get_all(&mut svc, next_serial(), ac, NM_ACTIVE_CONN_IFACE);
            assert!(ac_props.contains_key("Connection"));
            assert!(ac_props.contains_key("Ip4Config"));
            if ac_props.get("Vpn") == Some(&DbusVal::Bool(true)) {
                let vpn_props = get_all(&mut svc, next_serial(), ac, NM_VPN_CONN_IFACE);
                assert_eq!(
                    vpn_props.get("VpnState"),
                    Some(&DbusVal::U32(NM_VPN_CONNECTION_STATE_ACTIVATED))
                );
            }
        }

        for ip4_prop in [
            "Addresses",
            "AddressData",
            "Gateway",
            "Nameservers",
            "NameserverData",
            "Domains",
            "Searches",
            "DnsOptions",
            "DnsPriority",
            "Routes",
            "RouteData",
            "WinsServers",
            "WinsServerData",
        ] {
            let _ = get_one(
                &mut svc,
                next_serial(),
                NM_WIFI_IP4_CONFIG_PATH,
                NM_IP4_CONFIG_IFACE,
                ip4_prop,
            );
        }
        let ip4_all = get_all(
            &mut svc,
            next_serial(),
            NM_WIFI_IP4_CONFIG_PATH,
            NM_IP4_CONFIG_IFACE,
        );
        assert!(ip4_all.contains_key("Searches"));
        assert!(ip4_all.contains_key("DnsOptions"));

        // 4. Settings, Settings.Connection (GetSettings with connection + 802-11-wireless + ipv4 + ipv6, GetSecrets).
        let settings_props = get_all(&mut svc, next_serial(), NM_SETTINGS_PATH, NM_SETTINGS_IFACE);
        assert_eq!(
            settings_props.get("Hostname"),
            Some(&DbusVal::Str("localhost".to_string()))
        );
        let list_reply = call_ok(
            &mut svc,
            next_serial(),
            NM_SETTINGS_PATH,
            NM_SETTINGS_IFACE,
            "ListConnections",
            None,
            vec![],
        );
        let mut lr = DbusReader::new(&list_reply.body, list_reply.endian);
        let conn_paths = lr.read_array(4, |r| r.get_str()).unwrap();
        assert!(!conn_paths.is_empty());

        let conn_path = &conn_paths[0];
        let _ = get_all(&mut svc, next_serial(), conn_path, NM_SETTINGS_CONN_IFACE);
        let _ = get_one(&mut svc, next_serial(), conn_path, NM_SETTINGS_CONN_IFACE, "Unsaved");
        let gs = call_ok(
            &mut svc,
            next_serial(),
            conn_path,
            NM_SETTINGS_CONN_IFACE,
            "GetSettings",
            None,
            vec![],
        );
        let mut gsr = DbusReader::new(&gs.body, gs.endian);
        let nested = gsr.get_nested_settings().unwrap();
        assert!(nested.contains_key("connection"));
        assert!(nested.contains_key("802-11-wireless"));
        assert!(nested.contains_key("ipv4"));
        assert!(nested.contains_key("ipv6"));

        let mut sec_w = DbusWriter::new_le();
        sec_w.put_str("802-11-wireless-security");
        let _ = call_ok(
            &mut svc,
            next_serial(),
            conn_path,
            NM_SETTINGS_CONN_IFACE,
            "GetSecrets",
            Some("s"),
            sec_w.finish(),
        );

        // 5. DnsManager & AgentManager (used by kded6 networkmanagement module).
        let dns_all = get_all(&mut svc, next_serial(), NM_DNS_MGR_PATH, NM_DNS_MGR_IFACE);
        assert_eq!(
            dns_all.get("Mode"),
            Some(&DbusVal::Str("default".to_string()))
        );
        let mut reg_w = DbusWriter::new_le();
        reg_w.put_str("org.kde.plasma.networkmanagement");
        reg_w.put_u32(1);
        let _ = call_ok(
            &mut svc,
            next_serial(),
            NM_AGENT_MGR_PATH,
            NM_AGENT_MGR_IFACE,
            "RegisterWithCapabilities",
            Some("su"),
            reg_w.finish(),
        );
        let _ = call_ok(
            &mut svc,
            next_serial(),
            NM_AGENT_MGR_PATH,
            NM_AGENT_MGR_IFACE,
            "Unregister",
            None,
            vec![],
        );

        // 6. Introspect across hierarchy returns valid XML with expected interfaces.
        for (path, needle) in [
            ("/", "name=\"org\""),
            ("/org", "name=\"freedesktop\""),
            ("/org/freedesktop", DBUS_OBJMGR_IFACE),
            (NM_PATH, NM_IFACE),
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE),
            (NM_ETH_DEVICE_PATH, NM_WIRED_IFACE),
            (NM_VPN_DEVICE_PATH, NM_TUN_IFACE),
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE),
            (conn_path.as_str(), NM_SETTINGS_CONN_IFACE),
            ("/org/freedesktop/NetworkManager/AccessPoint/1", NM_AP_IFACE),
            (active_paths[0].as_str(), NM_ACTIVE_CONN_IFACE),
            (NM_WIFI_IP4_CONFIG_PATH, NM_IP4_CONFIG_IFACE),
            (NM_AGENT_MGR_PATH, NM_AGENT_MGR_IFACE),
            (NM_DNS_MGR_PATH, NM_DNS_MGR_IFACE),
        ] {
            let reply = call_ok(
                &mut svc,
                next_serial(),
                path,
                DBUS_INTROSPECT_IFACE,
                "Introspect",
                None,
                vec![],
            );
            let mut r = DbusReader::new(&reply.body, reply.endian);
            let xml = r.get_str().unwrap();
            assert!(
                xml.contains(needle),
                "Introspect({path}) missing '{needle}': {xml}"
            );
        }
    }

    #[test]
    fn unknown_methods_paths_interfaces_and_malformed_frames_always_reply_error() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let mut svc = NetworkManagerService::new(backend);

        let cases = [
            (NM_PATH, NM_IFACE, "NonExistentMethod", None, vec![]),
            ("/org/freedesktop/NetworkManager/NoSuchPath", NM_IFACE, "GetDevices", None, vec![]),
            (NM_PATH, "org.freedesktop.NetworkManager.NoSuchIface", "Foo", None, vec![]),
            (NM_PATH, DBUS_PEER_IFACE, "UnknownPeerMethod", None, vec![]),
            (NM_PATH, DBUS_PROPS_IFACE, "UnknownPropsMethod", None, vec![]),
            (NM_PATH, DBUS_PROPS_IFACE, "Get", Some("ss"), vec![]),
            (NM_PATH, DBUS_PROPS_IFACE, "GetAll", Some("s"), vec![]),
            (NM_PATH, DBUS_PROPS_IFACE, "Set", Some("ssv"), vec![]),
            ("/org/freedesktop/NetworkManager/Settings/999", NM_SETTINGS_CONN_IFACE, "GetSettings", None, vec![]),
            ("/org/freedesktop/NetworkManager/Settings/999", NM_SETTINGS_CONN_IFACE, "GetSecrets", None, vec![]),
            (NM_PATH, NM_IFACE, "ActivateConnection", Some("ooo"), vec![]),
            (NM_PATH, NM_IFACE, "AddAndActivateConnection", Some("a{sa{sv}}oo"), vec![]),
            (NM_PATH, NM_IFACE, "DeactivateConnection", Some("o"), vec![]),
        ];

        for (idx, (path, iface, member, sig, body)) in cases.into_iter().enumerate() {
            let serial = 500 + idx as u32;
            let req = DbusMessage::method_call(serial, path, iface, member, sig, body);
            let replies = svc.handle_message(&req);
            assert_eq!(
                replies.len(),
                1,
                "method call {path} {iface}.{member} must produce exactly one reply"
            );
            assert_eq!(replies[0].msg_type, MSG_TYPE_ERROR);
            assert_eq!(replies[0].reply_serial, Some(serial));
            assert!(replies[0].error_name.is_some());
        }

        // Unknown property on valid object/interface returns Error.
        let mut pw = DbusWriter::new_le();
        pw.put_str(NM_IFACE);
        pw.put_str("NoSuchProperty");
        let prop_req = DbusMessage::method_call(600, NM_PATH, DBUS_PROPS_IFACE, "Get", Some("ss"), pw.finish());
        let prop_rep = svc.handle_message(&prop_req);
        assert_eq!(prop_rep.len(), 1);
        assert_eq!(prop_rep[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(prop_rep[0].error_name.as_deref(), Some(ERR_UNKNOWN_PROPERTY));

        // FLAG_NO_REPLY_EXPECTED suppresses error/return frames.
        let mut noreply = DbusMessage::method_call(601, NM_PATH, NM_IFACE, "NoSuchMethod", None, vec![]);
        noreply.flags = FLAG_NO_REPLY_EXPECTED;
        assert!(svc.handle_message(&noreply).is_empty());

        // Malformed wire frame with valid fixed header still produces an Error reply frame.
        let mut raw = DbusMessage::method_call(602, NM_PATH, NM_IFACE, "GetDevices", None, vec![]).encode();
        // Corrupt header fields byte length to force decode failure while keeping fixed header intact.
        raw[12..16].copy_from_slice(&0xffff_u32.to_le_bytes());
        assert!(DbusMessage::decode(&raw).is_err());
        let err_raw = error_reply_for_raw_call(&raw, ERR_INVALID_ARGS, "corrupt").unwrap();
        let err_msg = DbusMessage::decode(&err_raw).unwrap();
        assert_eq!(err_msg.msg_type, MSG_TYPE_ERROR);
        assert_eq!(err_msg.reply_serial, Some(602));
        assert_eq!(err_msg.error_name.as_deref(), Some(ERR_INVALID_ARGS));
    }

    struct AsyncScanMockBackend {
        inner: MockWifiBackend,
        scan_delay: std::time::Duration,
        subscribers: Arc<Mutex<Vec<mpsc::Sender<WifiEvent>>>>,
    }

    impl AsyncScanMockBackend {
        fn new(scan_delay: std::time::Duration) -> Self {
            Self {
                inner: MockWifiBackend::with_sample_environment(),
                scan_delay,
                subscribers: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl WifiBackend for AsyncScanMockBackend {
        fn snapshot(&self) -> WifiState {
            self.inner.snapshot()
        }

        fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
            std::thread::sleep(self.scan_delay);
            self.inner.request_scan()
        }

        fn request_scan_async(&self) -> Result<Option<Vec<AccessPointInfo>>, WifiError> {
            let delay = self.scan_delay;
            let subs = Arc::clone(&self.subscribers);
            let mut aps = self.inner.snapshot().access_points;
            aps.push(AccessPointInfo::new(
                "AsyncFound-6G",
                "AA:BB:CC:DD:EE:FF",
                -58,
                5955,
                1_201_000,
                WifiSecurity::Wpa3Sae,
            ));
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                subs.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|tx| tx.send(WifiEvent::ScanCompleted(aps.clone())).is_ok());
            });
            Ok(None)
        }

        fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError> {
            self.inner.set_wireless_enabled(enabled)
        }

        fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError> {
            self.inner.associate(ssid, password)
        }

        fn disassociate(&self) -> Result<WifiState, WifiError> {
            self.inner.disassociate()
        }

        fn saved_profiles(&self) -> Vec<SavedProfile> {
            self.inner.saved_profiles()
        }

        fn check_connectivity(&self) -> NetworkConnectivity {
            self.inner.check_connectivity()
        }

        fn start_observing(&self, tx: mpsc::Sender<WifiEvent>) -> Result<WifiObserverGuard, WifiError> {
            self.subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(tx);
            Ok(WifiObserverGuard::noop())
        }
    }

    #[test]
    fn async_request_scan_returns_immediately_without_blocking_subsequent_calls() {
        let backend = Arc::new(AsyncScanMockBackend::new(std::time::Duration::from_millis(200)));
        let (tx, rx) = mpsc::channel();
        let _guard = backend.start_observing(tx).unwrap();
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        let mut scan_body = DbusWriter::new_le();
        scan_body.put_array(8, |_| {});
        let scan_req = DbusMessage::method_call(
            700,
            NM_WIFI_DEVICE_PATH,
            NM_WIRELESS_IFACE,
            "RequestScan",
            Some("a{sv}"),
            scan_body.finish(),
        );
        let t0 = std::time::Instant::now();
        let replies = svc.handle_message(&scan_req);
        let elapsed = t0.elapsed();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "RequestScan must return immediately, took {elapsed:?}"
        );

        // Synchronous Settings.Connections Get immediately after RequestScan must not wait.
        let mut pw = DbusWriter::new_le();
        pw.put_str(NM_SETTINGS_IFACE);
        pw.put_str("Connections");
        let get_req = DbusMessage::method_call(
            701,
            NM_SETTINGS_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            pw.finish(),
        );
        let get_rep = svc.handle_message(&get_req);
        assert_eq!(get_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);

        // Background scan completes and emits AccessPointAdded + PropertiesChanged (LastScan bumped).
        let evt = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        let sigs = svc.handle_backend_event(evt);
        assert!(sigs.iter().any(|s| s.member.as_deref() == Some("AccessPointAdded")));
        assert!(sigs.iter().any(|s| {
            s.path.as_deref() == Some(NM_WIFI_DEVICE_PATH)
                && s.member.as_deref() == Some("PropertiesChanged")
        }));
        assert!(svc.last_scan_ms >= 1);
    }

    #[test]
    fn access_point_emits_properties_changed_on_strength_update() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        let ap_path = svc.active_ap_path();
        assert!(ap_path.starts_with("/org/freedesktop/NetworkManager/AccessPoint/"));

        let sigs = svc.handle_backend_event(WifiEvent::LinkQualityChanged {
            rssi_dbm: -75,
            strength: rssi_to_strength(-75),
            bitrate_kbps: 433_000,
        });
        let ap_sig = sigs
            .iter()
            .find(|s| {
                s.path.as_deref() == Some(ap_path.as_str())
                    && s.member.as_deref() == Some("PropertiesChanged")
            })
            .expect("expected AccessPoint PropertiesChanged on strength update");
        let mut r = DbusReader::new(&ap_sig.body, ap_sig.endian);
        assert_eq!(r.get_str().unwrap(), NM_AP_IFACE);
        let DbusVal::Dict(changed) = r.get_typed("a{sv}").unwrap() else {
            panic!("expected changed properties dict");
        };
        assert_eq!(changed.get("Strength"), Some(&DbusVal::Byte(50)));
    }

    #[test]
    fn active_connection_state_flags_and_properties_changed_on_ip4_and_specific_object() {
        let mut initial = MockWifiBackend::with_sample_environment().snapshot();
        initial.ip4_config = None;
        let backend = Arc::new(MockWifiBackend::new(initial.clone()));
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        let active_path = svc.active_wifi_conn_path.clone().unwrap();
        let get_state_flags = |svc: &mut NetworkManagerService<MockWifiBackend>, serial: u32| {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_ACTIVE_CONN_IFACE);
            w.put_str("StateFlags");
            let req = DbusMessage::method_call(
                serial,
                &active_path,
                DBUS_PROPS_IFACE,
                "Get",
                Some("ss"),
                w.finish(),
            );
            let rep = &svc.handle_message(&req)[0];
            let mut r = DbusReader::new(&rep.body, rep.endian);
            match r.get_variant().unwrap() {
                DbusVal::U32(flags) => flags,
                other => panic!("expected u32 StateFlags, got {other:?}"),
            }
        };

        // Without Ip4Config -> LAYER2_READY (0x4).
        assert_eq!(get_state_flags(&mut svc, 801), NM_ACTIVATION_STATE_FLAG_LAYER2_READY);

        // Once Ip4Config arrives -> LAYER2_READY | IP4_READY (0xC) and ActiveConnection emits PropertiesChanged.
        let mut with_ip = initial;
        with_ip.ip4_config = Some(Ip4ConfigInfo {
            address: "192.168.1.99".to_string(),
            prefix: 24,
            gateway: "192.168.1.1".to_string(),
            nameservers: vec!["1.1.1.1".to_string()],
            domains: Vec::new(),
        });
        let sigs = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(with_ip)));
        assert!(sigs.iter().any(|s| {
            s.path.as_deref() == Some(active_path.as_str())
                && s.member.as_deref() == Some("PropertiesChanged")
        }));
        assert_eq!(
            get_state_flags(&mut svc, 802),
            NM_ACTIVATION_STATE_FLAG_LAYER2_READY | NM_ACTIVATION_STATE_FLAG_IP4_READY
        );
    }

    #[test]
    fn sc_connectivity_ignores_link_local_en_and_keeps_wifi_primary() {
        // Link-local 169.254.x.x on Thunderbolt/USB en3 must NOT mark ethernet_connected=true.
        let (conn, eth, vpn, wifi_primary) = classify_sc_connectivity(
            Some("en0"),
            Some("en0"),
            &[vec!["169.254.12.34".to_string()]],
            false,
        );
        assert_eq!(conn, NetworkConnectivity::Full);
        assert!(!eth);
        assert!(!vpn);
        assert!(wifi_primary);

        // Even if another en* has a real IPv4, PrimaryInterface == en0 keeps Wi-Fi primary & Default=true.
        let (conn2, eth2, vpn2, wifi_primary2) = classify_sc_connectivity(
            Some("en0"),
            Some("en0"),
            &[vec!["10.0.0.5".to_string()]],
            true,
        );
        assert_eq!(conn2, NetworkConnectivity::Full);
        assert!(eth2);
        assert!(vpn2);
        assert!(wifi_primary2);

        let mut st = MockWifiBackend::with_sample_environment().snapshot();
        st.ethernet_connected = true;
        st.wifi_is_primary = true;
        let backend = Arc::new(MockWifiBackend::new(st));
        let svc = NetworkManagerService::new(backend);
        assert_eq!(svc.primary_connection_type(), "802-11-wireless");
        assert!(svc.wifi_is_default_active());
    }

    #[test]
    fn parse_networksetup_preferred_networks_extracts_real_ssids() {
        let sample = "\
Preferred networks on en0:
\tsirati
\tLouisaCoffee
\tStarbucks WiFi
\t<redacted>
\tsirati
";
        let profiles = parse_networksetup_preferred_networks(sample);
        let ssids: Vec<&str> = profiles.iter().map(|p| p.ssid.as_str()).collect();
        assert_eq!(ssids, vec!["sirati", "LouisaCoffee", "Starbucks WiFi"]);

        let empty = "There are no preferred networks on en0.\n";
        assert!(parse_networksetup_preferred_networks(empty).is_empty());
    }

    #[test]
    fn redacted_scan_suppression_keeps_only_active_ap_when_all_scanned_aps_are_redacted() {
        let active = AccessPointInfo::new(
            "Connected Wi-Fi (en0)",
            "02:AA:BB:CC:DD:EE",
            -58,
            5180,
            433_000,
            WifiSecurity::Wpa2Psk,
        );
        let redacted: Vec<AccessPointInfo> = (0..15)
            .map(|i| {
                make_cw_network_ap(
                    None,
                    None,
                    -70 - (i as i32),
                    1,
                    Some(1),
                    WifiSecurity::Wpa2Psk,
                    144_400,
                    i,
                )
            })
            .collect();
        let merged = merge_scan_access_points(redacted, &[], Some(&active));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].ssid, "Connected Wi-Fi (en0)");
    }

    #[test]
    fn all_active_connections_have_valid_settings_connections_in_managed_objects() {
        let mut st = MockWifiBackend::with_sample_environment().snapshot();
        st.ethernet_connected = true;
        st.tailscale_vpn_active = true;
        let backend = Arc::new(MockWifiBackend::new(st));
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        // Fetch Settings.Connections property and Settings.ListConnections.
        let mut gp_w = DbusWriter::new_le();
        gp_w.put_str(NM_SETTINGS_IFACE);
        gp_w.put_str("Connections");
        let gp_rep = &svc.handle_message(&DbusMessage::method_call(
            901,
            NM_SETTINGS_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            gp_w.finish(),
        ))[0];
        assert_eq!(gp_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        let settings_prop_conns = match DbusReader::new(&gp_rep.body, gp_rep.endian)
            .get_variant()
            .unwrap()
        {
            DbusVal::ObjPaths(items) => items,
            other => panic!("expected ObjPaths, got {other:?}"),
        };

        let list_rep = &svc.handle_message(&DbusMessage::method_call(
            902,
            NM_SETTINGS_PATH,
            NM_SETTINGS_IFACE,
            "ListConnections",
            None,
            vec![],
        ))[0];
        assert_eq!(list_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        let list_conns = DbusReader::new(&list_rep.body, list_rep.endian)
            .read_array(4, |r| r.get_str())
            .unwrap();
        assert_eq!(settings_prop_conns, list_conns);

        // Fetch GetManagedObjects and inspect every ActiveConnection.
        let om_rep = &svc.handle_message(&DbusMessage::method_call(
            903,
            "/org/freedesktop",
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        ))[0];
        assert_eq!(om_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        let mut r = DbusReader::new(&om_rep.body, om_rep.endian);
        let objects = r
            .read_array(8, |r| {
                r.align(8)?;
                let path = r.get_str()?;
                let ifaces = r.read_array(8, |r2| {
                    r2.align(8)?;
                    let iface = r2.get_str()?;
                    let props = r2.get_typed("a{sv}")?;
                    Ok((iface, props))
                })?;
                Ok((path, ifaces))
            })
            .unwrap();

        let mut active_count = 0usize;
        let mut saw_types = Vec::new();
        for (path, ifaces) in &objects {
            if !path.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/") {
                continue;
            }
            active_count += 1;
            let (_, props) = ifaces
                .iter()
                .find(|(iface, _)| iface == NM_ACTIVE_CONN_IFACE)
                .expect("ActiveConnection interface missing");
            let DbusVal::Dict(entries) = props else {
                panic!("expected Dict for ActiveConnection props");
            };
            let conn_path = match entries.get("Connection") {
                Some(DbusVal::ObjPath(p)) => p.clone(),
                other => panic!("ActiveConnection.Connection missing or wrong type: {other:?}"),
            };
            assert_ne!(conn_path, "/", "ActiveConnection {path} must not have Connection='/'");
            assert!(
                conn_path.starts_with("/org/freedesktop/NetworkManager/Settings/"),
                "unexpected Connection path {conn_path}"
            );
            assert!(
                settings_prop_conns.contains(&conn_path),
                "{conn_path} missing from Settings.Connections"
            );
            assert!(
                objects.iter().any(|(op, oif)| {
                    op == &conn_path && oif.iter().any(|(i, _)| i == NM_SETTINGS_CONN_IFACE)
                }),
                "{conn_path} missing from GetManagedObjects"
            );

            // Verify GetSettings() succeeds and returns valid connection + type-specific section.
            let gs_rep = &svc.handle_message(&DbusMessage::method_call(
                910 + active_count as u32,
                &conn_path,
                NM_SETTINGS_CONN_IFACE,
                "GetSettings",
                None,
                vec![],
            ))[0];
            assert_eq!(
                gs_rep.msg_type, MSG_TYPE_METHOD_RETURN,
                "GetSettings failed for {conn_path}"
            );
            let settings = DbusReader::new(&gs_rep.body, gs_rep.endian)
                .get_nested_settings()
                .unwrap();
            let conn_sec = settings.get("connection").expect("missing connection section");
            let Some(DbusVal::Str(conn_type)) = conn_sec.get("type") else {
                panic!("missing connection.type for {conn_path}");
            };
            assert!(matches!(conn_sec.get("id"), Some(DbusVal::Str(s)) if !s.is_empty()));
            assert!(matches!(conn_sec.get("uuid"), Some(DbusVal::Str(s)) if !s.is_empty()));
            match conn_type.as_str() {
                "802-11-wireless" => assert!(settings.contains_key("802-11-wireless")),
                "802-3-ethernet" => assert!(settings.contains_key("802-3-ethernet")),
                "tun" => {
                    let tun_sec = settings.get("tun").expect("missing tun section");
                    assert_eq!(tun_sec.get("mode"), Some(&DbusVal::U32(1)));
                }
                other => panic!("unexpected connection type {other}"),
            }
            saw_types.push(conn_type.clone());
        }
        assert_eq!(active_count, 3, "expected Wi-Fi + Ethernet + Tailscale");
        assert!(saw_types.iter().any(|t| t == "802-11-wireless"));
        assert!(saw_types.iter().any(|t| t == "802-3-ethernet"));
        assert!(saw_types.iter().any(|t| t == "tun"));

        // Verify dynamic activation announces Settings.Connection BEFORE ActiveConnection.
        let mut off = MockWifiBackend::with_sample_environment().snapshot();
        off.ethernet_connected = false;
        off.tailscale_vpn_active = false;
        let dyn_backend = Arc::new(MockWifiBackend::new(off.clone()));
        let mut dyn_svc = NetworkManagerService::new(dyn_backend);
        let mut on = off;
        on.ethernet_connected = true;
        on.tailscale_vpn_active = true;
        let sigs = dyn_svc.handle_backend_event(WifiEvent::StateChanged(Box::new(on)));
        let iface_added_paths: Vec<String> = sigs
            .iter()
            .filter(|s| s.member.as_deref() == Some("InterfacesAdded"))
            .map(|s| DbusReader::new(&s.body, s.endian).get_str().unwrap())
            .collect();
        let last_settings_idx = iface_added_paths
            .iter()
            .rposition(|p| p.starts_with("/org/freedesktop/NetworkManager/Settings/"))
            .expect("expected Settings InterfacesAdded");
        let first_active_idx = iface_added_paths
            .iter()
            .position(|p| p.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/"))
            .expect("expected ActiveConnection InterfacesAdded");
        assert!(
            last_settings_idx < first_active_idx,
            "Settings.Connection must be announced before ActiveConnection: {iface_added_paths:?}"
        );
    }

    #[test]
    fn retired_ap_path_survives_grace_window_and_keeps_stable_ids() {
        let mut initial = MockWifiBackend::with_sample_environment().snapshot();
        initial.access_points.push(AccessPointInfo::new(
            "TransientNeighbor5G",
            "CC:DD:EE:11:22:33",
            -74,
            5220,
            433_000,
            WifiSecurity::Wpa2Psk,
        ));
        assert!(initial.access_points.len() >= 2);
        let backend = Arc::new(MockWifiBackend::new(initial.clone()));
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        // Record the path of the second (non-active) AP.
        let victim = initial.access_points[1].clone();
        let victim_key = NetworkManagerService::<MockWifiBackend>::ap_key(&victim);
        let victim_path = svc.ap_paths.get(&victim_key).cloned().unwrap();
        let kept = initial.access_points[0].clone();
        let kept_key = NetworkManagerService::<MockWifiBackend>::ap_key(&kept);
        let kept_path = svc.ap_paths.get(&kept_key).cloned().unwrap();

        // Remove the second AP in a background scan update.
        let mut trimmed = initial.clone();
        trimmed.access_points.retain(|ap| {
            NetworkManagerService::<MockWifiBackend>::ap_key(ap) != victim_key
        });
        let _ = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(trimmed)));

        // Kept AP keeps the exact same path ID, while removed AP is no longer in ap_paths.
        assert_eq!(svc.ap_paths.get(&kept_key), Some(&kept_path));
        assert!(!svc.ap_paths.contains_key(&victim_key));

        // Properties.GetAll on the recently removed AP path still succeeds cleanly during the grace window.
        let mut ga_w = DbusWriter::new_le();
        ga_w.put_str(NM_AP_IFACE);
        let ga_rep = &svc.handle_message(&DbusMessage::method_call(
            950,
            &victim_path,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            ga_w.finish(),
        ))[0];
        assert_eq!(
            ga_rep.msg_type, MSG_TYPE_METHOD_RETURN,
            "GetAll on recently retired AP must not return UnknownObject"
        );
        let mut g_w = DbusWriter::new_le();
        g_w.put_str(NM_AP_IFACE);
        g_w.put_str("HwAddress");
        let g_rep = &svc.handle_message(&DbusMessage::method_call(
            951,
            &victim_path,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            g_w.finish(),
        ))[0];
        assert_eq!(g_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            DbusReader::new(&g_rep.body, g_rep.endian).get_variant().unwrap(),
            DbusVal::Str(victim.bssid.clone())
        );

        // If the same AP reappears during the grace window, it reuses the exact same path ID.
        let _ = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(initial)));
        assert_eq!(svc.ap_paths.get(&victim_key), Some(&victim_path));
        assert_eq!(svc.ap_paths.get(&kept_key), Some(&kept_path));
    }

    #[test]
    fn is_synthetic_fallback_ssid_matches_only_fallback_labels() {
        assert!(is_synthetic_fallback_ssid("Android Hotspot (en0)"));
        assert!(is_synthetic_fallback_ssid("  Android Hotspot (en1)  "));
        assert!(is_synthetic_fallback_ssid("Connected Wi-Fi (en0)"));
        assert!(!is_synthetic_fallback_ssid("sirati"));
        assert!(!is_synthetic_fallback_ssid("Android Hotspot"));
        assert!(!is_synthetic_fallback_ssid("Connected Wi-Fi"));
        assert!(!is_synthetic_fallback_ssid(""));
    }

    #[test]
    fn available_connections_excludes_out_of_range_saved_profiles_and_emits_on_range_change() {
        let mut initial = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::Full,
            active_ssid: Some("sirati".to_string()),
            active_bssid: Some("5A:BB:3D:26:DC:E5".to_string()),
            access_points: vec![AccessPointInfo::new(
                "sirati",
                "5A:BB:3D:26:DC:E5",
                -52,
                5180,
                866_700,
                WifiSecurity::Wpa3Sae,
            )],
            saved_profiles: vec![
                SavedProfile::new("sirati", WifiSecurity::Wpa3Sae),
                SavedProfile::new("FarAwayCafe", WifiSecurity::Wpa2Psk),
                SavedProfile::new("AirportLounge", WifiSecurity::Open),
            ],
            ..WifiState::default()
        };
        initial.recompute_derived_states();
        let backend = Arc::new(MockWifiBackend::new(initial.clone()));
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        let sirati_path = svc
            .settings_paths
            .get(&deterministic_uuid_for_ssid("sirati"))
            .cloned()
            .unwrap();
        let cafe_path = svc
            .settings_paths
            .get(&deterministic_uuid_for_ssid("FarAwayCafe"))
            .cloned()
            .unwrap();
        let airport_path = svc
            .settings_paths
            .get(&deterministic_uuid_for_ssid("AirportLounge"))
            .cloned()
            .unwrap();

        // Settings.Connections contains all 3 saved profiles.
        let mut settings_w = DbusWriter::new_le();
        settings_w.put_str(NM_SETTINGS_IFACE);
        settings_w.put_str("Connections");
        let settings_rep = &svc.handle_message(&DbusMessage::method_call(
            960,
            NM_SETTINGS_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            settings_w.finish(),
        ))[0];
        let DbusVal::ObjPaths(all_settings) =
            DbusReader::new(&settings_rep.body, settings_rep.endian)
                .get_variant()
                .unwrap()
        else {
            panic!("expected ObjPaths for Settings.Connections");
        };
        assert_eq!(all_settings.len(), 3);
        assert!(all_settings.contains(&sirati_path));
        assert!(all_settings.contains(&cafe_path));
        assert!(all_settings.contains(&airport_path));

        // Device.AvailableConnections (via Properties.Get) ONLY includes in-range/active "sirati".
        let get_avail = |svc: &mut NetworkManagerService<MockWifiBackend>, serial: u32| {
            let mut w = DbusWriter::new_le();
            w.put_str(NM_DEVICE_IFACE);
            w.put_str("AvailableConnections");
            let rep = &svc.handle_message(&DbusMessage::method_call(
                serial,
                NM_WIFI_DEVICE_PATH,
                DBUS_PROPS_IFACE,
                "Get",
                Some("ss"),
                w.finish(),
            ))[0];
            match DbusReader::new(&rep.body, rep.endian).get_variant().unwrap() {
                DbusVal::ObjPaths(paths) => paths,
                other => panic!("expected ObjPaths for AvailableConnections, got {other:?}"),
            }
        };
        assert_eq!(get_avail(&mut svc, 961), vec![sirati_path.clone()]);

        // Device Properties.GetAll also reports the filtered AvailableConnections.
        let mut ga_w = DbusWriter::new_le();
        ga_w.put_str(NM_DEVICE_IFACE);
        let ga_rep = &svc.handle_message(&DbusMessage::method_call(
            962,
            NM_WIFI_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            ga_w.finish(),
        ))[0];
        let DbusVal::Dict(dev_props) =
            DbusReader::new(&ga_rep.body, ga_rep.endian)
                .get_typed("a{sv}")
                .unwrap()
        else {
            panic!("expected dict from Device GetAll");
        };
        assert_eq!(
            dev_props.get("AvailableConnections"),
            Some(&DbusVal::ObjPaths(vec![sirati_path.clone()]))
        );

        // Bring "FarAwayCafe" into scan range -> AvailableConnections gains cafe_path and emits Device PropertiesChanged.
        let mut in_range = initial.clone();
        in_range.access_points.push(AccessPointInfo::new(
            "FarAwayCafe",
            "11:22:33:44:55:66",
            -65,
            2437,
            144_400,
            WifiSecurity::Wpa2Psk,
        ));
        let sigs = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(in_range)));
        let dev_sig = sigs
            .iter()
            .find(|s| {
                s.path.as_deref() == Some(NM_WIFI_DEVICE_PATH)
                    && s.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                    && s.member.as_deref() == Some("PropertiesChanged")
                    && DbusReader::new(&s.body, s.endian)
                        .get_str()
                        .ok()
                        .as_deref()
                        == Some(NM_DEVICE_IFACE)
            })
            .expect("expected Device PropertiesChanged when AvailableConnections changed");
        let mut sig_r = DbusReader::new(&dev_sig.body, dev_sig.endian);
        assert_eq!(sig_r.get_str().unwrap(), NM_DEVICE_IFACE);
        let DbusVal::Dict(sig_props) = sig_r.get_typed("a{sv}").unwrap() else {
            panic!("expected dict in Device PropertiesChanged");
        };
        let Some(DbusVal::ObjPaths(sig_avail)) = sig_props.get("AvailableConnections") else {
            panic!("expected AvailableConnections in Device PropertiesChanged");
        };
        assert_eq!(sig_avail.len(), 2);
        assert!(sig_avail.contains(&sirati_path));
        assert!(sig_avail.contains(&cafe_path));
        assert!(!sig_avail.contains(&airport_path));

        let avail_after = get_avail(&mut svc, 963);
        assert_eq!(avail_after.len(), 2);
        assert!(avail_after.contains(&sirati_path));
        assert!(avail_after.contains(&cafe_path));
    }

    #[test]
    fn lowercase_active_bssid_resolves_active_ap_and_specific_object() {
        let mut st = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::Full,
            active_ssid: Some("sirati".to_string()),
            active_bssid: Some("5a:bb:3d:26:dc:e5".to_string()),
            access_points: vec![
                AccessPointInfo::new(
                    "sirati",
                    "AA:BB:CC:DD:EE:01",
                    -72,
                    2412,
                    144_400,
                    WifiSecurity::Wpa3Sae,
                ),
                AccessPointInfo::new(
                    "sirati",
                    "5A:BB:3D:26:DC:E5",
                    -48,
                    5180,
                    866_700,
                    WifiSecurity::Wpa3Sae,
                ),
            ],
            saved_profiles: vec![SavedProfile::new("sirati", WifiSecurity::Wpa3Sae)],
            ..WifiState::default()
        };
        st.recompute_derived_states();
        let backend = Arc::new(MockWifiBackend::new(st));
        let mut svc = NetworkManagerService::new(backend);

        let expected_ap_path = svc
            .ap_paths
            .get("5A:BB:3D:26:DC:E5")
            .cloned()
            .expect("expected AP path for uppercase BSSID");
        assert_eq!(svc.active_ap_path(), expected_ap_path);

        // Verify Device.Wireless.ActiveAccessPoint returns the exact BSSID-matched AP path.
        let mut ap_w = DbusWriter::new_le();
        ap_w.put_str(NM_WIRELESS_IFACE);
        ap_w.put_str("ActiveAccessPoint");
        let ap_rep = &svc.handle_message(&DbusMessage::method_call(
            970,
            NM_WIFI_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            ap_w.finish(),
        ))[0];
        assert_eq!(
            DbusReader::new(&ap_rep.body, ap_rep.endian)
                .get_variant()
                .unwrap(),
            DbusVal::ObjPath(expected_ap_path.clone())
        );

        // Verify ActiveConnection.SpecificObject matches too.
        let active_conn = svc.active_wifi_conn_path.clone().unwrap();
        let mut so_w = DbusWriter::new_le();
        so_w.put_str(NM_ACTIVE_CONN_IFACE);
        so_w.put_str("SpecificObject");
        let so_rep = &svc.handle_message(&DbusMessage::method_call(
            971,
            &active_conn,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            so_w.finish(),
        ))[0];
        assert_eq!(
            DbusReader::new(&so_rep.body, so_rep.endian)
                .get_variant()
                .unwrap(),
            DbusVal::ObjPath(expected_ap_path)
        );
    }

    #[test]
    fn saved_profile_security_syncs_with_live_wpa3_sae_ap() {
        // Initially "sirati" was imported via `networksetup` (defaulting to Wpa2Psk) before scan arrived.
        let mut initial = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::None,
            saved_profiles: vec![SavedProfile::new("sirati", WifiSecurity::Wpa2Psk)],
            ..WifiState::default()
        };
        initial.recompute_derived_states();
        let backend = Arc::new(MockWifiBackend::new(initial.clone()));
        let mut svc = NetworkManagerService::new(backend);

        let conn_path = svc
            .settings_paths
            .get(&deterministic_uuid_for_ssid("sirati"))
            .cloned()
            .unwrap();

        let get_key_mgmt = |svc: &mut NetworkManagerService<MockWifiBackend>, serial: u32| {
            let rep = &svc.handle_message(&DbusMessage::method_call(
                serial,
                &conn_path,
                NM_SETTINGS_CONN_IFACE,
                "GetSettings",
                None,
                Vec::new(),
            ))[0];
            assert_eq!(rep.msg_type, MSG_TYPE_METHOD_RETURN);
            let settings = DbusReader::new(&rep.body, rep.endian)
                .get_nested_settings()
                .unwrap();
            settings
                .get("802-11-wireless-security")
                .and_then(|s| s.get("key-mgmt"))
                .cloned()
        };
        assert_eq!(
            get_key_mgmt(&mut svc, 980),
            Some(DbusVal::Str("wpa-psk".to_string()))
        );

        // Live scan + association reveals "sirati" is WPA3-SAE while saved_profiles still defaults to Wpa2Psk.
        let mut with_sae_ap = initial;
        with_sae_ap.connectivity = NetworkConnectivity::Full;
        with_sae_ap.active_ssid = Some("sirati".to_string());
        with_sae_ap.active_bssid = Some("5a:bb:3d:26:dc:e5".to_string());
        with_sae_ap.access_points = vec![AccessPointInfo::new(
            "sirati",
            "5A:BB:3D:26:DC:E5",
            -50,
            5180,
            866_700,
            WifiSecurity::Wpa3Sae,
        )];
        let sigs = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(with_sae_ap)));

        // Profile security upgraded to Wpa3Sae -> key-mgmt = "sae" and Updated signal emitted.
        assert_eq!(
            get_key_mgmt(&mut svc, 981),
            Some(DbusVal::Str("sae".to_string()))
        );
        assert!(sigs.iter().any(|s| {
            s.path.as_deref() == Some(conn_path.as_str())
                && s.interface.as_deref() == Some(NM_SETTINGS_CONN_IFACE)
                && s.member.as_deref() == Some("Updated")
        }));
    }

    #[test]
    fn removing_stale_or_synthetic_profile_prunes_settings_paths_and_emits_signals() {
        let mut initial = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::Full,
            active_ssid: Some("Android Hotspot (en0)".to_string()),
            active_bssid: Some("02:11:22:33:44:55".to_string()),
            access_points: vec![AccessPointInfo::new(
                "Android Hotspot (en0)",
                "02:11:22:33:44:55",
                -54,
                5180,
                433_000,
                WifiSecurity::Wpa2Psk,
            )],
            saved_profiles: vec![
                SavedProfile::new("Android Hotspot (en0)", WifiSecurity::Wpa2Psk),
                SavedProfile::new("StaleProfile", WifiSecurity::Wpa2Psk),
                SavedProfile::new("sirati", WifiSecurity::Wpa3Sae),
            ],
            ..WifiState::default()
        };
        initial.recompute_derived_states();
        let backend = Arc::new(MockWifiBackend::new(initial));
        let mut svc = NetworkManagerService::new(backend);

        let synthetic_uuid = deterministic_uuid_for_ssid("Android Hotspot (en0)");
        let stale_uuid = deterministic_uuid_for_ssid("StaleProfile");
        let sirati_uuid = deterministic_uuid_for_ssid("sirati");
        let synthetic_path = svc.settings_paths.get(&synthetic_uuid).cloned().unwrap();
        let stale_path = svc.settings_paths.get(&stale_uuid).cloned().unwrap();
        let sirati_path = svc.settings_paths.get(&sirati_uuid).cloned().unwrap();

        // Transition to real SSID "sirati" and drop "StaleProfile" + synthetic fallback.
        let mut next = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::Full,
            active_ssid: Some("sirati".to_string()),
            active_bssid: Some("5A:BB:3D:26:DC:E5".to_string()),
            access_points: vec![AccessPointInfo::new(
                "sirati",
                "5A:BB:3D:26:DC:E5",
                -50,
                5180,
                866_700,
                WifiSecurity::Wpa3Sae,
            )],
            saved_profiles: vec![SavedProfile::new("sirati", WifiSecurity::Wpa3Sae)],
            ..WifiState::default()
        };
        next.recompute_derived_states();
        let sigs = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(next)));

        assert!(!svc.settings_paths.contains_key(&synthetic_uuid));
        assert!(!svc.settings_paths.contains_key(&stale_uuid));
        assert_eq!(svc.settings_paths.get(&sirati_uuid), Some(&sirati_path));

        for pruned in [&synthetic_path, &stale_path] {
            // InterfacesRemoved emitted for each pruned Settings.Connection path.
            assert!(
                sigs.iter().any(|s| {
                    s.interface.as_deref() == Some(DBUS_OBJMGR_IFACE)
                        && s.member.as_deref() == Some("InterfacesRemoved")
                        && DbusReader::new(&s.body, s.endian).get_str().ok().as_deref()
                            == Some(pruned.as_str())
                }),
                "expected InterfacesRemoved for {pruned}"
            );
            // ConnectionRemoved emitted on /org/freedesktop/NetworkManager/Settings.
            assert!(
                sigs.iter().any(|s| {
                    s.path.as_deref() == Some(NM_SETTINGS_PATH)
                        && s.interface.as_deref() == Some(NM_SETTINGS_IFACE)
                        && s.member.as_deref() == Some("ConnectionRemoved")
                        && DbusReader::new(&s.body, s.endian).get_str().ok().as_deref()
                            == Some(pruned.as_str())
                }),
                "expected ConnectionRemoved for {pruned}"
            );
            // GetSettings on pruned path now returns UnknownObject.
            let rep = &svc.handle_message(&DbusMessage::method_call(
                990,
                pruned,
                NM_SETTINGS_CONN_IFACE,
                "GetSettings",
                None,
                Vec::new(),
            ))[0];
            assert_eq!(rep.msg_type, MSG_TYPE_ERROR);
            assert_eq!(rep.error_name.as_deref(), Some(ERR_UNKNOWN_OBJECT));
        }

        // Settings PropertiesChanged emitted with updated Connections containing only sirati.
        assert!(sigs.iter().any(|s| {
            s.path.as_deref() == Some(NM_SETTINGS_PATH)
                && s.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                && s.member.as_deref() == Some("PropertiesChanged")
        }));
    }

    #[test]
    fn nm_properties_set_wireless_enabled_toggles_backend_and_emits_signal() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        let get_nm_prop =
            |svc: &mut NetworkManagerService<MockWifiBackend>, serial: u32, prop: &str| {
                let mut w = DbusWriter::new_le();
                w.put_str(NM_IFACE);
                w.put_str(prop);
                let req = DbusMessage::method_call(
                    serial,
                    NM_PATH,
                    DBUS_PROPS_IFACE,
                    "Get",
                    Some("ss"),
                    w.finish(),
                );
                let out = svc.handle_message(&req);
                assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
                let mut r = DbusReader::new(&out[0].body, out[0].endian);
                r.get_variant().expect("decode NM property variant")
            };

        let find_nm_props_changed = |msgs: &[DbusMessage]| -> BTreeMap<String, DbusVal> {
            let sig = msgs
                .iter()
                .find(|m| {
                    m.msg_type == MSG_TYPE_SIGNAL
                        && m.path.as_deref() == Some(NM_PATH)
                        && m.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                        && m.member.as_deref() == Some("PropertiesChanged")
                })
                .expect("expected PropertiesChanged on /org/freedesktop/NetworkManager");
            let mut r = DbusReader::new(&sig.body, sig.endian);
            assert_eq!(r.get_str().unwrap(), NM_IFACE);
            match r.get_typed("a{sv}").unwrap() {
                DbusVal::Dict(map) => map,
                other => panic!("expected dict in NM PropertiesChanged, got {other:?}"),
            }
        };

        assert_eq!(
            get_nm_prop(&mut svc, 1, "WirelessEnabled"),
            DbusVal::Bool(true)
        );
        assert_eq!(
            get_nm_prop(&mut svc, 2, "WirelessHardwareEnabled"),
            DbusVal::Bool(true)
        );
        assert_eq!(
            get_nm_prop(&mut svc, 3, "State"),
            DbusVal::U32(NmState::ConnectedGlobal.as_u32())
        );

        // Toggle WirelessEnabled -> false (Airplane Mode on).
        let mut off_w = DbusWriter::new_le();
        off_w.put_str(NM_IFACE);
        off_w.put_str("WirelessEnabled");
        off_w.put_variant_bool(false);
        let off_req = DbusMessage::method_call(
            4,
            NM_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            off_w.finish(),
        );
        let off_out = svc.handle_message(&off_req);
        assert_eq!(off_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(backend.power_toggle_calls(), vec![false]);
        assert!(!backend.snapshot().wireless_enabled);
        assert_eq!(
            get_nm_prop(&mut svc, 5, "WirelessEnabled"),
            DbusVal::Bool(false)
        );
        assert_eq!(
            get_nm_prop(&mut svc, 6, "WirelessHardwareEnabled"),
            DbusVal::Bool(true)
        );
        assert_eq!(
            get_nm_prop(&mut svc, 7, "State"),
            DbusVal::U32(NmState::Disconnected.as_u32())
        );
        let off_changed = find_nm_props_changed(&off_out);
        assert_eq!(
            off_changed.get("WirelessEnabled"),
            Some(&DbusVal::Bool(false))
        );
        assert_eq!(
            off_changed.get("WirelessHardwareEnabled"),
            Some(&DbusVal::Bool(true))
        );
        assert_eq!(
            off_changed.get("State"),
            Some(&DbusVal::U32(NmState::Disconnected.as_u32()))
        );

        // Toggle WirelessEnabled -> true (Airplane Mode off).
        let mut on_w = DbusWriter::new_le();
        on_w.put_str(NM_IFACE);
        on_w.put_str("WirelessEnabled");
        on_w.put_variant_bool(true);
        let on_req = DbusMessage::method_call(
            8,
            NM_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            on_w.finish(),
        );
        let on_out = svc.handle_message(&on_req);
        assert_eq!(on_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(backend.power_toggle_calls(), vec![false, true]);
        assert!(backend.snapshot().wireless_enabled);
        assert_eq!(
            get_nm_prop(&mut svc, 9, "WirelessEnabled"),
            DbusVal::Bool(true)
        );
        assert_eq!(
            get_nm_prop(&mut svc, 10, "WirelessHardwareEnabled"),
            DbusVal::Bool(true)
        );
        let on_changed = find_nm_props_changed(&on_out);
        assert_eq!(
            on_changed.get("WirelessEnabled"),
            Some(&DbusVal::Bool(true))
        );
        assert_eq!(
            on_changed.get("WirelessHardwareEnabled"),
            Some(&DbusVal::Bool(true))
        );

        // Non-boolean WirelessEnabled value must return InvalidArgs without invoking backend.
        let mut bad_w = DbusWriter::new_le();
        bad_w.put_str(NM_IFACE);
        bad_w.put_str("WirelessEnabled");
        bad_w.put_variant_str("nope");
        let bad_req = DbusMessage::method_call(
            11,
            NM_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            bad_w.finish(),
        );
        let bad_out = svc.handle_message(&bad_req);
        assert_eq!(bad_out[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(bad_out[0].error_name.as_deref(), Some(ERR_INVALID_ARGS));
        assert_eq!(backend.power_toggle_calls(), vec![false, true]);
    }

    #[test]
    fn device_hw_address_and_ap_last_seen_are_exposed_and_bitrate_jitter_does_not_emit_access_points() {
        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        backend.inject_connectivity(NetworkConnectivity::Full, true, true);
        let mut svc = NetworkManagerService::new(Arc::clone(&backend));

        let get_one = |svc: &mut NetworkManagerService<MockWifiBackend>,
                       serial: u32,
                       path: &str,
                       iface: &str,
                       prop: &str| {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            w.put_str(prop);
            let out = svc.handle_message(&DbusMessage::method_call(
                serial,
                path,
                DBUS_PROPS_IFACE,
                "Get",
                Some("ss"),
                w.finish(),
            ));
            assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN, "Get {iface}.{prop} on {path}");
            DbusReader::new(&out[0].body, out[0].endian).get_variant().unwrap()
        };
        let get_all = |svc: &mut NetworkManagerService<MockWifiBackend>,
                       serial: u32,
                       path: &str,
                       iface: &str| {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            let out = svc.handle_message(&DbusMessage::method_call(
                serial,
                path,
                DBUS_PROPS_IFACE,
                "GetAll",
                Some("s"),
                w.finish(),
            ));
            assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN, "GetAll {iface} on {path}");
            let DbusVal::Dict(d) = DbusReader::new(&out[0].body, out[0].endian)
                .get_typed("a{sv}")
                .unwrap()
            else {
                panic!("expected dict from GetAll");
            };
            d
        };

        // 1. org.freedesktop.NetworkManager.Device.HwAddress on Wi-Fi, Ethernet, and TUN.
        assert_eq!(
            get_one(&mut svc, 1, NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "HwAddress"),
            DbusVal::Str("D0:11:22:33:44:55".to_string())
        );
        assert_eq!(
            get_all(&mut svc, 2, NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE).get("HwAddress"),
            Some(&DbusVal::Str("D0:11:22:33:44:55".to_string()))
        );
        assert_eq!(
            get_one(&mut svc, 3, NM_ETH_DEVICE_PATH, NM_DEVICE_IFACE, "HwAddress"),
            DbusVal::Str("02:00:00:00:00:02".to_string())
        );
        assert_eq!(
            get_all(&mut svc, 4, NM_ETH_DEVICE_PATH, NM_DEVICE_IFACE).get("HwAddress"),
            Some(&DbusVal::Str("02:00:00:00:00:02".to_string()))
        );
        assert_eq!(
            get_one(&mut svc, 5, NM_VPN_DEVICE_PATH, NM_DEVICE_IFACE, "HwAddress"),
            DbusVal::Str(String::new())
        );
        assert_eq!(
            get_all(&mut svc, 6, NM_VPN_DEVICE_PATH, NM_DEVICE_IFACE).get("HwAddress"),
            Some(&DbusVal::Str(String::new()))
        );

        // 2. org.freedesktop.NetworkManager.AccessPoint.LastSeen on Get and GetAll.
        let ap_path = svc.active_ap_path();
        assert_eq!(
            get_one(&mut svc, 7, &ap_path, NM_AP_IFACE, "LastSeen"),
            DbusVal::I32(1)
        );
        assert_eq!(
            get_all(&mut svc, 8, &ap_path, NM_AP_IFACE).get("LastSeen"),
            Some(&DbusVal::I32(1))
        );

        // 3. Bitrate-only jitter must NOT emit AccessPoints or ActiveAccessPoint on Device.Wireless
        //    and must only emit changed keys on AccessPoint PropertiesChanged.
        let mut next = svc.state().clone();
        next.bitrate_kbps = 648_000;
        next.access_points[0].max_bitrate_kbps = 648_000;
        let sigs = svc.handle_backend_event(WifiEvent::StateChanged(Box::new(next)));

        let wireless_sig = sigs
            .iter()
            .find(|s| {
                s.path.as_deref() == Some(NM_WIFI_DEVICE_PATH)
                    && s.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                    && s.member.as_deref() == Some("PropertiesChanged")
            })
            .expect("expected Device.Wireless PropertiesChanged on Bitrate update");
        let mut wr = DbusReader::new(&wireless_sig.body, wireless_sig.endian);
        assert_eq!(wr.get_str().unwrap(), NM_WIRELESS_IFACE);
        let DbusVal::Dict(w_props) = wr.get_typed("a{sv}").unwrap() else {
            panic!("expected dict");
        };
        assert_eq!(w_props.get("Bitrate"), Some(&DbusVal::U32(648_000)));
        assert!(!w_props.contains_key("AccessPoints"));
        assert!(!w_props.contains_key("ActiveAccessPoint"));

        let ap_sig = sigs
            .iter()
            .find(|s| {
                s.path.as_deref() == Some(ap_path.as_str())
                    && s.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                    && s.member.as_deref() == Some("PropertiesChanged")
            })
            .expect("expected AccessPoint PropertiesChanged on MaxBitrate update");
        let mut ar = DbusReader::new(&ap_sig.body, ap_sig.endian);
        assert_eq!(ar.get_str().unwrap(), NM_AP_IFACE);
        let DbusVal::Dict(a_props) = ar.get_typed("a{sv}").unwrap() else {
            panic!("expected dict");
        };
        assert_eq!(a_props.get("MaxBitrate"), Some(&DbusVal::U32(648_000)));
        assert!(!a_props.contains_key("Ssid"));
        assert!(!a_props.contains_key("Strength"));
    }

    #[test]
    fn link_quality_deadband_suppresses_small_rssi_and_bitrate_jitter() {
        assert!(should_emit_link_quality(None, 70));
        assert!(!should_emit_link_quality(Some(70), 70));
        assert!(!should_emit_link_quality(Some(70), 72));
        assert!(!should_emit_link_quality(Some(70), 62));
        assert!(should_emit_link_quality(Some(70), 60));
        assert!(should_emit_link_quality(Some(70), 80));
    }

    #[test]
    fn airplane_mode_enable_and_rfkill_state_file_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "wc-hw-wifi-rfkill-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let backend = Arc::new(MockWifiBackend::with_sample_environment());
        let bt_calls = Arc::new(Mutex::new(Vec::<bool>::new()));
        let bt_calls_clone = Arc::clone(&bt_calls);

        let mut svc = NetworkManagerService::new(backend.clone());
        svc.set_rfkill_dry_run(Some(false));
        svc.set_rfkill_state_path(Some(tmp.clone()));
        svc.set_bluetooth_power_hook(Arc::new(move |on| {
            bt_calls_clone.lock().unwrap().push(on);
            Ok(())
        }));

        // Enable(false) -> Airplane Mode ON: NetworkingEnabled=false, WirelessEnabled=false,
        // rfkill JSON written with both soft-blocked, PropertiesChanged emitted, BT hook called.
        let mut w = DbusWriter::new_le();
        w.put_bool(false);
        let disable_call = DbusMessage::method_call(
            10,
            NM_PATH,
            NM_IFACE,
            "Enable",
            Some("b"),
            w.finish(),
        );
        let frames = svc.handle_message(&disable_call);
        assert_eq!(frames[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(
            frames.iter().any(|m| {
                m.path.as_deref() == Some(NM_PATH)
                    && m.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                    && m.member.as_deref() == Some("PropertiesChanged")
            }),
            "expected org.freedesktop.NetworkManager PropertiesChanged signal"
        );
        assert!(!svc.networking_enabled());
        assert!(!svc.state().wireless_enabled);
        assert_eq!(svc.state().nm_state, NmState::Asleep);
        assert_eq!(*bt_calls.lock().unwrap(), vec![false]);

        let persisted = read_rfkill_state(&tmp).expect("rfkill state file should be written");
        assert!(persisted.wifi_soft_blocked);
        assert!(persisted.bluetooth_soft_blocked);
        assert!(persisted.updated_ms > 0);

        // Dry-run mode updates state & rfkill file WITHOUT invoking host radio hooks.
        svc.set_rfkill_dry_run(Some(true));
        let prev_power_calls = backend.power_toggle_calls().len();
        let mut w_on = DbusWriter::new_le();
        w_on.put_bool(true);
        let enable_call = DbusMessage::method_call(
            11,
            NM_PATH,
            NM_IFACE,
            "Enable",
            Some("b"),
            w_on.finish(),
        );
        let frames_on = svc.handle_message(&enable_call);
        assert_eq!(frames_on[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(svc.networking_enabled());
        assert!(svc.state().wireless_enabled);
        assert_eq!(backend.power_toggle_calls().len(), prev_power_calls);
        assert_eq!(*bt_calls.lock().unwrap(), vec![false]);

        let persisted_on = read_rfkill_state(&tmp).expect("rfkill state file should update");
        assert!(!persisted_on.wifi_soft_blocked);
        assert!(!persisted_on.bluetooth_soft_blocked);

        // External write to rfkill JSON (simulating /dev/rfkill Airplane Mode) syncs back into NM.
        write_rfkill_state(
            &tmp,
            RfkillState {
                wifi_soft_blocked: true,
                bluetooth_soft_blocked: true,
                updated_ms: persisted_on.updated_ms + 50,
            },
        )
        .unwrap();
        let sync_sigs = svc.sync_from_rfkill_file();
        assert!(!svc.networking_enabled());
        assert!(!svc.state().wireless_enabled);
        assert!(
            sync_sigs.iter().any(|m| {
                m.path.as_deref() == Some(NM_PATH)
                    && m.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                    && m.member.as_deref() == Some("PropertiesChanged")
            }),
            "expected PropertiesChanged after external rfkill sync"
        );

        let _ = std::fs::remove_file(&tmp);
    }
}
