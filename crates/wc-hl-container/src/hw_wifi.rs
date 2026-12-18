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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

// ------------------------------------------------ NetworkManager constants ---

pub const NM_SERVICE: &str = "org.freedesktop.NetworkManager";
pub const NM_PATH: &str = "/org/freedesktop/NetworkManager";
pub const NM_IFACE: &str = "org.freedesktop.NetworkManager";
pub const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
pub const NM_WIRELESS_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
pub const NM_AP_IFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";
pub const NM_SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
pub const NM_SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
pub const NM_SETTINGS_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
pub const NM_ACTIVE_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";

pub const NM_WIFI_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/1";
pub const NM_ETH_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/2";
pub const NM_VPN_DEVICE_PATH: &str = "/org/freedesktop/NetworkManager/Devices/3";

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

// D-Bus errors
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";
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

/// Convert RSSI in dBm (`-90..-40 dBm`) to NetworkManager signal strength (`0..=100`).
pub fn rssi_to_strength(rssi_dbm: i32) -> u8 {
    if rssi_dbm <= -90 {
        return 0;
    }
    if rssi_dbm >= -40 {
        return 100;
    }
    (((rssi_dbm + 90) * 100) / 50) as u8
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
    pub ethernet_connected: bool,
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
            ethernet_connected: false,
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
            self.bitrate_kbps = 0;
        } else if self.active_ssid.is_some() {
            self.device_state = NmDeviceState::Activated;
        } else {
            self.device_state = NmDeviceState::Disconnected;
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
    StateChanged(WifiState),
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
    },
}

/// Backend errors mapped to D-Bus errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WifiError {
    Disabled,
    NotFound(String),
    AuthFailed(String),
    InvalidArgs(String),
    Unsupported(String),
    Backend(String),
}

impl WifiError {
    pub const fn dbus_error_name(&self) -> &'static str {
        match self {
            Self::InvalidArgs(_) => ERR_INVALID_ARGS,
            Self::AuthFailed(_) => ERR_AUTH_FAILED,
            _ => ERR_FAILED,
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
    fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError>;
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
            ethernet_connected: false,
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

    pub fn inject_connectivity(
        &self,
        connectivity: NetworkConnectivity,
        ethernet_connected: bool,
        tailscale_vpn_active: bool,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.state.connectivity = connectivity;
        g.state.ethernet_connected = ethernet_connected;
        g.state.tailscale_vpn_active = tailscale_vpn_active;
        g.state.recompute_derived_states();
        let evt = WifiEvent::ConnectivityChanged {
            connectivity: g.state.connectivity,
            ethernet_connected,
            tailscale_vpn_active,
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
        Self::broadcast(&mut g, WifiEvent::StateChanged(snap));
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
        g.state.connectivity = NetworkConnectivity::Full;
        g.state.recompute_derived_states();

        let snap = g.state.clone();
        Self::broadcast(&mut g, WifiEvent::SsidChanged(Some(ap.ssid)));
        Self::broadcast(&mut g, WifiEvent::BssidChanged(Some(ap.bssid)));
        Self::broadcast(&mut g, WifiEvent::StateChanged(snap.clone()));
        Ok(snap)
    }

    fn disassociate(&self) -> Result<WifiState, WifiError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.state.active_ssid = None;
        g.state.active_bssid = None;
        g.state.bitrate_kbps = 0;
        if !g.state.ethernet_connected && !g.state.tailscale_vpn_active {
            g.state.connectivity = NetworkConnectivity::None;
        }
        g.state.recompute_derived_states();
        let snap = g.state.clone();
        Self::broadcast(&mut g, WifiEvent::SsidChanged(None));
        Self::broadcast(&mut g, WifiEvent::StateChanged(snap.clone()));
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
    use std::ptr;
    use std::thread;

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
    const CW_EVENT_SCAN_CACHE_UPDATED: isize = 8;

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

        unsafe fn parse_cw_network(&self, net: *mut c_void) -> Option<AccessPointInfo> {
            if net.is_null() {
                return None;
            }
            // SAFETY: The caller lends a CWNetwork and each getter uses its declared return type.
            unsafe {
                let ssid = self
                    .ns_string_to_rust(self.msg0_ptr(net, c"ssid"))
                    .unwrap_or_default();
                if ssid.is_empty() {
                    return None;
                }
                let bssid = self
                    .ns_string_to_rust(self.msg0_ptr(net, c"bssid"))
                    .unwrap_or_else(|| "00:00:00:00:00:00".to_string());
                let rssi = self.msg0_isize(net, c"rssiValue") as i32;
                let chan_obj = self.msg0_ptr(net, c"wlanChannel");
                let freq_mhz = if !chan_obj.is_null() {
                    let ch_num = self.msg0_isize(chan_obj, c"channelNumber") as i64;
                    channel_to_freq_mhz(ch_num)
                } else {
                    2412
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

                Some(AccessPointInfo::new(
                    ssid,
                    bssid,
                    rssi,
                    freq_mhz,
                    866_700,
                    security,
                ))
            }
        }

        /// Query `SCDynamicStore` for global IPv4/IPv6 reachability, wired Ethernet, and `utun` VPN/Tailscale.
        unsafe fn query_sc_connectivity(
            &self,
            wifi_bsd_name: Option<&str>,
        ) -> (NetworkConnectivity, bool, bool) {
            // SAFETY: The store borrows a live CFString name and its creation reference is released here.
            unsafe {
                let name = self.cf_str("waycompose-wifi-connectivity");
                let store = (self.sc_store_create)(ptr::null(), name, None, ptr::null_mut());
                if !name.is_null() {
                    (self.cf_release)(name);
                }
                if store.is_null() {
                    return (NetworkConnectivity::Unknown, false, false);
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
        ) -> (NetworkConnectivity, bool, bool) {
            // SAFETY: The store remains live for all queries and copied CF values are released after use.
            unsafe {
                let mut has_global_route = false;
                for key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
                    let k = self.cf_str(key);
                    let val = (self.sc_store_copy_value)(store, k);
                    if !k.is_null() {
                        (self.cf_release)(k);
                    }
                    if !val.is_null() {
                        if (self.cf_get_type_id)(val) == (self.cf_dictionary_get_type_id)() {
                            let pk = self.cf_str("PrimaryInterface");
                            let iface_val = (self.cf_dictionary_get_value)(val, pk);
                            if !pk.is_null() {
                                (self.cf_release)(pk);
                            }
                            if !iface_val.is_null() {
                                has_global_route = true;
                            }
                        }
                        (self.cf_release)(val);
                    }
                }

                let mut ethernet_connected = false;
                let mut tailscale_vpn_active = false;

                let pattern = self.cf_str("State:/Network/Interface/[^/]+/IPv4");
                let keys = (self.sc_store_copy_key_list)(store, pattern);
                if !pattern.is_null() {
                    (self.cf_release)(pattern);
                }
                if !keys.is_null() {
                    let count = (self.cf_array_get_count)(keys);
                    for i in 0..count {
                        let item = (self.cf_array_get_value_at_index)(keys, i);
                        if let Some(kstr) = self.cf_string_to_rust(item) {
                            // Format: State:/Network/Interface/<bsd_name>/IPv4
                            let parts: Vec<&str> = kstr.split('/').collect();
                            if parts.len() >= 5 {
                                let bsd = parts[3];
                                if bsd.starts_with("utun") {
                                    tailscale_vpn_active = true;
                                } else if bsd.starts_with("en")
                                    && Some(bsd) != wifi_bsd_name
                                {
                                    ethernet_connected = true;
                                }
                            }
                        }
                    }
                    (self.cf_release)(keys);
                }

                let connectivity = if has_global_route {
                    NetworkConnectivity::Full
                } else if ethernet_connected || tailscale_vpn_active {
                    NetworkConnectivity::Limited
                } else {
                    NetworkConnectivity::None
                };

                (connectivity, ethernet_connected, tailscale_vpn_active)
            }
        }
    }

    static DELEGATE_CTX_KEY: u8 = 0;

    struct ObserverCtx {
        api: Arc<CoreWlanApi>,
        tx: mpsc::Sender<WifiEvent>,
        wifi_bsd_name: Option<String>,
        cached_aps: Arc<Mutex<Vec<AccessPointInfo>>>,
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
        // SAFETY: SystemConfiguration supplies the live store registered with this context.
        let (connectivity, ethernet_connected, tailscale_vpn_active) = unsafe {
            ctx.api
                .query_sc_connectivity_with_store(store, ctx.wifi_bsd_name.as_deref())
        };
        let _ = ctx.tx.send(WifiEvent::ConnectivityChanged {
            connectivity,
            ethernet_connected,
            tailscale_vpn_active,
        });
    }

    extern "C" fn cw_delegate_power_changed(
        this: *mut c_void,
        _cmd: *mut c_void,
        _iface_name: *mut c_void,
    ) {
        // SAFETY: The delegate callback borrows the registered client and reads the current interface synchronously.
        dispatch_cw_event(this, |ctx| unsafe {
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
            let iface = ctx.api.default_interface();
            if !iface.is_null() {
                let ssid = ctx.api.ns_string_to_rust(ctx.api.msg0_ptr(iface, c"ssid"));
                let _ = ctx.tx.send(WifiEvent::SsidChanged(ssid));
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
            let iface = ctx.api.default_interface();
            if !iface.is_null() {
                let bssid = ctx.api.ns_string_to_rust(ctx.api.msg0_ptr(iface, c"bssid"));
                let _ = ctx.tx.send(WifiEvent::BssidChanged(bssid));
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

    extern "C" fn cw_delegate_scan_cache_updated(
        this: *mut c_void,
        _cmd: *mut c_void,
        _iface_name: *mut c_void,
    ) {
        // SAFETY: The delegate callback borrows the registered client and reads the current interface synchronously.
        dispatch_cw_event(this, |ctx| unsafe {
            let iface = ctx.api.default_interface();
            if iface.is_null() {
                return;
            }
            let cached = ctx.api.msg0_ptr(iface, c"cachedScanResults");
            if cached.is_null() {
                return;
            }
            let arr = ctx.api.msg0_ptr(cached, c"allObjects");
            if arr.is_null() {
                return;
            }
            let count = ctx.api.msg0_isize(arr, c"count") as usize;
            let mut aps = Vec::with_capacity(count);
            for i in 0..count {
                let net = ctx.api.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                if let Some(ap) = ctx.api.parse_cw_network(net) {
                    aps.push(ap);
                }
            }
            *ctx.cached_aps.lock().unwrap_or_else(|e| e.into_inner()) = aps.clone();
            let _ = ctx.tx.send(WifiEvent::ScanCompleted(aps));
        });
    }

    fn dispatch_cw_event(this: *mut c_void, f: impl FnOnce(&ObserverCtx)) {
        if this.is_null() {
            return;
        }
        // Obtain ObserverCtx pointer stored via objc_setAssociatedObject.
        // We keep a raw pointer to CoreWlanApi inside ObserverCtx; retrieve via dlsym.
        // SAFETY: The delegate stores its ObserverCtx under DELEGATE_CTX_KEY for its callback lifetime.
        unsafe {
            let objc = open_lib(c"/usr/lib/libobjc.A.dylib");
            if objc.is_null() {
                return;
            }
            let Some(get_assoc): Option<
                unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void,
            > = sym(objc, c"objc_getAssociatedObject")
            else {
                return;
            };
            let ptr = get_assoc(this, (&raw const DELEGATE_CTX_KEY).cast());
            if ptr.is_null() {
                return;
            }
            let ctx = &*(ptr as *const ObserverCtx);
            f(ctx);
        }
    }

    /// Event-driven native macOS Wi-Fi backend (`CoreWLAN` + `SCDynamicStore` + `NWPathMonitor`).
    pub struct MacOsWifiBackend {
        api: Arc<CoreWlanApi>,
        cached_aps: Arc<Mutex<Vec<AccessPointInfo>>>,
    }

    impl MacOsWifiBackend {
        pub fn new() -> Result<Self, WifiError> {
            let api = CoreWlanApi::load().ok_or_else(|| {
                WifiError::Unsupported("CoreWLAN / SystemConfiguration unavailable".to_string())
            })?;
            Ok(Self {
                api: Arc::new(api),
                cached_aps: Arc::new(Mutex::new(Vec::new())),
            })
        }

        fn read_saved_profiles_inner(&self) -> Vec<SavedProfile> {
            // SAFETY: The interface owns its configuration while the profile collection is enumerated.
            unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Vec::new();
                }
                let cfg = self.api.msg0_ptr(iface, c"configuration");
                if cfg.is_null() {
                    return Vec::new();
                }
                let profiles_set = self.api.msg0_ptr(cfg, c"networkProfiles");
                if profiles_set.is_null() {
                    return Vec::new();
                }
                let arr = self.api.msg0_ptr(profiles_set, c"array");
                if arr.is_null() {
                    return Vec::new();
                }
                let count = self.api.msg0_isize(arr, c"count") as usize;
                let mut out = Vec::with_capacity(count);
                for i in 0..count {
                    let p = self.api.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                    if p.is_null() {
                        continue;
                    }
                    if let Some(ssid) = self
                        .api
                        .ns_string_to_rust(self.api.msg0_ptr(p, c"ssid"))
                    {
                        let sec = cw_security_to_wifi_security(self.api.msg0_isize(p, c"security"));
                        out.push(SavedProfile::new(ssid, sec));
                    }
                }
                out
            }
        }
    }

    impl WifiBackend for MacOsWifiBackend {
        fn snapshot(&self) -> WifiState {
            // SAFETY: The backend owns the framework table and copies borrowed device properties before returning.
            unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    let (connectivity, eth, vpn) = self.api.query_sc_connectivity(None);
                    let mut st = WifiState {
                        wireless_enabled: false,
                        wireless_hardware_enabled: false,
                        connectivity,
                        ethernet_connected: eth,
                        tailscale_vpn_active: vpn,
                        ..WifiState::default()
                    };
                    st.recompute_derived_states();
                    return st;
                }

                let bsd_name = self
                    .api
                    .ns_string_to_rust(self.api.msg0_ptr(iface, c"interfaceName"));
                let hw_address = self
                    .api
                    .ns_string_to_rust(self.api.msg0_ptr(iface, c"hardwareAddress"))
                    .unwrap_or_else(|| "00:00:00:00:00:00".to_string());
                let power_on = self.api.msg0_bool(iface, c"powerOn");
                let active_ssid = self.api.ns_string_to_rust(self.api.msg0_ptr(iface, c"ssid"));
                let active_bssid = self
                    .api
                    .ns_string_to_rust(self.api.msg0_ptr(iface, c"bssid"));
                let rssi = self.api.msg0_isize(iface, c"rssiValue") as i32;
                let tx_rate = self.api.msg0_f64(iface, c"transmitRate");
                let bitrate_kbps = if tx_rate.is_finite() && tx_rate > 0.0 {
                    (tx_rate * 1000.0).round() as u32
                } else {
                    0
                };
                let (connectivity, ethernet_connected, tailscale_vpn_active) =
                    self.api.query_sc_connectivity(bsd_name.as_deref());

                let mut aps = self
                    .cached_aps
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(ref ssid) = active_ssid
                    && !aps.iter().any(|a| &a.ssid == ssid)
                {
                    let sec = cw_security_to_wifi_security(self.api.msg0_isize(iface, c"security"));
                    let chan_obj = self.api.msg0_ptr(iface, c"wlanChannel");
                    let freq = if !chan_obj.is_null() {
                        channel_to_freq_mhz(self.api.msg0_isize(chan_obj, c"channelNumber") as i64)
                    } else {
                        5180
                    };
                    aps.push(AccessPointInfo::new(
                        ssid.clone(),
                        active_bssid
                            .clone()
                            .unwrap_or_else(|| "00:00:00:00:00:00".to_string()),
                        rssi,
                        freq,
                        bitrate_kbps.max(54_000),
                        sec,
                    ));
                }

                let mut state = WifiState {
                    interface_name: "wlan0".to_string(),
                    hw_address,
                    wireless_enabled: power_on,
                    wireless_hardware_enabled: true,
                    connectivity,
                    nm_state: NmState::Disconnected,
                    device_state: NmDeviceState::Disconnected,
                    bitrate_kbps,
                    active_ssid,
                    active_bssid,
                    ethernet_connected,
                    tailscale_vpn_active,
                    access_points: aps,
                    saved_profiles: self.read_saved_profiles_inner(),
                };
                state.recompute_derived_states();
                state
            }
        }

        fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
            // SAFETY: The live CoreWLAN interface receives a nullable SSID and writable NSError slot.
            unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                if !self.api.msg0_bool(iface, c"powerOn") {
                    return Err(WifiError::Disabled);
                }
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
                    ptr::null_mut(),
                    &mut err,
                );
                if set.is_null() {
                    return Err(WifiError::Backend(
                        "CWInterface scanForNetworksWithName:error: failed".to_string(),
                    ));
                }
                let arr = self.api.msg0_ptr(set, c"allObjects");
                let count = self.api.msg0_isize(arr, c"count") as usize;
                let mut aps = Vec::with_capacity(count);
                for i in 0..count {
                    let net = self.api.msg1_usize_ptr(arr, c"objectAtIndex:", i);
                    if let Some(ap) = self.api.parse_cw_network(net) {
                        aps.push(ap);
                    }
                }
                *self.cached_aps.lock().unwrap_or_else(|e| e.into_inner()) = aps.clone();
                Ok(aps)
            }
        }

        fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError> {
            // SAFETY: The interface receives a BOOL and writable NSError output with the setPower:error: ABI.
            unsafe {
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
                    Ok(enabled)
                } else {
                    Err(WifiError::Backend(
                        "CWInterface setPower:error: failed".to_string(),
                    ))
                }
            }
        }

        fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError> {
            // SAFETY: The chosen CWNetwork and password remain live until the association selector returns.
            unsafe {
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
                Ok(self.snapshot())
            }
        }

        fn disassociate(&self) -> Result<WifiState, WifiError> {
            // SAFETY: The borrowed CWInterface implements the no-argument disassociate selector.
            unsafe {
                let iface = self.api.default_interface();
                if iface.is_null() {
                    return Err(WifiError::Unsupported("no default CWInterface".to_string()));
                }
                self.api.msg0_void(iface, c"disassociate");
                Ok(self.snapshot())
            }
        }

        fn saved_profiles(&self) -> Vec<SavedProfile> {
            self.read_saved_profiles_inner()
        }

        fn check_connectivity(&self) -> NetworkConnectivity {
            // SAFETY: The interface and framework table remain live through the synchronous store query.
            unsafe {
                let iface = self.api.default_interface();
                let bsd = if iface.is_null() {
                    None
                } else {
                    self.api
                        .ns_string_to_rust(self.api.msg0_ptr(iface, c"interfaceName"))
                };
                self.api.query_sc_connectivity(bsd.as_deref()).0
            }
        }

        fn start_observing(
            &self,
            tx: mpsc::Sender<WifiEvent>,
        ) -> Result<WifiObserverGuard, WifiError> {
            let api = Arc::clone(&self.api);
            let cached_aps = Arc::clone(&self.cached_aps);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let rl_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
            let rl_slot_bg = Arc::clone(&rl_slot);
            let api_stop = Arc::clone(&self.api);

            thread::Builder::new()
                .name("wc-wifi-observer".to_string())
                // SAFETY: The observer thread owns the context and registrations until its run loop stops.
                .spawn(move || unsafe {
                    let iface = api.default_interface();
                    let wifi_bsd_name = if iface.is_null() {
                        None
                    } else {
                        api.ns_string_to_rust(api.msg0_ptr(iface, c"interfaceName"))
                    };

                    let ctx = Box::new(ObserverCtx {
                        api: Arc::clone(&api),
                        tx,
                        wifi_bsd_name,
                        cached_aps,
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
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(
                                    c"scanCacheUpdatedForWiFiInterfaceWithName:".as_ptr(),
                                ),
                                cw_delegate_scan_cache_updated as *const c_void,
                                c"v@:@".as_ptr(),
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
                                CW_EVENT_SCAN_CACHE_UPDATED,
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
                })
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

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&self.endian.u32_to_bytes(v));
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
            "u" => Ok(DbusVal::U32(self.get_u32()?)),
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
            "x" | "t" | "d" => {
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
    Str(String),
    ObjPath(String),
    Bytes(Vec<u8>),
    Strings(Vec<String>),
    ObjPaths(Vec<String>),
    Dict(BTreeMap<String, DbusVal>),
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

// ----------------------------------------- NetworkManager D-Bus service ---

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
    /// Map saved profile UUID -> `/org/freedesktop/NetworkManager/Settings/<N>`.
    settings_paths: BTreeMap<String, String>,
    /// Active Wi-Fi connection object path (if connected).
    active_wifi_conn_path: Option<String>,
    /// Active Ethernet connection object path (if connected).
    active_eth_conn_path: Option<String>,
    /// Active Tailscale/VPN connection object path (if connected).
    active_vpn_conn_path: Option<String>,
}

impl<B: WifiBackend> NetworkManagerService<B> {
    pub fn new(backend: Arc<B>) -> Self {
        let state = backend.snapshot();
        let mut svc = Self {
            backend,
            state: WifiState::default(),
            next_serial: 1,
            next_ap_id: 1,
            next_settings_id: 1,
            next_active_id: 1,
            ap_paths: BTreeMap::new(),
            settings_paths: BTreeMap::new(),
            active_wifi_conn_path: None,
            active_eth_conn_path: None,
            active_vpn_conn_path: None,
        };
        let _ = svc.apply_state(state);
        svc
    }

    pub fn state(&self) -> &WifiState {
        &self.state
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn ap_key(ap: &AccessPointInfo) -> String {
        if !ap.bssid.is_empty() && ap.bssid != "00:00:00:00:00:00" {
            ap.bssid.clone()
        } else {
            format!("ssid:{}", ap.ssid)
        }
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
        self.active_eth_conn_path
            .clone()
            .or_else(|| self.active_wifi_conn_path.clone())
            .or_else(|| self.active_vpn_conn_path.clone())
            .unwrap_or_else(|| "/".to_string())
    }

    fn primary_connection_type(&self) -> &'static str {
        if self.active_eth_conn_path.is_some() {
            "802-3-ethernet"
        } else if self.active_wifi_conn_path.is_some() {
            "802-11-wireless"
        } else if self.active_vpn_conn_path.is_some() {
            "tun"
        } else {
            ""
        }
    }

    fn active_ap_path(&self) -> String {
        if let Some(ref bssid) = self.state.active_bssid
            && let Some(p) = self.ap_paths.get(bssid)
        {
            return p.clone();
        }
        if let Some(ref ssid) = self.state.active_ssid
            && let Some(ap) = self.state.access_points.iter().find(|a| &a.ssid == ssid)
            && let Some(p) = self.ap_paths.get(&Self::ap_key(ap))
        {
            return p.clone();
        }
        "/".to_string()
    }

    /// Synchronize internal object paths against a new [`WifiState`] and emit signals.
    fn apply_state(&mut self, mut new_state: WifiState) -> Vec<DbusMessage> {
        new_state.recompute_derived_states();
        let old = std::mem::replace(&mut self.state, new_state);
        let mut signals = Vec::new();

        // Sync AccessPoint paths.
        let mut new_keys = BTreeMap::new();
        let mut added_aps: Vec<(String, AccessPointInfo)> = Vec::new();
        for ap in &self.state.access_points {
            let key = Self::ap_key(ap);
            let path = if let Some(existing) = self.ap_paths.get(&key) {
                existing.clone()
            } else {
                let id = self.next_ap_id;
                self.next_ap_id += 1;
                let path = format!("/org/freedesktop/NetworkManager/AccessPoint/{id}");
                added_aps.push((path.clone(), ap.clone()));
                path
            };
            new_keys.insert(key, path);
        }
        let removed_paths: Vec<String> = self
            .ap_paths
            .iter()
            .filter(|&(old_k, _old_p)| !new_keys.contains_key(old_k))
            .map(|(_old_k, old_p)| old_p.clone())
            .collect();
        self.ap_paths = new_keys;

        for (path, ap) in &added_aps {
            signals.push(self.sig_ap_added(path));
            signals.push(self.sig_interfaces_added_ap(path, ap));
        }
        for old_p in &removed_paths {
            signals.push(self.sig_ap_removed(old_p));
            signals.push(self.sig_interfaces_removed(old_p, &[NM_AP_IFACE]));
        }

        // Sync Settings paths.
        for prof in &self.state.saved_profiles {
            if !self.settings_paths.contains_key(&prof.uuid) {
                let id = self.next_settings_id;
                self.next_settings_id += 1;
                let path = format!("/org/freedesktop/NetworkManager/Settings/{id}");
                self.settings_paths.insert(prof.uuid.clone(), path);
            }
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
                signals.push(self.sig_interfaces_removed(&path, &[NM_ACTIVE_CONN_IFACE]));
            }
        }

        // Emit manager PropertiesChanged if top-level state changed.
        if old.wireless_enabled != self.state.wireless_enabled
            || old.connectivity != self.state.connectivity
            || old.nm_state != self.state.nm_state
            || old.active_ssid != self.state.active_ssid
            || old.ethernet_connected != self.state.ethernet_connected
            || old.tailscale_vpn_active != self.state.tailscale_vpn_active
        {
            signals.push(self.sig_manager_props_changed());
            if old.nm_state != self.state.nm_state {
                signals.push(self.sig_nm_state_changed(self.state.nm_state.as_u32()));
            }
        }

        if old.device_state != self.state.device_state || old.active_ssid != self.state.active_ssid {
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
        }

        // Emit wireless device PropertiesChanged if wireless state changed.
        if old.device_state != self.state.device_state
            || old.active_bssid != self.state.active_bssid
            || old.bitrate_kbps != self.state.bitrate_kbps
            || old.access_points != self.state.access_points
        {
            signals.push(self.sig_wireless_props_changed());
        }

        signals
    }

    /// Process a raw D-Bus wire frame and return encoded reply + signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        let mut out = match msg.member.as_deref() {
            Some("GetManagedObjects" | "Get" | "GetAll" | "GetDevices" | "GetAllDevices") => {
                self.apply_state(self.backend.snapshot())
            }
            _ => Vec::new(),
        };
        out.extend(self.handle_message(&msg));
        Ok(out.into_iter().map(|m| m.encode()).collect())
    }

    /// Process an asynchronous backend event and return D-Bus signals to emit.
    pub fn handle_backend_event(&mut self, event: WifiEvent) -> Vec<DbusMessage> {
        let mut next = self.state.clone();
        match event {
            WifiEvent::StateChanged(s) => next = s,
            WifiEvent::ScanCompleted(aps) => next.access_points = aps,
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
            } => {
                next.connectivity = connectivity;
                next.ethernet_connected = ethernet_connected;
                next.tailscale_vpn_active = tailscale_vpn_active;
            }
        }
        self.apply_state(next)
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
                self.handle_add_and_activate_connection(msg)
            }
            (NM_PATH, NM_IFACE | "", "DeactivateConnection") => {
                self.handle_deactivate_connection(msg)
            }
            (NM_WIFI_DEVICE_PATH, NM_WIRELESS_IFACE | "", "RequestScan") => {
                match self.backend.request_scan() {
                    Ok(aps) => {
                        let mut next = self.state.clone();
                        next.access_points = aps;
                        let mut sigs = self.apply_state(next);
                        let mut res = self.reply_empty(msg);
                        res.append(&mut sigs);
                        res
                    }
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
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Disconnect") => {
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
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE | "", "ListConnections") => {
                let profiles = self.backend.saved_profiles();
                let mut next = self.state.clone();
                next.saved_profiles = profiles;
                let _ = self.apply_state(next);
                let paths: Vec<String> = self.settings_paths.values().cloned().collect();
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
                match self.settings_paths.get(&uuid) {
                    Some(p) => {
                        let mut w = DbusWriter::new_le();
                        w.put_obj_path(p);
                        self.reply_ok(msg, "o", w.finish())
                    }
                    None => self.reply_err(msg, ERR_UNKNOWN_OBJECT, &uuid),
                }
            }
            (p, NM_SETTINGS_CONN_IFACE | "", "GetSettings")
                if p.starts_with("/org/freedesktop/NetworkManager/Settings/") =>
            {
                if let Some(prof) = self.find_profile_by_path(p) {
                    let mut w = DbusWriter::new_le();
                    Self::write_connection_settings(&mut w, prof);
                    self.reply_ok(msg, "a{sa{sv}}", w.finish())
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

    fn handle_add_and_activate_connection(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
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
                let mut res = self.reply_ok(msg, "oo", w.finish());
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
            (NM_PATH, NM_IFACE, "NetworkingEnabled") => w.put_variant_bool(true),
            (NM_PATH, NM_IFACE, "State") => w.put_variant_u32(self.state.nm_state.as_u32()),
            (NM_PATH, NM_IFACE, "Connectivity") => {
                w.put_variant_u32(self.state.connectivity.as_u32())
            }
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
            (NM_PATH, NM_IFACE, "Version") => w.put_variant_str("1.46.0"),
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Interface" | "IpInterface") => {
                w.put_variant_str(&self.state.interface_name);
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
            (NM_WIFI_DEVICE_PATH, NM_DEVICE_IFACE, "Managed" | "Autoconnect") => {
                w.put_variant_bool(true);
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
                let c: Vec<String> = self.settings_paths.values().cloned().collect();
                w.put_variant_obj_path_array(&c);
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE, "CanModify") => w.put_variant_bool(true),
            (p, NM_AP_IFACE, prop) if p.starts_with("/org/freedesktop/NetworkManager/AccessPoint/") => {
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
                    _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, prop),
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
                self.write_virtual_device_props(&mut w, "eth0", NM_DEVICE_TYPE_ETHERNET, self.active_eth_conn_path.as_deref());
            }
            (NM_VPN_DEVICE_PATH, NM_DEVICE_IFACE) if self.state.tailscale_vpn_active => {
                self.write_virtual_device_props(&mut w, "tailscale0", NM_DEVICE_TYPE_TUN, self.active_vpn_conn_path.as_deref());
            }
            (NM_SETTINGS_PATH, NM_SETTINGS_IFACE) => self.write_settings_props(&mut w),
            (p, NM_AP_IFACE) if p.starts_with("/org/freedesktop/NetworkManager/AccessPoint/") => {
                let Some(ap) = self.find_ap_by_path(p) else {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                };
                Self::write_ap_props(&mut w, ap);
            }
            (p, NM_ACTIVE_CONN_IFACE)
                if p.starts_with("/org/freedesktop/NetworkManager/ActiveConnection/") =>
            {
                if !self.write_active_conn_props(&mut w, p) {
                    return self.reply_err(msg, ERR_UNKNOWN_OBJECT, p);
                }
            }
            _ => return self.reply_err(msg, ERR_UNKNOWN_INTERFACE, &iface),
        }
        self.reply_ok(msg, "a{sv}", w.finish())
    }

    fn handle_props_set(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(iface), Ok(prop), Ok(val)) = (r.get_str(), r.get_str(), r.get_variant()) else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected (iface, prop, variant)");
        };
        match (path, iface.as_str(), prop.as_str(), val) {
            (NM_PATH, NM_IFACE, "WirelessEnabled", DbusVal::Bool(enabled)) => {
                match self.backend.set_wireless_enabled(enabled) {
                    Ok(_) => {
                        let st = self.backend.snapshot();
                        let mut sigs = self.apply_state(st);
                        let mut res = self.reply_empty(msg);
                        res.append(&mut sigs);
                        res
                    }
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                }
            }
            (NM_PATH, NM_IFACE, "WirelessEnabled", _) => {
                self.reply_err(msg, ERR_INVALID_ARGS, "WirelessEnabled requires boolean")
            }
            _ => self.reply_err(msg, ERR_PROPERTY_READ_ONLY, &prop),
        }
    }

    fn find_ap_by_path(&self, path: &str) -> Option<&AccessPointInfo> {
        let key = self
            .ap_paths
            .iter()
            .find_map(|(k, v)| (v == path).then_some(k))?;
        self.state
            .access_points
            .iter()
            .find(|ap| Self::ap_key(ap) == *key)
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
            w.put_dict_entry_sv("NetworkingEnabled", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("State", |w| w.put_variant_u32(self.state.nm_state.as_u32()));
            w.put_dict_entry_sv("Connectivity", |w| {
                w.put_variant_u32(self.state.connectivity.as_u32())
            });
            w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devices));
            w.put_dict_entry_sv("AllDevices", |w| w.put_variant_obj_path_array(&devices));
            w.put_dict_entry_sv("ActiveConnections", |w| w.put_variant_obj_path_array(&active));
            w.put_dict_entry_sv("PrimaryConnection", |w| w.put_variant_obj_path(&primary));
            w.put_dict_entry_sv("PrimaryConnectionType", |w| w.put_variant_str(primary_type));
            w.put_dict_entry_sv("Version", |w| w.put_variant_str("1.46.0"));
        });
    }

    fn write_wifi_device_props(&self, w: &mut DbusWriter) {
        let active = self.active_wifi_conn_path.as_deref().unwrap_or("/");
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Interface", |w| w.put_variant_str(&self.state.interface_name));
            w.put_dict_entry_sv("IpInterface", |w| w.put_variant_str(&self.state.interface_name));
            w.put_dict_entry_sv("DeviceType", |w| w.put_variant_u32(NM_DEVICE_TYPE_WIFI));
            w.put_dict_entry_sv("State", |w| {
                w.put_variant_u32(self.state.device_state.as_u32())
            });
            w.put_dict_entry_sv("StateReason", |w| w.put_state_reason(self.state.device_state));
            w.put_dict_entry_sv("ActiveConnection", |w| w.put_variant_obj_path(active));
            w.put_dict_entry_sv("Managed", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("Autoconnect", |w| w.put_variant_bool(true));
        });
    }

    fn write_virtual_device_props(
        &self,
        w: &mut DbusWriter,
        ifname: &str,
        dev_type: u32,
        active: Option<&str>,
    ) {
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Interface", |w| w.put_variant_str(ifname));
            w.put_dict_entry_sv("IpInterface", |w| w.put_variant_str(ifname));
            w.put_dict_entry_sv("DeviceType", |w| w.put_variant_u32(dev_type));
            w.put_dict_entry_sv("State", |w| {
                w.put_variant_u32(NmDeviceState::Activated.as_u32())
            });
            w.put_dict_entry_sv("StateReason", |w| w.put_state_reason(NmDeviceState::Activated));
            w.put_dict_entry_sv("ActiveConnection", |w| {
                w.put_variant_obj_path(active.unwrap_or("/"))
            });
            w.put_dict_entry_sv("Managed", |w| w.put_variant_bool(true));
            w.put_dict_entry_sv("Autoconnect", |w| w.put_variant_bool(true));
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

    fn write_ap_props(w: &mut DbusWriter, ap: &AccessPointInfo) {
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
        });
    }

    fn write_settings_props(&self, w: &mut DbusWriter) {
        let conns: Vec<String> = self.settings_paths.values().cloned().collect();
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Connections", |w| w.put_variant_obj_path_array(&conns));
            w.put_dict_entry_sv("CanModify", |w| w.put_variant_bool(true));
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
        });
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
            let devs = vec![NM_WIFI_DEVICE_PATH.to_string()];
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Connection", |w| w.put_variant_obj_path(conn_path));
                w.put_dict_entry_sv("Id", |w| w.put_variant_str(ssid));
                w.put_dict_entry_sv("Uuid", |w| w.put_variant_str(&uuid));
                w.put_dict_entry_sv("Type", |w| w.put_variant_str("802-11-wireless"));
                w.put_dict_entry_sv("State", |w| {
                    w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
                });
                w.put_dict_entry_sv("Default", |w| {
                    w.put_variant_bool(!self.state.ethernet_connected)
                });
                w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devs));
                w.put_dict_entry_sv("SpecificObject", |w| w.put_variant_obj_path(&active_ap));
            });
            return true;
        }
        if self.active_eth_conn_path.as_deref() == Some(path) {
            let devs = vec![NM_ETH_DEVICE_PATH.to_string()];
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Connection", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Id", |w| w.put_variant_str("Wired Ethernet"));
                w.put_dict_entry_sv("Uuid", |w| {
                    w.put_variant_str(&deterministic_uuid_for_ssid("wired-ethernet"))
                });
                w.put_dict_entry_sv("Type", |w| w.put_variant_str("802-3-ethernet"));
                w.put_dict_entry_sv("State", |w| {
                    w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
                });
                w.put_dict_entry_sv("Default", |w| w.put_variant_bool(true));
                w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devs));
                w.put_dict_entry_sv("SpecificObject", |w| w.put_variant_obj_path("/"));
            });
            return true;
        }
        if self.active_vpn_conn_path.as_deref() == Some(path) {
            let devs = vec![NM_VPN_DEVICE_PATH.to_string()];
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Connection", |w| w.put_variant_obj_path("/"));
                w.put_dict_entry_sv("Id", |w| w.put_variant_str("Tailscale"));
                w.put_dict_entry_sv("Uuid", |w| {
                    w.put_variant_str(&deterministic_uuid_for_ssid("tailscale-vpn"))
                });
                w.put_dict_entry_sv("Type", |w| w.put_variant_str("tun"));
                w.put_dict_entry_sv("State", |w| {
                    w.put_variant_u32(NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
                });
                w.put_dict_entry_sv("Default", |w| w.put_variant_bool(false));
                w.put_dict_entry_sv("Devices", |w| w.put_variant_obj_path_array(&devs));
                w.put_dict_entry_sv("SpecificObject", |w| w.put_variant_obj_path("/"));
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
                        NM_DEVICE_TYPE_ETHERNET,
                        self.active_eth_conn_path.as_deref(),
                    );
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
                        NM_DEVICE_TYPE_TUN,
                        self.active_vpn_conn_path.as_deref(),
                    );
                });
            }

            // AccessPoints
            for ap in &self.state.access_points {
                if let Some(path) = self.ap_paths.get(&Self::ap_key(ap)) {
                    w.align(8);
                    w.put_obj_path(path);
                    w.put_array(8, |w| {
                        w.align(8);
                        w.put_str(NM_AP_IFACE);
                        Self::write_ap_props(w, ap);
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

            // libnm waits for every referenced Settings.Connection before
            // completing NMClient initialization.
            for path in self.settings_paths.values() {
                w.align(8);
                w.put_obj_path(path);
                w.put_array(8, |w| {
                    w.align(8);
                    w.put_str(NM_SETTINGS_CONN_IFACE);
                    w.put_array(8, |_| {});
                });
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
        });
    }

    fn introspect_xml(&self, path: &str) -> String {
        match path {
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
    <method name="DeactivateConnection"><arg name="active_connection" type="o" direction="in"/></method>
    <method name="CheckConnectivity"><arg name="connectivity" type="u" direction="out"/></method>
    <property name="WirelessEnabled" type="b" access="readwrite"/>
    <property name="WirelessHardwareEnabled" type="b" access="read"/>
    <property name="State" type="u" access="read"/>
    <property name="Connectivity" type="u" access="read"/>
    <property name="Devices" type="ao" access="read"/>
    <property name="ActiveConnections" type="ao" access="read"/>
    <property name="PrimaryConnection" type="o" access="read"/>
  </interface>
  <node name="Devices"/>
  <node name="Settings"/>
  <node name="AccessPoint"/>
  <node name="ActiveConnection"/>
</node>"#
            ),
            NM_WIFI_DEVICE_PATH => format!(
                r#"<node>
  <interface name="{NM_DEVICE_IFACE}">
    <method name="Disconnect"/>
    <property name="Interface" type="s" access="read"/>
    <property name="DeviceType" type="u" access="read"/>
    <property name="State" type="u" access="read"/>
  </interface>
  <interface name="{NM_WIRELESS_IFACE}">
    <method name="RequestScan"><arg name="options" type="a{{sv}}" direction="in"/></method>
    <method name="GetAccessPoints"><arg name="access_points" type="ao" direction="out"/></method>
    <method name="GetAllAccessPoints"><arg name="access_points" type="ao" direction="out"/></method>
    <property name="HwAddress" type="s" access="read"/>
    <property name="Bitrate" type="u" access="read"/>
    <property name="AccessPoints" type="ao" access="read"/>
    <property name="ActiveAccessPoint" type="o" access="read"/>
  </interface>
</node>"#
            ),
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
            signature: Some(signature.to_string()),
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

    fn sig_wireless_props_changed(&mut self) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(NM_WIRELESS_IFACE);
        self.write_wireless_props(&mut w);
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

    fn sig_interfaces_added_ap(&mut self, path: &str, ap: &AccessPointInfo) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_obj_path(path);
        w.put_array(8, |w| {
            w.align(8);
            w.put_str(NM_AP_IFACE);
            Self::write_ap_props(w, ap);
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
        assert_eq!(rssi_to_strength(-100), 0);
        assert_eq!(rssi_to_strength(-90), 0);
        assert_eq!(rssi_to_strength(-65), 50);
        assert_eq!(rssi_to_strength(-40), 100);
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
}
