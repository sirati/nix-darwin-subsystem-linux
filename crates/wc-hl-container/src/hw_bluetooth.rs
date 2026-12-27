//! Native Bluetooth (`org.bluez`) backend and pure-Rust D-Bus object tree service.
//!
//! Architecture:
//! - Platform-neutral types ([`BtAdapterInfo`], [`BtDeviceInfo`], [`BtSnapshot`],
//!   [`BtEvent`], [`BtError`], [`BluetoothBackend`]) plus [`MockBluetoothBackend`]
//!   for deterministic unit testing on Linux and headless hosts.
//! - macOS event-driven backend (`#[cfg(target_os = "macos")]` [`MacOsBluetoothBackend`])
//!   using dynamically loaded `IOBluetooth` (`IOBluetoothHostController`,
//!   `IOBluetoothDevice`, `IOBluetoothDeviceInquiry`, `IOBluetoothDevicePair`),
//!   `CoreBluetooth`, IORegistry `AppleDeviceManagementHIDEventService` battery
//!   monitoring (`IOServiceAddInterestNotification`), and `dlsym`
//!   `IOBluetoothPreferenceSetControllerPowerState` with graceful read-only fallback
//!   (0 Hz idle polling).
//! - Pure-Rust `org.bluez` D-Bus v1 binary protocol service ([`BluezService`])
//!   implementing `org.freedesktop.DBus.ObjectManager`, `org.bluez.AgentManager1`,
//!   `org.bluez.ProfileManager1`, `org.bluez.Adapter1`, `org.bluez.Device1`
//!   (with CoD -> icon mapping and A2DP Sink UUIDs), and `org.bluez.Battery1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

// --------------------------------------------------------- BlueZ constants ---

pub const BLUEZ_SERVICE: &str = "org.bluez";
pub const BLUEZ_ROOT_PATH: &str = "/";
pub const BLUEZ_MANAGER_PATH: &str = "/org/bluez";
pub const BLUEZ_ADAPTER_PATH: &str = "/org/bluez/hci0";

pub const BLUEZ_AGENT_MANAGER_IFACE: &str = "org.bluez.AgentManager1";
pub const BLUEZ_PROFILE_MANAGER_IFACE: &str = "org.bluez.ProfileManager1";
pub const BLUEZ_ADAPTER_IFACE: &str = "org.bluez.Adapter1";
pub const BLUEZ_DEVICE_IFACE: &str = "org.bluez.Device1";
pub const BLUEZ_BATTERY_IFACE: &str = "org.bluez.Battery1";

pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
pub const DBUS_OBJMGR_IFACE: &str = "org.freedesktop.DBus.ObjectManager";

// Well-known Bluetooth service UUIDs
pub const UUID_A2DP_SOURCE: &str = "0000110a-0000-1000-8000-00805f9b34fb";
pub const UUID_A2DP_SINK: &str = "0000110b-0000-1000-8000-00805f9b34fb";
pub const UUID_AVRCP_TARGET: &str = "0000110c-0000-1000-8000-00805f9b34fb";
pub const UUID_AVRCP_REMOTE: &str = "0000110e-0000-1000-8000-00805f9b34fb";
pub const UUID_HANDSFREE: &str = "0000111e-0000-1000-8000-00805f9b34fb";
pub const UUID_HEADSET: &str = "00001108-0000-1000-8000-00805f9b34fb";
pub const UUID_HID: &str = "00001124-0000-1000-8000-00805f9b34fb";
pub const UUID_HOGP: &str = "00001812-0000-1000-8000-00805f9b34fb";
pub const UUID_BATTERY_SERVICE: &str = "0000180f-0000-1000-8000-00805f9b34fb";
pub const UUID_GENERIC_ACCESS: &str = "00001800-0000-1000-8000-00805f9b34fb";
pub const UUID_GENERIC_ATTRIBUTE: &str = "00001801-0000-1000-8000-00805f9b34fb";

// D-Bus error names
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";

const BLUEZ_ERR_NOT_READY: &str = "org.bluez.Error.NotReady";
const BLUEZ_ERR_FAILED: &str = "org.bluez.Error.Failed";
const BLUEZ_ERR_IN_PROGRESS: &str = "org.bluez.Error.InProgress";
const BLUEZ_ERR_ALREADY_CONNECTED: &str = "org.bluez.Error.AlreadyConnected";
const BLUEZ_ERR_NOT_CONNECTED: &str = "org.bluez.Error.NotConnected";
const BLUEZ_ERR_AUTH_FAILED: &str = "org.bluez.Error.AuthenticationFailed";
const BLUEZ_ERR_DOES_NOT_EXIST: &str = "org.bluez.Error.DoesNotExist";
const BLUEZ_ERR_NOT_SUPPORTED: &str = "org.bluez.Error.NotSupported";
const BLUEZ_ERR_NOT_PERMITTED: &str = "org.bluez.Error.NotPermitted";
const BLUEZ_ERR_INVALID_ARGS: &str = "org.bluez.Error.InvalidArguments";

// -------------------------------------------------- Platform-neutral types ---

/// Normalize a Bluetooth address (e.g., `"aa-bb-cc-dd-ee-ff"` -> `"AA:BB:CC:DD:EE:FF"`).
pub fn normalize_bt_address(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c == '-' { ':' } else { c.to_ascii_uppercase() })
        .collect();
    cleaned
}

/// Format a BlueZ device object path (`/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF`).
pub fn device_object_path(adapter_path: &str, address: &str) -> String {
    let norm = normalize_bt_address(address);
    let slug = norm.replace(':', "_");
    format!("{}/dev_{slug}", adapter_path.trim_end_matches('/'))
}

/// Extract normalized MAC address from a `/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF` path.
pub fn address_from_device_path(path: &str) -> Option<String> {
    let tail = path.rsplit('/').next()?;
    let hex = tail.strip_prefix("dev_")?;
    let mac = hex.replace('_', ":").to_ascii_uppercase();
    if mac.len() == 17 && mac.chars().filter(|&c| c == ':').count() == 5 {
        Some(mac)
    } else {
        None
    }
}

/// Map Bluetooth 24-bit Class of Device (CoD) and optional BLE GAP appearance to a BlueZ icon name.
///
/// Follows upstream BlueZ `src/dbus-common.c:class_to_icon` and `gap_appearance_to_icon`.
pub fn cod_to_icon(class: u32, appearance: u16) -> &'static str {
    let major = (class >> 8) & 0x1f;
    let minor = (class >> 2) & 0x3f;
    match major {
        0x01 => "computer",
        0x02 => "phone",
        0x03 => "network-wireless",
        0x04 => match minor {
            0x01 | 0x02 => "audio-headset",
            0x04 => "audio-input-microphone",
            0x06 => "audio-headphones",
            0x0b..=0x0f => "camera-video",
            _ => "audio-card",
        },
        0x05 => {
            let pointing_bits = (class >> 6) & 0x03;
            let sub_minor = (class >> 2) & 0x0f;
            match pointing_bits {
                0x01 => "input-keyboard",
                0x02 => "input-mouse",
                0x03 => "input-keyboard",
                _ => match sub_minor {
                    0x01 | 0x02 => "input-gaming",
                    0x05 => "input-tablet",
                    _ => "input-gaming",
                },
            }
        }
        0x06 => {
            if (class & 0x80) != 0 {
                "printer"
            } else if (class & 0x40) != 0 {
                "scanner"
            } else if (class & 0x20) != 0 {
                "camera-photo"
            } else {
                "video-display"
            }
        }
        0x07 => "multimedia-player",
        _ => match appearance {
            0x03c1 => "input-keyboard",
            0x03c2 => "input-mouse",
            0x03c3 | 0x03c4 => "input-gaming",
            0x03c5 => "input-tablet",
            0x0941 | 0x0942 => "audio-headphones",
            0x0943 => "audio-headset",
            0x0840..=0x084f => "audio-card",
            _ => "bluetooth",
        },
    }
}

/// Derive default BlueZ service UUIDs from CoD (ensuring A2DP Sink is advertised for audio devices).
pub fn cod_default_uuids(class: u32) -> Vec<String> {
    let major = (class >> 8) & 0x1f;
    let minor = (class >> 2) & 0x3f;
    let mut uuids = Vec::new();
    match major {
        0x04 => {
            // Audio/Video: headsets, headphones, speakers
            uuids.push(UUID_A2DP_SINK.to_string());
            uuids.push(UUID_AVRCP_REMOTE.to_string());
            if matches!(minor, 0x01 | 0x02 | 0x06) {
                uuids.push(UUID_HANDSFREE.to_string());
                uuids.push(UUID_HEADSET.to_string());
            }
        }
        0x05 => {
            uuids.push(UUID_HID.to_string());
            uuids.push(UUID_HOGP.to_string());
        }
        _ => {}
    }
    uuids
}

/// Host Bluetooth controller (`org.bluez.Adapter1`) state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtAdapterInfo {
    pub path: String,
    pub address: String,
    pub address_type: String,
    pub name: String,
    pub alias: String,
    pub class: u32,
    pub powered: bool,
    pub power_control_supported: bool,
    pub discoverable: bool,
    pub discoverable_timeout: u32,
    pub pairable: bool,
    pub pairable_timeout: u32,
    pub discovering: bool,
    pub uuids: Vec<String>,
    pub modalias: String,
}

impl Default for BtAdapterInfo {
    fn default() -> Self {
        Self {
            path: BLUEZ_ADAPTER_PATH.to_string(),
            address: "00:00:00:00:00:00".to_string(),
            address_type: "public".to_string(),
            name: "MacBook Bluetooth".to_string(),
            alias: "MacBook Bluetooth".to_string(),
            class: 0x0c010c,
            powered: true,
            power_control_supported: true,
            discoverable: false,
            discoverable_timeout: 180,
            pairable: true,
            pairable_timeout: 0,
            discovering: false,
            uuids: vec![
                UUID_A2DP_SOURCE.to_string(),
                UUID_A2DP_SINK.to_string(),
                UUID_AVRCP_TARGET.to_string(),
                UUID_HANDSFREE.to_string(),
                UUID_GENERIC_ACCESS.to_string(),
                UUID_GENERIC_ATTRIBUTE.to_string(),
            ],
            modalias: "usb:v05ACp0001d0100".to_string(),
        }
    }
}

/// Remote Bluetooth device (`org.bluez.Device1` + optional `org.bluez.Battery1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtDeviceInfo {
    pub address: String,
    pub address_type: String,
    pub name: String,
    pub alias: String,
    pub class: u32,
    pub appearance: u16,
    pub icon: String,
    pub paired: bool,
    pub bonded: bool,
    pub trusted: bool,
    pub blocked: bool,
    pub connected: bool,
    pub rssi: Option<i16>,
    pub uuids: Vec<String>,
    pub battery_percentage: Option<u8>,
}

impl BtDeviceInfo {
    pub fn new(
        address: impl Into<String>,
        name: impl Into<String>,
        class: u32,
        appearance: u16,
    ) -> Self {
        let address = normalize_bt_address(&address.into());
        let name = name.into();
        let alias = if name.is_empty() {
            address.clone()
        } else {
            name.clone()
        };
        let icon = cod_to_icon(class, appearance).to_string();
        let uuids = cod_default_uuids(class);
        Self {
            address,
            address_type: "public".to_string(),
            name,
            alias,
            class,
            appearance,
            icon,
            paired: false,
            bonded: false,
            trusted: false,
            blocked: false,
            connected: false,
            rssi: None,
            uuids,
            battery_percentage: None,
        }
    }

    pub fn object_path(&self, adapter_path: &str) -> String {
        device_object_path(adapter_path, &self.address)
    }

    /// Ensure `UUID_BATTERY_SERVICE` is listed when battery telemetry is present.
    pub fn effective_uuids(&self) -> Vec<String> {
        let mut out = self.uuids.clone();
        if self.battery_percentage.is_some()
            && !out.iter().any(|u| u.eq_ignore_ascii_case(UUID_BATTERY_SERVICE))
        {
            out.push(UUID_BATTERY_SERVICE.to_string());
        }
        out
    }
}

/// Complete snapshot of Bluetooth adapter and known devices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BtSnapshot {
    pub adapter: BtAdapterInfo,
    pub devices: Vec<BtDeviceInfo>,
}

/// Asynchronous Bluetooth event pushed by the host backend (0 Hz idle polling).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtEvent {
    AdapterChanged(BtAdapterInfo),
    DeviceAdded(BtDeviceInfo),
    DeviceChanged(BtDeviceInfo),
    DeviceRemoved(String),
    BatteryChanged {
        address: String,
        percentage: Option<u8>,
    },
    DiscoveryChanged(bool),
    SnapshotRefreshed(Box<BtSnapshot>),
}

/// Structured Bluetooth errors mapped to `org.bluez.Error.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtError {
    NotReady,
    InProgress,
    AlreadyConnected,
    NotConnected,
    AuthFailed(String),
    DoesNotExist(String),
    NotSupported(String),
    NotPermitted(String),
    InvalidArgs(String),
    Failed(String),
}

impl BtError {
    pub const fn dbus_error_name(&self) -> &'static str {
        match self {
            Self::NotReady => BLUEZ_ERR_NOT_READY,
            Self::InProgress => BLUEZ_ERR_IN_PROGRESS,
            Self::AlreadyConnected => BLUEZ_ERR_ALREADY_CONNECTED,
            Self::NotConnected => BLUEZ_ERR_NOT_CONNECTED,
            Self::AuthFailed(_) => BLUEZ_ERR_AUTH_FAILED,
            Self::DoesNotExist(_) => BLUEZ_ERR_DOES_NOT_EXIST,
            Self::NotSupported(_) => BLUEZ_ERR_NOT_SUPPORTED,
            Self::NotPermitted(_) => BLUEZ_ERR_NOT_PERMITTED,
            Self::InvalidArgs(_) => BLUEZ_ERR_INVALID_ARGS,
            Self::Failed(_) => BLUEZ_ERR_FAILED,
        }
    }
}

impl fmt::Display for BtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady => write!(f, "adapter is not powered"),
            Self::InProgress => write!(f, "operation already in progress"),
            Self::AlreadyConnected => write!(f, "device is already connected"),
            Self::NotConnected => write!(f, "device is not connected"),
            Self::AuthFailed(s) => write!(f, "pairing failed: {s}"),
            Self::DoesNotExist(s) => write!(f, "device does not exist: {s}"),
            Self::NotSupported(s) => write!(f, "operation not supported: {s}"),
            Self::NotPermitted(s) => write!(f, "operation not permitted: {s}"),
            Self::InvalidArgs(s) => write!(f, "invalid arguments: {s}"),
            Self::Failed(s) => write!(f, "bluetooth error: {s}"),
        }
    }
}

impl std::error::Error for BtError {}

/// Guard that stops background event observation on drop.
pub struct BtObserverGuard {
    stop_flag: Arc<AtomicBool>,
    stop_fn: Option<Box<dyn FnOnce() + Send>>,
}

impl BtObserverGuard {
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

impl Drop for BtObserverGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(f) = self.stop_fn.take() {
            f();
        }
    }
}

/// Cooldown window after an `IOBluetoothDeviceInquiry` failure (e.g. missing
/// macOS Bluetooth TCC in the CLI daemon) to prevent 1 Hz inquiry alloc/dealloc storms.
pub const BT_INQUIRY_FAILURE_COOLDOWN: Duration = Duration::from_secs(60);

/// Initial per-device cooldown after an `IOBluetoothDevice openConnection` failure
/// (e.g. `IOReturn -536870212` / `kIOReturnNotOpen` for an unreachable paired device),
/// preventing `CosmicAppletBluetooth` from hammering `openConnection` in a retry loop.
pub const BT_CONNECT_FAILURE_BASE_COOLDOWN: Duration = Duration::from_secs(60);

/// Maximum exponential backoff window for repeated `openConnection` failures.
pub const BT_CONNECT_FAILURE_MAX_COOLDOWN: Duration = Duration::from_secs(300);

/// Per-device exponential backoff / negative cache for failed `openConnection` calls.
pub struct BtConnectBackoff {
    base: Duration,
    max: Duration,
    entries: Mutex<BTreeMap<String, (Instant, u32, String)>>,
}

impl BtConnectBackoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max: max.max(base),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn is_active(&self, address: &str) -> Option<String> {
        self.is_active_at(address, Instant::now())
    }

    pub fn is_active_at(&self, address: &str, now: Instant) -> Option<String> {
        let key = normalize_bt_address(address);
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(&key) {
            Some((until, _, detail)) if now < *until => Some(detail.clone()),
            _ => None,
        }
    }

    pub fn record_failure(&self, address: &str, detail: String) -> Duration {
        self.record_failure_at(address, detail, Instant::now())
    }

    pub fn record_failure_at(&self, address: &str, detail: String, now: Instant) -> Duration {
        let key = normalize_bt_address(address);
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let prev_streak = guard.get(&key).map(|(_, s, _)| *s).unwrap_or(0);
        let streak = prev_streak.saturating_add(1);
        let shift = (streak - 1).min(4);
        let mult = 1u32 << shift;
        let delay = self.base.saturating_mul(mult).min(self.max);
        let until = now.checked_add(delay).unwrap_or(now);
        guard.insert(key, (until, streak, detail));
        delay
    }

    pub fn clear(&self, address: &str) {
        let key = normalize_bt_address(address);
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    pub fn clear_all(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// Minimum RSSI delta (in dBm) required to emit a `Device1` `PropertiesChanged`
/// signal when no other device property changed, preventing idle signal churn on
/// connected audio devices.
pub const BT_RSSI_SIGNAL_DEADBAND_DBM: u16 = 6;

/// Cooldown tracker that latches `IOBluetoothDeviceInquiry` failures for a window
/// so repeated `StartDiscovery` calls cannot hammer inquiry allocation at 1 Hz.
pub struct BtInquiryCooldown {
    cooldown: Duration,
    blocked_until: Mutex<Option<Instant>>,
}

impl BtInquiryCooldown {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            blocked_until: Mutex::new(None),
        }
    }

    pub fn is_active(&self) -> bool {
        self.is_active_at(Instant::now())
    }

    pub fn is_active_at(&self, now: Instant) -> bool {
        let mut guard = self
            .blocked_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match *guard {
            Some(until) if now < until => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    pub fn record_failure(&self) {
        self.record_failure_at(Instant::now());
    }

    pub fn record_failure_at(&self, now: Instant) {
        let mut guard = self
            .blocked_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(now.checked_add(self.cooldown).unwrap_or(now));
    }

    pub fn clear(&self) {
        *self
            .blocked_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Compare two [`BtDeviceInfo`] snapshots for meaningful `org.bluez.Device1` changes,
/// applying an RSSI deadband so 1-5 dBm radio jitter on connected devices does not
/// cause idle `PropertiesChanged` storms.
fn merge_device_with_rssi_deadband(
    old: &BtDeviceInfo,
    mut incoming: BtDeviceInfo,
) -> (BtDeviceInfo, bool) {
    let non_rssi_changed = old.address != incoming.address
        || old.address_type != incoming.address_type
        || old.name != incoming.name
        || old.alias != incoming.alias
        || old.class != incoming.class
        || old.appearance != incoming.appearance
        || old.icon != incoming.icon
        || old.paired != incoming.paired
        || old.bonded != incoming.bonded
        || old.trusted != incoming.trusted
        || old.blocked != incoming.blocked
        || old.connected != incoming.connected
        || old.effective_uuids() != incoming.effective_uuids();
    if non_rssi_changed {
        return (incoming, true);
    }
    match (old.rssi, incoming.rssi) {
        (Some(a), Some(b)) if a.abs_diff(b) < BT_RSSI_SIGNAL_DEADBAND_DBM => {
            incoming.rssi = Some(a);
            (incoming, false)
        }
        (a, b) if a == b => (incoming, false),
        _ => (incoming, true),
    }
}

/// Platform-neutral Bluetooth backend trait.
pub trait BluetoothBackend: Send + Sync {
    fn snapshot(&self) -> BtSnapshot;
    fn set_powered(&self, powered: bool) -> Result<bool, BtError>;
    fn start_discovery(&self) -> Result<(), BtError>;
    fn stop_discovery(&self) -> Result<(), BtError>;
    fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError>;
    fn remove_device(&self, address: &str) -> Result<(), BtError>;
    fn connect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError>;
    fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError>;
    fn set_trusted(&self, address: &str, trusted: bool) -> Result<BtDeviceInfo, BtError>;
    fn set_alias(&self, address: &str, alias: &str) -> Result<BtDeviceInfo, BtError>;
    fn start_observing(&self, tx: mpsc::Sender<BtEvent>) -> Result<BtObserverGuard, BtError>;
}

// -------------------------------------------------- Linux / test mock backend ---

#[derive(Default)]
struct MockBtInner {
    adapter: BtAdapterInfo,
    devices: BTreeMap<String, BtDeviceInfo>,
    nearby_devices: Vec<BtDeviceInfo>,
    subscribers: Vec<mpsc::Sender<BtEvent>>,
    power_toggle_calls: Vec<bool>,
}

/// Deterministic in-memory Bluetooth backend for Linux unit tests.
pub struct MockBluetoothBackend {
    inner: Mutex<MockBtInner>,
}

impl MockBluetoothBackend {
    pub fn new(adapter: BtAdapterInfo, devices: Vec<BtDeviceInfo>) -> Self {
        let mut map = BTreeMap::new();
        for d in devices {
            map.insert(normalize_bt_address(&d.address), d);
        }
        Self {
            inner: Mutex::new(MockBtInner {
                adapter,
                devices: map,
                nearby_devices: Vec::new(),
                subscribers: Vec::new(),
                power_toggle_calls: Vec::new(),
            }),
        }
    }

    pub fn with_sample_devices() -> Self {
        let adapter = BtAdapterInfo {
            address: "AC:DE:48:00:11:22".to_string(),
            name: "MacBook Pro".to_string(),
            alias: "MacBook Pro".to_string(),
            ..BtAdapterInfo::default()
        };

        // Paired AirPods Pro (headphones CoD 0x240418 -> major 0x04, minor 0x06)
        let mut airpods = BtDeviceInfo::new("AA:BB:CC:DD:EE:01", "AirPods Pro", 0x240418, 0);
        airpods.paired = true;
        airpods.bonded = true;
        airpods.trusted = true;
        airpods.connected = true;
        airpods.rssi = Some(-48);
        airpods.battery_percentage = Some(85);

        // Paired Magic Mouse (peripheral pointing CoD 0x002580 -> major 0x05, pointing bit 0x02)
        let mut mouse = BtDeviceInfo::new("AA:BB:CC:DD:EE:02", "Magic Mouse", 0x002580, 0x03c2);
        mouse.paired = true;
        mouse.bonded = true;
        mouse.trusted = true;
        mouse.connected = true;
        mouse.rssi = Some(-55);
        mouse.battery_percentage = Some(62);

        // Nearby unpaired headset discovered on StartDiscovery (CoD 0x240404 -> audio-headset)
        let mut xm5 = BtDeviceInfo::new("11:22:33:44:55:66", "WH-1000XM5", 0x240404, 0);
        xm5.rssi = Some(-61);

        let backend = Self::new(adapter, vec![airpods, mouse]);
        backend.set_nearby_devices(vec![xm5]);
        backend
    }

    pub fn set_nearby_devices(&self, nearby: Vec<BtDeviceInfo>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .nearby_devices = nearby;
    }

    pub fn set_power_control_supported(&self, supported: bool) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .adapter
            .power_control_supported = supported;
    }

    pub fn power_toggle_calls(&self) -> Vec<bool> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .power_toggle_calls
            .clone()
    }

    pub fn inject_battery_update(&self, address: &str, percentage: Option<u8>) {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dev) = g.devices.get_mut(&norm) {
            dev.battery_percentage = percentage;
        }
        Self::broadcast(
            &mut g,
            BtEvent::BatteryChanged {
                address: norm,
                percentage,
            },
        );
    }

    pub fn inject_event(&self, evt: BtEvent) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::broadcast(&mut g, evt);
    }

    fn broadcast(inner: &mut MockBtInner, evt: BtEvent) {
        inner.subscribers.retain(|tx| tx.send(evt.clone()).is_ok());
    }
}

impl BluetoothBackend for MockBluetoothBackend {
    fn snapshot(&self) -> BtSnapshot {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        BtSnapshot {
            adapter: g.adapter.clone(),
            devices: g.devices.values().cloned().collect(),
        }
    }

    fn set_powered(&self, powered: bool) -> Result<bool, BtError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.adapter.power_control_supported {
            return Err(BtError::NotSupported(
                "IOBluetoothPreferenceSetControllerPowerState unavailable (read-only fallback)"
                    .to_string(),
            ));
        }
        g.power_toggle_calls.push(powered);
        g.adapter.powered = powered;
        if !powered {
            g.adapter.discovering = false;
            for dev in g.devices.values_mut() {
                dev.connected = false;
            }
        }
        let adapter = g.adapter.clone();
        Self::broadcast(&mut g, BtEvent::AdapterChanged(adapter));
        Ok(powered)
    }

    fn start_discovery(&self) -> Result<(), BtError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.adapter.powered {
            return Err(BtError::NotReady);
        }
        if g.adapter.discovering {
            return Err(BtError::InProgress);
        }
        g.adapter.discovering = true;
        let nearby = g.nearby_devices.clone();
        for d in nearby {
            let key = normalize_bt_address(&d.address);
            if let std::collections::btree_map::Entry::Vacant(e) = g.devices.entry(key) {
                e.insert(d.clone());
                Self::broadcast(&mut g, BtEvent::DeviceAdded(d));
            }
        }
        Self::broadcast(&mut g, BtEvent::DiscoveryChanged(true));
        Ok(())
    }

    fn stop_discovery(&self) -> Result<(), BtError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.adapter.discovering = false;
        Self::broadcast(&mut g, BtEvent::DiscoveryChanged(false));
        Ok(())
    }

    fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.adapter.powered {
            return Err(BtError::NotReady);
        }
        let dev = g
            .devices
            .get_mut(&norm)
            .ok_or_else(|| BtError::DoesNotExist(norm.clone()))?;
        dev.paired = true;
        dev.bonded = true;
        dev.trusted = true;
        let cloned = dev.clone();
        Self::broadcast(&mut g, BtEvent::DeviceChanged(cloned.clone()));
        Ok(cloned)
    }

    fn remove_device(&self, address: &str) -> Result<(), BtError> {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.devices.remove(&norm).is_none() {
            return Err(BtError::DoesNotExist(norm));
        }
        Self::broadcast(&mut g, BtEvent::DeviceRemoved(norm));
        Ok(())
    }

    fn connect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.adapter.powered {
            return Err(BtError::NotReady);
        }
        let dev = g
            .devices
            .get_mut(&norm)
            .ok_or_else(|| BtError::DoesNotExist(norm.clone()))?;
        if dev.connected {
            return Err(BtError::AlreadyConnected);
        }
        dev.connected = true;
        let cloned = dev.clone();
        Self::broadcast(&mut g, BtEvent::DeviceChanged(cloned.clone()));
        Ok(cloned)
    }

    fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let dev = g
            .devices
            .get_mut(&norm)
            .ok_or_else(|| BtError::DoesNotExist(norm.clone()))?;
        if !dev.connected {
            return Err(BtError::NotConnected);
        }
        dev.connected = false;
        let cloned = dev.clone();
        Self::broadcast(&mut g, BtEvent::DeviceChanged(cloned.clone()));
        Ok(cloned)
    }

    fn set_trusted(&self, address: &str, trusted: bool) -> Result<BtDeviceInfo, BtError> {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let dev = g
            .devices
            .get_mut(&norm)
            .ok_or_else(|| BtError::DoesNotExist(norm.clone()))?;
        dev.trusted = trusted;
        let cloned = dev.clone();
        Self::broadcast(&mut g, BtEvent::DeviceChanged(cloned.clone()));
        Ok(cloned)
    }

    fn set_alias(&self, address: &str, alias: &str) -> Result<BtDeviceInfo, BtError> {
        let norm = normalize_bt_address(address);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let dev = g
            .devices
            .get_mut(&norm)
            .ok_or_else(|| BtError::DoesNotExist(norm.clone()))?;
        dev.alias = alias.to_string();
        let cloned = dev.clone();
        Self::broadcast(&mut g, BtEvent::DeviceChanged(cloned.clone()));
        Ok(cloned)
    }

    fn start_observing(&self, tx: mpsc::Sender<BtEvent>) -> Result<BtObserverGuard, BtError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .subscribers
            .push(tx);
        Ok(BtObserverGuard::noop())
    }
}

// --------------------------------------------- Minimal zero-dep JSON parser ---

pub(crate) mod mini_json {
    //! Minimal RFC 8259 JSON parser with zero external crates and panic-free bounds checks.

    #[derive(Clone, Debug, PartialEq)]
    pub enum JsonValue {
        Null,
        Bool(bool),
        Int(i64),
        Float(f64),
        Str(String),
        Array(Vec<JsonValue>),
        Object(Vec<(String, JsonValue)>),
    }

    impl JsonValue {
        pub fn get(&self, key: &str) -> Option<&JsonValue> {
            match self {
                Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }

        pub fn as_str(&self) -> Option<&str> {
            match self {
                Self::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }

        pub fn as_i64(&self) -> Option<i64> {
            match self {
                Self::Int(n) => Some(*n),
                Self::Float(f) if f.is_finite() => Some(f.round() as i64),
                _ => None,
            }
        }

        pub fn as_f64(&self) -> Option<f64> {
            match self {
                Self::Float(f) => Some(*f),
                Self::Int(n) => Some(*n as f64),
                _ => None,
            }
        }

        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(b) => Some(*b),
                _ => None,
            }
        }

        pub fn as_array(&self) -> Option<&[JsonValue]> {
            match self {
                Self::Array(items) => Some(items.as_slice()),
                _ => None,
            }
        }

        pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
            match self {
                Self::Object(entries) => Some(entries.as_slice()),
                _ => None,
            }
        }
    }

    pub fn parse(input: &str) -> Option<JsonValue> {
        let mut p = Parser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos == p.bytes.len() {
            Some(val)
        } else {
            None
        }
    }

    const MAX_DEPTH: usize = 64;

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn next_byte(&mut self) -> Option<u8> {
            let b = self.bytes.get(self.pos).copied()?;
            self.pos += 1;
            Some(b)
        }

        fn skip_ws(&mut self) {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
            if depth >= MAX_DEPTH {
                return None;
            }
            self.skip_ws();
            match self.peek()? {
                b'{' => self.parse_object(depth + 1),
                b'[' => self.parse_array(depth + 1),
                b'"' => self.parse_string().map(JsonValue::Str),
                b't' => {
                    if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                        self.pos += 4;
                        Some(JsonValue::Bool(true))
                    } else {
                        None
                    }
                }
                b'f' => {
                    if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                        self.pos += 5;
                        Some(JsonValue::Bool(false))
                    } else {
                        None
                    }
                }
                b'n' => {
                    if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                        self.pos += 4;
                        Some(JsonValue::Null)
                    } else {
                        None
                    }
                }
                b'-' | b'0'..=b'9' => self.parse_number(),
                _ => None,
            }
        }

        fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
            if self.next_byte()? != b'{' {
                return None;
            }
            let mut entries = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Some(JsonValue::Object(entries));
            }
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                self.skip_ws();
                if self.next_byte()? != b':' {
                    return None;
                }
                let val = self.parse_value(depth)?;
                entries.push((key, val));
                self.skip_ws();
                match self.next_byte()? {
                    b',' => continue,
                    b'}' => return Some(JsonValue::Object(entries)),
                    _ => return None,
                }
            }
        }

        fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
            if self.next_byte()? != b'[' {
                return None;
            }
            let mut items = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Some(JsonValue::Array(items));
            }
            loop {
                let val = self.parse_value(depth)?;
                items.push(val);
                self.skip_ws();
                match self.next_byte()? {
                    b',' => continue,
                    b']' => return Some(JsonValue::Array(items)),
                    _ => return None,
                }
            }
        }

        fn parse_hex4(&mut self) -> Option<u16> {
            let slice = self.bytes.get(self.pos..self.pos + 4)?;
            let s = std::str::from_utf8(slice).ok()?;
            let val = u16::from_str_radix(s, 16).ok()?;
            self.pos += 4;
            Some(val)
        }

        fn parse_string(&mut self) -> Option<String> {
            if self.next_byte()? != b'"' {
                return None;
            }
            let mut out = String::new();
            let mut raw_start = self.pos;
            while let Some(b) = self.peek() {
                match b {
                    b'"' => {
                        let chunk = std::str::from_utf8(self.bytes.get(raw_start..self.pos)?).ok()?;
                        out.push_str(chunk);
                        self.pos += 1;
                        return Some(out);
                    }
                    b'\\' => {
                        let chunk = std::str::from_utf8(self.bytes.get(raw_start..self.pos)?).ok()?;
                        out.push_str(chunk);
                        self.pos += 1;
                        let esc = self.next_byte()?;
                        match esc {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{0008}'),
                            b'f' => out.push('\u{000C}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let code = self.parse_hex4()?;
                                if (0xD800..=0xDBFF).contains(&code) {
                                    if self.next_byte()? != b'\\' || self.next_byte()? != b'u' {
                                        return None;
                                    }
                                    let low = self.parse_hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&low) {
                                        return None;
                                    }
                                    let cp = 0x10000
                                        + (((u32::from(code) - 0xD800) << 10)
                                            | (u32::from(low) - 0xDC00));
                                    out.push(char::from_u32(cp)?);
                                } else {
                                    out.push(char::from_u32(u32::from(code))?);
                                }
                            }
                            _ => return None,
                        }
                        raw_start = self.pos;
                    }
                    0x00..=0x1F => return None,
                    _ => self.pos += 1,
                }
            }
            None
        }

        fn parse_number(&mut self) -> Option<JsonValue> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            let digits_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == digits_start {
                return None;
            }
            let mut is_float = false;
            if self.peek() == Some(b'.') {
                is_float = true;
                self.pos += 1;
                let frac_start = self.pos;
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
                if self.pos == frac_start {
                    return None;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                is_float = true;
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                let exp_start = self.pos;
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
                if self.pos == exp_start {
                    return None;
                }
            }
            let slice = std::str::from_utf8(self.bytes.get(start..self.pos)?).ok()?;
            if is_float {
                slice.parse::<f64>().ok().map(JsonValue::Float)
            } else {
                slice
                    .parse::<i64>()
                    .ok()
                    .map(JsonValue::Int)
                    .or_else(|| slice.parse::<f64>().ok().map(JsonValue::Float))
            }
        }
    }
}

/// Returns true when a normalized Bluetooth MAC address is syntactically valid and non-zero.
pub fn is_valid_bt_address(raw: &str) -> bool {
    let norm = normalize_bt_address(raw);
    norm.len() == 17
        && norm != "00:00:00:00:00:00"
        && norm.split(':').count() == 6
        && norm
            .split(':')
            .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Map macOS `system_profiler SPBluetoothDataType` `device_minorType` string to a 24-bit Bluetooth CoD.
pub fn minor_type_to_cod(minor_type: &str) -> u32 {
    let lower = minor_type.trim().to_ascii_lowercase();
    if lower.contains("headset") {
        0x240404
    } else if lower.contains("headphone") || lower.contains("earbud") || lower.contains("airpod") {
        0x240418
    } else if lower.contains("speaker") || lower.contains("audio") || lower.contains("hifi") {
        0x240414
    } else if lower.contains("phone") || lower.contains("mobile") || lower.contains("cellular") {
        0x5a020c
    } else if lower.contains("mouse") || lower.contains("trackpad") {
        0x002580
    } else if lower.contains("keyboard") {
        0x002540
    } else if lower.contains("gamepad") || lower.contains("joystick") || lower.contains("controller")
    {
        0x002508
    } else if lower.contains("tablet") {
        0x000514
    } else if lower.contains("computer")
        || lower.contains("laptop")
        || lower.contains("desktop")
        || lower.contains("mac")
    {
        0x00010c
    } else if lower.contains("printer") {
        0x000680
    } else if lower.contains("camera") {
        0x000620
    } else if lower.contains("watch") || lower.contains("wearable") {
        0x000704
    } else {
        0
    }
}

/// Parse BlueZ UUIDs advertised in `system_profiler` `device_services` (e.g. `"0x980019 < HFP AVRCP A2DP HID ACL >"`).
pub fn parse_bt_services_uuids(services: &str) -> Vec<String> {
    let upper = services.to_ascii_uppercase();
    let mut uuids = Vec::new();
    let mut push_unique = |uuid: &str| {
        if !uuids.iter().any(|u: &String| u.eq_ignore_ascii_case(uuid)) {
            uuids.push(uuid.to_string());
        }
    };
    if upper.contains("A2DP") {
        push_unique(UUID_A2DP_SINK);
    }
    if upper.contains("AVRCP") {
        push_unique(UUID_AVRCP_REMOTE);
    }
    if upper.contains("HFP") {
        push_unique(UUID_HANDSFREE);
    }
    if upper.contains("HSP") {
        push_unique(UUID_HEADSET);
    }
    if upper.contains("HID") {
        push_unique(UUID_HID);
    }
    uuids
}

fn parse_sp_bool_attr(val: Option<&mini_json::JsonValue>) -> Option<bool> {
    let v = val?;
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    if let Some(n) = v.as_i64() {
        return Some(n != 0);
    }
    let s = v.as_str()?.trim().to_ascii_lowercase();
    match s.as_str() {
        "attrib_on" | "attrib_yes" | "on" | "yes" | "true" | "1" => Some(true),
        "attrib_off" | "attrib_no" | "off" | "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_sp_battery_pct(val: Option<&mini_json::JsonValue>) -> Option<u8> {
    let v = val?;
    if let Some(n) = v.as_i64() {
        return (0..=100).contains(&n).then_some(n as u8);
    }
    let s = v.as_str()?.trim().trim_end_matches('%').trim();
    let n: i64 = s.parse().ok()?;
    (0..=100).contains(&n).then_some(n as u8)
}

fn parse_sp_device_entry(
    name: &str,
    props: &mini_json::JsonValue,
    default_connected: bool,
    default_paired: bool,
) -> Option<BtDeviceInfo> {
    let raw_addr = props.get("device_address")?.as_str()?;
    let address = normalize_bt_address(raw_addr);
    if !is_valid_bt_address(&address) {
        return None;
    }
    let minor_type = props
        .get("device_minorType")
        .and_then(mini_json::JsonValue::as_str)
        .unwrap_or("");
    let services = props
        .get("device_services")
        .and_then(mini_json::JsonValue::as_str)
        .unwrap_or("");
    let mut class = minor_type_to_cod(minor_type);
    let svc_uuids = parse_bt_services_uuids(services);
    if class == 0 {
        if svc_uuids.iter().any(|u| u == UUID_A2DP_SINK || u == UUID_HANDSFREE) {
            class = 0x240404;
        } else if svc_uuids.iter().any(|u| u == UUID_HID) {
            class = 0x002580;
        }
    }

    let mut info = BtDeviceInfo::new(&address, name.trim(), class, 0);
    for uuid in svc_uuids {
        if !info.uuids.iter().any(|u| u.eq_ignore_ascii_case(&uuid)) {
            info.uuids.push(uuid);
        }
    }

    let connected = parse_sp_bool_attr(props.get("device_connected")).unwrap_or(default_connected);
    let paired = parse_sp_bool_attr(props.get("device_ispaired"))
        .unwrap_or(default_paired || connected);
    info.connected = connected;
    info.paired = paired;
    info.bonded = paired;
    info.trusted = paired;

    let battery = parse_sp_battery_pct(props.get("device_batteryLevelMain"))
        .or_else(|| parse_sp_battery_pct(props.get("device_batteryLevel")))
        .or_else(|| {
            let parts = [
                parse_sp_battery_pct(props.get("device_batteryLevelLeft")),
                parse_sp_battery_pct(props.get("device_batteryLevelRight")),
                parse_sp_battery_pct(props.get("device_batteryLevelCase")),
            ];
            parts.into_iter().flatten().min()
        });
    info.battery_percentage = battery;

    if let Some(rssi_val) = props.get("device_rssi") {
        let rssi = rssi_val
            .as_i64()
            .or_else(|| rssi_val.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
        if let Some(r) = rssi
            && r != 0
            && r != 127
            && (i64::from(i16::MIN)..=i64::from(i16::MAX)).contains(&r)
        {
            info.rssi = Some(r as i16);
        }
    }
    Some(info)
}

/// Parse `/usr/sbin/system_profiler SPBluetoothDataType -json` output into a [`BtSnapshot`].
pub fn parse_sp_bluetooth_json(json: &str) -> Option<BtSnapshot> {
    let root = mini_json::parse(json)?;
    let arr = root.get("SPBluetoothDataType")?.as_array()?;
    let section = arr.first()?;

    let mut adapter = BtAdapterInfo::default();
    if let Some(ctrl) = section.get("controller_properties") {
        if let Some(addr) = ctrl
            .get("controller_address")
            .and_then(mini_json::JsonValue::as_str)
        {
            let norm = normalize_bt_address(addr);
            if is_valid_bt_address(&norm) {
                adapter.address = norm;
            }
        }
        if let Some(powered) = parse_sp_bool_attr(ctrl.get("controller_state")) {
            adapter.powered = powered;
        }
        if let Some(discoverable) = parse_sp_bool_attr(ctrl.get("controller_discoverable")) {
            adapter.discoverable = discoverable;
        }
        if let Some(name) = ctrl
            .get("controller_name")
            .or_else(|| ctrl.get("controller_chipset"))
            .and_then(mini_json::JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            adapter.name = name.to_string();
            adapter.alias = name.to_string();
        }
    }

    let mut devices = BTreeMap::new();
    for (list_key, default_connected, default_paired) in [
        ("device_connected", true, true),
        ("device_not_connected", false, true),
        ("devices_list", false, true),
        ("device_title", false, true),
    ] {
        let Some(entries) = section
            .get(list_key)
            .and_then(mini_json::JsonValue::as_array)
        else {
            continue;
        };
        for item in entries {
            let Some(obj) = item.as_object() else {
                continue;
            };
            for (dev_name, dev_props) in obj {
                if let Some(dev) =
                    parse_sp_device_entry(dev_name, dev_props, default_connected, default_paired)
                {
                    let key = normalize_bt_address(&dev.address);
                    devices.entry(key).or_insert(dev);
                }
            }
        }
    }

    Some(BtSnapshot {
        adapter,
        devices: devices.into_values().collect(),
    })
}

/// Merge `IOBluetooth`, `system_profiler SPBluetoothDataType`, live inquiry discoveries,
/// and any in-flight power transition into one authoritative [`BtSnapshot`].
pub fn merge_bt_snapshots(
    io_bt: Option<&BtSnapshot>,
    profiler: Option<&BtSnapshot>,
    discovered: &[BtDeviceInfo],
    pending_power: Option<bool>,
) -> BtSnapshot {
    let io_bt_healthy = io_bt.is_some_and(|s| is_valid_bt_address(&s.adapter.address));
    let mut adapter = if io_bt_healthy {
        io_bt.map(|s| s.adapter.clone()).unwrap_or_default()
    } else if let Some(p) = profiler {
        p.adapter.clone()
    } else {
        io_bt.map(|s| s.adapter.clone()).unwrap_or_default()
    };

    if let Some(p) = profiler {
        if !is_valid_bt_address(&adapter.address) && is_valid_bt_address(&p.adapter.address) {
            adapter.address = p.adapter.address.clone();
        }
        if (adapter.name.is_empty() || adapter.name == "MacBook Bluetooth")
            && !p.adapter.name.is_empty()
            && p.adapter.name != "MacBook Bluetooth"
        {
            adapter.name = p.adapter.name.clone();
            adapter.alias = p.adapter.alias.clone();
        }
        if !io_bt_healthy {
            adapter.discoverable = p.adapter.discoverable;
        }
    }

    if let Some(io) = io_bt {
        adapter.power_control_supported = io.adapter.power_control_supported;
        adapter.discovering =
            io.adapter.discovering || profiler.is_some_and(|p| p.adapter.discovering);
        if io.adapter.class != 0 {
            adapter.class = io.adapter.class;
        }
    }

    adapter.powered = if let Some(target) = pending_power {
        target
    } else if io_bt_healthy {
        let io_pwr = io_bt.is_some_and(|s| s.adapter.powered);
        if !io_pwr
            && profiler.is_some_and(|p| {
                p.adapter.powered
                    && (io_bt.is_some_and(|s| s.devices.is_empty())
                        || p.devices.iter().any(|d| d.connected))
            })
        {
            true
        } else {
            io_pwr
        }
    } else if let Some(p) = profiler {
        p.adapter.powered
    } else {
        io_bt.is_some_and(|s| s.adapter.powered)
    };

    let mut devices: BTreeMap<String, BtDeviceInfo> = BTreeMap::new();
    if let Some(p) = profiler {
        for dev in &p.devices {
            devices.insert(normalize_bt_address(&dev.address), dev.clone());
        }
    }
    if let Some(io) = io_bt {
        for dev in &io.devices {
            let key = normalize_bt_address(&dev.address);
            if !is_valid_bt_address(&key) {
                continue;
            }
            if let Some(existing) = devices.get_mut(&key) {
                if !dev.name.is_empty()
                    && !dev.name.eq_ignore_ascii_case(&key)
                    && (existing.name.is_empty() || existing.name.eq_ignore_ascii_case(&key))
                {
                    existing.name = dev.name.clone();
                    existing.alias = dev.alias.clone();
                }
                if dev.class != 0 && existing.class == 0 {
                    existing.class = dev.class;
                    existing.icon = dev.icon.clone();
                }
                existing.paired |= dev.paired;
                existing.bonded |= dev.bonded;
                existing.trusted |= dev.trusted;
                existing.connected |= dev.connected;
                if dev.rssi.is_some() {
                    existing.rssi = dev.rssi;
                }
                if dev.battery_percentage.is_some() {
                    existing.battery_percentage = dev.battery_percentage;
                }
                for uuid in &dev.uuids {
                    if !existing.uuids.iter().any(|u| u.eq_ignore_ascii_case(uuid)) {
                        existing.uuids.push(uuid.clone());
                    }
                }
            } else {
                devices.insert(key, dev.clone());
            }
        }
    }
    for dev in discovered {
        let key = normalize_bt_address(&dev.address);
        if !is_valid_bt_address(&key) {
            continue;
        }
        if let Some(existing) = devices.get_mut(&key) {
            if existing.rssi.is_none() && dev.rssi.is_some() {
                existing.rssi = dev.rssi;
            }
            if (existing.name.is_empty() || existing.name.eq_ignore_ascii_case(&key))
                && !dev.name.is_empty()
                && !dev.name.eq_ignore_ascii_case(&key)
            {
                existing.name = dev.name.clone();
                existing.alias = dev.alias.clone();
            }
            if existing.class == 0 && dev.class != 0 {
                existing.class = dev.class;
                existing.icon = dev.icon.clone();
            }
        } else {
            devices.insert(key, dev.clone());
        }
    }

    if pending_power != Some(false) && devices.values().any(|d| d.connected) {
        adapter.powered = true;
    }

    if !adapter.powered {
        adapter.discovering = false;
        for dev in devices.values_mut() {
            dev.connected = false;
        }
    }

    BtSnapshot {
        adapter,
        devices: devices.into_values().collect(),
    }
}

// ----------------------------------------- macOS IOBluetooth + IORegistry ---

#[cfg(target_os = "macos")]
pub mod macos {
    //! Event-driven macOS Bluetooth host backend using dynamically loaded
    //! `IOBluetooth`, `CoreBluetooth`, and IOKit `AppleDeviceManagementHIDEventService`
    //! (`IOServiceAddInterestNotification`). Zero external Cargo crates and 0 Hz idle polling.

    use super::*;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::process::{Command, Stdio};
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
    type CFDictionaryRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type IONotificationPortRef = *mut c_void;
    type IoObjectT = u32;
    type IoIteratorT = u32;
    type IoServiceT = u32;
    type KernReturnT = i32;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: i32 = 4;
    const K_IO_MAIN_PORT_DEFAULT: u32 = 0;
    const K_BT_HCI_POWER_STATE_ON: c_int = 1;
    const K_IO_RETURN_NOT_PERMITTED: i32 = -536_870_207; // 0xe00002c1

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

    struct BtMacApi {
        _objc: *mut c_void,
        _foundation: *mut c_void,
        _iobt: *mut c_void,
        _cb: *mut c_void,
        _cf: *mut c_void,
        _iokit: *mut c_void,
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
        // Optional private power toggle (`IOBluetoothPreferenceSetControllerPowerState`)
        pref_set_power: Option<unsafe extern "C" fn(c_int)>,
        pref_get_power: Option<unsafe extern "C" fn() -> c_int>,
        // CoreFoundation
        cf_release: unsafe extern "C" fn(CFTypeRef),
        cf_string_create: unsafe extern "C" fn(*const c_void, *const c_char, u32) -> CFStringRef,
        cf_string_get_cstring: unsafe extern "C" fn(CFStringRef, *mut c_char, isize, u32) -> u8,
        cf_dictionary_get_value:
            unsafe extern "C" fn(CFDictionaryRef, *const c_void) -> *const c_void,
        cf_number_get_value: unsafe extern "C" fn(CFNumberRef, i32, *mut c_void) -> u8,
        cf_get_type_id: unsafe extern "C" fn(CFTypeRef) -> usize,
        cf_string_get_type_id: unsafe extern "C" fn() -> usize,
        cf_number_get_type_id: unsafe extern "C" fn() -> usize,
        cf_run_loop_get_current: unsafe extern "C" fn() -> CFRunLoopRef,
        cf_run_loop_add_source:
            unsafe extern "C" fn(CFRunLoopRef, CFRunLoopSourceRef, CFStringRef),
        cf_run_loop_run: unsafe extern "C" fn(),
        cf_run_loop_run_in_mode: unsafe extern "C" fn(CFStringRef, f64, u8) -> i32,
        cf_run_loop_stop: unsafe extern "C" fn(CFRunLoopRef),
        k_cf_run_loop_default_mode: CFStringRef,
        // IOKit
        io_service_matching: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        io_service_get_matching_services:
            unsafe extern "C" fn(u32, *mut c_void, *mut IoIteratorT) -> KernReturnT,
        io_iterator_next: unsafe extern "C" fn(IoIteratorT) -> IoObjectT,
        io_registry_entry_create_cf_properties:
            unsafe extern "C" fn(IoObjectT, *mut CFDictionaryRef, *const c_void, u32) -> KernReturnT,
        io_object_release: unsafe extern "C" fn(IoObjectT) -> KernReturnT,
        io_notification_port_create: unsafe extern "C" fn(u32) -> IONotificationPortRef,
        io_notification_port_destroy: unsafe extern "C" fn(IONotificationPortRef),
        io_notification_port_get_run_loop_source:
            unsafe extern "C" fn(IONotificationPortRef) -> CFRunLoopSourceRef,
        io_service_add_interest_notification: unsafe extern "C" fn(
            IONotificationPortRef,
            IoServiceT,
            *const c_char,
            extern "C" fn(*mut c_void, IoServiceT, u32, *mut c_void),
            *mut c_void,
            *mut IoObjectT,
        ) -> KernReturnT,
        io_service_add_matching_notification: unsafe extern "C" fn(
            IONotificationPortRef,
            *const c_char,
            *mut c_void,
            extern "C" fn(*mut c_void, IoIteratorT),
            *mut c_void,
            *mut IoIteratorT,
        ) -> KernReturnT,
    }

    // SAFETY: Function pointers and immutable framework handles are safe across threads.
    unsafe impl Send for BtMacApi {}
    // SAFETY: Shared access only reads immutable symbols from process-lifetime images.
    unsafe impl Sync for BtMacApi {}

    impl BtMacApi {
        fn load() -> Option<Self> {
            // SAFETY: Only system frameworks are opened. The table stores their exact C signatures and keeps the images loaded.
            unsafe {
                let objc = open_lib(c"/usr/lib/libobjc.A.dylib");
                let foundation =
                    open_lib(c"/System/Library/Frameworks/Foundation.framework/Foundation");
                let iobt =
                    open_lib(c"/System/Library/Frameworks/IOBluetooth.framework/IOBluetooth");
                let cb = open_lib(
                    c"/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
                );
                let cf = open_lib(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                );
                let iokit = open_lib(c"/System/Library/Frameworks/IOKit.framework/IOKit");
                if objc.is_null() || iobt.is_null() || cf.is_null() || iokit.is_null() {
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
                Some(Self {
                    _objc: objc,
                    _foundation: foundation,
                    _iobt: iobt,
                    _cb: cb,
                    _cf: cf,
                    _iokit: iokit,
                    objc_get_class: sym(objc, c"objc_getClass")?,
                    objc_allocate_class_pair: sym(objc, c"objc_allocateClassPair")?,
                    objc_register_class_pair: sym(objc, c"objc_registerClassPair")?,
                    class_add_method: sym(objc, c"class_addMethod")?,
                    objc_set_associated_object: sym(objc, c"objc_setAssociatedObject")?,
                    sel_register_name: sym(objc, c"sel_registerName")?,
                    objc_msg_send,
                    pref_set_power: sym(iobt, c"IOBluetoothPreferenceSetControllerPowerState"),
                    pref_get_power: sym(iobt, c"IOBluetoothPreferenceGetControllerPowerState"),
                    cf_release: sym(cf, c"CFRelease")?,
                    cf_string_create: sym(cf, c"CFStringCreateWithCString")?,
                    cf_string_get_cstring: sym(cf, c"CFStringGetCString")?,
                    cf_dictionary_get_value: sym(cf, c"CFDictionaryGetValue")?,
                    cf_number_get_value: sym(cf, c"CFNumberGetValue")?,
                    cf_get_type_id: sym(cf, c"CFGetTypeID")?,
                    cf_string_get_type_id: sym(cf, c"CFStringGetTypeID")?,
                    cf_number_get_type_id: sym(cf, c"CFNumberGetTypeID")?,
                    cf_run_loop_get_current: sym(cf, c"CFRunLoopGetCurrent")?,
                    cf_run_loop_add_source: sym(cf, c"CFRunLoopAddSource")?,
                    cf_run_loop_run: sym(cf, c"CFRunLoopRun")?,
                    cf_run_loop_run_in_mode: sym(cf, c"CFRunLoopRunInMode")?,
                    cf_run_loop_stop: sym(cf, c"CFRunLoopStop")?,
                    k_cf_run_loop_default_mode: *mode_sym,
                    io_service_matching: sym(iokit, c"IOServiceMatching")?,
                    io_service_get_matching_services: sym(
                        iokit,
                        c"IOServiceGetMatchingServices",
                    )?,
                    io_iterator_next: sym(iokit, c"IOIteratorNext")?,
                    io_registry_entry_create_cf_properties: sym(
                        iokit,
                        c"IORegistryEntryCreateCFProperties",
                    )?,
                    io_object_release: sym(iokit, c"IOObjectRelease")?,
                    io_notification_port_create: sym(iokit, c"IONotificationPortCreate")?,
                    io_notification_port_destroy: sym(iokit, c"IONotificationPortDestroy")?,
                    io_notification_port_get_run_loop_source: sym(
                        iokit,
                        c"IONotificationPortGetRunLoopSource",
                    )?,
                    io_service_add_interest_notification: sym(
                        iokit,
                        c"IOServiceAddInterestNotification",
                    )?,
                    io_service_add_matching_notification: sym(
                        iokit,
                        c"IOServiceAddMatchingNotification",
                    )?,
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

        unsafe fn msg0_i32(&self, obj: *mut c_void, sel: &CStr) -> i32 {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_u32(&self, obj: *mut c_void, sel: &CStr) -> u32 {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_i8(&self, obj: *mut c_void, sel: &CStr) -> i8 {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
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

        unsafe fn msg1_bool_void(&self, obj: *mut c_void, sel: &CStr, a1: i8) {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, i8) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), a1);
            }
        }

        unsafe fn msg1_u8_void(&self, obj: *mut c_void, sel: &CStr, a1: u8) {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, u8) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), a1);
            }
        }

        unsafe fn pump_run_loop(&self, seconds: f64) {
            // SAFETY: k_cf_run_loop_default_mode is a loaded CoreFoundation mode constant.
            unsafe {
                let _ = (self.cf_run_loop_run_in_mode)(self.k_cf_run_loop_default_mode, seconds, 0);
            }
        }

        unsafe fn msg2_ptr(
            &self,
            obj: *mut c_void,
            sel: &CStr,
            a1: *mut c_void,
            a2: *mut c_void,
        ) -> *mut c_void {
            // SAFETY: The caller supplies a live receiver and selector matching this objc_msgSend signature.
            unsafe {
                let f: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                ) -> *mut c_void = std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), a1, a2)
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
                let p = f(obj, (self.sel_register_name)(c"UTF8String".as_ptr()));
                if p.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(p).to_string_lossy().into_owned())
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

        unsafe fn cf_dict_get_string(&self, dict: CFDictionaryRef, key: &CStr) -> Option<String> {
            // SAFETY: The borrowed dictionary remains live while the checked CFString is copied.
            unsafe {
                let k =
                    (self.cf_string_create)(ptr::null(), key.as_ptr(), K_CF_STRING_ENCODING_UTF8);
                if k.is_null() {
                    return None;
                }
                let val = (self.cf_dictionary_get_value)(dict, k);
                (self.cf_release)(k);
                if val.is_null() || (self.cf_get_type_id)(val) != (self.cf_string_get_type_id)() {
                    return None;
                }
                let mut buf = [0u8; 256];
                if (self.cf_string_get_cstring)(
                    val,
                    buf.as_mut_ptr().cast(),
                    buf.len() as isize,
                    K_CF_STRING_ENCODING_UTF8,
                ) != 0
                {
                    Some(
                        CStr::from_ptr(buf.as_ptr().cast())
                            .to_string_lossy()
                            .into_owned(),
                    )
                } else {
                    None
                }
            }
        }

        unsafe fn cf_dict_get_i64(&self, dict: CFDictionaryRef, key: &CStr) -> Option<i64> {
            // SAFETY: The borrowed dictionary owns the checked CFNumber and the output is a writable i64.
            unsafe {
                let k =
                    (self.cf_string_create)(ptr::null(), key.as_ptr(), K_CF_STRING_ENCODING_UTF8);
                if k.is_null() {
                    return None;
                }
                let val = (self.cf_dictionary_get_value)(dict, k);
                (self.cf_release)(k);
                if val.is_null() || (self.cf_get_type_id)(val) != (self.cf_number_get_type_id)() {
                    return None;
                }
                let mut out = 0i64;
                if (self.cf_number_get_value)(
                    val,
                    K_CF_NUMBER_SINT64_TYPE,
                    (&mut out as *mut i64).cast(),
                ) != 0
                {
                    Some(out)
                } else {
                    None
                }
            }
        }

        /// Query IORegistry `AppleDeviceManagementHIDEventService` for Bluetooth device battery percentages.
        unsafe fn read_hid_batteries(&self) -> BTreeMap<String, u8> {
            let mut out = BTreeMap::new();
            // SAFETY: The matching API consumes its dictionary and each iterator result is released after inspection.
            unsafe {
                let matching =
                    (self.io_service_matching)(c"AppleDeviceManagementHIDEventService".as_ptr());
                if matching.is_null() {
                    return out;
                }
                let mut iter: IoIteratorT = 0;
                if (self.io_service_get_matching_services)(
                    K_IO_MAIN_PORT_DEFAULT,
                    matching,
                    &mut iter,
                ) != 0
                {
                    return out;
                }
                loop {
                    let entry = (self.io_iterator_next)(iter);
                    if entry == 0 {
                        break;
                    }
                    let mut props: CFDictionaryRef = ptr::null();
                    if (self.io_registry_entry_create_cf_properties)(
                        entry,
                        &mut props,
                        ptr::null(),
                        0,
                    ) == 0
                        && !props.is_null()
                    {
                        if let Some(addr) = self.cf_dict_get_string(props, c"DeviceAddress")
                            && let Some(pct) = self.cf_dict_get_i64(props, c"BatteryPercent")
                            && (0..=100).contains(&pct)
                        {
                            out.insert(normalize_bt_address(&addr), pct as u8);
                        }
                        (self.cf_release)(props);
                    }
                    let _ = (self.io_object_release)(entry);
                }
                let _ = (self.io_object_release)(iter);
            }
            out
        }

        unsafe fn parse_io_bt_device(
            &self,
            dev: *mut c_void,
            batteries: &BTreeMap<String, u8>,
        ) -> Option<BtDeviceInfo> {
            if dev.is_null() {
                return None;
            }
            // SAFETY: The device is borrowed during the synchronous IOBluetooth getter calls.
            unsafe {
                let addr_raw = self.ns_string_to_rust(self.msg0_ptr(dev, c"addressString"))?;
                let address = normalize_bt_address(&addr_raw);
                let name = self
                    .ns_string_to_rust(self.msg0_ptr(dev, c"nameOrAddress"))
                    .or_else(|| self.ns_string_to_rust(self.msg0_ptr(dev, c"name")))
                    .unwrap_or_else(|| address.clone());
                let class = self.msg0_u32(dev, c"classOfDevice");
                let mut info = BtDeviceInfo::new(&address, name, class, 0);
                info.paired = self.msg0_bool(dev, c"isPaired");
                info.bonded = info.paired;
                info.trusted = info.paired;
                info.connected = self.msg0_bool(dev, c"isConnected");
                let raw_rssi = self.msg0_i8(dev, c"rawRSSI");
                if raw_rssi != 127 && raw_rssi != 0 {
                    info.rssi = Some(i16::from(raw_rssi));
                }
                info.battery_percentage = batteries.get(&address).copied();
                Some(info)
            }
        }

        unsafe fn device_for_address(&self, address: &str) -> *mut c_void {
            // SAFETY: Temporary NSStrings survive the IOBluetoothDevice lookup.
            unsafe {
                let cls = (self.objc_get_class)(c"IOBluetoothDevice".as_ptr());
                if cls.is_null() {
                    return ptr::null_mut();
                }
                let norm = normalize_bt_address(address);
                let ns_addr = self.make_ns_string(&norm);
                let dev = self.msg1_ptr(cls, c"deviceWithAddressString:", ns_addr);
                if !dev.is_null() {
                    return dev;
                }
                let dashed = norm.replace(':', "-");
                let ns_dashed = self.make_ns_string(&dashed);
                self.msg1_ptr(cls, c"deviceWithAddressString:", ns_dashed)
            }
        }
    }

    static BT_OBSERVER_CTX_KEY: u8 = 0;

    struct BtObserverCtx {
        api: Arc<BtMacApi>,
        tx: mpsc::Sender<BtEvent>,
        profiler_cache: Arc<Mutex<Option<(Instant, Option<BtSnapshot>)>>>,
        notify_port: IONotificationPortRef,
        interest_handles: Mutex<Vec<IoObjectT>>,
    }

    extern "C" fn hid_battery_interest_cb(
        refcon: *mut c_void,
        service: IoServiceT,
        _msg_type: u32,
        _msg_arg: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        // SAFETY: The registration keeps this boxed observer context alive until removal.
        let ctx = unsafe { &*(refcon as *const BtObserverCtx) };
        // SAFETY: IOKit lends the service while its properties are copied and inspected.
        unsafe {
            let mut props: CFDictionaryRef = ptr::null();
            if (ctx.api.io_registry_entry_create_cf_properties)(
                service,
                &mut props,
                ptr::null(),
                0,
            ) == 0
                && !props.is_null()
            {
                if let Some(addr) = ctx.api.cf_dict_get_string(props, c"DeviceAddress") {
                    let pct = ctx
                        .api
                        .cf_dict_get_i64(props, c"BatteryPercent")
                        .and_then(|v| (0..=100).contains(&v).then_some(v as u8));
                    let _ = ctx.tx.send(BtEvent::BatteryChanged {
                        address: normalize_bt_address(&addr),
                        percentage: pct,
                    });
                }
                (ctx.api.cf_release)(props);
            }
        }
    }

    extern "C" fn hid_battery_matched_cb(refcon: *mut c_void, iter: IoIteratorT) {
        if refcon.is_null() {
            return;
        }
        // SAFETY: The registration keeps this boxed observer context alive until removal.
        let ctx = unsafe { &*(refcon as *const BtObserverCtx) };
        // SAFETY: The matching callback receives a live iterator and retains registrations until teardown.
        unsafe {
            loop {
                let svc = (ctx.api.io_iterator_next)(iter);
                if svc == 0 {
                    break;
                }
                // Subscribe to kIOGeneralInterest ("IOGeneralInterest") on every matched HID device.
                let mut notif: IoObjectT = 0;
                if (ctx.api.io_service_add_interest_notification)(
                    ctx.notify_port,
                    svc,
                    c"IOGeneralInterest".as_ptr(),
                    hid_battery_interest_cb,
                    refcon,
                    &mut notif,
                ) == 0
                    && notif != 0
                {
                    ctx.interest_handles
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(notif);
                }
                hid_battery_interest_cb(refcon, svc, 0, ptr::null_mut());
                let _ = (ctx.api.io_object_release)(svc);
            }
        }
    }

    extern "C" fn objc_device_connected_cb(
        this: *mut c_void,
        _cmd: *mut c_void,
        _notif: *mut c_void,
        device: *mut c_void,
    ) {
        // SAFETY: The IOBluetooth callback lends the device while its properties are copied.
        dispatch_bt_observer(this, |ctx| unsafe {
            let batteries = ctx.api.read_hid_batteries();
            if let Some(mut info) = ctx.api.parse_io_bt_device(device, &batteries) {
                info.connected = true;
                update_profiler_cache_connected(&ctx.profiler_cache, &info.address, true);
                let _ = ctx.tx.send(BtEvent::DeviceChanged(info));
            }
            // Also subscribe to disconnect notifications for this newly connected device.
            let _ = ctx.api.msg2_ptr(
                device,
                c"registerForDisconnectNotification:selector:",
                this,
                (ctx.api.sel_register_name)(c"deviceDisconnected:device:".as_ptr()),
            );
        });
    }

    extern "C" fn objc_device_disconnected_cb(
        this: *mut c_void,
        _cmd: *mut c_void,
        _notif: *mut c_void,
        device: *mut c_void,
    ) {
        // SAFETY: The IOBluetooth callback lends the device while its properties are copied.
        dispatch_bt_observer(this, |ctx| unsafe {
            let batteries = ctx.api.read_hid_batteries();
            if let Some(mut info) = ctx.api.parse_io_bt_device(device, &batteries) {
                info.connected = false;
                update_profiler_cache_connected(&ctx.profiler_cache, &info.address, false);
                let _ = ctx.tx.send(BtEvent::DeviceChanged(info));
            }
        });
    }

    static BT_INQUIRY_CTX_KEY: u8 = 0;

    struct BtInquiryCtx {
        api: Arc<BtMacApi>,
        discovered: Arc<Mutex<BTreeMap<String, BtDeviceInfo>>>,
        subscribers: Arc<Mutex<Vec<mpsc::Sender<BtEvent>>>>,
        discovering: Arc<AtomicBool>,
        run_loop: CFRunLoopRef,
    }

    fn broadcast_bt_event(subscribers: &Mutex<Vec<mpsc::Sender<BtEvent>>>, evt: BtEvent) {
        let mut subs = subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|tx| tx.send(evt.clone()).is_ok());
    }

    fn cached_objc_get_associated_object()
    -> Option<unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void> {
        type GetAssocFn = unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void;
        static GET_ASSOC: std::sync::OnceLock<Option<GetAssocFn>> = std::sync::OnceLock::new();
        *GET_ASSOC.get_or_init(|| {
            // SAFETY: libobjc is loaded once and stays mapped for process lifetime.
            unsafe {
                let objc = open_lib(c"/usr/lib/libobjc.A.dylib");
                if objc.is_null() {
                    None
                } else {
                    sym(objc, c"objc_getAssociatedObject")
                }
            }
        })
    }

    fn dispatch_bt_inquiry(this: *mut c_void, f: impl FnOnce(&BtInquiryCtx)) {
        if this.is_null() {
            return;
        }
        let Some(get_assoc) = cached_objc_get_associated_object() else {
            return;
        };
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: The inquiry delegate stores a live BtInquiryCtx under BT_INQUIRY_CTX_KEY for its run loop lifetime.
            unsafe {
                let ptr = get_assoc(this, (&raw const BT_INQUIRY_CTX_KEY).cast());
                if ptr.is_null() {
                    return;
                }
                let ctx = &*(ptr as *const BtInquiryCtx);
                f(ctx);
            }
        });
    }

    extern "C" fn objc_inquiry_device_found_cb(
        this: *mut c_void,
        _cmd: *mut c_void,
        _sender: *mut c_void,
        device: *mut c_void,
    ) {
        // SAFETY: The IOBluetooth inquiry callback lends the device while its properties are copied.
        dispatch_bt_inquiry(this, |ctx| unsafe {
            let batteries = ctx.api.read_hid_batteries();
            if let Some(info) = ctx.api.parse_io_bt_device(device, &batteries)
                && is_valid_bt_address(&info.address)
            {
                let key = normalize_bt_address(&info.address);
                let existed = ctx
                    .discovered
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, info.clone())
                    .is_some();
                let evt = if existed {
                    BtEvent::DeviceChanged(info)
                } else {
                    BtEvent::DeviceAdded(info)
                };
                broadcast_bt_event(&ctx.subscribers, evt);
            }
        });
    }

    extern "C" fn objc_inquiry_name_updated_cb(
        this: *mut c_void,
        _cmd: *mut c_void,
        _sender: *mut c_void,
        device: *mut c_void,
        _remaining: u32,
    ) {
        // SAFETY: The IOBluetooth inquiry callback lends the device while its properties are copied.
        dispatch_bt_inquiry(this, |ctx| unsafe {
            let batteries = ctx.api.read_hid_batteries();
            if let Some(info) = ctx.api.parse_io_bt_device(device, &batteries)
                && is_valid_bt_address(&info.address)
            {
                let key = normalize_bt_address(&info.address);
                ctx.discovered
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, info.clone());
                broadcast_bt_event(&ctx.subscribers, BtEvent::DeviceChanged(info));
            }
        });
    }

    extern "C" fn objc_inquiry_complete_cb(
        this: *mut c_void,
        _cmd: *mut c_void,
        _sender: *mut c_void,
        _error: i32,
        _aborted: i8,
    ) {
        dispatch_bt_inquiry(this, |ctx| {
            ctx.discovering.store(false, Ordering::Release);
            broadcast_bt_event(&ctx.subscribers, BtEvent::DiscoveryChanged(false));
            if !ctx.run_loop.is_null() {
                // SAFETY: The inquiry thread owns this run loop and CFRunLoopStop is thread-safe.
                unsafe {
                    (ctx.api.cf_run_loop_stop)(ctx.run_loop);
                }
            }
        });
    }

    fn dispatch_bt_observer(this: *mut c_void, f: impl FnOnce(&BtObserverCtx)) {
        if this.is_null() {
            return;
        }
        let Some(get_assoc) = cached_objc_get_associated_object() else {
            return;
        };
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: The registered observer stores a live BtObserverCtx under BT_OBSERVER_CTX_KEY.
            unsafe {
                let ptr = get_assoc(this, (&raw const BT_OBSERVER_CTX_KEY).cast());
                if ptr.is_null() {
                    return;
                }
                let ctx = &*(ptr as *const BtObserverCtx);
                f(ctx);
            }
        });
    }

    fn run_system_profiler_bluetooth() -> Option<BtSnapshot> {
        let output = Command::new("/usr/sbin/system_profiler")
            .args(["SPBluetoothDataType", "-json"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_sp_bluetooth_json(text)
    }

    fn update_profiler_cache_connected(
        cache: &Mutex<Option<(Instant, Option<BtSnapshot>)>>,
        address: &str,
        connected: bool,
    ) {
        let norm = normalize_bt_address(address);
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, Some(snap))) = guard.as_mut() {
            for dev in &mut snap.devices {
                if normalize_bt_address(&dev.address) == norm {
                    dev.connected = connected;
                }
            }
        }
    }

    struct FlagGuard(Arc<AtomicBool>);

    impl Drop for FlagGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    const PROFILER_CACHE_TTL: Duration = Duration::from_secs(30);
    const PENDING_POWER_TTL: Duration = Duration::from_secs(3);

    /// Native macOS Bluetooth backend (`IOBluetooth` + non-blocking `system_profiler` fallback + IORegistry battery).
    pub struct MacOsBluetoothBackend {
        api: Arc<BtMacApi>,
        discovering: Arc<AtomicBool>,
        discovery_rl: Arc<Mutex<usize>>,
        discovered_devices: Arc<Mutex<BTreeMap<String, BtDeviceInfo>>>,
        subscribers: Arc<Mutex<Vec<mpsc::Sender<BtEvent>>>>,
        profiler_cache: Arc<Mutex<Option<(Instant, Option<BtSnapshot>)>>>,
        profiler_refresh_in_flight: Arc<AtomicBool>,
        pending_power: Arc<Mutex<Option<(bool, Instant)>>>,
        /// When `SidecarBluetoothBackend` is active, avoid periodic 30s `system_profiler`
        /// subprocess spawns at idle once an initial warm-up snapshot has been cached
        /// (explicit mutations still call `mark_profiler_stale()`).
        sidecar_active: Arc<AtomicBool>,
        /// Cooldown latched after `IOBluetoothDeviceInquiry` fails (e.g. missing Bluetooth
        /// TCC in the CLI bridge) so `StartDiscovery` never loops at 1 Hz.
        inquiry_cooldown: Arc<BtInquiryCooldown>,
        /// Per-device exponential backoff / negative cache for failed `openConnection` calls
        /// (e.g. `IOReturn -536870212` / unreachable paired audio devices).
        connect_backoff: Arc<BtConnectBackoff>,
    }

    impl MacOsBluetoothBackend {
        pub fn new() -> Result<Self, BtError> {
            let api = BtMacApi::load().ok_or_else(|| {
                BtError::NotSupported("IOBluetooth / IOKit unavailable".to_string())
            })?;
            // Warm up IOBluetooth XPC handshake with bluetoothd by touching defaultController
            // and pumping the CFRunLoop briefly once at startup.
            // SAFETY: The framework table is loaded and valid for the process lifetime.
            objc2::rc::autoreleasepool(|_| unsafe {
                let cls = (api.objc_get_class)(c"IOBluetoothHostController".as_ptr());
                if !cls.is_null() {
                    let _ = api.msg0_ptr(cls, c"defaultController");
                }
                api.pump_run_loop(0.15);
            });
            let backend = Self {
                api: Arc::new(api),
                discovering: Arc::new(AtomicBool::new(false)),
                discovery_rl: Arc::new(Mutex::new(0)),
                discovered_devices: Arc::new(Mutex::new(BTreeMap::new())),
                subscribers: Arc::new(Mutex::new(Vec::new())),
                profiler_cache: Arc::new(Mutex::new(None)),
                profiler_refresh_in_flight: Arc::new(AtomicBool::new(false)),
                pending_power: Arc::new(Mutex::new(None)),
                sidecar_active: Arc::new(AtomicBool::new(false)),
                inquiry_cooldown: Arc::new(BtInquiryCooldown::new(BT_INQUIRY_FAILURE_COOLDOWN)),
                connect_backoff: Arc::new(BtConnectBackoff::new(
                    BT_CONNECT_FAILURE_BASE_COOLDOWN,
                    BT_CONNECT_FAILURE_MAX_COOLDOWN,
                )),
            };
            backend.spawn_profiler_refresh();
            Ok(backend)
        }

        pub fn set_sidecar_active(&self, active: bool) {
            self.sidecar_active.store(active, Ordering::Release);
        }

        fn mark_profiler_stale(&self) {
            let mut guard = self
                .profiler_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.sidecar_active.load(Ordering::Acquire) {
                *guard = None;
                return;
            }
            if let Some((ts, _)) = guard.as_mut() {
                if let Some(expired) = Instant::now().checked_sub(PROFILER_CACHE_TTL) {
                    *ts = expired;
                } else {
                    *guard = None;
                }
            }
        }

        fn remove_cached_profiler_device(&self, address: &str) {
            let norm = normalize_bt_address(address);
            let mut guard = self
                .profiler_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, Some(snap))) = guard.as_mut() {
                snap.devices
                    .retain(|d| normalize_bt_address(&d.address) != norm);
            }
        }

        fn read_profiler_cached_nonblocking(&self) -> (Option<BtSnapshot>, bool) {
            let guard = self
                .profiler_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *guard {
                Some((ts, ref cached)) => {
                    let stale = if self.sidecar_active.load(Ordering::Acquire) {
                        false
                    } else {
                        ts.elapsed() >= PROFILER_CACHE_TTL
                    };
                    (cached.clone(), stale)
                }
                None => (None, true),
            }
        }

        fn effective_pending_power_slot(
            slot: &Mutex<Option<(bool, Instant)>>,
            live_powered: Option<bool>,
        ) -> Option<bool> {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            let (target, ts) = (*guard)?;
            if ts.elapsed() >= PENDING_POWER_TTL || live_powered == Some(target) {
                *guard = None;
                return None;
            }
            Some(target)
        }

        fn effective_pending_power(&self, live_powered: Option<bool>) -> Option<bool> {
            Self::effective_pending_power_slot(&self.pending_power, live_powered)
        }

        /// Spawn a coalesced one-shot background refresh of `system_profiler SPBluetoothDataType`
        /// so `snapshot()` never blocks the single-threaded `wc-macos-hw-dbus` loop (0% idle CPU).
        fn spawn_profiler_refresh(&self) {
            if self.profiler_refresh_in_flight.swap(true, Ordering::AcqRel) {
                return;
            }
            let api = Arc::clone(&self.api);
            let discovering = Arc::clone(&self.discovering);
            let discovered_devices = Arc::clone(&self.discovered_devices);
            let subscribers = Arc::clone(&self.subscribers);
            let profiler_cache = Arc::clone(&self.profiler_cache);
            let pending_power = Arc::clone(&self.pending_power);
            let in_flight = Arc::clone(&self.profiler_refresh_in_flight);

            let spawned = thread::Builder::new()
                .name("wc-bt-sp-refresh".to_string())
                .spawn(move || {
                    let _guard = FlagGuard(in_flight);
                    objc2::rc::autoreleasepool(|_| {
                        let fresh = run_system_profiler_bluetooth();
                        *profiler_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((Instant::now(), fresh.clone()));

                        let io_bt = Self::read_iobt_snapshot_with_api(&api, &discovering);
                        let live_powered = if is_valid_bt_address(&io_bt.adapter.address) {
                            Some(io_bt.adapter.powered)
                        } else {
                            fresh.as_ref().map(|p| p.adapter.powered)
                        };
                        let pending = Self::effective_pending_power_slot(&pending_power, live_powered);
                        let discovered: Vec<BtDeviceInfo> = discovered_devices
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .values()
                            .cloned()
                            .collect();
                        let merged = merge_bt_snapshots(
                            Some(&io_bt),
                            fresh.as_ref(),
                            &discovered,
                            pending,
                        );
                        broadcast_bt_event(
                            &subscribers,
                            BtEvent::SnapshotRefreshed(Box::new(merged)),
                        );
                    });
                });
            if spawned.is_err() {
                self.profiler_refresh_in_flight
                    .store(false, Ordering::Release);
            }
        }

        fn read_iobt_snapshot_with_api(api: &BtMacApi, discovering: &AtomicBool) -> BtSnapshot {
            let mut adapter = BtAdapterInfo {
                powered: false,
                power_control_supported: api.pref_set_power.is_some(),
                discovering: discovering.load(Ordering::Acquire),
                ..BtAdapterInfo::default()
            };
            let mut devices = Vec::new();
            // SAFETY: The backend owns the framework table and copies borrowed device properties before returning.
            unsafe {
                let ctrl_cls = (api.objc_get_class)(c"IOBluetoothHostController".as_ptr());
                if !ctrl_cls.is_null() {
                    let ctrl = api.msg0_ptr(ctrl_cls, c"defaultController");
                    if !ctrl.is_null() {
                        if let Some(addr) = api
                            .ns_string_to_rust(api.msg0_ptr(ctrl, c"addressAsString"))
                            .map(|s| normalize_bt_address(&s))
                        {
                            adapter.address = addr;
                        }
                        if let Some(name) = api
                            .ns_string_to_rust(api.msg0_ptr(ctrl, c"nameAsString"))
                            .filter(|s| !s.trim().is_empty())
                        {
                            adapter.name = name.clone();
                            adapter.alias = name;
                        }
                        let class = api.msg0_u32(ctrl, c"classOfDevice");
                        if class != 0 {
                            adapter.class = class;
                        }
                        if is_valid_bt_address(&adapter.address) {
                            adapter.powered = if let Some(get_pwr) = api.pref_get_power {
                                get_pwr() != 0
                            } else {
                                api.msg0_i32(ctrl, c"powerState") == K_BT_HCI_POWER_STATE_ON
                            };
                        } else if let Some(get_pwr) = api.pref_get_power {
                            adapter.powered = get_pwr() != 0;
                        }
                    }
                }

                let batteries = api.read_hid_batteries();
                let dev_cls = (api.objc_get_class)(c"IOBluetoothDevice".as_ptr());
                if !dev_cls.is_null() {
                    let paired = api.msg0_ptr(dev_cls, c"pairedDevices");
                    if !paired.is_null() {
                        let count = api.msg0_isize(paired, c"count") as usize;
                        for i in 0..count {
                            let dev = api.msg1_usize_ptr(paired, c"objectAtIndex:", i);
                            if let Some(info) = api.parse_io_bt_device(dev, &batteries) {
                                devices.push(info);
                            }
                        }
                    }
                }
            }
            BtSnapshot { adapter, devices }
        }

        fn read_iobt_snapshot(&self) -> BtSnapshot {
            objc2::rc::autoreleasepool(|_| {
                Self::read_iobt_snapshot_with_api(&self.api, &self.discovering)
            })
        }

        fn read_adapter(&self) -> BtAdapterInfo {
            self.snapshot().adapter
        }
    }

    static SHARED_BT_API: std::sync::OnceLock<Option<BtMacApi>> = std::sync::OnceLock::new();

    /// Read a live `IOBluetooth` snapshot directly in the current process
    /// (used by the `.app` TCC sidecar `wc-macos-hw-helper` where Bluetooth TCC is granted).
    pub fn helper_bt_snapshot() -> Result<BtSnapshot, BtError> {
        let api = SHARED_BT_API
            .get_or_init(BtMacApi::load)
            .as_ref()
            .ok_or_else(|| BtError::NotSupported("IOBluetooth unavailable".to_string()))?;
        let discovering = AtomicBool::new(false);
        Ok(objc2::rc::autoreleasepool(|_| {
            MacOsBluetoothBackend::read_iobt_snapshot_with_api(api, &discovering)
        }))
    }

    impl BluetoothBackend for MacOsBluetoothBackend {
        fn snapshot(&self) -> BtSnapshot {
            let io_bt = self.read_iobt_snapshot();
            let (profiler, needs_refresh) = self.read_profiler_cached_nonblocking();
            if needs_refresh {
                self.spawn_profiler_refresh();
            }
            let live_powered = if is_valid_bt_address(&io_bt.adapter.address) {
                Some(io_bt.adapter.powered)
            } else {
                profiler.as_ref().map(|p| p.adapter.powered)
            };
            let pending_power = self.effective_pending_power(live_powered);
            let discovered: Vec<BtDeviceInfo> = self
                .discovered_devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            merge_bt_snapshots(Some(&io_bt), profiler.as_ref(), &discovered, pending_power)
        }

        fn set_powered(&self, powered: bool) -> Result<bool, BtError> {
            if std::env::var_os("WC_DISABLE_LIVE_RADIO_TOGGLE").is_some() {
                return Err(BtError::NotPermitted(
                    "live Bluetooth radio toggle disabled via WC_DISABLE_LIVE_RADIO_TOGGLE"
                        .to_string(),
                ));
            }
            let Some(set_pwr) = self.api.pref_set_power else {
                return Err(BtError::NotSupported(
                    "IOBluetoothPreferenceSetControllerPowerState unavailable (read-only fallback)"
                        .to_string(),
                ));
            };
            if powered {
                self.inquiry_cooldown.clear();
                self.connect_backoff.clear_all();
            }
            if !powered && self.discovering.load(Ordering::Acquire) {
                let _ = self.stop_discovery();
            }
            // SAFETY: The resolved power setter takes an integer Bluetooth power state.
            unsafe {
                set_pwr(c_int::from(powered));
            }
            *self
                .pending_power
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((powered, Instant::now()));
            self.mark_profiler_stale();

            // Wait briefly while pumping CFRunLoop so bluetoothd can apply the transition.
            for _ in 0..6 {
                // SAFETY: CoreFoundation run loop symbol is loaded for the process lifetime.
                unsafe {
                    self.api.pump_run_loop(0.05);
                }
                if let Some(get_pwr) = self.api.pref_get_power {
                    // SAFETY: The resolved power getter takes no arguments and returns an integer state.
                    let current = unsafe { get_pwr() } != 0;
                    if current == powered {
                        break;
                    }
                }
            }

            let adapter = self.read_adapter();
            broadcast_bt_event(&self.subscribers, BtEvent::AdapterChanged(adapter.clone()));
            Ok(adapter.powered)
        }

        fn start_discovery(&self) -> Result<(), BtError> {
            if !self.read_adapter().powered {
                return Err(BtError::NotReady);
            }
            if self.inquiry_cooldown.is_active() {
                return Err(BtError::NotPermitted(
                    "IOBluetoothDeviceInquiry unavailable (cooldown active)".to_string(),
                ));
            }
            if self
                .discovering
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(BtError::InProgress);
            }

            let api = Arc::clone(&self.api);
            let discovered = Arc::clone(&self.discovered_devices);
            let subscribers = Arc::clone(&self.subscribers);
            let discovering = Arc::clone(&self.discovering);
            let discovery_rl = Arc::clone(&self.discovery_rl);
            let inquiry_cooldown = Arc::clone(&self.inquiry_cooldown);
            let (start_tx, start_rx) = mpsc::sync_channel::<Result<(), BtError>>(1);

            let spawned = thread::Builder::new()
                .name("wc-bt-inquiry".to_string())
                // SAFETY: The inquiry thread owns its ObjC delegate, inquiry object, and context for its lifetime.
                .spawn(move || objc2::rc::autoreleasepool(|_| unsafe {
                    let rl = (api.cf_run_loop_get_current)();
                    *discovery_rl.lock().unwrap_or_else(|e| e.into_inner()) = rl as usize;

                    let del_cls_name = c"WcIOBluetoothInquiryDelegate";
                    let mut del_cls = (api.objc_get_class)(del_cls_name.as_ptr());
                    if del_cls.is_null() {
                        let ns_object = (api.objc_get_class)(c"NSObject".as_ptr());
                        del_cls =
                            (api.objc_allocate_class_pair)(ns_object, del_cls_name.as_ptr(), 0);
                        if !del_cls.is_null() {
                            (api.class_add_method)(
                                del_cls,
                                (api.sel_register_name)(c"deviceInquiryDeviceFound:device:".as_ptr()),
                                objc_inquiry_device_found_cb as *const c_void,
                                c"v@:@@".as_ptr(),
                            );
                            (api.class_add_method)(
                                del_cls,
                                (api.sel_register_name)(
                                    c"deviceInquiryDeviceNameUpdated:device:devicesRemaining:"
                                        .as_ptr(),
                                ),
                                objc_inquiry_name_updated_cb as *const c_void,
                                c"v@:@@I".as_ptr(),
                            );
                            (api.class_add_method)(
                                del_cls,
                                (api.sel_register_name)(
                                    c"deviceInquiryComplete:error:aborted:".as_ptr(),
                                ),
                                objc_inquiry_complete_cb as *const c_void,
                                c"v@:@ic".as_ptr(),
                            );
                            (api.objc_register_class_pair)(del_cls);
                        }
                    }

                    let inq_cls = (api.objc_get_class)(c"IOBluetoothDeviceInquiry".as_ptr());
                    if del_cls.is_null() || inq_cls.is_null() {
                        inquiry_cooldown.record_failure();
                        discovering.store(false, Ordering::Release);
                        *discovery_rl.lock().unwrap_or_else(|e| e.into_inner()) = 0;
                        let _ = start_tx.send(Err(BtError::NotSupported(
                            "IOBluetoothDeviceInquiry unavailable".to_string(),
                        )));
                        return;
                    }

                    let ctx = Box::new(BtInquiryCtx {
                        api: Arc::clone(&api),
                        discovered: Arc::clone(&discovered),
                        subscribers: Arc::clone(&subscribers),
                        discovering: Arc::clone(&discovering),
                        run_loop: rl,
                    });
                    let ctx_ptr = Box::into_raw(ctx);

                    let delegate_obj = api.msg0_ptr(api.msg0_ptr(del_cls, c"alloc"), c"init");
                    if delegate_obj.is_null() {
                        inquiry_cooldown.record_failure();
                        discovering.store(false, Ordering::Release);
                        *discovery_rl.lock().unwrap_or_else(|e| e.into_inner()) = 0;
                        drop(Box::from_raw(ctx_ptr));
                        let _ = start_tx.send(Err(BtError::NotPermitted(
                            "failed to allocate inquiry delegate".to_string(),
                        )));
                        return;
                    }
                    (api.objc_set_associated_object)(
                        delegate_obj,
                        (&raw const BT_INQUIRY_CTX_KEY).cast(),
                        ctx_ptr.cast(),
                        0,
                    );

                    let inq = api.msg1_ptr(inq_cls, c"inquiryWithDelegate:", delegate_obj);
                    if inq.is_null() {
                        inquiry_cooldown.record_failure();
                        api.msg0_void(delegate_obj, c"release");
                        discovering.store(false, Ordering::Release);
                        *discovery_rl.lock().unwrap_or_else(|e| e.into_inner()) = 0;
                        drop(Box::from_raw(ctx_ptr));
                        let _ = start_tx.send(Err(BtError::NotPermitted(
                            "inquiryWithDelegate: returned nil".to_string(),
                        )));
                        return;
                    }
                    let _ = api.msg0_ptr(inq, c"retain");
                    api.msg1_bool_void(inq, c"setUpdateNewDeviceNames:", 1);
                    api.msg1_u8_void(inq, c"setInquiryLength:", 10);

                    let rc = api.msg0_i32(inq, c"start");
                    if rc != 0 {
                        inquiry_cooldown.record_failure();
                        let _ = api.msg1_ptr(inq, c"setDelegate:", ptr::null_mut());
                        api.msg0_void(inq, c"release");
                        api.msg0_void(delegate_obj, c"release");
                        discovering.store(false, Ordering::Release);
                        *discovery_rl.lock().unwrap_or_else(|e| e.into_inner()) = 0;
                        drop(Box::from_raw(ctx_ptr));
                        let _ = start_tx.send(Err(BtError::NotPermitted(format!(
                            "IOBluetoothDeviceInquiry start failed: IOReturn {rc}"
                        ))));
                        return;
                    }

                    inquiry_cooldown.clear();
                    let _ = start_tx.send(Ok(()));
                    broadcast_bt_event(&subscribers, BtEvent::DiscoveryChanged(true));

                    // Pump CFRunLoop while discovery is active so delegate callbacks fire.
                    let deadline = Instant::now() + Duration::from_secs(30);
                    while discovering.load(Ordering::Acquire) && Instant::now() < deadline {
                        api.pump_run_loop(0.25);
                    }

                    // Collect any devices retained in `[inq foundDevices]` before teardown.
                    let found = api.msg0_ptr(inq, c"foundDevices");
                    if !found.is_null() {
                        let batteries = api.read_hid_batteries();
                        let count = api.msg0_isize(found, c"count") as usize;
                        for i in 0..count {
                            let dev = api.msg1_usize_ptr(found, c"objectAtIndex:", i);
                            if let Some(info) = api.parse_io_bt_device(dev, &batteries)
                                && is_valid_bt_address(&info.address)
                            {
                                let key = normalize_bt_address(&info.address);
                                let existed = discovered
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(key, info.clone())
                                    .is_some();
                                if !existed {
                                    broadcast_bt_event(&subscribers, BtEvent::DeviceAdded(info));
                                }
                            }
                        }
                    }

                    let _ = api.msg0_i32(inq, c"stop");
                    let _ = api.msg1_ptr(inq, c"setDelegate:", ptr::null_mut());
                    api.msg0_void(inq, c"release");
                    api.msg0_void(delegate_obj, c"release");
                    *discovery_rl.lock().unwrap_or_else(|e| e.into_inner()) = 0;
                    if discovering.swap(false, Ordering::AcqRel) {
                        broadcast_bt_event(&subscribers, BtEvent::DiscoveryChanged(false));
                    }
                    drop(Box::from_raw(ctx_ptr));
                }));

            if let Err(e) = spawned {
                self.discovering.store(false, Ordering::Release);
                return Err(BtError::Failed(format!(
                    "spawn bluetooth inquiry thread: {e}"
                )));
            }

            match start_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(res) => res,
                Err(_) => Ok(()),
            }
        }

        fn stop_discovery(&self) -> Result<(), BtError> {
            let was_discovering = self.discovering.swap(false, Ordering::AcqRel);
            let rl = *self.discovery_rl.lock().unwrap_or_else(|e| e.into_inner());
            if rl != 0 {
                // SAFETY: The inquiry thread publishes its live CFRunLoopRef and CFRunLoopStop is thread-safe.
                unsafe {
                    (self.api.cf_run_loop_stop)(rl as CFRunLoopRef);
                }
            }
            if was_discovering {
                broadcast_bt_event(&self.subscribers, BtEvent::DiscoveryChanged(false));
            }
            Ok(())
        }

        fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
            let norm = normalize_bt_address(address);
            self.connect_backoff.clear(&norm);
            // SAFETY: The lookup returns a borrowed IOBluetoothDevice used synchronously with its declared selectors.
            objc2::rc::autoreleasepool(|_| unsafe {
                let dev = self.api.device_for_address(&norm);
                if dev.is_null() {
                    return Err(BtError::DoesNotExist(norm));
                }
                let pair_cls = (self.api.objc_get_class)(c"IOBluetoothDevicePair".as_ptr());
                if pair_cls.is_null() {
                    return Err(BtError::NotSupported(
                        "IOBluetoothDevicePair unavailable".to_string(),
                    ));
                }
                let pair = self.api.msg1_ptr(pair_cls, c"pairWithDevice:", dev);
                if pair.is_null() {
                    return Err(BtError::Failed("pairWithDevice: returned nil".to_string()));
                }
                let rc = self.api.msg0_i32(pair, c"start");
                if rc != 0 {
                    return Err(BtError::AuthFailed(format!(
                        "IOBluetoothDevicePair start failed: IOReturn {rc}"
                    )));
                }
                self.api.pump_run_loop(0.05);
                self.mark_profiler_stale();
                if let Some(found) = self
                    .snapshot()
                    .devices
                    .into_iter()
                    .find(|d| normalize_bt_address(&d.address) == norm)
                {
                    return Ok(found);
                }
                let batteries = self.api.read_hid_batteries();
                self.api
                    .parse_io_bt_device(dev, &batteries)
                    .ok_or(BtError::DoesNotExist(norm))
            })
        }

        fn remove_device(&self, address: &str) -> Result<(), BtError> {
            let norm = normalize_bt_address(address);
            self.connect_backoff.clear(&norm);
            self.discovered_devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&norm);
            // SAFETY: The lookup returns a borrowed IOBluetoothDevice used synchronously with its declared selectors.
            objc2::rc::autoreleasepool(|_| unsafe {
                let dev = self.api.device_for_address(&norm);
                if dev.is_null() {
                    return Err(BtError::DoesNotExist(norm));
                }
                let _ = self.api.msg0_i32(dev, c"closeConnection");
                // Private/legacy unpair selector if present on IOBluetoothDevice.
                self.api.msg0_void(dev, c"remove");
                self.remove_cached_profiler_device(&norm);
                self.mark_profiler_stale();
                self.spawn_profiler_refresh();
                Ok(())
            })
        }

        fn connect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
            let norm = normalize_bt_address(address);
            if let Some(found) = self
                .snapshot()
                .devices
                .into_iter()
                .find(|d| normalize_bt_address(&d.address) == norm && d.connected)
            {
                return Ok(found);
            }
            // SAFETY: The lookup returns a borrowed IOBluetoothDevice used synchronously with its declared selectors.
            objc2::rc::autoreleasepool(|_| unsafe {
                let dev = self.api.device_for_address(&norm);
                if dev.is_null() {
                    return Err(BtError::DoesNotExist(norm));
                }
                if self.api.msg0_bool(dev, c"isConnected") {
                    self.connect_backoff.clear(&norm);
                    let batteries = self.api.read_hid_batteries();
                    let mut info = self
                        .api
                        .parse_io_bt_device(dev, &batteries)
                        .unwrap_or_else(|| BtDeviceInfo::new(&norm, &norm, 0, 0));
                    info.connected = true;
                    return Ok(info);
                }
                if let Some(detail) = self.connect_backoff.is_active(&norm) {
                    return Err(BtError::Failed(format!("{detail} (backoff active)")));
                }
                // `openConnection` hands off A2DP/HFP natively to macOS CoreAudio.
                let rc = self.api.msg0_i32(dev, c"openConnection");
                if rc != 0 {
                    let detail = format!("IOBluetoothDevice openConnection failed: IOReturn {rc}");
                    self.connect_backoff.record_failure(&norm, detail.clone());
                    return Err(if rc == K_IO_RETURN_NOT_PERMITTED {
                        BtError::NotPermitted(detail)
                    } else {
                        BtError::Failed(detail)
                    });
                }
                self.connect_backoff.clear(&norm);
                self.api.pump_run_loop(0.05);
                update_profiler_cache_connected(&self.profiler_cache, &norm, true);
                self.mark_profiler_stale();
                if let Some(mut found) = self
                    .snapshot()
                    .devices
                    .into_iter()
                    .find(|d| normalize_bt_address(&d.address) == norm)
                {
                    found.connected = true;
                    return Ok(found);
                }
                let batteries = self.api.read_hid_batteries();
                let mut info = self
                    .api
                    .parse_io_bt_device(dev, &batteries)
                    .ok_or(BtError::DoesNotExist(norm))?;
                info.connected = true;
                Ok(info)
            })
        }

        fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
            let norm = normalize_bt_address(address);
            self.connect_backoff.clear(&norm);
            // SAFETY: The lookup returns a borrowed IOBluetoothDevice used synchronously with its declared selectors.
            objc2::rc::autoreleasepool(|_| unsafe {
                let dev = self.api.device_for_address(&norm);
                if dev.is_null() {
                    return Err(BtError::DoesNotExist(norm));
                }
                let rc = self.api.msg0_i32(dev, c"closeConnection");
                if rc != 0 {
                    return Err(BtError::Failed(format!(
                        "IOBluetoothDevice closeConnection failed: IOReturn {rc}"
                    )));
                }
                self.api.pump_run_loop(0.05);
                update_profiler_cache_connected(&self.profiler_cache, &norm, false);
                self.mark_profiler_stale();
                if let Some(mut found) = self
                    .snapshot()
                    .devices
                    .into_iter()
                    .find(|d| normalize_bt_address(&d.address) == norm)
                {
                    found.connected = false;
                    return Ok(found);
                }
                let batteries = self.api.read_hid_batteries();
                let mut info = self
                    .api
                    .parse_io_bt_device(dev, &batteries)
                    .ok_or(BtError::DoesNotExist(norm))?;
                info.connected = false;
                Ok(info)
            })
        }

        fn set_trusted(&self, address: &str, trusted: bool) -> Result<BtDeviceInfo, BtError> {
            let norm = normalize_bt_address(address);
            if let Some(mut found) = self
                .snapshot()
                .devices
                .into_iter()
                .find(|d| normalize_bt_address(&d.address) == norm)
            {
                found.trusted = trusted;
                return Ok(found);
            }
            objc2::rc::autoreleasepool(|_| {
                // SAFETY: The backend owns the loaded IOKit symbols during enumeration.
                let batteries = unsafe { self.api.read_hid_batteries() };
                // SAFETY: The device lookup borrows the address only for this call.
                let dev = unsafe { self.api.device_for_address(&norm) };
                // SAFETY: The device remains borrowed from the lookup through property collection.
                let mut info = unsafe { self.api.parse_io_bt_device(dev, &batteries) }
                    .ok_or(BtError::DoesNotExist(norm))?;
                info.trusted = trusted;
                Ok(info)
            })
        }

        fn set_alias(&self, address: &str, alias: &str) -> Result<BtDeviceInfo, BtError> {
            let norm = normalize_bt_address(address);
            if let Some(mut found) = self
                .snapshot()
                .devices
                .into_iter()
                .find(|d| normalize_bt_address(&d.address) == norm)
            {
                found.alias = alias.to_string();
                return Ok(found);
            }
            objc2::rc::autoreleasepool(|_| {
                // SAFETY: The backend owns the loaded IOKit symbols during enumeration.
                let batteries = unsafe { self.api.read_hid_batteries() };
                // SAFETY: The device lookup borrows the address only for this call.
                let dev = unsafe { self.api.device_for_address(&norm) };
                // SAFETY: The device remains borrowed from the lookup through property collection.
                let mut info = unsafe { self.api.parse_io_bt_device(dev, &batteries) }
                    .ok_or(BtError::DoesNotExist(norm))?;
                info.alias = alias.to_string();
                Ok(info)
            })
        }

        fn start_observing(
            &self,
            tx: mpsc::Sender<BtEvent>,
        ) -> Result<BtObserverGuard, BtError> {
            self.subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(tx.clone());
            // Push any already-cached profiler snapshot (or trigger a background refresh)
            // so BluezService never misses a warm-up refresh completed before observing started.
            let (cached_profiler, needs_refresh) = self.read_profiler_cached_nonblocking();
            if cached_profiler.is_some() {
                let _ = tx.send(BtEvent::SnapshotRefreshed(Box::new(self.snapshot())));
            }
            if needs_refresh {
                self.spawn_profiler_refresh();
            }
            let api = Arc::clone(&self.api);
            let api_stop = Arc::clone(&self.api);
            let profiler_cache = Arc::clone(&self.profiler_cache);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let rl_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
            let rl_slot_bg = Arc::clone(&rl_slot);

            thread::Builder::new()
                .name("wc-bt-observer".to_string())
                // SAFETY: The observer thread owns the context and registrations until its run loop stops.
                .spawn(move || objc2::rc::autoreleasepool(|_| unsafe {
                    let notify_port = (api.io_notification_port_create)(K_IO_MAIN_PORT_DEFAULT);
                    let ctx = Box::new(BtObserverCtx {
                        api: Arc::clone(&api),
                        tx,
                        profiler_cache,
                        notify_port,
                        interest_handles: Mutex::new(Vec::new()),
                    });
                    let ctx_ptr = Box::into_raw(ctx);

                    let rl = (api.cf_run_loop_get_current)();
                    *rl_slot_bg.lock().unwrap_or_else(|e| e.into_inner()) = rl as usize;

                    // 1. Register IOKit AppleDeviceManagementHIDEventService battery notifications (0 Hz).
                    let mut match_iter: IoIteratorT = 0;
                    if !notify_port.is_null() {
                        let rl_src = (api.io_notification_port_get_run_loop_source)(notify_port);
                        if !rl_src.is_null() {
                            (api.cf_run_loop_add_source)(rl, rl_src, api.k_cf_run_loop_default_mode);
                        }
                        let matching = (api.io_service_matching)(
                            c"AppleDeviceManagementHIDEventService".as_ptr(),
                        );
                        if !matching.is_null()
                            && (api.io_service_add_matching_notification)(
                                notify_port,
                                c"IOServiceFirstMatch".as_ptr(),
                                matching,
                                hid_battery_matched_cb,
                                ctx_ptr.cast(),
                                &mut match_iter,
                            ) == 0
                            && match_iter != 0
                        {
                            // Arm iterator & subscribe to already-present devices.
                            hid_battery_matched_cb(ctx_ptr.cast(), match_iter);
                        }
                    }

                    // 2. Register ObjC observer for IOBluetooth connect/disconnect events.
                    let obs_cls_name = c"WcIOBluetoothObserver";
                    let mut cls = (api.objc_get_class)(obs_cls_name.as_ptr());
                    if cls.is_null() {
                        let ns_object = (api.objc_get_class)(c"NSObject".as_ptr());
                        cls = (api.objc_allocate_class_pair)(ns_object, obs_cls_name.as_ptr(), 0);
                        if !cls.is_null() {
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(c"deviceConnected:device:".as_ptr()),
                                objc_device_connected_cb as *const c_void,
                                c"v@:@@".as_ptr(),
                            );
                            (api.class_add_method)(
                                cls,
                                (api.sel_register_name)(c"deviceDisconnected:device:".as_ptr()),
                                objc_device_disconnected_cb as *const c_void,
                                c"v@:@@".as_ptr(),
                            );
                            (api.objc_register_class_pair)(cls);
                        }
                    }

                    let mut observer_obj: *mut c_void = ptr::null_mut();
                    let mut connect_notif: *mut c_void = ptr::null_mut();
                    if !cls.is_null() {
                        observer_obj = api.msg0_ptr(api.msg0_ptr(cls, c"alloc"), c"init");
                        if !observer_obj.is_null() {
                            (api.objc_set_associated_object)(
                                observer_obj,
                                (&raw const BT_OBSERVER_CTX_KEY).cast(),
                                ctx_ptr.cast(),
                                0,
                            );
                            let dev_cls = (api.objc_get_class)(c"IOBluetoothDevice".as_ptr());
                            if !dev_cls.is_null() {
                                connect_notif = api.msg2_ptr(
                                    dev_cls,
                                    c"registerForConnectNotifications:selector:",
                                    observer_obj,
                                    (api.sel_register_name)(c"deviceConnected:device:".as_ptr()),
                                );
                            }
                        }
                    }

                    // Block at 0 Hz idle until guard drop invokes CFRunLoopStop.
                    (api.cf_run_loop_run)();

                    if !connect_notif.is_null() {
                        api.msg0_void(connect_notif, c"unregister");
                    }
                    if !observer_obj.is_null() {
                        api.msg0_void(observer_obj, c"release");
                    }
                    if match_iter != 0 {
                        let _ = (api.io_object_release)(match_iter);
                    }
                    let ctx_owned = Box::from_raw(ctx_ptr);
                    for h in ctx_owned
                        .interest_handles
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .drain(..)
                    {
                        let _ = (api.io_object_release)(h);
                    }
                    if !notify_port.is_null() {
                        (api.io_notification_port_destroy)(notify_port);
                    }
                }))
                .map_err(|e| BtError::Failed(format!("spawn bluetooth observer thread: {e}")))?;

            Ok(BtObserverGuard::new(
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

    fn u16_from_bytes(self, b: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        }
    }

    fn u16_to_bytes(self, v: u16) -> [u8; 2] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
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

    pub fn put_i16(&mut self, v: i16) {
        self.align(2);
        self.buf.extend_from_slice(&self.endian.u16_to_bytes(v as u16));
    }

    pub fn put_u16(&mut self, v: u16) {
        self.align(2);
        self.buf.extend_from_slice(&self.endian.u16_to_bytes(v));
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

    pub fn put_variant_bool(&mut self, v: bool) {
        self.put_sig("b");
        self.put_bool(v);
    }

    pub fn put_variant_i16(&mut self, v: i16) {
        self.put_sig("n");
        self.put_i16(v);
    }

    pub fn put_variant_u16(&mut self, v: u16) {
        self.put_sig("q");
        self.put_u16(v);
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

    pub fn put_variant_str_array(&mut self, items: &[String]) {
        self.put_sig("as");
        self.put_array(4, |w| {
            for s in items {
                w.put_str(s);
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

    pub fn get_u16(&mut self) -> io::Result<u16> {
        self.align(2)?;
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(self.endian.u16_from_bytes(b))
    }

    pub fn get_i16(&mut self) -> io::Result<i16> {
        Ok(self.get_u16()? as i16)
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

    pub fn get_variant(&mut self) -> io::Result<DbusVal> {
        let sig = self.get_sig()?;
        self.get_typed(&sig)
    }

    pub fn get_typed(&mut self, sig: &str) -> io::Result<DbusVal> {
        match sig {
            "y" => Ok(DbusVal::Byte(self.get_u8()?)),
            "b" => Ok(DbusVal::Bool(self.get_bool()?)),
            "n" => Ok(DbusVal::I16(self.get_i16()?)),
            "q" => Ok(DbusVal::U16(self.get_u16()?)),
            "u" => Ok(DbusVal::U32(self.get_u32()?)),
            "i" => Ok(DbusVal::I32(self.get_u32()? as i32)),
            "s" => Ok(DbusVal::Str(self.get_str()?)),
            "o" => Ok(DbusVal::ObjPath(self.get_str()?)),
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbusVal {
    Byte(u8),
    Bool(bool),
    I16(i16),
    U16(u16),
    U32(u32),
    I32(i32),
    Str(String),
    ObjPath(String),
    Strings(Vec<String>),
    Dict(BTreeMap<String, DbusVal>),
    Ignored,
}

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
            destination: Some(BLUEZ_SERVICE.to_string()),
            sender: Some(":1.77".to_string()),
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

// ------------------------------------------------- BlueZ D-Bus object tree ---

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredAgent {
    sender: String,
    capability: String,
}

/// Pure-Rust `org.bluez` D-Bus object tree handler backed by any [`BluetoothBackend`].
pub struct BluezService<B: BluetoothBackend> {
    backend: Arc<B>,
    adapter: BtAdapterInfo,
    devices: BTreeMap<String, BtDeviceInfo>,
    agents: BTreeMap<String, RegisteredAgent>,
    default_agent: Option<String>,
    next_serial: u32,
}

impl<B: BluetoothBackend> BluezService<B> {
    pub fn new(backend: Arc<B>) -> Self {
        let snap = backend.snapshot();
        let mut devices = BTreeMap::new();
        for d in snap.devices {
            devices.insert(normalize_bt_address(&d.address), d);
        }
        Self {
            backend,
            adapter: snap.adapter,
            devices,
            agents: BTreeMap::new(),
            default_agent: None,
            next_serial: 1,
        }
    }

    pub fn adapter(&self) -> &BtAdapterInfo {
        &self.adapter
    }

    pub fn devices(&self) -> &BTreeMap<String, BtDeviceInfo> {
        &self.devices
    }

    pub fn default_agent(&self) -> Option<&str> {
        self.default_agent.as_deref()
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn apply_snapshot(&mut self, snap: BtSnapshot) -> Vec<DbusMessage> {
        let mut sigs = Vec::new();
        if snap.adapter != self.adapter {
            self.adapter = snap.adapter;
            sigs.push(self.sig_adapter_props_changed());
        }

        let mut seen = BTreeSet::new();
        for dev in snap.devices {
            let key = normalize_bt_address(&dev.address);
            seen.insert(key.clone());
            match self.devices.get(&key).cloned() {
                None => {
                    self.devices.insert(key, dev.clone());
                    sigs.push(self.sig_interfaces_added_device(&dev));
                }
                Some(old) if old != dev => {
                    let old_bat = old.battery_percentage;
                    let new_bat = dev.battery_percentage;
                    let (merged_dev, device1_changed) = merge_device_with_rssi_deadband(&old, dev);
                    self.devices.insert(key, merged_dev.clone());
                    if device1_changed {
                        sigs.push(self.sig_device_props_changed(&merged_dev));
                    }
                    if old_bat.is_none() && new_bat.is_some() {
                        sigs.push(self.sig_interfaces_added_battery(&merged_dev));
                    } else if old_bat.is_some() && new_bat.is_none() {
                        let p = merged_dev.object_path(&self.adapter.path);
                        sigs.push(self.sig_interfaces_removed(&p, &[BLUEZ_BATTERY_IFACE]));
                    } else if old_bat != new_bat
                        && let Some(pct) = new_bat
                    {
                        let p = merged_dev.object_path(&self.adapter.path);
                        sigs.push(self.sig_battery_props_changed(&p, pct));
                    }
                }
                _ => {}
            }
        }

        let removed: Vec<String> = self
            .devices
            .keys()
            .filter(|k| !seen.contains(*k))
            .cloned()
            .collect();
        for addr in removed {
            if let Some(old) = self.devices.remove(&addr) {
                let p = old.object_path(&self.adapter.path);
                let mut ifaces = vec![BLUEZ_DEVICE_IFACE];
                if old.battery_percentage.is_some() {
                    ifaces.push(BLUEZ_BATTERY_IFACE);
                }
                sigs.push(self.sig_interfaces_removed(&p, &ifaces));
            }
        }

        sigs
    }

    fn refresh_from_backend(&mut self) -> Vec<DbusMessage> {
        let snap = self.backend.snapshot();
        self.apply_snapshot(snap)
    }

    /// Process a raw D-Bus wire frame and return encoded reply + signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        let mut out = match msg.member.as_deref() {
            Some("GetManagedObjects" | "Get" | "GetAll") => self.refresh_from_backend(),
            _ => Vec::new(),
        };
        out.extend(self.handle_message(&msg));
        Ok(out.into_iter().map(|m| m.encode()).collect())
    }

    /// Handle an asynchronous backend event and return D-Bus signals.
    pub fn handle_backend_event(&mut self, evt: BtEvent) -> Vec<DbusMessage> {
        let mut sigs = Vec::new();
        match evt {
            BtEvent::AdapterChanged(a) => {
                if self.adapter != a {
                    self.adapter = a;
                    sigs.push(self.sig_adapter_props_changed());
                }
            }
            BtEvent::DiscoveryChanged(discovering) => {
                if self.adapter.discovering != discovering {
                    self.adapter.discovering = discovering;
                    sigs.push(self.sig_adapter_props_changed());
                }
            }
            BtEvent::DeviceAdded(dev) => {
                let key = normalize_bt_address(&dev.address);
                let existed = self.devices.insert(key, dev.clone()).is_some();
                if existed {
                    sigs.push(self.sig_device_props_changed(&dev));
                } else {
                    sigs.push(self.sig_interfaces_added_device(&dev));
                }
            }
            BtEvent::DeviceChanged(dev) => {
                let key = normalize_bt_address(&dev.address);
                match self.devices.get(&key).cloned() {
                    None => {
                        self.devices.insert(key, dev.clone());
                        sigs.push(self.sig_interfaces_added_device(&dev));
                    }
                    Some(prev) => {
                        let old_bat = prev.battery_percentage;
                        let new_bat = dev.battery_percentage;
                        let (merged_dev, device1_changed) =
                            merge_device_with_rssi_deadband(&prev, dev);
                        self.devices.insert(key, merged_dev.clone());
                        if device1_changed {
                            sigs.push(self.sig_device_props_changed(&merged_dev));
                        }
                        if old_bat.is_none() && new_bat.is_some() {
                            sigs.push(self.sig_interfaces_added_battery(&merged_dev));
                        } else if old_bat.is_some() && new_bat.is_none() {
                            let p = merged_dev.object_path(&self.adapter.path);
                            sigs.push(self.sig_interfaces_removed(&p, &[BLUEZ_BATTERY_IFACE]));
                        } else if old_bat != new_bat
                            && let Some(pct) = new_bat
                        {
                            let p = merged_dev.object_path(&self.adapter.path);
                            sigs.push(self.sig_battery_props_changed(&p, pct));
                        }
                    }
                }
            }
            BtEvent::DeviceRemoved(addr) => {
                let key = normalize_bt_address(&addr);
                if let Some(old) = self.devices.remove(&key) {
                    let p = old.object_path(&self.adapter.path);
                    let mut ifaces = vec![BLUEZ_DEVICE_IFACE];
                    if old.battery_percentage.is_some() {
                        ifaces.push(BLUEZ_BATTERY_IFACE);
                    }
                    sigs.push(self.sig_interfaces_removed(&p, &ifaces));
                }
            }
            BtEvent::BatteryChanged {
                address,
                percentage,
            } => {
                let key = normalize_bt_address(&address);
                if let Some(dev) = self.devices.get_mut(&key) {
                    let prev = dev.battery_percentage;
                    dev.battery_percentage = percentage;
                    let dev_clone = dev.clone();
                    let p = dev_clone.object_path(&self.adapter.path);
                    match (prev, percentage) {
                        (None, Some(_)) => {
                            sigs.push(self.sig_interfaces_added_battery(&dev_clone));
                        }
                        (Some(_), None) => {
                            sigs.push(self.sig_interfaces_removed(&p, &[BLUEZ_BATTERY_IFACE]));
                        }
                        (Some(old), Some(new)) if old != new => {
                            sigs.push(self.sig_battery_props_changed(&p, new));
                        }
                        _ => {}
                    }
                }
            }
            BtEvent::SnapshotRefreshed(snap) => {
                sigs.extend(self.apply_snapshot(*snap));
            }
        }
        sigs
    }

    /// Dispatch a decoded D-Bus method call against the `org.bluez` object tree.
    pub fn handle_message(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Vec::new();
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        if iface == DBUS_PEER_IFACE {
            return match member {
                "Ping" => self.reply_empty(msg),
                "GetMachineId" => {
                    let mut w = DbusWriter::new_le();
                    w.put_str("waycompose-macos-bluez");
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

        if iface == DBUS_OBJMGR_IFACE && member == "GetManagedObjects" && path == BLUEZ_ROOT_PATH {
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

        // org.bluez.ProfileManager1 and org.bluez.AgentManager1 on /org/bluez
        if path == BLUEZ_MANAGER_PATH {
            if iface == BLUEZ_PROFILE_MANAGER_IFACE
                || (iface.is_empty() && matches!(member, "RegisterProfile" | "UnregisterProfile"))
            {
                return self.handle_profile_manager(msg, member);
            }
            if iface == BLUEZ_AGENT_MANAGER_IFACE || iface.is_empty() {
                return self.handle_agent_manager(msg, member);
            }
        }

        // org.bluez.Adapter1 on /org/bluez/hci0
        if path == self.adapter.path && (iface == BLUEZ_ADAPTER_IFACE || iface.is_empty()) {
            return self.handle_adapter_method(msg, member);
        }

        // org.bluez.Device1 on /org/bluez/hci0/dev_XX_XX_XX_XX_XX_XX
        if let Some(addr) = address_from_device_path(path)
            && (iface == BLUEZ_DEVICE_IFACE || iface.is_empty())
        {
            return self.handle_device_method(msg, &addr, member);
        }

        self.reply_err(
            msg,
            ERR_UNKNOWN_METHOD,
            &format!("unknown method {iface}.{member} on {path}"),
        )
    }

    fn handle_agent_manager(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let sender = msg.sender.clone().unwrap_or_default();
        match member {
            "RegisterAgent" => {
                let (Ok(agent_path), Ok(capability)) = (r.get_str(), r.get_str()) else {
                    return self.reply_err(
                        msg,
                        BLUEZ_ERR_INVALID_ARGS,
                        "expected (agent: o, capability: s)",
                    );
                };
                self.agents.insert(
                    agent_path.clone(),
                    RegisteredAgent { sender, capability },
                );
                if self.default_agent.is_none() {
                    self.default_agent = Some(agent_path);
                }
                self.reply_empty(msg)
            }
            "UnregisterAgent" => {
                let Ok(agent_path) = r.get_str() else {
                    return self.reply_err(msg, BLUEZ_ERR_INVALID_ARGS, "expected agent path");
                };
                self.agents.remove(&agent_path);
                if self.default_agent.as_deref() == Some(agent_path.as_str()) {
                    self.default_agent = self.agents.keys().next().cloned();
                }
                self.reply_empty(msg)
            }
            "RequestDefaultAgent" => {
                let Ok(agent_path) = r.get_str() else {
                    return self.reply_err(msg, BLUEZ_ERR_INVALID_ARGS, "expected agent path");
                };
                self.default_agent = Some(agent_path);
                self.reply_empty(msg)
            }
            _ => self.reply_err(msg, ERR_UNKNOWN_METHOD, member),
        }
    }

    fn handle_profile_manager(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        match member {
            "RegisterProfile" => {
                let (Ok(_profile_path), Ok(_uuid)) = (r.get_str(), r.get_str()) else {
                    return self.reply_err(
                        msg,
                        BLUEZ_ERR_INVALID_ARGS,
                        "expected (profile: o, uuid: s, options: a{sv})",
                    );
                };
                self.reply_empty(msg)
            }
            "UnregisterProfile" => {
                let Ok(_profile_path) = r.get_str() else {
                    return self.reply_err(msg, BLUEZ_ERR_INVALID_ARGS, "expected profile path");
                };
                self.reply_empty(msg)
            }
            _ => self.reply_err(msg, ERR_UNKNOWN_METHOD, member),
        }
    }

    fn handle_adapter_method(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        match member {
            "StartDiscovery" => match self.backend.start_discovery() {
                Ok(()) => {
                    let mut sigs = self.refresh_from_backend();
                    let mut res = self.reply_empty(msg);
                    res.append(&mut sigs);
                    res
                }
                // Upstream COSMIC cosmic-applet-bluetooth (bluer) invokes StartDiscovery
                // on startup even when Adapter1.Powered is false, or when the CLI bridge
                // lacks macOS Bluetooth TCC for IOBluetoothDeviceInquiry, and retries
                // every 1s on any D-Bus error. Acknowledge the passive discovery listener
                // cleanly without setting Discovering=true so the applet sleeps on
                // ObjectManager signals at 0% idle CPU.
                Err(BtError::NotReady | BtError::NotPermitted(_) | BtError::NotSupported(_)) => {
                    self.reply_empty(msg)
                }
                Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
            },
            "StopDiscovery" => match self.backend.stop_discovery() {
                Ok(()) => {
                    let mut sigs = self.refresh_from_backend();
                    let mut res = self.reply_empty(msg);
                    res.append(&mut sigs);
                    res
                }
                Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
            },
            "RemoveDevice" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(dev_path) = r.get_str() else {
                    return self.reply_err(msg, BLUEZ_ERR_INVALID_ARGS, "expected device path");
                };
                let Some(addr) = address_from_device_path(&dev_path) else {
                    return self.reply_err(msg, BLUEZ_ERR_INVALID_ARGS, &dev_path);
                };
                match self.backend.remove_device(&addr) {
                    Ok(()) => {
                        let mut sigs = self.refresh_from_backend();
                        let mut res = self.reply_empty(msg);
                        res.append(&mut sigs);
                        res
                    }
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                }
            }
            "SetDiscoveryFilter" => self.reply_empty(msg),
            "GetDiscoveryFilters" => {
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    w.put_str("UUIDs");
                    w.put_str("RSSI");
                    w.put_str("Transport");
                });
                self.reply_ok(msg, "as", w.finish())
            }
            _ => self.reply_err(msg, ERR_UNKNOWN_METHOD, member),
        }
    }

    fn handle_device_method(
        &mut self,
        msg: &DbusMessage,
        address: &str,
        member: &str,
    ) -> Vec<DbusMessage> {
        if !self.adapter.powered
            && matches!(member, "Connect" | "ConnectProfile" | "Pair")
        {
            return self.reply_err(msg, BLUEZ_ERR_NOT_READY, "adapter is not powered");
        }
        let norm = normalize_bt_address(address);
        if matches!(member, "Connect" | "ConnectProfile")
            && self.devices.get(&norm).is_some_and(|d| d.connected)
        {
            return self.reply_empty(msg);
        }
        let res = match member {
            "Connect" | "ConnectProfile" => self.backend.connect_device(address),
            "Disconnect" | "DisconnectProfile" => self.backend.disconnect_device(address),
            "Pair" => self.backend.pair_device(address),
            "CancelPairing" => return self.reply_empty(msg),
            _ => return self.reply_err(msg, ERR_UNKNOWN_METHOD, member),
        };
        match res {
            Ok(_) => {
                let mut sigs = self.refresh_from_backend();
                let mut out = self.reply_empty(msg);
                out.append(&mut sigs);
                out
            }
            Err(BtError::AlreadyConnected) if matches!(member, "Connect" | "ConnectProfile") => {
                self.reply_empty(msg)
            }
            Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
        }
    }

    fn handle_props_get(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(iface), Ok(prop)) = (r.get_str(), r.get_str()) else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected (iface, prop)");
        };
        let mut w = DbusWriter::new_le();
        if path == BLUEZ_MANAGER_PATH
            && matches!(
                iface.as_str(),
                BLUEZ_AGENT_MANAGER_IFACE | BLUEZ_PROFILE_MANAGER_IFACE
            )
        {
            return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, &format!("{iface}.{prop}"));
        }
        if path == self.adapter.path && iface == BLUEZ_ADAPTER_IFACE {
            match prop.as_str() {
                "Address" => w.put_variant_str(&self.adapter.address),
                "AddressType" => w.put_variant_str(&self.adapter.address_type),
                "Name" => w.put_variant_str(&self.adapter.name),
                "Alias" => w.put_variant_str(&self.adapter.alias),
                "Class" => w.put_variant_u32(self.adapter.class),
                "Powered" => w.put_variant_bool(self.adapter.powered),
                "PowerState" => {
                    w.put_variant_str(if self.adapter.powered { "on" } else { "off" });
                }
                "Discoverable" => w.put_variant_bool(self.adapter.discoverable),
                "DiscoverableTimeout" => w.put_variant_u32(self.adapter.discoverable_timeout),
                "Pairable" => w.put_variant_bool(self.adapter.pairable),
                "PairableTimeout" => w.put_variant_u32(self.adapter.pairable_timeout),
                "Discovering" => w.put_variant_bool(self.adapter.discovering),
                "UUIDs" => w.put_variant_str_array(&self.adapter.uuids),
                "Modalias" => w.put_variant_str(&self.adapter.modalias),
                _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, &prop),
            }
            return self.reply_ok(msg, "v", w.finish());
        }

        if let Some(addr) = address_from_device_path(path) {
            let Some(dev) = self.devices.get(&addr) else {
                return self.reply_err(msg, ERR_UNKNOWN_OBJECT, path);
            };
            match (iface.as_str(), prop.as_str()) {
                (BLUEZ_DEVICE_IFACE, "Address") => w.put_variant_str(&dev.address),
                (BLUEZ_DEVICE_IFACE, "AddressType") => w.put_variant_str(&dev.address_type),
                (BLUEZ_DEVICE_IFACE, "Name") => w.put_variant_str(&dev.name),
                (BLUEZ_DEVICE_IFACE, "Alias") => w.put_variant_str(&dev.alias),
                (BLUEZ_DEVICE_IFACE, "Class") => w.put_variant_u32(dev.class),
                (BLUEZ_DEVICE_IFACE, "Appearance") => w.put_variant_u16(dev.appearance),
                (BLUEZ_DEVICE_IFACE, "Icon") => w.put_variant_str(&dev.icon),
                (BLUEZ_DEVICE_IFACE, "Paired") => w.put_variant_bool(dev.paired),
                (BLUEZ_DEVICE_IFACE, "Bonded") => w.put_variant_bool(dev.bonded),
                (BLUEZ_DEVICE_IFACE, "Trusted") => w.put_variant_bool(dev.trusted),
                (BLUEZ_DEVICE_IFACE, "Blocked") => w.put_variant_bool(dev.blocked),
                (BLUEZ_DEVICE_IFACE, "LegacyPairing") => w.put_variant_bool(false),
                (BLUEZ_DEVICE_IFACE, "Connected") => w.put_variant_bool(dev.connected),
                (BLUEZ_DEVICE_IFACE, "RSSI") => {
                    let Some(rssi) = dev.rssi else {
                        return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, "RSSI");
                    };
                    w.put_variant_i16(rssi);
                }
                (BLUEZ_DEVICE_IFACE, "UUIDs") => {
                    let uuids = dev.effective_uuids();
                    w.put_variant_str_array(&uuids);
                }
                (BLUEZ_DEVICE_IFACE, "Adapter") => w.put_variant_obj_path(&self.adapter.path),
                (BLUEZ_DEVICE_IFACE, "ServicesResolved") => {
                    w.put_variant_bool(dev.paired || dev.connected);
                }
                (BLUEZ_BATTERY_IFACE, "Percentage") => {
                    let Some(pct) = dev.battery_percentage else {
                        return self.reply_err(msg, ERR_UNKNOWN_INTERFACE, BLUEZ_BATTERY_IFACE);
                    };
                    w.put_variant_u8(pct);
                }
                _ => return self.reply_err(msg, ERR_UNKNOWN_PROPERTY, &format!("{iface}.{prop}")),
            }
            return self.reply_ok(msg, "v", w.finish());
        }

        self.reply_err(msg, ERR_UNKNOWN_OBJECT, path)
    }

    fn handle_props_get_all(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(iface) = r.get_str() else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected interface");
        };
        let mut w = DbusWriter::new_le();
        if path == BLUEZ_MANAGER_PATH
            && matches!(
                iface.as_str(),
                BLUEZ_AGENT_MANAGER_IFACE | BLUEZ_PROFILE_MANAGER_IFACE
            )
        {
            w.put_array(8, |_| {});
            return self.reply_ok(msg, "a{sv}", w.finish());
        }
        if path == self.adapter.path && iface == BLUEZ_ADAPTER_IFACE {
            self.write_adapter_props(&mut w);
            return self.reply_ok(msg, "a{sv}", w.finish());
        }
        if let Some(addr) = address_from_device_path(path) {
            let Some(dev) = self.devices.get(&addr) else {
                return self.reply_err(msg, ERR_UNKNOWN_OBJECT, path);
            };
            match iface.as_str() {
                BLUEZ_DEVICE_IFACE => {
                    self.write_device_props(&mut w, dev);
                    return self.reply_ok(msg, "a{sv}", w.finish());
                }
                BLUEZ_BATTERY_IFACE => {
                    let Some(pct) = dev.battery_percentage else {
                        return self.reply_err(msg, ERR_UNKNOWN_INTERFACE, BLUEZ_BATTERY_IFACE);
                    };
                    Self::write_battery_props(&mut w, pct);
                    return self.reply_ok(msg, "a{sv}", w.finish());
                }
                _ => return self.reply_err(msg, ERR_UNKNOWN_INTERFACE, &iface),
            }
        }
        self.reply_err(msg, ERR_UNKNOWN_OBJECT, path)
    }

    fn handle_props_set(&mut self, msg: &DbusMessage, path: &str) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(iface), Ok(prop), Ok(val)) = (r.get_str(), r.get_str(), r.get_variant()) else {
            return self.reply_err(msg, ERR_INVALID_ARGS, "expected (iface, prop, variant)");
        };
        if path == self.adapter.path && iface == BLUEZ_ADAPTER_IFACE {
            return match (prop.as_str(), val) {
                ("Powered", DbusVal::Bool(p)) => match self.backend.set_powered(p) {
                    Ok(actual) => {
                        let mut sigs = self.refresh_from_backend();
                        if self.adapter.powered != actual {
                            self.adapter.powered = actual;
                            sigs.push(self.sig_adapter_props_changed());
                        }
                        let mut out = self.reply_empty(msg);
                        out.append(&mut sigs);
                        out
                    }
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                },
                ("Powered", _) => {
                    self.reply_err(msg, ERR_INVALID_ARGS, "Powered requires boolean")
                }
                ("Discoverable", DbusVal::Bool(d)) => {
                    self.adapter.discoverable = d;
                    let sig = self.sig_adapter_props_changed();
                    let mut out = self.reply_empty(msg);
                    out.push(sig);
                    out
                }
                ("Pairable", DbusVal::Bool(p)) => {
                    self.adapter.pairable = p;
                    let sig = self.sig_adapter_props_changed();
                    let mut out = self.reply_empty(msg);
                    out.push(sig);
                    out
                }
                ("Alias", DbusVal::Str(a)) => {
                    self.adapter.alias = a;
                    let sig = self.sig_adapter_props_changed();
                    let mut out = self.reply_empty(msg);
                    out.push(sig);
                    out
                }
                _ => self.reply_err(msg, ERR_PROPERTY_READ_ONLY, &prop),
            };
        }

        if let Some(addr) = address_from_device_path(path)
            && iface == BLUEZ_DEVICE_IFACE
        {
            return match (prop.as_str(), val) {
                ("Trusted", DbusVal::Bool(t)) => match self.backend.set_trusted(&addr, t) {
                    Ok(_) => {
                        let mut sigs = self.refresh_from_backend();
                        let mut out = self.reply_empty(msg);
                        out.append(&mut sigs);
                        out
                    }
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                },
                ("Alias", DbusVal::Str(a)) => match self.backend.set_alias(&addr, &a) {
                    Ok(_) => {
                        let mut sigs = self.refresh_from_backend();
                        let mut out = self.reply_empty(msg);
                        out.append(&mut sigs);
                        out
                    }
                    Err(e) => self.reply_err(msg, e.dbus_error_name(), &e.to_string()),
                },
                _ => self.reply_err(msg, ERR_PROPERTY_READ_ONLY, &prop),
            };
        }

        self.reply_err(msg, ERR_UNKNOWN_OBJECT, path)
    }

    fn write_adapter_props(&self, w: &mut DbusWriter) {
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Address", |w| w.put_variant_str(&self.adapter.address));
            w.put_dict_entry_sv("AddressType", |w| w.put_variant_str(&self.adapter.address_type));
            w.put_dict_entry_sv("Name", |w| w.put_variant_str(&self.adapter.name));
            w.put_dict_entry_sv("Alias", |w| w.put_variant_str(&self.adapter.alias));
            w.put_dict_entry_sv("Class", |w| w.put_variant_u32(self.adapter.class));
            w.put_dict_entry_sv("Powered", |w| w.put_variant_bool(self.adapter.powered));
            w.put_dict_entry_sv("PowerState", |w| {
                w.put_variant_str(if self.adapter.powered { "on" } else { "off" })
            });
            w.put_dict_entry_sv("Discoverable", |w| w.put_variant_bool(self.adapter.discoverable));
            w.put_dict_entry_sv("DiscoverableTimeout", |w| {
                w.put_variant_u32(self.adapter.discoverable_timeout)
            });
            w.put_dict_entry_sv("Pairable", |w| w.put_variant_bool(self.adapter.pairable));
            w.put_dict_entry_sv("PairableTimeout", |w| {
                w.put_variant_u32(self.adapter.pairable_timeout)
            });
            w.put_dict_entry_sv("Discovering", |w| w.put_variant_bool(self.adapter.discovering));
            w.put_dict_entry_sv("UUIDs", |w| w.put_variant_str_array(&self.adapter.uuids));
            w.put_dict_entry_sv("Modalias", |w| w.put_variant_str(&self.adapter.modalias));
        });
    }

    fn write_device_props(&self, w: &mut DbusWriter, dev: &BtDeviceInfo) {
        let uuids = dev.effective_uuids();
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Address", |w| w.put_variant_str(&dev.address));
            w.put_dict_entry_sv("AddressType", |w| w.put_variant_str(&dev.address_type));
            w.put_dict_entry_sv("Name", |w| w.put_variant_str(&dev.name));
            w.put_dict_entry_sv("Alias", |w| w.put_variant_str(&dev.alias));
            w.put_dict_entry_sv("Class", |w| w.put_variant_u32(dev.class));
            w.put_dict_entry_sv("Appearance", |w| w.put_variant_u16(dev.appearance));
            w.put_dict_entry_sv("Icon", |w| w.put_variant_str(&dev.icon));
            w.put_dict_entry_sv("Paired", |w| w.put_variant_bool(dev.paired));
            w.put_dict_entry_sv("Bonded", |w| w.put_variant_bool(dev.bonded));
            w.put_dict_entry_sv("Trusted", |w| w.put_variant_bool(dev.trusted));
            w.put_dict_entry_sv("Blocked", |w| w.put_variant_bool(dev.blocked));
            w.put_dict_entry_sv("LegacyPairing", |w| w.put_variant_bool(false));
            if let Some(rssi) = dev.rssi {
                w.put_dict_entry_sv("RSSI", |w| w.put_variant_i16(rssi));
            }
            w.put_dict_entry_sv("Connected", |w| w.put_variant_bool(dev.connected));
            w.put_dict_entry_sv("UUIDs", |w| w.put_variant_str_array(&uuids));
            w.put_dict_entry_sv("Adapter", |w| w.put_variant_obj_path(&self.adapter.path));
            w.put_dict_entry_sv("ServicesResolved", |w| {
                w.put_variant_bool(dev.paired || dev.connected)
            });
        });
    }

    fn write_battery_props(w: &mut DbusWriter, percentage: u8) {
        w.put_array(8, |w| {
            w.put_dict_entry_sv("Percentage", |w| w.put_variant_u8(percentage));
        });
    }

    fn write_managed_objects(&self, w: &mut DbusWriter) {
        w.put_array(8, |w| {
            // /org/bluez (AgentManager1 + ProfileManager1)
            w.align(8);
            w.put_obj_path(BLUEZ_MANAGER_PATH);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(BLUEZ_AGENT_MANAGER_IFACE);
                w.put_array(8, |_| {});
                w.align(8);
                w.put_str(BLUEZ_PROFILE_MANAGER_IFACE);
                w.put_array(8, |_| {});
            });

            // /org/bluez/hci0 (Adapter1)
            w.align(8);
            w.put_obj_path(&self.adapter.path);
            w.put_array(8, |w| {
                w.align(8);
                w.put_str(BLUEZ_ADAPTER_IFACE);
                self.write_adapter_props(w);
            });

            // /org/bluez/hci0/dev_XX_XX_XX_XX_XX_XX (Device1 + optional Battery1)
            for dev in self.devices.values() {
                let path = dev.object_path(&self.adapter.path);
                w.align(8);
                w.put_obj_path(&path);
                w.put_array(8, |w| {
                    w.align(8);
                    w.put_str(BLUEZ_DEVICE_IFACE);
                    self.write_device_props(w, dev);
                    if let Some(pct) = dev.battery_percentage {
                        w.align(8);
                        w.put_str(BLUEZ_BATTERY_IFACE);
                        Self::write_battery_props(w, pct);
                    }
                });
            }
        });
    }

    fn introspect_xml(&self, path: &str) -> String {
        match path {
            BLUEZ_ROOT_PATH => format!(
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="{DBUS_OBJMGR_IFACE}">
    <method name="GetManagedObjects"><arg name="objects" type="a{{oa{{sa{{sv}}}}}}" direction="out"/></method>
  </interface>
  <node name="org"/>
</node>"#
            ),
            BLUEZ_MANAGER_PATH => format!(
                r#"<node>
  <interface name="{BLUEZ_AGENT_MANAGER_IFACE}">
    <method name="RegisterAgent"><arg name="agent" type="o" direction="in"/><arg name="capability" type="s" direction="in"/></method>
    <method name="UnregisterAgent"><arg name="agent" type="o" direction="in"/></method>
    <method name="RequestDefaultAgent"><arg name="agent" type="o" direction="in"/></method>
  </interface>
  <interface name="{BLUEZ_PROFILE_MANAGER_IFACE}">
    <method name="RegisterProfile"><arg name="profile" type="o" direction="in"/><arg name="UUID" type="s" direction="in"/><arg name="options" type="a{{sv}}" direction="in"/></method>
    <method name="UnregisterProfile"><arg name="profile" type="o" direction="in"/></method>
  </interface>
  <node name="hci0"/>
</node>"#
            ),
            p if p == self.adapter.path => format!(
                r#"<node>
  <interface name="{BLUEZ_ADAPTER_IFACE}">
    <method name="StartDiscovery"/>
    <method name="StopDiscovery"/>
    <method name="RemoveDevice"><arg name="device" type="o" direction="in"/></method>
    <property name="Address" type="s" access="read"/>
    <property name="Powered" type="b" access="readwrite"/>
    <property name="PowerState" type="s" access="read"/>
    <property name="Discovering" type="b" access="read"/>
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

    fn sig_adapter_props_changed(&mut self) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(BLUEZ_ADAPTER_IFACE);
        self.write_adapter_props(&mut w);
        w.put_array(4, |_| {});
        let path = self.adapter.path.clone();
        self.make_signal(
            &path,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            "sa{sv}as",
            w.finish(),
        )
    }

    fn sig_device_props_changed(&mut self, dev: &BtDeviceInfo) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(BLUEZ_DEVICE_IFACE);
        self.write_device_props(&mut w, dev);
        w.put_array(4, |_| {});
        let path = dev.object_path(&self.adapter.path);
        self.make_signal(
            &path,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            "sa{sv}as",
            w.finish(),
        )
    }

    fn sig_battery_props_changed(&mut self, path: &str, percentage: u8) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(BLUEZ_BATTERY_IFACE);
        Self::write_battery_props(&mut w, percentage);
        w.put_array(4, |_| {});
        self.make_signal(
            path,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            "sa{sv}as",
            w.finish(),
        )
    }

    fn sig_interfaces_added_device(&mut self, dev: &BtDeviceInfo) -> DbusMessage {
        let path = dev.object_path(&self.adapter.path);
        let mut w = DbusWriter::new_le();
        w.put_obj_path(&path);
        w.put_array(8, |w| {
            w.align(8);
            w.put_str(BLUEZ_DEVICE_IFACE);
            self.write_device_props(w, dev);
            if let Some(pct) = dev.battery_percentage {
                w.align(8);
                w.put_str(BLUEZ_BATTERY_IFACE);
                Self::write_battery_props(w, pct);
            }
        });
        self.make_signal(
            BLUEZ_ROOT_PATH,
            DBUS_OBJMGR_IFACE,
            "InterfacesAdded",
            "oa{sa{sv}}",
            w.finish(),
        )
    }

    fn sig_interfaces_added_battery(&mut self, dev: &BtDeviceInfo) -> DbusMessage {
        let path = dev.object_path(&self.adapter.path);
        let pct = dev.battery_percentage.unwrap_or(0);
        let mut w = DbusWriter::new_le();
        w.put_obj_path(&path);
        w.put_array(8, |w| {
            w.align(8);
            w.put_str(BLUEZ_BATTERY_IFACE);
            Self::write_battery_props(w, pct);
        });
        self.make_signal(
            BLUEZ_ROOT_PATH,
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
            BLUEZ_ROOT_PATH,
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
    fn cod_to_icon_and_a2dp_sink_uuids() {
        assert_eq!(cod_to_icon(0x240418, 0), "audio-headphones");
        assert_eq!(cod_to_icon(0x240404, 0), "audio-headset");
        assert_eq!(cod_to_icon(0x240414, 0), "audio-card");
        assert_eq!(cod_to_icon(0x002580, 0), "input-mouse");
        assert_eq!(cod_to_icon(0x002540, 0), "input-keyboard");
        assert_eq!(cod_to_icon(0x002508, 0), "input-gaming");
        assert_eq!(cod_to_icon(0x00010c, 0), "computer");
        assert_eq!(cod_to_icon(0x00020c, 0), "phone");
        assert_eq!(cod_to_icon(0, 0x0941), "audio-headphones");
        assert_eq!(cod_to_icon(0, 0x03c2), "input-mouse");

        let audio_uuids = cod_default_uuids(0x240418);
        assert!(audio_uuids.iter().any(|u| u == UUID_A2DP_SINK));
        assert!(audio_uuids.iter().any(|u| u == UUID_HANDSFREE));
    }

    #[test]
    fn object_manager_returns_adapter_devices_and_battery1() {
        let backend = Arc::new(MockBluetoothBackend::with_sample_devices());
        let mut svc = BluezService::new(backend);

        let req = DbusMessage::method_call(
            1,
            BLUEZ_ROOT_PATH,
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        let raw_out = svc.handle_raw(&req.encode()).unwrap();
        let reply = DbusMessage::decode(&raw_out[0]).unwrap();
        assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply.signature.as_deref(), Some("a{oa{sa{sv}}}"));

        let mut r = DbusReader::new(&reply.body, reply.endian);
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

        let manager_obj = objects.iter().find(|(p, _)| p == BLUEZ_MANAGER_PATH).unwrap();
        let (_, agent_mgr_props) = manager_obj
            .1
            .iter()
            .find(|(i, _)| i == BLUEZ_AGENT_MANAGER_IFACE)
            .unwrap();
        assert_eq!(agent_mgr_props, &DbusVal::Dict(BTreeMap::new()));
        let (_, profile_mgr_props) = manager_obj
            .1
            .iter()
            .find(|(i, _)| i == BLUEZ_PROFILE_MANAGER_IFACE)
            .unwrap();
        assert_eq!(profile_mgr_props, &DbusVal::Dict(BTreeMap::new()));

        let adapter_obj = objects.iter().find(|(p, _)| p == BLUEZ_ADAPTER_PATH).unwrap();
        assert!(adapter_obj.1.iter().any(|(i, _)| i == BLUEZ_ADAPTER_IFACE));

        let airpods_path = device_object_path(BLUEZ_ADAPTER_PATH, "AA:BB:CC:DD:EE:01");
        let airpods_obj = objects.iter().find(|(p, _)| p == &airpods_path).unwrap();
        assert!(airpods_obj.1.iter().any(|(i, _)| i == BLUEZ_DEVICE_IFACE));
        let (_, bat_props) = airpods_obj
            .1
            .iter()
            .find(|(i, _)| i == BLUEZ_BATTERY_IFACE)
            .unwrap();
        match bat_props {
            DbusVal::Dict(m) => assert_eq!(m.get("Percentage"), Some(&DbusVal::Byte(85))),
            other => panic!("expected dict, got {other:?}"),
        }
    }

    #[test]
    fn discovery_pair_connect_disconnect_and_agent_manager() {
        let backend = Arc::new(MockBluetoothBackend::with_sample_devices());
        let mut svc = BluezService::new(Arc::clone(&backend));

        // 1. RegisterAgent + RequestDefaultAgent
        let mut reg_w = DbusWriter::new_le();
        reg_w.put_obj_path("/org/gnome/bluetooth/agent");
        reg_w.put_str("DisplayYesNo");
        let reg_req = DbusMessage::method_call(
            2,
            BLUEZ_MANAGER_PATH,
            BLUEZ_AGENT_MANAGER_IFACE,
            "RegisterAgent",
            Some("os"),
            reg_w.finish(),
        );
        assert_eq!(svc.handle_message(&reg_req)[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(svc.default_agent(), Some("/org/gnome/bluetooth/agent"));

        // 2. StartDiscovery discovers nearby WH-1000XM5 and emits InterfacesAdded.
        let start_req = DbusMessage::method_call(
            3,
            BLUEZ_ADAPTER_PATH,
            BLUEZ_ADAPTER_IFACE,
            "StartDiscovery",
            None,
            vec![],
        );
        let start_out = svc.handle_message(&start_req);
        assert_eq!(start_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(svc.adapter().discovering);
        assert!(
            start_out
                .iter()
                .any(|m| m.member.as_deref() == Some("InterfacesAdded"))
        );

        let xm5_path = device_object_path(BLUEZ_ADAPTER_PATH, "11:22:33:44:55:66");
        assert!(svc.devices().contains_key("11:22:33:44:55:66"));

        // 3. Pair + Connect + Disconnect
        let pair_req =
            DbusMessage::method_call(4, &xm5_path, BLUEZ_DEVICE_IFACE, "Pair", None, vec![]);
        assert_eq!(svc.handle_message(&pair_req)[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(svc.devices().get("11:22:33:44:55:66").unwrap().paired);

        let conn_req =
            DbusMessage::method_call(5, &xm5_path, BLUEZ_DEVICE_IFACE, "Connect", None, vec![]);
        let conn_out = svc.handle_message(&conn_req);
        assert_eq!(conn_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(svc.devices().get("11:22:33:44:55:66").unwrap().connected);

        let disc_req = DbusMessage::method_call(
            6,
            &xm5_path,
            BLUEZ_DEVICE_IFACE,
            "Disconnect",
            None,
            vec![],
        );
        assert_eq!(svc.handle_message(&disc_req)[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(!svc.devices().get("11:22:33:44:55:66").unwrap().connected);

        // 4. StopDiscovery
        let stop_req = DbusMessage::method_call(
            7,
            BLUEZ_ADAPTER_PATH,
            BLUEZ_ADAPTER_IFACE,
            "StopDiscovery",
            None,
            vec![],
        );
        assert_eq!(svc.handle_message(&stop_req)[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(!svc.adapter().discovering);
    }

    #[test]
    fn battery1_percentage_updates_and_readonly_power_fallback() {
        let backend = Arc::new(MockBluetoothBackend::with_sample_devices());
        let mut svc = BluezService::new(Arc::clone(&backend));

        // Subscribe and inject battery percentage change for AirPods Pro.
        let (tx, rx) = mpsc::channel();
        let _guard = backend.start_observing(tx).unwrap();
        backend.inject_battery_update("AA:BB:CC:DD:EE:01", Some(42));
        let evt = rx.recv().unwrap();
        let sigs = svc.handle_backend_event(evt);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].member.as_deref(), Some("PropertiesChanged"));

        // Verify Properties.Get on Battery1.Percentage returns 42.
        let airpods_path = device_object_path(BLUEZ_ADAPTER_PATH, "AA:BB:CC:DD:EE:01");
        let mut get_w = DbusWriter::new_le();
        get_w.put_str(BLUEZ_BATTERY_IFACE);
        get_w.put_str("Percentage");
        let get_req = DbusMessage::method_call(
            10,
            &airpods_path,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            get_w.finish(),
        );
        let get_out = svc.handle_message(&get_req);
        assert_eq!(get_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let mut r = DbusReader::new(&get_out[0].body, get_out[0].endian);
        assert_eq!(r.get_variant().unwrap(), DbusVal::Byte(42));

        // Graceful read-only fallback when IOBluetoothPreferenceSetControllerPowerState is absent.
        backend.set_power_control_supported(false);
        let mut set_w = DbusWriter::new_le();
        set_w.put_str(BLUEZ_ADAPTER_IFACE);
        set_w.put_str("Powered");
        set_w.put_variant_bool(false);
        let set_req = DbusMessage::method_call(
            11,
            BLUEZ_ADAPTER_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_w.finish(),
        );
        let set_out = svc.handle_message(&set_req);
        assert_eq!(set_out[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(set_out[0].error_name.as_deref(), Some(BLUEZ_ERR_NOT_SUPPORTED));
        assert!(svc.adapter().powered);
    }

    const TSNEO_SP_BLUETOOTH_JSON: &str = r#"{
  "SPBluetoothDataType" : [
    {
      "controller_properties" : {
        "controller_address" : "7C:D1:AD:55:D2:6A",
        "controller_chipset" : "MTK_7932",
        "controller_discoverable" : "attrib_off",
        "controller_state" : "attrib_on",
        "controller_transport" : "PCIe"
      },
      "device_connected" : [
        {
          "WH-1000XM5" : {
            "device_address" : "AC:80:0A:11:22:33",
            "device_batteryLevelMain" : "100%",
            "device_minorType" : "Headset",
            "device_rssi" : -47,
            "device_services" : "0x980019 < HFP AVRCP A2DP HID ACL >"
          }
        }
      ],
      "device_not_connected" : [
        {
          "sirati graphene" : {
            "device_address" : "AA:BB:CC:12:34:56",
            "device_minorType" : "Mobile Phone"
          }
        }
      ]
    }
  ]
}"#;

    #[test]
    fn sp_bluetooth_json_parses_tsneo_controller_connected_headset_and_paired_phone() {
        let snap = parse_sp_bluetooth_json(TSNEO_SP_BLUETOOTH_JSON).unwrap();
        assert!(snap.adapter.powered);
        assert_eq!(snap.adapter.address, "7C:D1:AD:55:D2:6A");
        assert_eq!(snap.adapter.name, "MTK_7932");
        assert!(!snap.adapter.discoverable);
        assert_eq!(snap.devices.len(), 2);

        let xm5 = snap
            .devices
            .iter()
            .find(|d| d.name == "WH-1000XM5")
            .unwrap();
        assert_eq!(xm5.address, "AC:80:0A:11:22:33");
        assert!(xm5.connected);
        assert!(xm5.paired);
        assert!(xm5.trusted);
        assert_eq!(xm5.icon, "audio-headset");
        assert_eq!(xm5.battery_percentage, Some(100));
        assert_eq!(xm5.rssi, Some(-47));
        let uuids = xm5.effective_uuids();
        assert!(uuids.iter().any(|u| u == UUID_A2DP_SINK));
        assert!(uuids.iter().any(|u| u == UUID_HANDSFREE));
        assert!(uuids.iter().any(|u| u == UUID_AVRCP_REMOTE));
        assert!(uuids.iter().any(|u| u == UUID_HID));
        assert!(uuids.iter().any(|u| u == UUID_BATTERY_SERVICE));

        let phone = snap
            .devices
            .iter()
            .find(|d| d.name == "sirati graphene")
            .unwrap();
        assert_eq!(phone.address, "AA:BB:CC:12:34:56");
        assert!(!phone.connected);
        assert!(phone.paired);
        assert!(phone.trusted);
        assert_eq!(phone.icon, "phone");
        assert_eq!(phone.battery_percentage, None);
    }

    #[test]
    fn merge_bt_snapshots_recovers_from_uninitialized_iobluetooth_and_respects_pending_power() {
        let profiler = parse_sp_bluetooth_json(TSNEO_SP_BLUETOOTH_JSON).unwrap();
        // Simulate headless IOBluetooth returning uninitialized controller (Wave 49 symptom).
        let uninit_iobt = BtSnapshot {
            adapter: BtAdapterInfo {
                address: "00:00:00:00:00:00".to_string(),
                powered: false,
                power_control_supported: true,
                ..BtAdapterInfo::default()
            },
            devices: Vec::new(),
        };
        let mut nearby = BtDeviceInfo::new("DE:AD:BE:EF:00:01", "JBL Flip 6", 0x240414, 0);
        nearby.rssi = Some(-66);

        let merged = merge_bt_snapshots(Some(&uninit_iobt), Some(&profiler), &[nearby], None);
        assert!(merged.adapter.powered);
        assert_eq!(merged.adapter.address, "7C:D1:AD:55:D2:6A");
        assert_eq!(merged.adapter.name, "MTK_7932");
        assert_eq!(merged.devices.len(), 3);
        assert!(merged.devices.iter().any(|d| d.name == "WH-1000XM5" && d.connected));
        assert!(merged.devices.iter().any(|d| d.name == "sirati graphene" && d.paired));
        assert!(merged.devices.iter().any(|d| d.name == "JBL Flip 6" && !d.paired));

        // During a user power-off transition, pending_power=Some(false) prevents snapping back to true.
        let turning_off =
            merge_bt_snapshots(Some(&uninit_iobt), Some(&profiler), &[], Some(false));
        assert!(!turning_off.adapter.powered);
        assert!(turning_off.devices.iter().all(|d| !d.connected));
    }

    #[test]
    fn bluez_service_exposes_profiler_devices_and_toggles_power_without_inversion() {
        let snap = parse_sp_bluetooth_json(TSNEO_SP_BLUETOOTH_JSON).unwrap();
        let backend = Arc::new(MockBluetoothBackend::new(snap.adapter, snap.devices));
        let mut svc = BluezService::new(Arc::clone(&backend));

        // 1. GetManagedObjects exposes Powered=true, real MAC, WH-1000XM5 (Device1+Battery1), and sirati graphene.
        let om_req = DbusMessage::method_call(
            1,
            BLUEZ_ROOT_PATH,
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        let raw_out = svc.handle_raw(&om_req.encode()).unwrap();
        let reply = DbusMessage::decode(&raw_out[0]).unwrap();
        let mut r = DbusReader::new(&reply.body, reply.endian);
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

        let adapter_props = objects
            .iter()
            .find(|(p, _)| p == BLUEZ_ADAPTER_PATH)
            .unwrap()
            .1
            .iter()
            .find(|(i, _)| i == BLUEZ_ADAPTER_IFACE)
            .unwrap();
        match &adapter_props.1 {
            DbusVal::Dict(m) => {
                assert_eq!(m.get("Powered"), Some(&DbusVal::Bool(true)));
                assert_eq!(
                    m.get("Address"),
                    Some(&DbusVal::Str("7C:D1:AD:55:D2:6A".to_string()))
                );
            }
            other => panic!("expected adapter dict, got {other:?}"),
        }

        let xm5_path = device_object_path(BLUEZ_ADAPTER_PATH, "AC:80:0A:11:22:33");
        let xm5_ifaces = &objects.iter().find(|(p, _)| p == &xm5_path).unwrap().1;
        match &xm5_ifaces.iter().find(|(i, _)| i == BLUEZ_DEVICE_IFACE).unwrap().1 {
            DbusVal::Dict(m) => {
                assert_eq!(m.get("Name"), Some(&DbusVal::Str("WH-1000XM5".to_string())));
                assert_eq!(m.get("Connected"), Some(&DbusVal::Bool(true)));
                assert_eq!(m.get("Paired"), Some(&DbusVal::Bool(true)));
                assert_eq!(m.get("Icon"), Some(&DbusVal::Str("audio-headset".to_string())));
            }
            other => panic!("expected xm5 device dict, got {other:?}"),
        }
        match &xm5_ifaces.iter().find(|(i, _)| i == BLUEZ_BATTERY_IFACE).unwrap().1 {
            DbusVal::Dict(m) => assert_eq!(m.get("Percentage"), Some(&DbusVal::Byte(100))),
            other => panic!("expected xm5 battery dict, got {other:?}"),
        }

        let phone_path = device_object_path(BLUEZ_ADAPTER_PATH, "AA:BB:CC:12:34:56");
        let phone_ifaces = &objects.iter().find(|(p, _)| p == &phone_path).unwrap().1;
        match &phone_ifaces.iter().find(|(i, _)| i == BLUEZ_DEVICE_IFACE).unwrap().1 {
            DbusVal::Dict(m) => {
                assert_eq!(
                    m.get("Name"),
                    Some(&DbusVal::Str("sirati graphene".to_string()))
                );
                assert_eq!(m.get("Connected"), Some(&DbusVal::Bool(false)));
                assert_eq!(m.get("Paired"), Some(&DbusVal::Bool(true)));
                assert_eq!(m.get("Icon"), Some(&DbusVal::Str("phone".to_string())));
            }
            other => panic!("expected phone device dict, got {other:?}"),
        }

        // 2. Single click OFF toggles Powered -> false immediately (no double-click needed).
        let mut off_w = DbusWriter::new_le();
        off_w.put_str(BLUEZ_ADAPTER_IFACE);
        off_w.put_str("Powered");
        off_w.put_variant_bool(false);
        let off_req = DbusMessage::method_call(
            2,
            BLUEZ_ADAPTER_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            off_w.finish(),
        );
        let off_out = svc.handle_message(&off_req);
        assert_eq!(off_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(!svc.adapter().powered);
        assert!(
            off_out
                .iter()
                .any(|m| m.member.as_deref() == Some("PropertiesChanged"))
        );

        // 3. Single click ON toggles Powered -> true cleanly.
        let mut on_w = DbusWriter::new_le();
        on_w.put_str(BLUEZ_ADAPTER_IFACE);
        on_w.put_str("Powered");
        on_w.put_variant_bool(true);
        let on_req = DbusMessage::method_call(
            3,
            BLUEZ_ADAPTER_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            on_w.finish(),
        );
        let on_out = svc.handle_message(&on_req);
        assert_eq!(on_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(svc.adapter().powered);
    }

    #[test]
    fn profile_manager_and_agent_manager_on_bluez_root_support_bluezqt() {
        let backend = Arc::new(MockBluetoothBackend::with_sample_devices());
        let mut svc = BluezService::new(backend);

        // RegisterProfile(o, s, a{sv}) succeeds as a no-op.
        let mut reg_prof = DbusWriter::new_le();
        reg_prof.put_obj_path("/org/kde/bluezqt/profile");
        reg_prof.put_str(UUID_A2DP_SINK);
        reg_prof.put_array(8, |w| {
            w.put_dict_entry_sv("Name", |w| w.put_variant_str("BluezQt Profile"));
        });
        let reg_prof_req = DbusMessage::method_call(
            1,
            BLUEZ_MANAGER_PATH,
            BLUEZ_PROFILE_MANAGER_IFACE,
            "RegisterProfile",
            Some("osa{sv}"),
            reg_prof.finish(),
        );
        assert_eq!(
            svc.handle_message(&reg_prof_req)[0].msg_type,
            MSG_TYPE_METHOD_RETURN
        );

        // UnregisterProfile(o) succeeds as a no-op.
        let mut unreg_prof = DbusWriter::new_le();
        unreg_prof.put_obj_path("/org/kde/bluezqt/profile");
        let unreg_prof_req = DbusMessage::method_call(
            2,
            BLUEZ_MANAGER_PATH,
            BLUEZ_PROFILE_MANAGER_IFACE,
            "UnregisterProfile",
            Some("o"),
            unreg_prof.finish(),
        );
        assert_eq!(
            svc.handle_message(&unreg_prof_req)[0].msg_type,
            MSG_TYPE_METHOD_RETURN
        );

        // AgentManager1 RegisterAgent / RequestDefaultAgent / UnregisterAgent succeed cleanly.
        let mut reg_agent = DbusWriter::new_le();
        reg_agent.put_obj_path("/modules/bluedevil/Agent");
        reg_agent.put_str("DisplayYesNo");
        let reg_agent_req = DbusMessage::method_call(
            3,
            BLUEZ_MANAGER_PATH,
            BLUEZ_AGENT_MANAGER_IFACE,
            "RegisterAgent",
            Some("os"),
            reg_agent.finish(),
        );
        assert_eq!(
            svc.handle_message(&reg_agent_req)[0].msg_type,
            MSG_TYPE_METHOD_RETURN
        );

        let mut def_agent = DbusWriter::new_le();
        def_agent.put_obj_path("/modules/bluedevil/Agent");
        let def_agent_req = DbusMessage::method_call(
            4,
            BLUEZ_MANAGER_PATH,
            BLUEZ_AGENT_MANAGER_IFACE,
            "RequestDefaultAgent",
            Some("o"),
            def_agent.finish(),
        );
        assert_eq!(
            svc.handle_message(&def_agent_req)[0].msg_type,
            MSG_TYPE_METHOD_RETURN
        );

        let mut unreg_agent = DbusWriter::new_le();
        unreg_agent.put_obj_path("/modules/bluedevil/Agent");
        let unreg_agent_req = DbusMessage::method_call(
            5,
            BLUEZ_MANAGER_PATH,
            BLUEZ_AGENT_MANAGER_IFACE,
            "UnregisterAgent",
            Some("o"),
            unreg_agent.finish(),
        );
        assert_eq!(
            svc.handle_message(&unreg_agent_req)[0].msg_type,
            MSG_TYPE_METHOD_RETURN
        );

        // Properties.GetAll on /org/bluez returns empty dicts for both manager interfaces.
        for iface in [BLUEZ_AGENT_MANAGER_IFACE, BLUEZ_PROFILE_MANAGER_IFACE] {
            let mut get_all = DbusWriter::new_le();
            get_all.put_str(iface);
            let req = DbusMessage::method_call(
                6,
                BLUEZ_MANAGER_PATH,
                DBUS_PROPS_IFACE,
                "GetAll",
                Some("s"),
                get_all.finish(),
            );
            let out = svc.handle_message(&req);
            assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
            let mut r = DbusReader::new(&out[0].body, out[0].endian);
            assert_eq!(r.get_typed("a{sv}").unwrap(), DbusVal::Dict(BTreeMap::new()));
        }

        // Introspect on /org/bluez advertises both AgentManager1 and ProfileManager1.
        let intro_req = DbusMessage::method_call(
            7,
            BLUEZ_MANAGER_PATH,
            DBUS_INTROSPECT_IFACE,
            "Introspect",
            None,
            vec![],
        );
        let intro_out = svc.handle_message(&intro_req);
        let mut r = DbusReader::new(&intro_out[0].body, intro_out[0].endian);
        let xml = r.get_str().unwrap();
        assert!(xml.contains(BLUEZ_AGENT_MANAGER_IFACE));
        assert!(xml.contains(BLUEZ_PROFILE_MANAGER_IFACE));
    }

    #[test]
    fn merge_bt_snapshots_preserves_profiler_connected_when_iobluetooth_reports_false() {
        let profiler = parse_sp_bluetooth_json(TSNEO_SP_BLUETOOTH_JSON).unwrap();

        // Case 1: IOBluetooth is healthy (powered=true) and lists WH-1000XM5 from pairedDevices(),
        // but reports isConnected()==false while SPBluetoothDataType lists it under device_connected.
        let mut io_xm5 = BtDeviceInfo::new("AC:80:0A:11:22:33", "WH-1000XM5", 0x240404, 0);
        io_xm5.paired = true;
        io_xm5.bonded = true;
        io_xm5.trusted = true;
        io_xm5.connected = false;
        let io_healthy = BtSnapshot {
            adapter: BtAdapterInfo {
                address: "7C:D1:AD:55:D2:6A".to_string(),
                powered: true,
                power_control_supported: true,
                ..BtAdapterInfo::default()
            },
            devices: vec![io_xm5.clone()],
        };

        let merged = merge_bt_snapshots(Some(&io_healthy), Some(&profiler), &[], None);
        assert!(merged.adapter.powered);
        let xm5 = merged
            .devices
            .iter()
            .find(|d| d.address == "AC:80:0A:11:22:33")
            .unwrap();
        assert!(xm5.connected);
        assert!(xm5.paired);
        assert_eq!(xm5.battery_percentage, Some(100));

        // Case 2: IOBluetooth has cached pairedDevices() (non-empty) but reports powered=false
        // while SPBluetoothDataType reports controller_state=attrib_on with a connected device.
        let io_stale_power = BtSnapshot {
            adapter: BtAdapterInfo {
                address: "7C:D1:AD:55:D2:6A".to_string(),
                powered: false,
                power_control_supported: true,
                ..BtAdapterInfo::default()
            },
            devices: vec![io_xm5],
        };
        let merged_recovered =
            merge_bt_snapshots(Some(&io_stale_power), Some(&profiler), &[], None);
        assert!(merged_recovered.adapter.powered);
        let xm5_rec = merged_recovered
            .devices
            .iter()
            .find(|d| d.address == "AC:80:0A:11:22:33")
            .unwrap();
        assert!(xm5_rec.connected);
    }

    #[test]
    fn bluez_service_applies_async_snapshot_refresh_event_and_emits_signals() {
        let initial_adapter = BtAdapterInfo {
            address: "7C:D1:AD:55:D2:6A".to_string(),
            powered: true,
            ..BtAdapterInfo::default()
        };
        let backend = Arc::new(MockBluetoothBackend::new(initial_adapter, Vec::new()));
        let mut svc = BluezService::new(backend);
        assert!(svc.devices().is_empty());

        // Background system_profiler refresh arrives asynchronously via BtEvent::SnapshotRefreshed.
        let profiler = parse_sp_bluetooth_json(TSNEO_SP_BLUETOOTH_JSON).unwrap();
        let sigs = svc.handle_backend_event(BtEvent::SnapshotRefreshed(Box::new(profiler.clone())));
        assert!(
            sigs.iter()
                .any(|m| m.member.as_deref() == Some("InterfacesAdded")),
            "expected InterfacesAdded for newly discovered profiler devices"
        );
        let xm5 = svc.devices().get("AC:80:0A:11:22:33").unwrap();
        assert!(xm5.connected);
        assert_eq!(xm5.battery_percentage, Some(100));

        // Subsequent background refresh disconnects WH-1000XM5 and updates battery -> PropertiesChanged.
        let mut updated = profiler;
        for dev in &mut updated.devices {
            if dev.address == "AC:80:0A:11:22:33" {
                dev.connected = false;
                dev.battery_percentage = Some(80);
            }
        }
        let sigs2 = svc.handle_backend_event(BtEvent::SnapshotRefreshed(Box::new(updated)));
        assert!(
            sigs2
                .iter()
                .any(|m| m.member.as_deref() == Some("PropertiesChanged"))
        );
        let xm5_after = svc.devices().get("AC:80:0A:11:22:33").unwrap();
        assert!(!xm5_after.connected);
        assert_eq!(xm5_after.battery_percentage, Some(80));
    }

    #[test]
    fn connected_device_or_invalid_iobt_address_forces_adapter_powered_and_power_state_on() {
        // Case 1: invalid/empty IOBluetooth address (no BT TCC) with powered=false, while profiler has powered=true.
        let invalid_io = BtSnapshot {
            adapter: BtAdapterInfo {
                address: String::new(),
                powered: false,
                ..BtAdapterInfo::default()
            },
            devices: Vec::new(),
        };
        let profiler_only_power = BtSnapshot {
            adapter: BtAdapterInfo {
                address: "7C:D1:AD:55:D2:6A".to_string(),
                powered: true,
                ..BtAdapterInfo::default()
            },
            devices: Vec::new(),
        };
        let merged_invalid = merge_bt_snapshots(
            Some(&invalid_io),
            Some(&profiler_only_power),
            &[],
            None,
        );
        assert!(merged_invalid.adapter.powered);

        // Case 2: connected device (WH-1000XM5) forces powered=true even when both adapter flags say false.
        let mut xm5 = BtDeviceInfo::new("AC:80:0A:11:22:33", "WH-1000XM5", 0x240404, 0);
        xm5.paired = true;
        xm5.connected = true;
        let io_false_with_conn = BtSnapshot {
            adapter: BtAdapterInfo {
                address: "7C:D1:AD:55:D2:6A".to_string(),
                powered: false,
                ..BtAdapterInfo::default()
            },
            devices: vec![xm5],
        };
        let merged_conn = merge_bt_snapshots(Some(&io_false_with_conn), None, &[], None);
        assert!(merged_conn.adapter.powered);
        assert!(merged_conn.devices[0].connected);

        // Case 3: Adapter1 exposes PowerState ("on" when powered, "off" when off).
        let backend = Arc::new(MockBluetoothBackend::new(
            merged_conn.adapter,
            merged_conn.devices,
        ));
        let mut svc = BluezService::new(backend);
        let get_prop = |svc: &mut BluezService<MockBluetoothBackend>, serial: u32, prop: &str| {
            let mut w = DbusWriter::new_le();
            w.put_str(BLUEZ_ADAPTER_IFACE);
            w.put_str(prop);
            let req = DbusMessage::method_call(
                serial,
                BLUEZ_ADAPTER_PATH,
                DBUS_PROPS_IFACE,
                "Get",
                Some("ss"),
                w.finish(),
            );
            let rep = &svc.handle_message(&req)[0];
            assert_eq!(rep.msg_type, MSG_TYPE_METHOD_RETURN);
            let mut r = DbusReader::new(&rep.body, rep.endian);
            r.get_variant().unwrap()
        };

        assert_eq!(get_prop(&mut svc, 1, "Powered"), DbusVal::Bool(true));
        assert_eq!(
            get_prop(&mut svc, 2, "PowerState"),
            DbusVal::Str("on".to_string())
        );

        let mut off_w = DbusWriter::new_le();
        off_w.put_str(BLUEZ_ADAPTER_IFACE);
        off_w.put_str("Powered");
        off_w.put_variant_bool(false);
        let off_req = DbusMessage::method_call(
            3,
            BLUEZ_ADAPTER_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            off_w.finish(),
        );
        assert_eq!(svc.handle_message(&off_req)[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(get_prop(&mut svc, 4, "Powered"), DbusVal::Bool(false));
        assert_eq!(
            get_prop(&mut svc, 5, "PowerState"),
            DbusVal::Str("off".to_string())
        );
    }

    #[test]
    fn bluez_properties_set_powered_toggles_backend_and_emits_signal() {
        let backend = Arc::new(MockBluetoothBackend::with_sample_devices());
        let mut svc = BluezService::new(Arc::clone(&backend));

        let get_adapter_prop =
            |svc: &mut BluezService<MockBluetoothBackend>, serial: u32, prop: &str| {
                let mut w = DbusWriter::new_le();
                w.put_str(BLUEZ_ADAPTER_IFACE);
                w.put_str(prop);
                let req = DbusMessage::method_call(
                    serial,
                    BLUEZ_ADAPTER_PATH,
                    DBUS_PROPS_IFACE,
                    "Get",
                    Some("ss"),
                    w.finish(),
                );
                let out = svc.handle_message(&req);
                assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
                let mut r = DbusReader::new(&out[0].body, out[0].endian);
                r.get_variant().expect("decode adapter property variant")
            };

        let find_adapter_props_changed = |msgs: &[DbusMessage]| -> BTreeMap<String, DbusVal> {
            let sig = msgs
                .iter()
                .find(|m| {
                    m.msg_type == MSG_TYPE_SIGNAL
                        && m.path.as_deref() == Some(BLUEZ_ADAPTER_PATH)
                        && m.interface.as_deref() == Some(DBUS_PROPS_IFACE)
                        && m.member.as_deref() == Some("PropertiesChanged")
                })
                .expect("expected PropertiesChanged on /org/bluez/hci0");
            let mut r = DbusReader::new(&sig.body, sig.endian);
            assert_eq!(r.get_str().unwrap(), BLUEZ_ADAPTER_IFACE);
            match r.get_typed("a{sv}").unwrap() {
                DbusVal::Dict(map) => map,
                other => panic!("expected dict in Adapter1 PropertiesChanged, got {other:?}"),
            }
        };

        assert_eq!(
            get_adapter_prop(&mut svc, 1, "Powered"),
            DbusVal::Bool(true)
        );

        // Toggle Powered -> false.
        let mut off_w = DbusWriter::new_le();
        off_w.put_str(BLUEZ_ADAPTER_IFACE);
        off_w.put_str("Powered");
        off_w.put_variant_bool(false);
        let off_req = DbusMessage::method_call(
            2,
            BLUEZ_ADAPTER_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            off_w.finish(),
        );
        let off_out = svc.handle_message(&off_req);
        assert_eq!(off_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(backend.power_toggle_calls(), vec![false]);
        assert!(!backend.snapshot().adapter.powered);
        assert_eq!(
            get_adapter_prop(&mut svc, 3, "Powered"),
            DbusVal::Bool(false)
        );
        let off_changed = find_adapter_props_changed(&off_out);
        assert_eq!(off_changed.get("Powered"), Some(&DbusVal::Bool(false)));
        assert_eq!(
            off_changed.get("PowerState"),
            Some(&DbusVal::Str("off".to_string()))
        );

        // Toggle Powered -> true.
        let mut on_w = DbusWriter::new_le();
        on_w.put_str(BLUEZ_ADAPTER_IFACE);
        on_w.put_str("Powered");
        on_w.put_variant_bool(true);
        let on_req = DbusMessage::method_call(
            4,
            BLUEZ_ADAPTER_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            on_w.finish(),
        );
        let on_out = svc.handle_message(&on_req);
        assert_eq!(on_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(backend.power_toggle_calls(), vec![false, true]);
        assert!(backend.snapshot().adapter.powered);
        assert_eq!(
            get_adapter_prop(&mut svc, 5, "Powered"),
            DbusVal::Bool(true)
        );
        let on_changed = find_adapter_props_changed(&on_out);
        assert_eq!(on_changed.get("Powered"), Some(&DbusVal::Bool(true)));
        assert_eq!(
            on_changed.get("PowerState"),
            Some(&DbusVal::Str("on".to_string()))
        );

        // Non-boolean Powered value must return InvalidArgs without invoking backend.
        let mut bad_w = DbusWriter::new_le();
        bad_w.put_str(BLUEZ_ADAPTER_IFACE);
        bad_w.put_str("Powered");
        bad_w.put_variant_str("invalid");
        let bad_req = DbusMessage::method_call(
            6,
            BLUEZ_ADAPTER_PATH,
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
    fn start_discovery_when_unpowered_acknowledges_passively_without_setting_discovering() {
        let adapter = BtAdapterInfo {
            powered: false,
            discovering: false,
            ..BtAdapterInfo::default()
        };
        let backend = Arc::new(MockBluetoothBackend::new(adapter, Vec::new()));
        let mut svc = BluezService::new(Arc::clone(&backend));

        let start_req = DbusMessage::method_call(
            10,
            BLUEZ_ADAPTER_PATH,
            BLUEZ_ADAPTER_IFACE,
            "StartDiscovery",
            None,
            vec![],
        );
        let out = svc.handle_message(&start_req);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(!svc.adapter().powered);
        assert!(!svc.adapter().discovering);

        // Connect/Pair while unpowered must fast-fail with NotReady without hitting IOBluetooth.
        let mut dev = BtDeviceInfo::new("88:C9:E8:9F:AF:2A", "WH-1000XM5", 0x240404, 0);
        dev.paired = true;
        dev.trusted = true;
        let backend2 = Arc::new(MockBluetoothBackend::new(
            BtAdapterInfo {
                powered: false,
                ..BtAdapterInfo::default()
            },
            vec![dev],
        ));
        let mut svc2 = BluezService::new(backend2);
        let dev_path = device_object_path(BLUEZ_ADAPTER_PATH, "88:C9:E8:9F:AF:2A");
        for (serial, method) in [(11, "Connect"), (12, "ConnectProfile"), (13, "Pair")] {
            let req = DbusMessage::method_call(
                serial,
                &dev_path,
                BLUEZ_DEVICE_IFACE,
                method,
                None,
                vec![],
            );
            let reply = svc2.handle_message(&req);
            assert_eq!(reply[0].msg_type, MSG_TYPE_ERROR);
            assert_eq!(reply[0].error_name.as_deref(), Some(BLUEZ_ERR_NOT_READY));
        }
    }

    #[test]
    fn inquiry_cooldown_latches_failure_and_expires_after_window() {
        let cd = BtInquiryCooldown::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(!cd.is_active_at(t0));

        cd.record_failure_at(t0);
        assert!(cd.is_active_at(t0));
        assert!(cd.is_active_at(t0 + Duration::from_secs(59)));
        assert!(!cd.is_active_at(t0 + Duration::from_secs(60)));

        // Re-record and verify explicit clear resets cooldown immediately.
        cd.record_failure_at(t0);
        assert!(cd.is_active_at(t0 + Duration::from_secs(10)));
        cd.clear();
        assert!(!cd.is_active_at(t0 + Duration::from_secs(10)));
    }

    #[test]
    fn start_discovery_passive_ack_on_not_permitted_and_cooldown_prevents_1hz_storm() {
        use std::sync::atomic::AtomicUsize;

        struct NoTccBtBackend {
            adapter: BtAdapterInfo,
            cooldown: BtInquiryCooldown,
            inquiry_attempts: AtomicUsize,
        }

        impl BluetoothBackend for NoTccBtBackend {
            fn snapshot(&self) -> BtSnapshot {
                BtSnapshot {
                    adapter: self.adapter.clone(),
                    devices: Vec::new(),
                }
            }
            fn set_powered(&self, powered: bool) -> Result<bool, BtError> {
                Ok(powered)
            }
            fn start_discovery(&self) -> Result<(), BtError> {
                if self.cooldown.is_active() {
                    return Err(BtError::NotPermitted("cooldown active".to_string()));
                }
                self.inquiry_attempts.fetch_add(1, Ordering::SeqCst);
                self.cooldown.record_failure();
                Err(BtError::NotPermitted(
                    "IOBluetoothDeviceInquiry start failed: IOReturn -536870212".to_string(),
                ))
            }
            fn stop_discovery(&self) -> Result<(), BtError> {
                Ok(())
            }
            fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn remove_device(&self, address: &str) -> Result<(), BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn connect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn set_trusted(&self, address: &str, _trusted: bool) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn set_alias(&self, address: &str, _alias: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn start_observing(&self, _tx: mpsc::Sender<BtEvent>) -> Result<BtObserverGuard, BtError> {
                Ok(BtObserverGuard::noop())
            }
        }

        let backend = Arc::new(NoTccBtBackend {
            adapter: BtAdapterInfo {
                powered: true,
                discovering: false,
                ..BtAdapterInfo::default()
            },
            cooldown: BtInquiryCooldown::new(BT_INQUIRY_FAILURE_COOLDOWN),
            inquiry_attempts: AtomicUsize::new(0),
        });
        let mut svc = BluezService::new(Arc::clone(&backend));

        // Multiple StartDiscovery calls while powered ON without BT TCC must return
        // passive METHOD_RETURN (Discovering=false) and only touch inquiry once.
        for serial in 1..=5 {
            let req = DbusMessage::method_call(
                serial,
                BLUEZ_ADAPTER_PATH,
                BLUEZ_ADAPTER_IFACE,
                "StartDiscovery",
                None,
                vec![],
            );
            let out = svc.handle_message(&req);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
            assert!(!svc.adapter().discovering);
        }
        assert_eq!(backend.inquiry_attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn connect_on_already_connected_device_short_circuits_without_backend_call() {
        use std::sync::atomic::AtomicUsize;

        struct CountingConnectBackend {
            snap: BtSnapshot,
            connect_calls: AtomicUsize,
        }

        impl BluetoothBackend for CountingConnectBackend {
            fn snapshot(&self) -> BtSnapshot {
                self.snap.clone()
            }
            fn set_powered(&self, powered: bool) -> Result<bool, BtError> {
                Ok(powered)
            }
            fn start_discovery(&self) -> Result<(), BtError> {
                Ok(())
            }
            fn stop_discovery(&self) -> Result<(), BtError> {
                Ok(())
            }
            fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn remove_device(&self, address: &str) -> Result<(), BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn connect_device(&self, _address: &str) -> Result<BtDeviceInfo, BtError> {
                self.connect_calls.fetch_add(1, Ordering::SeqCst);
                Err(BtError::Failed(
                    "IOBluetoothDevice openConnection failed: IOReturn -536870212".to_string(),
                ))
            }
            fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn set_trusted(&self, address: &str, _trusted: bool) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn set_alias(&self, address: &str, _alias: &str) -> Result<BtDeviceInfo, BtError> {
                Err(BtError::DoesNotExist(address.to_string()))
            }
            fn start_observing(&self, _tx: mpsc::Sender<BtEvent>) -> Result<BtObserverGuard, BtError> {
                Ok(BtObserverGuard::noop())
            }
        }

        let mut xm5 = BtDeviceInfo::new("AC:80:0A:11:22:33", "WH-1000XM5", 0x240404, 0);
        xm5.paired = true;
        xm5.bonded = true;
        xm5.trusted = true;
        xm5.connected = true;
        let backend = Arc::new(CountingConnectBackend {
            snap: BtSnapshot {
                adapter: BtAdapterInfo {
                    powered: true,
                    ..BtAdapterInfo::default()
                },
                devices: vec![xm5],
            },
            connect_calls: AtomicUsize::new(0),
        });
        let mut svc = BluezService::new(Arc::clone(&backend));
        let dev_path = device_object_path(BLUEZ_ADAPTER_PATH, "AC:80:0A:11:22:33");

        for (serial, method) in [(1, "Connect"), (2, "ConnectProfile")] {
            let req = DbusMessage::method_call(
                serial,
                &dev_path,
                BLUEZ_DEVICE_IFACE,
                method,
                None,
                vec![],
            );
            let out = svc.handle_message(&req);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        }
        assert_eq!(backend.connect_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn apply_snapshot_suppresses_small_rssi_jitter_and_duplicate_events() {
        let mut xm5 = BtDeviceInfo::new("AC:80:0A:11:22:33", "WH-1000XM5", 0x240404, 0);
        xm5.paired = true;
        xm5.trusted = true;
        xm5.connected = true;
        xm5.rssi = Some(-47);
        xm5.battery_percentage = Some(90);

        let adapter = BtAdapterInfo {
            address: "7C:D1:AD:55:D2:6A".to_string(),
            powered: true,
            ..BtAdapterInfo::default()
        };
        let backend = Arc::new(MockBluetoothBackend::new(adapter.clone(), vec![xm5.clone()]));
        let mut svc = BluezService::new(backend);

        // 1. Small RSSI jitter (-47 -> -50, delta 3 < 6 dBm) emits 0 signals.
        let mut jitter = xm5.clone();
        jitter.rssi = Some(-50);
        let sigs_jitter = svc.handle_backend_event(BtEvent::SnapshotRefreshed(Box::new(BtSnapshot {
            adapter: adapter.clone(),
            devices: vec![jitter],
        })));
        assert!(sigs_jitter.is_empty());

        // 2. Identical AdapterChanged emits 0 signals.
        let sigs_adapter = svc.handle_backend_event(BtEvent::AdapterChanged(adapter.clone()));
        assert!(sigs_adapter.is_empty());

        // 3. Large RSSI jump (-47 -> -60, delta 13 >= 6 dBm) emits Device1 PropertiesChanged.
        let mut big_rssi = xm5.clone();
        big_rssi.rssi = Some(-60);
        let sigs_rssi = svc.handle_backend_event(BtEvent::SnapshotRefreshed(Box::new(BtSnapshot {
            adapter,
            devices: vec![big_rssi],
        })));
        assert_eq!(sigs_rssi.len(), 1);
        assert_eq!(sigs_rssi[0].member.as_deref(), Some("PropertiesChanged"));
    }

    #[test]
    fn connect_backoff_exponentially_delays_and_clears() {
        let backoff = BtConnectBackoff::new(
            BT_CONNECT_FAILURE_BASE_COOLDOWN,
            BT_CONNECT_FAILURE_MAX_COOLDOWN,
        );
        let t0 = Instant::now();
        let addr = "aa-bb-cc-dd-ee-01";
        let other = "11:22:33:44:55:66";
        let detail = "IOBluetoothDevice openConnection failed: IOReturn -536870212".to_string();

        assert!(backoff.is_active_at(addr, t0).is_none());

        // 1st failure -> 60s cooldown
        let d1 = backoff.record_failure_at(addr, detail.clone(), t0);
        assert_eq!(d1, Duration::from_secs(60));
        assert_eq!(backoff.is_active_at("AA:BB:CC:DD:EE:01", t0 + Duration::from_secs(59)), Some(detail.clone()));
        assert!(backoff.is_active_at(other, t0 + Duration::from_secs(1)).is_none());
        assert!(backoff.is_active_at(addr, t0 + Duration::from_secs(60)).is_none());

        // 2nd failure -> 120s, 3rd -> 240s, 4th -> capped at 300s
        let d2 = backoff.record_failure_at(addr, detail.clone(), t0 + Duration::from_secs(60));
        assert_eq!(d2, Duration::from_secs(120));
        let d3 = backoff.record_failure_at(addr, detail.clone(), t0 + Duration::from_secs(180));
        assert_eq!(d3, Duration::from_secs(240));
        let d4 = backoff.record_failure_at(addr, detail.clone(), t0 + Duration::from_secs(420));
        assert_eq!(d4, Duration::from_secs(300));

        // Clear resets streak back to base cooldown.
        backoff.clear(addr);
        assert!(backoff.is_active_at(addr, t0 + Duration::from_secs(421)).is_none());
        let d_reset = backoff.record_failure_at(addr, detail, t0 + Duration::from_secs(421));
        assert_eq!(d_reset, Duration::from_secs(60));

        backoff.clear_all();
        assert!(backoff.is_active_at(addr, t0 + Duration::from_secs(422)).is_none());
    }
}
