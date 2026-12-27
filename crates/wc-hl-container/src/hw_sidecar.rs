//! Peer-UID-authenticated Unix socket JSON-lines IPC between the plain CLI daemon
//! `wc-macos-hw-dbus` and the lightweight macOS `.app` TCC sidecar `wc-macos-hw-helper`
//! (`WaycomposeHardwareHelper.app`, `org.waycompose.hardware-helper`).
//!
//! Architecture:
//! - Security: `0600` Unix domain socket + `peer_uid(fd) == geteuid()` verified on both
//!   server accept and client connect (no cryptography, zero external crates).
//! - 0% idle CPU: the server sleeps in `poll_fds(..., -1)` and per-connection blocking
//!   `read_line`; CoreLocation updates run only while >=1 client is subscribed.
//! - Graceful fallback: [`SidecarWifiBackend`], [`SidecarBluetoothBackend`], and
//!   [`SidecarLocationBackend`] query the sidecar when connected and fall back transparently
//!   to their direct host/mock backends whenever the sidecar is unavailable.

use crate::hw_bluetooth::mini_json::{self, JsonValue};
use crate::hw_bluetooth::{
    BluetoothBackend, BtAdapterInfo, BtDeviceInfo, BtError, BtEvent, BtObserverGuard, BtSnapshot,
    merge_bt_snapshots,
};
use crate::hw_camera::{
    CAMERA_SHM_SLOTS, CameraDevice, CameraPixelFormat, CameraSessionInfo, CameraStartError,
    decode_camera_device_json, encode_camera_device_json,
};
use crate::hw_location::{LocationBackend, LocationError, LocationEvent, LocationFix};
use crate::hw_wifi::{
    AccessPointInfo, CwInterfaceReading, NetworkConnectivity, SavedProfile, WifiBackend, WifiError,
    WifiEvent, WifiObserverGuard, WifiSecurity, WifiState, channel_to_freq_mhz_with_band,
    is_redacted_wifi_value, is_synthetic_fallback_ssid, merge_scan_access_points, synthetic_bssid,
};
use crate::protocol::peer_uid;
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
#[cfg(target_os = "macos")]
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::fd::{AsFd, AsRawFd};
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "macos")]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use wc_unix_ipc::{PollEntry, poll_fds};

pub const HW_HELPER_BUNDLE_ID: &str = "org.waycompose.hardware-helper";
pub const HW_HELPER_SOCKET_ENV: &str = "WC_HW_HELPER_SOCKET";
pub const HW_HELPER_APP_ENV: &str = "WC_HW_HELPER_APP";
pub const DEFAULT_SIDECAR_SOCKET_NAME: &str = "hw-sidecar.sock";
pub const CAPTURE_RING_SLOTS: u32 = 3;
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
/// `CGEventSourceUserData` tag attached to synthetic events posted by
/// `wc-macos-window-bridge`'s `CGEventPostToPid` input router so `CGEventTap`
/// never loops on bridge-injected input.
pub const WC_BRIDGE_SYNTHETIC_EVENT_TAG: i64 = 0x5743_494E_5055_5431;
/// Bundle ID prefix for Waycompose host desktop face apps (`kwin`, `gnome`, `waycompose`).
pub const WAYCOMPOSE_FACE_BUNDLE_PREFIX: &str = "org.waycompose.hl-app.";

const CONNECT_RETRY_COOLDOWN: Duration = Duration::from_secs(2);
#[cfg(target_os = "macos")]
const APP_LAUNCH_COOLDOWN: Duration = Duration::from_secs(30);
const RPC_TIMEOUT: Duration = Duration::from_secs(2);
const SCAN_RPC_TIMEOUT: Duration = Duration::from_secs(12);
const PENDING_POWER_TTL: Duration = Duration::from_secs(10);
/// Short TTL cache for sidecar Wi-Fi and Bluetooth snapshots so bursts of D-Bus
/// `Properties.Get`/`GetAll` enumeration coalesce into a single IPC round-trip.
const SIDECAR_SNAPSHOT_CACHE_TTL: Duration = Duration::from_secs(2);
/// Hard cap on a single JSON-lines frame read over the sidecar Unix socket.
const MAX_SIDECAR_LINE_BYTES: usize = 1024 * 1024;

/// Error returned when a caller tries to quit a protected Waycompose process.
pub const PROTECTED_SYSTEM_APP_ERR: &str =
    "This is your window manager, display, and graphics stack. You cannot quit it.";

/// Returns `true` if `(bundle_id, name)` belongs to Waycompose itself or a
/// session-critical infrastructure daemon that must never be terminated via
/// `ax_quit_app` or the Task Manager.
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
            | "wc-hl-container-runner"
            | "wc-dsl-launch"
            | "wc-macos-session-services"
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

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> io::Result<usize> {
    out.clear();
    let mut raw = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if raw.len().saturating_add(take) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sidecar JSON line exceeds maximum length",
                ));
            }
            raw.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if raw.len().saturating_add(avail_len) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sidecar JSON line exceeds maximum length",
            ));
        }
        raw.extend_from_slice(available);
        reader.consume(avail_len);
    }
    let n = raw.len();
    let text = String::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 on sidecar line"))?;
    *out = text;
    Ok(n)
}

fn configure_sidecar_stream(stream: &UnixStream, write_timeout: Option<Duration>) {
    let _ = stream.set_write_timeout(write_timeout);
    #[cfg(target_os = "macos")]
    // SAFETY: `stream` is an open socket fd and `one` is a valid c_int.
    unsafe {
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

// -------------------------------------------------- JSON encoding helpers ---

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(opt: Option<&str>) -> String {
    match opt {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn json_f64(v: f64, fallback: f64) -> String {
    let clean = if v.is_finite() { v } else { fallback };
    format!("{clean}")
}

fn wifi_security_to_str(sec: WifiSecurity) -> &'static str {
    match sec {
        WifiSecurity::Open => "open",
        WifiSecurity::Wep => "wep",
        WifiSecurity::WpaPsk => "wpa_psk",
        WifiSecurity::Wpa2Psk => "wpa2_psk",
        WifiSecurity::Wpa3Sae => "wpa3_sae",
        WifiSecurity::Wpa2Wpa3Transition => "wpa2_wpa3",
        WifiSecurity::Enterprise => "enterprise",
    }
}

fn wifi_security_from_str(s: &str) -> WifiSecurity {
    match s {
        "open" => WifiSecurity::Open,
        "wep" => WifiSecurity::Wep,
        "wpa_psk" => WifiSecurity::WpaPsk,
        "wpa2_psk" => WifiSecurity::Wpa2Psk,
        "wpa3_sae" => WifiSecurity::Wpa3Sae,
        "wpa2_wpa3" => WifiSecurity::Wpa2Wpa3Transition,
        "enterprise" => WifiSecurity::Enterprise,
        _ => WifiSecurity::Wpa2Psk,
    }
}

fn encode_cw_reading_json(cw: &CwInterfaceReading) -> String {
    let band = match cw.channel_band {
        Some(b) => b.to_string(),
        None => "null".to_string(),
    };
    format!(
        "{{\"bsd_name\":{},\"hw_address\":{},\"power_on\":{},\"service_active\":{},\"interface_mode\":{},\"has_wlan_channel\":{},\"channel\":{},\"channel_band\":{},\"ssid\":{},\"bssid\":{},\"rssi_dbm\":{},\"bitrate_kbps\":{},\"security\":{}}}",
        json_opt_str(cw.bsd_name.as_deref()),
        json_escape(&cw.hw_address),
        cw.power_on,
        cw.service_active,
        cw.interface_mode,
        cw.has_wlan_channel,
        cw.channel,
        band,
        json_opt_str(cw.ssid.as_deref()),
        json_opt_str(cw.bssid.as_deref()),
        cw.rssi_dbm,
        cw.bitrate_kbps,
        json_escape(wifi_security_to_str(cw.security)),
    )
}

fn decode_cw_reading_json(val: &JsonValue) -> Option<CwInterfaceReading> {
    Some(CwInterfaceReading {
        bsd_name: val
            .get("bsd_name")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        hw_address: val
            .get("hw_address")
            .and_then(JsonValue::as_str)
            .unwrap_or("00:00:00:00:00:00")
            .to_string(),
        power_on: val
            .get("power_on")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        service_active: val
            .get("service_active")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        interface_mode: val
            .get("interface_mode")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0) as isize,
        has_wlan_channel: val
            .get("has_wlan_channel")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        channel: val.get("channel").and_then(JsonValue::as_i64).unwrap_or(0),
        channel_band: val
            .get("channel_band")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u8::try_from(v).ok()),
        ssid: val
            .get("ssid")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        bssid: val
            .get("bssid")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        rssi_dbm: val
            .get("rssi_dbm")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0) as i32,
        bitrate_kbps: val
            .get("bitrate_kbps")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        security: val
            .get("security")
            .and_then(JsonValue::as_str)
            .map(wifi_security_from_str)
            .unwrap_or(WifiSecurity::Open),
    })
}

fn encode_ap_json(ap: &AccessPointInfo) -> String {
    format!(
        "{{\"ssid\":{},\"bssid\":{},\"rssi_dbm\":{},\"frequency_mhz\":{},\"max_bitrate_kbps\":{},\"security\":{}}}",
        json_escape(&ap.ssid),
        json_escape(&ap.bssid),
        ap.rssi_dbm,
        ap.frequency_mhz,
        ap.max_bitrate_kbps,
        json_escape(wifi_security_to_str(ap.security)),
    )
}

fn decode_ap_json(val: &JsonValue) -> Option<AccessPointInfo> {
    let ssid = val.get("ssid")?.as_str()?;
    let bssid = val.get("bssid")?.as_str()?;
    let rssi_dbm = val.get("rssi_dbm").and_then(JsonValue::as_i64).unwrap_or(-70) as i32;
    let freq = val
        .get("frequency_mhz")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(2412);
    let bitrate = val
        .get("max_bitrate_kbps")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(54_000);
    let sec = val
        .get("security")
        .and_then(JsonValue::as_str)
        .map(wifi_security_from_str)
        .unwrap_or(WifiSecurity::Wpa2Psk);
    Some(AccessPointInfo::new(ssid, bssid, rssi_dbm, freq, bitrate, sec))
}

fn encode_bt_snapshot_json(snap: &BtSnapshot) -> String {
    let a = &snap.adapter;
    let adapter_json = format!(
        "{{\"address\":{},\"name\":{},\"alias\":{},\"class\":{},\"powered\":{},\"power_control_supported\":{},\"discoverable\":{},\"discovering\":{}}}",
        json_escape(&a.address),
        json_escape(&a.name),
        json_escape(&a.alias),
        a.class,
        a.powered,
        a.power_control_supported,
        a.discoverable,
        a.discovering,
    );
    let mut devs = String::from("[");
    for (idx, d) in snap.devices.iter().enumerate() {
        if idx > 0 {
            devs.push(',');
        }
        let rssi = match d.rssi {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let batt = match d.battery_percentage {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let mut uuids = String::from("[");
        for (ui, u) in d.uuids.iter().enumerate() {
            if ui > 0 {
                uuids.push(',');
            }
            uuids.push_str(&json_escape(u));
        }
        uuids.push(']');
        let _ = write!(
            devs,
            "{{\"address\":{},\"name\":{},\"alias\":{},\"class\":{},\"appearance\":{},\"paired\":{},\"bonded\":{},\"trusted\":{},\"blocked\":{},\"connected\":{},\"rssi\":{},\"battery\":{},\"uuids\":{}}}",
            json_escape(&d.address),
            json_escape(&d.name),
            json_escape(&d.alias),
            d.class,
            d.appearance,
            d.paired,
            d.bonded,
            d.trusted,
            d.blocked,
            d.connected,
            rssi,
            batt,
            uuids,
        );
    }
    devs.push(']');
    format!("{{\"ok\":true,\"adapter\":{adapter_json},\"devices\":{devs}}}")
}

fn decode_bt_snapshot_json(val: &JsonValue) -> Option<BtSnapshot> {
    let a = val.get("adapter")?;
    let mut adapter = BtAdapterInfo::default();
    if let Some(addr) = a.get("address").and_then(JsonValue::as_str) {
        adapter.address = addr.to_string();
    }
    if let Some(name) = a.get("name").and_then(JsonValue::as_str) {
        adapter.name = name.to_string();
    }
    if let Some(alias) = a.get("alias").and_then(JsonValue::as_str) {
        adapter.alias = alias.to_string();
    }
    if let Some(cls) = a
        .get("class")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
    {
        adapter.class = cls;
    }
    if let Some(pwr) = a.get("powered").and_then(JsonValue::as_bool) {
        adapter.powered = pwr;
    }
    if let Some(pcs) = a
        .get("power_control_supported")
        .and_then(JsonValue::as_bool)
    {
        adapter.power_control_supported = pcs;
    }
    if let Some(disc) = a.get("discoverable").and_then(JsonValue::as_bool) {
        adapter.discoverable = disc;
    }
    if let Some(discing) = a.get("discovering").and_then(JsonValue::as_bool) {
        adapter.discovering = discing;
    }

    let mut devices = Vec::new();
    if let Some(arr) = val.get("devices").and_then(JsonValue::as_array) {
        for item in arr {
            let Some(addr) = item.get("address").and_then(JsonValue::as_str) else {
                continue;
            };
            let name = item.get("name").and_then(JsonValue::as_str).unwrap_or("");
            let class = item
                .get("class")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let appearance = item
                .get("appearance")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let mut dev = BtDeviceInfo::new(addr, name, class, appearance);
            if let Some(alias) = item
                .get("alias")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            {
                dev.alias = alias.to_string();
            }
            dev.paired = item
                .get("paired")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            dev.bonded = item
                .get("bonded")
                .and_then(JsonValue::as_bool)
                .unwrap_or(dev.paired);
            dev.trusted = item
                .get("trusted")
                .and_then(JsonValue::as_bool)
                .unwrap_or(dev.paired);
            dev.blocked = item
                .get("blocked")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            dev.connected = item
                .get("connected")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            dev.rssi = item
                .get("rssi")
                .and_then(JsonValue::as_i64)
                .and_then(|v| i16::try_from(v).ok());
            dev.battery_percentage = item
                .get("battery")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u8::try_from(v).ok());
            if let Some(uuids) = item.get("uuids").and_then(JsonValue::as_array) {
                for u in uuids {
                    if let Some(us) = u.as_str()
                        && !dev.uuids.iter().any(|e| e.eq_ignore_ascii_case(us))
                    {
                        dev.uuids.push(us.to_string());
                    }
                }
            }
            devices.push(dev);
        }
    }

    Some(BtSnapshot { adapter, devices })
}

pub fn encode_location_event_json(fix: &LocationFix) -> String {
    let alt_json = if fix.altitude_m == -f64::MAX || !fix.altitude_m.is_finite() {
        "null".to_string()
    } else {
        json_f64(fix.altitude_m, 0.0)
    };
    format!(
        "{{\"event\":\"location\",\"lat\":{},\"lon\":{},\"accuracy\":{},\"altitude\":{},\"speed\":{},\"heading\":{},\"description\":{},\"ts_sec\":{},\"ts_usec\":{}}}",
        json_f64(fix.latitude, 0.0),
        json_f64(fix.longitude, 0.0),
        json_f64(fix.accuracy_m, 0.0),
        alt_json,
        json_f64(fix.speed_mps, -1.0),
        json_f64(fix.heading_deg, -1.0),
        json_escape(&fix.description),
        fix.timestamp_sec,
        fix.timestamp_usec,
    )
}

pub fn decode_location_event_json(val: &JsonValue) -> Option<LocationFix> {
    if val.get("event").and_then(JsonValue::as_str) != Some("location") {
        return None;
    }
    let latitude = val.get("lat")?.as_f64()?;
    let longitude = val.get("lon")?.as_f64()?;
    let accuracy_m = val
        .get("accuracy")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0);
    let altitude_m = val
        .get("altitude")
        .and_then(JsonValue::as_f64)
        .unwrap_or(-f64::MAX);
    let speed_mps = val.get("speed").and_then(JsonValue::as_f64).unwrap_or(-1.0);
    let heading_deg = val
        .get("heading")
        .and_then(JsonValue::as_f64)
        .unwrap_or(-1.0);
    let description = val
        .get("description")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let timestamp_sec = val
        .get("ts_sec")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    let timestamp_usec = val
        .get("ts_usec")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    Some(LocationFix {
        latitude,
        longitude,
        accuracy_m,
        altitude_m,
        speed_mps,
        heading_deg,
        description,
        timestamp_sec,
        timestamp_usec,
    })
}

fn encode_wifi_reply_json(cw: &CwInterfaceReading, aps: &[AccessPointInfo]) -> String {
    let mut aps_json = String::from("[");
    for (i, ap) in aps.iter().enumerate() {
        if i > 0 {
            aps_json.push(',');
        }
        aps_json.push_str(&encode_ap_json(ap));
    }
    aps_json.push(']');
    format!(
        "{{\"ok\":true,\"cw\":{},\"aps\":{aps_json}}}",
        encode_cw_reading_json(cw),
    )
}

fn encode_err_json(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_escape(msg))
}

fn encode_capture_err_json(err: &CaptureStartError) -> String {
    format!(
        "{{\"ok\":false,\"status\":{},\"error\":{}}}",
        json_escape(err.status),
        json_escape(&err.message),
    )
}

fn encode_camera_err_json(err: &CameraStartError) -> String {
    format!(
        "{{\"ok\":false,\"status\":{},\"error\":{}}}",
        json_escape(err.status),
        json_escape(&err.message),
    )
}

fn encode_camera_list_reply_json(devices: &[CameraDevice]) -> String {
    let mut arr = String::from("[");
    for (idx, dev) in devices.iter().enumerate() {
        if idx > 0 {
            arr.push(',');
        }
        arr.push_str(&encode_camera_device_json(dev));
    }
    arr.push(']');
    format!("{{\"ok\":true,\"devices\":{arr}}}")
}

/// Metadata for one frame written into a sidecar shared-memory capture ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureFrameNotice {
    pub window_id: u32,
    pub seq: u64,
    pub shm_path: String,
    pub offset: u32,
    pub width: i32,
    pub height: i32,
    pub stride: i32,
    pub format: u32,
}

/// Asynchronous event streamed from `wc-macos-hw-helper` during `capture_start`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureStreamEvent {
    Frame(CaptureFrameNotice),
    Stopped { window_id: u32, reason: String },
}

/// Ack metadata returned when `capture_start` succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureSessionInfo {
    pub window_id: u32,
    pub shm_path: String,
    pub slots: u32,
    pub slot_bytes: u64,
}

/// Structured error returned when `capture_start` cannot begin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureStartError {
    pub status: &'static str,
    pub message: String,
}

impl CaptureStartError {
    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self {
            status: "permission_denied",
            message: msg.into(),
        }
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: "unavailable",
            message: msg.into(),
        }
    }

    pub fn failed(msg: impl Into<String>) -> Self {
        Self {
            status: "failed",
            message: msg.into(),
        }
    }
}

pub fn encode_capture_frame_event_json(frame: &CaptureFrameNotice) -> String {
    format!(
        "{{\"event\":\"capture_frame\",\"window_id\":{},\"seq\":{},\"shm_path\":{},\"offset\":{},\"width\":{},\"height\":{},\"stride\":{},\"format\":{}}}",
        frame.window_id,
        frame.seq,
        json_escape(&frame.shm_path),
        frame.offset,
        frame.width,
        frame.height,
        frame.stride,
        frame.format,
    )
}

pub fn encode_capture_stopped_event_json(window_id: u32, reason: &str) -> String {
    format!(
        "{{\"event\":\"capture_stopped\",\"window_id\":{},\"reason\":{}}}",
        window_id,
        json_escape(reason),
    )
}

pub fn decode_capture_event_json(val: &JsonValue) -> Option<CaptureStreamEvent> {
    match val.get("event").and_then(JsonValue::as_str)? {
        "capture_frame" => {
            let window_id = val
                .get("window_id")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())?;
            let seq = val
                .get("seq")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u64::try_from(v).ok())?;
            let shm_path = val.get("shm_path").and_then(JsonValue::as_str)?.to_string();
            let offset = val
                .get("offset")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())?;
            let width = val
                .get("width")
                .and_then(JsonValue::as_i64)
                .and_then(|v| i32::try_from(v).ok())?;
            let height = val
                .get("height")
                .and_then(JsonValue::as_i64)
                .and_then(|v| i32::try_from(v).ok())?;
            let stride = val
                .get("stride")
                .and_then(JsonValue::as_i64)
                .and_then(|v| i32::try_from(v).ok())?;
            let format = val
                .get("format")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(WL_SHM_FORMAT_ARGB8888);
            Some(CaptureStreamEvent::Frame(CaptureFrameNotice {
                window_id,
                seq,
                shm_path,
                offset,
                width,
                height,
                stride,
                format,
            }))
        }
        "capture_stopped" => {
            let window_id = val
                .get("window_id")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())?;
            let reason = val
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("stopped")
                .to_string();
            Some(CaptureStreamEvent::Stopped { window_id, reason })
        }
        _ => None,
    }
}

/// Reported macOS Accessibility (`AXIsProcessTrusted`) status from the sidecar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxStatusInfo {
    pub trusted: bool,
    pub detail: String,
}

/// Allowlisted macOS TCC permission keys accepted by `tcc_open_settings`.
pub const ALLOWED_TCC_PERMISSIONS: &[&str] = &[
    "accessibility",
    "screen_recording",
    "location",
    "bluetooth",
    "camera",
];

/// Validate a macOS TCC permission key against [`ALLOWED_TCC_PERMISSIONS`].
pub fn is_valid_tcc_permission(permission: &str) -> bool {
    ALLOWED_TCC_PERMISSIONS.contains(&permission)
}

/// Authorization state of one macOS TCC permission for `WaycomposeHardwareHelper.app`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TccPermissionState {
    Granted,
    Denied,
    NotDetermined,
    Unknown,
}

impl TccPermissionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::NotDetermined => "not_determined",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "granted" | "authorized" | "authorized_always" | "authorized_when_in_use" => {
                Self::Granted
            }
            "denied" | "restricted" => Self::Denied,
            "not_determined" => Self::NotDetermined,
            _ => Self::Unknown,
        }
    }

    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }
}

/// Live macOS TCC permissions snapshot for `WaycomposeHardwareHelper.app`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TccPermissionsStatus {
    pub accessibility: TccPermissionState,
    pub screen_recording: TccPermissionState,
    pub location: TccPermissionState,
    pub bluetooth: TccPermissionState,
    pub camera: TccPermissionState,
    pub helper_app_path: String,
}

pub fn encode_tcc_permissions_status_json(st: &TccPermissionsStatus) -> String {
    format!(
        "{{\"accessibility\":{},\"screen_recording\":{},\"location\":{},\"bluetooth\":{},\"camera\":{},\"helper_app_path\":{}}}",
        json_escape(st.accessibility.as_str()),
        json_escape(st.screen_recording.as_str()),
        json_escape(st.location.as_str()),
        json_escape(st.bluetooth.as_str()),
        json_escape(st.camera.as_str()),
        json_escape(&st.helper_app_path),
    )
}

fn encode_tcc_permissions_reply_json(st: &TccPermissionsStatus) -> String {
    format!(
        "{{\"ok\":true,\"accessibility\":{},\"screen_recording\":{},\"location\":{},\"bluetooth\":{},\"camera\":{},\"helper_app_path\":{}}}",
        json_escape(st.accessibility.as_str()),
        json_escape(st.screen_recording.as_str()),
        json_escape(st.location.as_str()),
        json_escape(st.bluetooth.as_str()),
        json_escape(st.camera.as_str()),
        json_escape(&st.helper_app_path),
    )
}

pub fn decode_tcc_permissions_status_json(val: &JsonValue) -> Option<TccPermissionsStatus> {
    let acc = val
        .get("accessibility")
        .and_then(JsonValue::as_str)
        .map(TccPermissionState::parse)?;
    let scr = val
        .get("screen_recording")
        .and_then(JsonValue::as_str)
        .map(TccPermissionState::parse)?;
    let loc = val
        .get("location")
        .and_then(JsonValue::as_str)
        .map(TccPermissionState::parse)
        .unwrap_or(TccPermissionState::Unknown);
    let bt = val
        .get("bluetooth")
        .and_then(JsonValue::as_str)
        .map(TccPermissionState::parse)
        .unwrap_or(TccPermissionState::Unknown);
    let cam = val
        .get("camera")
        .and_then(JsonValue::as_str)
        .map(TccPermissionState::parse)
        .unwrap_or(TccPermissionState::Unknown);
    let helper_app_path = val
        .get("helper_app_path")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    Some(TccPermissionsStatus {
        accessibility: acc,
        screen_recording: scr,
        location: loc,
        bluetooth: bt,
        camera: cam,
        helper_app_path,
    })
}

/// Snapshot of one native macOS window returned by `ax_list_windows` /
/// `ax_query_tracked_windows` / `WindowCreated`.
#[derive(Clone, Debug, PartialEq)]
pub struct AxWindowInfo {
    pub cg_window_id: u32,
    pub host_pid: i32,
    pub bundle_id: String,
    pub title: String,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub crop_top: f64,
    pub on_screen: bool,
    pub minimized: bool,
    pub active: bool,
}

/// One node in a macOS application's native `AXMenuBar` tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuNode {
    pub id: u32,
    pub path: Vec<u32>,
    pub label: String,
    pub enabled: bool,
    pub checked: bool,
    pub is_separator: bool,
    pub shortcut: Option<String>,
    pub children: Vec<MenuNode>,
}

/// Snapshot of one running regular/tracked macOS application with Darwin rusage stats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningAppInfo {
    pub pid: i32,
    pub bundle_id: String,
    pub name: String,
    pub bundle_path: Option<String>,
    pub active: bool,
    pub hidden: bool,
    pub window_count: u32,
    pub phys_footprint_bytes: u64,
    pub resident_bytes: u64,
    pub compressed_swap_bytes: u64,
    pub cpu_time_ns: u64,
}

/// Geometry and identity of the hidden Retina 2x `CGVirtualDisplay` stage.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VirtualDisplayInfo {
    pub display_id: u32,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub scale: f64,
}

/// Requested geometry for creating an ephemeral custom `CGVirtualDisplay`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VirtualDisplayConfig {
    pub width: u32,
    pub height: u32,
    pub scale: f64,
}

/// Request payload for `virtual_display_screenshot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualDisplayScreenshotRequest {
    pub display_id: Option<u32>,
    pub path: String,
}

/// Reply payload for `virtual_display_screenshot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualDisplayScreenshotResult {
    pub display_id: u32,
    pub width: u32,
    pub height: u32,
    pub path: String,
}

/// Action kind for `virtual_display_input` synthetic HID injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtualDisplayInputKind {
    MouseMove,
    MouseDown,
    MouseUp,
    MouseClick,
    KeyDown,
    KeyUp,
    KeyTap,
}

impl VirtualDisplayInputKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MouseMove => "mouse_move",
            Self::MouseDown => "mouse_down",
            Self::MouseUp => "mouse_up",
            Self::MouseClick => "mouse_click",
            Self::KeyDown => "key_down",
            Self::KeyUp => "key_up",
            Self::KeyTap => "key_tap",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mouse_move" | "move" => Some(Self::MouseMove),
            "mouse_down" | "down" => Some(Self::MouseDown),
            "mouse_up" | "up" => Some(Self::MouseUp),
            "mouse_click" | "click" => Some(Self::MouseClick),
            "key_down" => Some(Self::KeyDown),
            "key_up" => Some(Self::KeyUp),
            "key_tap" | "key" => Some(Self::KeyTap),
            _ => None,
        }
    }
}

/// Request payload for `virtual_display_input`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VirtualDisplayInputRequest {
    pub kind: VirtualDisplayInputKind,
    pub display_id: Option<u32>,
    pub local: bool,
    pub x: f64,
    pub y: f64,
    pub button: u32,
    pub keycode: u16,
    pub flags: u64,
}

/// Axis-aligned rectangle in Quartz / ScreenCaptureKit logical points.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CaptureRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl CaptureRect {
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// Minimal `SCWindow` metadata used to decide which sibling windows of the same
/// application to exclude when capturing a staged window on the hidden virtual
/// display via `initWithDisplay:includingApplications:exceptingWindows:`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureWindowCandidate {
    pub window_id: u32,
    pub owner_pid: i32,
    pub window_layer: isize,
}

/// Compute a display-local `SCStreamConfiguration.sourceRect` when `window_frame`
/// is staged inside the active hidden virtual display (`display_frame`).
///
/// Returns `None` when the window's center lies outside `display_frame` (e.g. a
/// window on the primary display) or when any dimension is invalid, signaling
/// the caller to keep the standard `initWithDesktopIndependentWindow:` path.
pub fn compute_virtual_display_source_rect(
    window_frame: CaptureRect,
    display_frame: CaptureRect,
) -> Option<CaptureRect> {
    if !window_frame.x.is_finite()
        || !window_frame.y.is_finite()
        || !window_frame.width.is_finite()
        || !window_frame.height.is_finite()
        || !display_frame.x.is_finite()
        || !display_frame.y.is_finite()
        || !display_frame.width.is_finite()
        || !display_frame.height.is_finite()
        || window_frame.width <= 0.0
        || window_frame.height <= 0.0
        || display_frame.width <= 0.0
        || display_frame.height <= 0.0
    {
        return None;
    }

    let cx = window_frame.x + window_frame.width * 0.5;
    let cy = window_frame.y + window_frame.height * 0.5;
    if cx < display_frame.x
        || cx >= display_frame.x + display_frame.width
        || cy < display_frame.y
        || cy >= display_frame.y + display_frame.height
    {
        return None;
    }

    let raw_x0 = window_frame.x - display_frame.x;
    let raw_y0 = window_frame.y - display_frame.y;
    let raw_x1 = raw_x0 + window_frame.width;
    let raw_y1 = raw_y0 + window_frame.height;

    let x0 = raw_x0.clamp(0.0, display_frame.width);
    let y0 = raw_y0.clamp(0.0, display_frame.height);
    let x1 = raw_x1.clamp(0.0, display_frame.width);
    let y1 = raw_y1.clamp(0.0, display_frame.height);

    let width = x1 - x0;
    let height = y1 - y0;
    if width < 1.0 || height < 1.0 {
        return None;
    }
    Some(CaptureRect::new(x0, y0, width, height))
}

/// Select sibling `SCWindow` IDs to pass to `exceptingWindows:` when capturing
/// a staged window via `SCContentFilter::initWithDisplay:includingApplications:exceptingWindows:`.
///
/// Keeps `target_window_id` plus every auxiliary popup/menu/`<select>`/popover/
/// tooltip/sheet window (`window_layer != 0`) belonging to `target_pid`, while
/// excluding unrelated sibling top-level standard windows (`window_layer == 0`)
/// of the same app so overlapping staged windows never bleed into each other.
pub fn select_virtual_display_excluded_windows(
    target_window_id: u32,
    target_pid: i32,
    windows: &[CaptureWindowCandidate],
) -> Vec<u32> {
    select_virtual_display_excluded_windows_with_backdrop(
        target_window_id,
        target_pid,
        None,
        0,
        windows,
    )
}

/// Select `SCWindow` IDs to pass to `exceptingWindows:` when capturing a staged
/// window (plus its optional Liquid Glass backdrop window owned by `helper_pid`)
/// via `SCContentFilter::initWithDisplay:includingApplications:exceptingWindows:`.
///
/// - For `target_pid`: keeps `target_window_id` plus every auxiliary popup /
///   menu / popover / tooltip / sheet (`window_layer != 0`), while excluding
///   unrelated sibling standard windows (`window_layer == 0`).
/// - For `helper_pid` (when `backdrop_window_id` is `Some(bg_wid)` and
///   `helper_pid > 0`): keeps ONLY `bg_wid` and excludes every other helper
///   window (such as backdrops for other staged windows).
pub fn select_virtual_display_excluded_windows_with_backdrop(
    target_window_id: u32,
    target_pid: i32,
    backdrop_window_id: Option<u32>,
    helper_pid: i32,
    windows: &[CaptureWindowCandidate],
) -> Vec<u32> {
    if target_pid <= 0 {
        return Vec::new();
    }
    windows
        .iter()
        .filter(|w| {
            let excluded_target_sibling = w.owner_pid == target_pid
                && w.window_id != target_window_id
                && w.window_layer == 0;
            let excluded_other_helper_window = backdrop_window_id.is_some_and(|bg_wid| {
                helper_pid > 0
                    && helper_pid != target_pid
                    && w.owner_pid == helper_pid
                    && w.window_id != bg_wid
            });
            excluded_target_sibling || excluded_other_helper_window
        })
        .map(|w| w.window_id)
        .collect()
}

/// Per-staged-window macOS Liquid Glass live compositor backdrop specification
/// sent over `hw-sidecar.sock` (`update_glass_backdrop`).
#[derive(Clone, Debug, PartialEq)]
pub struct GlassBackdropUpdate {
    /// Staged macOS target `CGWindowID` behind which the backdrop window sits.
    pub window_id: u32,
    /// Quartz top-left display coordinates on `"Waycompose Stage"`.
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    /// Optional same-UID-owned shared-memory BGRA/ARGB8888 pixel file path.
    pub shm_path: String,
    /// Optional macOS `IOSurfaceID` (`0` when using `shm_path`).
    pub iosurface_id: u32,
    /// Backing pixel width, height, and byte stride (`stride >= pw * 4`).
    pub pw: i32,
    pub ph: i32,
    pub stride: i32,
    /// Whether the backdrop window should be visible behind `window_id`.
    pub visible: bool,
}

/// Convert a Quartz top-left global rect `(x, y, width, height)` into an AppKit
/// Cocoa bottom-left global rect given the primary display's point height.
pub fn quartz_rect_to_cocoa_rect(
    primary_height: f64,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
) -> (f64, f64, f64, f64) {
    let w = if width.is_finite() && width > 0.0 {
        width
    } else {
        1.0
    };
    let h = if height.is_finite() && height > 0.0 {
        height
    } else {
        1.0
    };
    let qx = if x.is_finite() { x } else { 0.0 };
    let qy = if y.is_finite() { y } else { 0.0 };
    let ph = if primary_height.is_finite() && primary_height > 0.0 {
        primary_height
    } else {
        0.0
    };
    (qx, ph - (qy + h), w, h)
}

pub fn encode_update_glass_backdrop_request_json(req: &GlassBackdropUpdate) -> String {
    format!(
        "{{\"op\":\"update_glass_backdrop\",\"window_id\":{},\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"shm_path\":{},\"iosurface_id\":{},\"pw\":{},\"ph\":{},\"stride\":{},\"visible\":{}}}",
        req.window_id,
        json_f64(req.x, 0.0),
        json_f64(req.y, 0.0),
        json_f64(req.width, 1.0),
        json_f64(req.height, 1.0),
        json_escape(&req.shm_path),
        req.iosurface_id,
        req.pw,
        req.ph,
        req.stride,
        req.visible,
    )
}

pub fn decode_update_glass_backdrop_request_json(val: &JsonValue) -> Option<GlassBackdropUpdate> {
    let window_id = val
        .get("window_id")
        .or_else(|| val.get("cg_window_id"))
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&id| id > 0)?;
    let x = val.get("x").and_then(JsonValue::as_f64)?;
    let y = val.get("y").and_then(JsonValue::as_f64)?;
    let width = val.get("width").and_then(JsonValue::as_f64)?;
    let height = val.get("height").and_then(JsonValue::as_f64)?;
    if !x.is_finite()
        || !y.is_finite()
        || !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 0.0
    {
        return None;
    }
    let shm_path = val
        .get("shm_path")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let iosurface_id = val
        .get("iosurface_id")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let pw = val
        .get("pw")
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let ph = val
        .get("ph")
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    let stride = val
        .get("stride")
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or_else(|| pw.saturating_mul(4));
    let visible = val
        .get("visible")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    Some(GlassBackdropUpdate {
        window_id,
        x,
        y,
        width,
        height,
        shm_path,
        iosurface_id,
        pw,
        ph,
        stride,
        visible,
    })
}

pub fn encode_clear_glass_backdrop_request_json(window_id: u32) -> String {
    format!("{{\"op\":\"clear_glass_backdrop\",\"window_id\":{window_id}}}")
}

pub fn decode_clear_glass_backdrop_request_json(val: &JsonValue) -> Option<u32> {
    val.get("window_id")
        .or_else(|| val.get("cg_window_id"))
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
}

/// Frontmost macOS application reported by `NSWorkspace.sharedWorkspace.frontmostApplication`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontmostAppInfo {
    pub pid: i32,
    pub bundle_id: String,
}

/// Return `true` when `(keycode, cg_flags)` is a Linux WM shortcut chord
/// (`Alt+Tab`, `Alt+F4`, `Ctrl+Alt+Arrow`, or `Ctrl+Cmd+Arrow/Tab`) that should
/// hand macOS activation back to the Waycompose compositor face while a hosted
/// macOS app is frontmost. Plain typing and standard macOS Command shortcuts
/// (`Cmd+Tab`, `Cmd+C`, `Cmd+V`, `Cmd+W`, `Cmd+Q`, etc.) always return `false`.
pub fn is_wm_handback_chord(keycode: i64, cg_flags: u64) -> bool {
    const FLAG_CTRL: u64 = 1 << 18;
    const FLAG_ALT: u64 = 1 << 19;
    const FLAG_CMD: u64 = 1 << 20;
    const KEY_TAB: i64 = 48;
    const KEY_F4: i64 = 118;
    const KEY_LEFT: i64 = 123;
    const KEY_RIGHT: i64 = 124;
    const KEY_DOWN: i64 = 125;
    const KEY_UP: i64 = 126;

    let ctrl = (cg_flags & FLAG_CTRL) != 0;
    let alt = (cg_flags & FLAG_ALT) != 0;
    let cmd = (cg_flags & FLAG_CMD) != 0;

    if alt && !cmd && !ctrl && (keycode == KEY_TAB || keycode == KEY_F4) {
        return true;
    }
    if ctrl && alt && !cmd && matches!(keycode, KEY_LEFT | KEY_RIGHT | KEY_DOWN | KEY_UP) {
        return true;
    }
    if ctrl
        && cmd
        && !alt
        && matches!(keycode, KEY_TAB | KEY_LEFT | KEY_RIGHT | KEY_DOWN | KEY_UP)
    {
        return true;
    }
    false
}

pub fn encode_virtual_display_ensure_custom_request_json(cfg: VirtualDisplayConfig) -> String {
    format!(
        "{{\"op\":\"virtual_display_ensure_custom\",\"width\":{},\"height\":{},\"scale\":{}}}",
        cfg.width,
        cfg.height,
        json_f64(cfg.scale, 2.0),
    )
}

pub fn decode_virtual_display_config_json(val: &JsonValue) -> Result<VirtualDisplayConfig, String> {
    let width = val
        .get("width")
        .or_else(|| val.get("w"))
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "virtual_display_ensure_custom missing width".to_string())?;
    let height = val
        .get("height")
        .or_else(|| val.get("h"))
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "virtual_display_ensure_custom missing height".to_string())?;
    if !(320..=7680).contains(&width) || !(240..=4320).contains(&height) {
        return Err(format!(
            "virtual_display_ensure_custom dimensions out of range: {width}x{height}"
        ));
    }
    let scale = val.get("scale").and_then(JsonValue::as_f64).unwrap_or(2.0);
    if !scale.is_finite() || !(1.0..=4.0).contains(&scale) {
        return Err(format!("virtual_display_ensure_custom invalid scale: {scale}"));
    }
    Ok(VirtualDisplayConfig {
        width,
        height,
        scale,
    })
}

pub fn encode_virtual_display_screenshot_request_json(
    display_id: Option<u32>,
    path: &str,
) -> String {
    match display_id.filter(|&id| id > 0) {
        Some(id) => format!(
            "{{\"op\":\"virtual_display_screenshot\",\"display_id\":{id},\"path\":{}}}",
            json_escape(path),
        ),
        None => format!(
            "{{\"op\":\"virtual_display_screenshot\",\"path\":{}}}",
            json_escape(path),
        ),
    }
}

pub fn decode_virtual_display_screenshot_request_json(
    val: &JsonValue,
) -> Result<VirtualDisplayScreenshotRequest, String> {
    let path = val
        .get("path")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "virtual_display_screenshot missing path".to_string())?;
    if path.contains('\0') {
        return Err("virtual_display_screenshot path contains NUL byte".to_string());
    }
    let display_id = match val.get("display_id") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let id = v
                .as_i64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n > 0)
                .ok_or_else(|| "virtual_display_screenshot invalid display_id".to_string())?;
            Some(id)
        }
    };
    Ok(VirtualDisplayScreenshotRequest {
        display_id,
        path: path.to_string(),
    })
}

pub fn encode_virtual_display_screenshot_reply_json(res: &VirtualDisplayScreenshotResult) -> String {
    format!(
        "{{\"ok\":true,\"display_id\":{},\"width\":{},\"height\":{},\"path\":{}}}",
        res.display_id,
        res.width,
        res.height,
        json_escape(&res.path),
    )
}

pub fn decode_virtual_display_screenshot_reply_json(
    val: &JsonValue,
) -> Option<VirtualDisplayScreenshotResult> {
    if val.get("ok").and_then(JsonValue::as_bool) != Some(true) {
        return None;
    }
    let display_id = val
        .get("display_id")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())?;
    let width = val
        .get("width")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())?;
    let height = val
        .get("height")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())?;
    let path = val.get("path").and_then(JsonValue::as_str)?.to_string();
    Some(VirtualDisplayScreenshotResult {
        display_id,
        width,
        height,
        path,
    })
}

pub fn encode_virtual_display_input_request_json(req: &VirtualDisplayInputRequest) -> String {
    let disp = match req.display_id.filter(|&id| id > 0) {
        Some(id) => format!(",\"display_id\":{id}"),
        None => String::new(),
    };
    format!(
        "{{\"op\":\"virtual_display_input\",\"action\":{}{disp},\"local\":{},\"x\":{},\"y\":{},\"button\":{},\"keycode\":{},\"flags\":{}}}",
        json_escape(req.kind.as_str()),
        req.local,
        json_f64(req.x, 0.0),
        json_f64(req.y, 0.0),
        req.button,
        req.keycode,
        req.flags,
    )
}

pub fn decode_virtual_display_input_request_json(
    val: &JsonValue,
) -> Result<VirtualDisplayInputRequest, String> {
    let raw_kind = val
        .get("action")
        .or_else(|| val.get("kind"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "virtual_display_input missing action".to_string())?;
    let kind = VirtualDisplayInputKind::parse(raw_kind)
        .ok_or_else(|| format!("virtual_display_input unknown action: {raw_kind}"))?;
    let display_id = match val.get("display_id") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let id = v
                .as_i64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n > 0)
                .ok_or_else(|| "virtual_display_input invalid display_id".to_string())?;
            Some(id)
        }
    };
    let local = val.get("local").and_then(JsonValue::as_bool).unwrap_or(true);
    let x = val.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let y = val.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
    if !x.is_finite() || !y.is_finite() {
        return Err("virtual_display_input coordinates must be finite".to_string());
    }
    let button = val
        .get("button")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let keycode = val
        .get("keycode")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);
    let flags = val
        .get("flags")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    Ok(VirtualDisplayInputRequest {
        kind,
        display_id,
        local,
        x,
        y,
        button,
        keycode,
        flags,
    })
}

/// Resolve and strictly clamp a display-local or global synthetic mouse point
/// against `stage` when `local == true`.
pub fn resolve_virtual_display_input_point(
    req: &VirtualDisplayInputRequest,
    stage: Option<VirtualDisplayInfo>,
) -> Result<(f64, f64), String> {
    if !req.x.is_finite() || !req.y.is_finite() {
        return Err("virtual_display_input coordinates must be finite".to_string());
    }
    if !req.local {
        return Ok((req.x, req.y));
    }
    let stage = stage.ok_or_else(|| "no active virtual display for local coordinates".to_string())?;
    if !stage.x.is_finite()
        || !stage.y.is_finite()
        || !stage.w.is_finite()
        || !stage.h.is_finite()
        || stage.w <= 0.0
        || stage.h <= 0.0
    {
        return Err("virtual display has invalid bounds".to_string());
    }
    let max_x = (stage.x + stage.w - 1.0).max(stage.x);
    let max_y = (stage.y + stage.h - 1.0).max(stage.y);
    Ok((
        (stage.x + req.x).clamp(stage.x, max_x),
        (stage.y + req.y).clamp(stage.y, max_y),
    ))
}

pub fn encode_virtual_display_reply_json(info: Option<VirtualDisplayInfo>) -> String {
    match info {
        Some(v) => format!(
            "{{\"ok\":true,\"available\":true,\"display_id\":{},\"x\":{},\"y\":{},\"w\":{},\"h\":{},\"scale\":{}}}",
            v.display_id,
            json_f64(v.x, 0.0),
            json_f64(v.y, 0.0),
            json_f64(v.w, 1920.0),
            json_f64(v.h, 1200.0),
            json_f64(v.scale, 2.0),
        ),
        None => "{\"ok\":true,\"available\":false,\"display_id\":0,\"x\":0,\"y\":0,\"w\":0,\"h\":0,\"scale\":1}".to_string(),
    }
}

pub fn decode_virtual_display_reply_json(val: &JsonValue) -> Option<VirtualDisplayInfo> {
    if val.get("available").and_then(JsonValue::as_bool) != Some(true) {
        return None;
    }
    let display_id = val
        .get("display_id")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())?;
    if display_id == 0 {
        return None;
    }
    let x = val.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let y = val.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let w = val.get("w").and_then(JsonValue::as_f64)?;
    let h = val.get("h").and_then(JsonValue::as_f64)?;
    let scale = val.get("scale").and_then(JsonValue::as_f64).unwrap_or(2.0);
    if !x.is_finite()
        || !y.is_finite()
        || !w.is_finite()
        || !h.is_finite()
        || !scale.is_finite()
        || w <= 0.0
        || h <= 0.0
        || scale <= 0.0
    {
        return None;
    }
    Some(VirtualDisplayInfo {
        display_id,
        x,
        y,
        w,
        h,
        scale,
    })
}

pub fn encode_frontmost_app_reply_json(info: Option<&FrontmostAppInfo>) -> String {
    match info {
        Some(app) => format!(
            "{{\"ok\":true,\"pid\":{},\"bundle_id\":{}}}",
            app.pid,
            json_escape(&app.bundle_id),
        ),
        None => "{\"ok\":true,\"pid\":0,\"bundle_id\":\"\"}".to_string(),
    }
}

pub fn decode_frontmost_app_reply_json(val: &JsonValue) -> Option<FrontmostAppInfo> {
    let pid = val
        .get("pid")
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .filter(|&p| p > 0)?;
    let bundle_id = val
        .get("bundle_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    Some(FrontmostAppInfo { pid, bundle_id })
}

/// Asynchronous Accessibility / `NSWorkspace` event streamed over `ax_subscribe`.
#[derive(Clone, Debug, PartialEq)]
pub enum AxStreamEvent {
    WindowMoved {
        cg_window_id: u32,
        host_pid: i32,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    },
    WindowResized {
        cg_window_id: u32,
        host_pid: i32,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        crop_top: f64,
    },
    WindowMiniaturized {
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    },
    WindowTitleChanged {
        cg_window_id: u32,
        host_pid: i32,
        title: String,
    },
    FocusedWindowChanged {
        cg_window_id: Option<u32>,
        host_pid: i32,
    },
    WindowCreated {
        info: AxWindowInfo,
    },
    WindowDestroyed {
        cg_window_id: u32,
        host_pid: i32,
    },
    AppLaunched {
        host_pid: i32,
        bundle_id: String,
    },
    AppActivated {
        host_pid: i32,
        bundle_id: String,
    },
    AppTerminated {
        host_pid: i32,
        bundle_id: String,
    },
}

pub fn encode_ax_window_json(w: &AxWindowInfo) -> String {
    format!(
        "{{\"cg_window_id\":{},\"host_pid\":{},\"bundle_id\":{},\"title\":{},\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"crop_top\":{},\"on_screen\":{},\"minimized\":{},\"active\":{}}}",
        w.cg_window_id,
        w.host_pid,
        json_escape(&w.bundle_id),
        json_escape(&w.title),
        json_f64(w.x, 0.0),
        json_f64(w.y, 0.0),
        json_f64(w.width, 0.0),
        json_f64(w.height, 0.0),
        json_f64(w.crop_top, 0.0),
        w.on_screen,
        w.minimized,
        w.active,
    )
}

pub fn decode_ax_window_json(val: &JsonValue) -> Option<AxWindowInfo> {
    let cg_window_id = val
        .get("cg_window_id")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())?;
    let host_pid = val
        .get("host_pid")
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok())?;
    let bundle_id = val
        .get("bundle_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let title = val
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let x = val.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let y = val.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let width = val.get("width").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let height = val.get("height").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let crop_top = val.get("crop_top").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let on_screen = val
        .get("on_screen")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let minimized = val
        .get("minimized")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let active = val
        .get("active")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    Some(AxWindowInfo {
        cg_window_id,
        host_pid,
        bundle_id,
        title,
        x,
        y,
        width,
        height,
        crop_top,
        on_screen,
        minimized,
        active,
    })
}

pub fn encode_ax_event_json(ev: &AxStreamEvent) -> String {
    match ev {
        AxStreamEvent::WindowMoved {
            cg_window_id,
            host_pid,
            x,
            y,
            width,
            height,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"WindowMoved\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"x\":{},\"y\":{},\"width\":{},\"height\":{}}}",
            json_f64(*x, 0.0),
            json_f64(*y, 0.0),
            json_f64(*width, 0.0),
            json_f64(*height, 0.0),
        ),
        AxStreamEvent::WindowResized {
            cg_window_id,
            host_pid,
            x,
            y,
            width,
            height,
            crop_top,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"WindowResized\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"crop_top\":{}}}",
            json_f64(*x, 0.0),
            json_f64(*y, 0.0),
            json_f64(*width, 0.0),
            json_f64(*height, 0.0),
            json_f64(*crop_top, 0.0),
        ),
        AxStreamEvent::WindowMiniaturized {
            cg_window_id,
            host_pid,
            minimized,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"WindowMiniaturized\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"minimized\":{minimized}}}"
        ),
        AxStreamEvent::WindowTitleChanged {
            cg_window_id,
            host_pid,
            title,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"WindowTitleChanged\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"title\":{}}}",
            json_escape(title),
        ),
        AxStreamEvent::FocusedWindowChanged {
            cg_window_id,
            host_pid,
        } => {
            let wid = match cg_window_id {
                Some(id) => id.to_string(),
                None => "null".to_string(),
            };
            format!(
                "{{\"event\":\"ax_event\",\"kind\":\"FocusedWindowChanged\",\"cg_window_id\":{wid},\"host_pid\":{host_pid}}}"
            )
        }
        AxStreamEvent::WindowCreated { info } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"WindowCreated\",\"info\":{}}}",
            encode_ax_window_json(info),
        ),
        AxStreamEvent::WindowDestroyed {
            cg_window_id,
            host_pid,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"WindowDestroyed\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}"
        ),
        AxStreamEvent::AppLaunched {
            host_pid,
            bundle_id,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"AppLaunched\",\"host_pid\":{host_pid},\"bundle_id\":{}}}",
            json_escape(bundle_id),
        ),
        AxStreamEvent::AppActivated {
            host_pid,
            bundle_id,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"AppActivated\",\"host_pid\":{host_pid},\"bundle_id\":{}}}",
            json_escape(bundle_id),
        ),
        AxStreamEvent::AppTerminated {
            host_pid,
            bundle_id,
        } => format!(
            "{{\"event\":\"ax_event\",\"kind\":\"AppTerminated\",\"host_pid\":{host_pid},\"bundle_id\":{}}}",
            json_escape(bundle_id),
        ),
    }
}

pub fn decode_ax_event_json(val: &JsonValue) -> Option<AxStreamEvent> {
    if val.get("event").and_then(JsonValue::as_str) != Some("ax_event") {
        return None;
    }
    let kind = val.get("kind").and_then(JsonValue::as_str)?;
    let get_u32 = |k: &str| {
        val.get(k)
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
    };
    let get_i32 = |k: &str| {
        val.get(k)
            .and_then(JsonValue::as_i64)
            .and_then(|v| i32::try_from(v).ok())
    };
    match kind {
        "WindowMoved" => Some(AxStreamEvent::WindowMoved {
            cg_window_id: get_u32("cg_window_id")?,
            host_pid: get_i32("host_pid")?,
            x: val.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0),
            y: val.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0),
            width: val.get("width").and_then(JsonValue::as_f64).unwrap_or(0.0),
            height: val.get("height").and_then(JsonValue::as_f64).unwrap_or(0.0),
        }),
        "WindowResized" => Some(AxStreamEvent::WindowResized {
            cg_window_id: get_u32("cg_window_id")?,
            host_pid: get_i32("host_pid")?,
            x: val.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0),
            y: val.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0),
            width: val.get("width").and_then(JsonValue::as_f64).unwrap_or(0.0),
            height: val.get("height").and_then(JsonValue::as_f64).unwrap_or(0.0),
            crop_top: val.get("crop_top").and_then(JsonValue::as_f64).unwrap_or(0.0),
        }),
        "WindowMiniaturized" => Some(AxStreamEvent::WindowMiniaturized {
            cg_window_id: get_u32("cg_window_id")?,
            host_pid: get_i32("host_pid")?,
            minimized: val
                .get("minimized")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        }),
        "WindowTitleChanged" => Some(AxStreamEvent::WindowTitleChanged {
            cg_window_id: get_u32("cg_window_id")?,
            host_pid: get_i32("host_pid")?,
            title: val
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "FocusedWindowChanged" => Some(AxStreamEvent::FocusedWindowChanged {
            cg_window_id: get_u32("cg_window_id"),
            host_pid: get_i32("host_pid")?,
        }),
        "WindowCreated" => Some(AxStreamEvent::WindowCreated {
            info: val.get("info").and_then(decode_ax_window_json)?,
        }),
        "WindowDestroyed" => Some(AxStreamEvent::WindowDestroyed {
            cg_window_id: get_u32("cg_window_id")?,
            host_pid: get_i32("host_pid")?,
        }),
        "AppLaunched" => Some(AxStreamEvent::AppLaunched {
            host_pid: get_i32("host_pid")?,
            bundle_id: val
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "AppActivated" => Some(AxStreamEvent::AppActivated {
            host_pid: get_i32("host_pid")?,
            bundle_id: val
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "AppTerminated" => Some(AxStreamEvent::AppTerminated {
            host_pid: get_i32("host_pid")?,
            bundle_id: val
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        _ => None,
    }
}

fn encode_ax_windows_reply_json(windows: &[AxWindowInfo]) -> String {
    let mut arr = String::from("[");
    for (idx, w) in windows.iter().enumerate() {
        if idx > 0 {
            arr.push(',');
        }
        arr.push_str(&encode_ax_window_json(w));
    }
    arr.push(']');
    format!("{{\"ok\":true,\"windows\":{arr}}}")
}

fn decode_u64_field(val: &JsonValue, key: &str) -> u64 {
    val.get(key)
        .and_then(|v| {
            v.as_i64()
                .and_then(|n| u64::try_from(n).ok())
                .or_else(|| v.as_f64().filter(|n| n.is_finite() && *n >= 0.0).map(|n| n as u64))
        })
        .unwrap_or(0)
}

pub fn encode_menu_node_json(node: &MenuNode) -> String {
    let mut children_json = String::from("[");
    for (idx, child) in node.children.iter().enumerate() {
        if idx > 0 {
            children_json.push(',');
        }
        children_json.push_str(&encode_menu_node_json(child));
    }
    children_json.push(']');
    format!(
        "{{\"id\":{},\"path\":{},\"label\":{},\"enabled\":{},\"checked\":{},\"is_separator\":{},\"shortcut\":{},\"children\":{children_json}}}",
        node.id,
        encode_u32_array_json(&node.path),
        json_escape(&node.label),
        node.enabled,
        node.checked,
        node.is_separator,
        json_opt_str(node.shortcut.as_deref()),
    )
}

pub fn decode_menu_node_json(val: &JsonValue) -> Option<MenuNode> {
    let id = val
        .get("id")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())?;
    let path = decode_u32_array(val.get("path"));
    let label = val
        .get("label")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let enabled = val
        .get("enabled")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let checked = val
        .get("checked")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let is_separator = val
        .get("is_separator")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let shortcut = val
        .get("shortcut")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut children = Vec::new();
    if let Some(arr) = val.get("children").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(child) = decode_menu_node_json(item) {
                children.push(child);
            }
        }
    }
    Some(MenuNode {
        id,
        path,
        label,
        enabled,
        checked,
        is_separator,
        shortcut,
        children,
    })
}

fn encode_menubar_reply_json(items: &[MenuNode]) -> String {
    let mut arr = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            arr.push(',');
        }
        arr.push_str(&encode_menu_node_json(item));
    }
    arr.push(']');
    format!("{{\"ok\":true,\"items\":{arr}}}")
}

pub fn encode_running_app_json(app: &RunningAppInfo) -> String {
    format!(
        "{{\"pid\":{},\"bundle_id\":{},\"name\":{},\"bundle_path\":{},\"active\":{},\"hidden\":{},\"window_count\":{},\"phys_footprint_bytes\":{},\"resident_bytes\":{},\"compressed_swap_bytes\":{},\"cpu_time_ns\":{}}}",
        app.pid,
        json_escape(&app.bundle_id),
        json_escape(&app.name),
        json_opt_str(app.bundle_path.as_deref()),
        app.active,
        app.hidden,
        app.window_count,
        app.phys_footprint_bytes,
        app.resident_bytes,
        app.compressed_swap_bytes,
        app.cpu_time_ns,
    )
}

pub fn decode_running_app_json(val: &JsonValue) -> Option<RunningAppInfo> {
    let pid = val
        .get("pid")
        .and_then(JsonValue::as_i64)
        .and_then(|v| i32::try_from(v).ok())?;
    let bundle_id = val
        .get("bundle_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let name = val
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let bundle_path = val
        .get("bundle_path")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let active = val
        .get("active")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let hidden = val
        .get("hidden")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let window_count = val
        .get("window_count")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    Some(RunningAppInfo {
        pid,
        bundle_id,
        name,
        bundle_path,
        active,
        hidden,
        window_count,
        phys_footprint_bytes: decode_u64_field(val, "phys_footprint_bytes"),
        resident_bytes: decode_u64_field(val, "resident_bytes"),
        compressed_swap_bytes: decode_u64_field(val, "compressed_swap_bytes"),
        cpu_time_ns: decode_u64_field(val, "cpu_time_ns"),
    })
}

fn encode_running_apps_reply_json(apps: &[RunningAppInfo]) -> String {
    let mut arr = String::from("[");
    for (idx, app) in apps.iter().enumerate() {
        if idx > 0 {
            arr.push(',');
        }
        arr.push_str(&encode_running_app_json(app));
    }
    arr.push(']');
    format!("{{\"ok\":true,\"apps\":{arr}}}")
}

fn encode_i32_array_json(values: &[i32]) -> String {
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

fn encode_u32_array_json(values: &[u32]) -> String {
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

fn encode_str_array_json(values: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_escape(v));
    }
    out.push(']');
    out
}

fn decode_i32_array(val: Option<&JsonValue>) -> Vec<i32> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_i64)
                .filter_map(|v| i32::try_from(v).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn decode_u32_array(val: Option<&JsonValue>) -> Vec<u32> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_i64)
                .filter_map(|v| u32::try_from(v).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn decode_str_array(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Triple-buffered `0600` shared-memory ring file written by the sidecar helper
/// and mapped zero-copy by `wc-macos-window-bridge` -> KWin/GNOME `wl_shm`.
pub struct CaptureShmRing {
    window_id: u32,
    path: PathBuf,
    ptr: *mut u8,
    total_bytes: usize,
    slot_bytes: usize,
    slots: u32,
    next_seq: u64,
}

// SAFETY: `CaptureShmRing` owns an exclusive writable mapping of its private
// `0600` shared-memory file and is only mutated through `&mut self`.
unsafe impl Send for CaptureShmRing {}

impl CaptureShmRing {
    pub fn create(window_id: u32, width: i32, height: i32) -> io::Result<Self> {
        static RING_SEQ: AtomicU64 = AtomicU64::new(1);
        let w = width.max(1) as usize;
        let h = height.max(1) as usize;
        let raw_slot = w
            .checked_mul(4)
            .and_then(|s| s.checked_mul(h))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "capture size overflow"))?;
        let slot_bytes = (raw_slot.max(4096) + 4095) & !4095;
        let slots = CAPTURE_RING_SLOTS;
        let total_bytes = slot_bytes
            .checked_mul(slots as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ring size overflow"))?;
        if total_bytes > i32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ring size exceeds wl_shm i32 limit",
            ));
        }

        let seq = RING_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wc-sck-{}-{}-{seq}.shm",
            std::process::id(),
            window_id
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        if let Err(err) = file.set_len(total_bytes as u64) {
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        // SAFETY: `file` is a freshly truncated regular file of `total_bytes` bytes.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        Ok(Self {
            window_id,
            path,
            ptr: ptr.cast::<u8>(),
            total_bytes,
            slot_bytes,
            slots,
            next_seq: 1,
        })
    }

    pub fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    pub fn slots(&self) -> u32 {
        self.slots
    }

    pub fn slot_bytes(&self) -> u64 {
        self.slot_bytes as u64
    }

    /// Write one BGRA8888 (`WL_SHM_FORMAT_ARGB8888`) frame from a safe byte slice
    /// into the next ring slot, growing automatically if the window resized larger.
    pub fn write_bgra_slice(
        &mut self,
        width: i32,
        height: i32,
        src_stride: usize,
        src: &[u8],
    ) -> io::Result<CaptureFrameNotice> {
        if width <= 0 || height <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid capture frame dimensions",
            ));
        }
        let needed_src = src_stride
            .checked_mul(height as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "source size overflow"))?;
        if src.len() < needed_src {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source slice shorter than stride * height",
            ));
        }
        // SAFETY: `src` is valid for at least `src_stride * height` readable bytes.
        unsafe { self.write_bgra_frame(width, height, src_stride, src.as_ptr()) }
    }

    /// Write one BGRA8888 (`WL_SHM_FORMAT_ARGB8888`) frame into the next ring
    /// slot, growing to a new ring file automatically if the window resized larger.
    ///
    /// # Safety
    /// `src_ptr` must be non-null and valid for reading `src_stride * height` bytes
    /// (for example, a read-locked `IOSurface` base address).
    pub unsafe fn write_bgra_frame(
        &mut self,
        width: i32,
        height: i32,
        src_stride: usize,
        src_ptr: *const u8,
    ) -> io::Result<CaptureFrameNotice> {
        if width <= 0 || height <= 0 || src_ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid capture frame dimensions",
            ));
        }
        let w = width as usize;
        let h = height as usize;
        let dst_stride = w
            .checked_mul(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "stride overflow"))?;
        if src_stride < dst_stride {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source stride smaller than row width",
            ));
        }
        let needed = dst_stride
            .checked_mul(h)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame size overflow"))?;
        if needed > self.slot_bytes {
            let mut grown = Self::create(self.window_id, width, height)?;
            grown.next_seq = self.next_seq;
            *self = grown;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let slot = ((seq - 1) % u64::from(self.slots)) as usize;
        let offset = slot
            .checked_mul(self.slot_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "slot offset overflow"))?;
        let offset_u32 = u32::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "slot offset exceeds u32"))?;

        // SAFETY: `offset + needed <= self.total_bytes` because `slot < self.slots`
        // and `needed <= self.slot_bytes`; caller guarantees `src_ptr` is readable
        // for `src_stride * h` bytes (locked IOSurface or valid slice).
        unsafe {
            let dst = self.ptr.add(offset);
            if src_stride == dst_stride {
                std::ptr::copy_nonoverlapping(src_ptr, dst, needed);
            } else {
                for row in 0..h {
                    std::ptr::copy_nonoverlapping(
                        src_ptr.add(row * src_stride),
                        dst.add(row * dst_stride),
                        dst_stride,
                    );
                }
            }
        }

        Ok(CaptureFrameNotice {
            window_id: self.window_id,
            seq,
            shm_path: self.path_str(),
            offset: offset_u32,
            width,
            height,
            stride: dst_stride as i32,
            format: WL_SHM_FORMAT_ARGB8888,
        })
    }
}

impl Drop for CaptureShmRing {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.total_bytes > 0 {
            // SAFETY: `ptr` and `total_bytes` came from a successful `mmap` in `create`.
            unsafe {
                libc::munmap(self.ptr.cast(), self.total_bytes);
            }
            self.ptr = std::ptr::null_mut();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn verify_peer_same_uid(stream: &UnixStream) -> io::Result<()> {
    let peer = peer_uid(stream.as_raw_fd())?;
    // SAFETY: geteuid() is always safe and side-effect free.
    let self_uid = unsafe { libc::geteuid() };
    if peer != self_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("peer uid {peer} != euid {self_uid}"),
        ));
    }
    Ok(())
}

// -------------------------------------------------- Sidecar server (helper) ---

/// Host hardware provider served by `wc-macos-hw-helper` inside `WaycomposeHardwareHelper.app`.
pub trait SidecarProvider: Send + Sync + 'static {
    fn bundle_id(&self) -> String;
    fn location_auth(&self) -> String;
    fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String>;
    fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String>;
    fn bt_snapshot(&self) -> Result<BtSnapshot, String>;
    fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String>;
    fn stop_location(&self);
    fn cached_location(&self) -> Option<LocationFix> {
        None
    }
    fn capture_permission(&self, _request: bool) -> bool {
        false
    }
    fn start_capture(
        &self,
        _window_id: u32,
        _width: i32,
        _height: i32,
        _tx: mpsc::Sender<CaptureStreamEvent>,
    ) -> Result<CaptureSessionInfo, CaptureStartError> {
        Err(CaptureStartError::unavailable(
            "screen capture unavailable on this sidecar",
        ))
    }
    fn stop_capture(&self, _window_id: u32) {}

    fn ax_status(&self) -> AxStatusInfo {
        AxStatusInfo {
            trusted: false,
            detail: "accessibility unavailable on this sidecar".to_string(),
        }
    }

    fn ax_list_windows(
        &self,
        _filter_pids: &[i32],
        _filter_bundles: &[String],
    ) -> Result<Vec<AxWindowInfo>, String> {
        Err("ax_list_windows unavailable on this sidecar".to_string())
    }

    fn ax_query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> Result<Vec<AxWindowInfo>, String> {
        let mut list = self.ax_list_windows(filter_pids, filter_bundles)?;
        if !tracked_ids.is_empty() {
            list.retain(|w| tracked_ids.contains(&w.cg_window_id));
        }
        Ok(list)
    }

    fn ax_set_geometry(
        &self,
        _cg_window_id: u32,
        _host_pid: i32,
        _x: f64,
        _y: f64,
        _width: f64,
        _height: f64,
    ) -> Result<(), String> {
        Err("ax_set_geometry unavailable on this sidecar".to_string())
    }

    fn ax_set_minimized(
        &self,
        _cg_window_id: u32,
        _host_pid: i32,
        _minimized: bool,
    ) -> Result<(), String> {
        Err("ax_set_minimized unavailable on this sidecar".to_string())
    }

    fn ax_raise_and_focus(&self, _cg_window_id: u32, _host_pid: i32) -> Result<(), String> {
        Err("ax_raise_and_focus unavailable on this sidecar".to_string())
    }

    fn ax_close_window(&self, _cg_window_id: u32, _host_pid: i32) -> Result<(), String> {
        Err("ax_close_window unavailable on this sidecar".to_string())
    }

    fn ax_window_crop_top(&self, _cg_window_id: u32, _host_pid: i32) -> Result<f64, String> {
        Ok(0.0)
    }

    fn ax_watch_pid(&self, _host_pid: i32) -> Result<(), String> {
        Ok(())
    }

    fn ax_unwatch_pid(&self, _host_pid: i32) -> Result<(), String> {
        Ok(())
    }

    fn ax_start_events(&self, _tx: mpsc::Sender<AxStreamEvent>) -> Result<(), String> {
        Ok(())
    }

    fn ax_stop_events(&self) {}

    fn ax_get_menubar(&self, _host_pid: i32) -> Result<Vec<MenuNode>, String> {
        Err("ax_get_menubar unavailable on this sidecar".to_string())
    }

    fn ax_press_menu_item(&self, _host_pid: i32, _path: &[u32]) -> Result<(), String> {
        Err("ax_press_menu_item unavailable on this sidecar".to_string())
    }

    fn ax_list_running_apps(&self) -> Result<Vec<RunningAppInfo>, String> {
        Err("ax_list_running_apps unavailable on this sidecar".to_string())
    }

    fn ax_quit_app(&self, _pid: i32, _force: bool) -> Result<(), String> {
        Err("ax_quit_app unavailable on this sidecar".to_string())
    }

    fn ax_reopen_app(&self, _bundle_id: &str) -> Result<(), String> {
        Err("ax_reopen_app unavailable on this sidecar".to_string())
    }

    fn camera_permission(&self) -> TccPermissionState {
        TccPermissionState::Unknown
    }

    fn camera_list(&self) -> Result<Vec<CameraDevice>, String> {
        Ok(Vec::new())
    }

    fn camera_start(
        &self,
        _device_id: &str,
        _width: u32,
        _height: u32,
        _fps: u32,
    ) -> Result<CameraSessionInfo, CameraStartError> {
        Err(CameraStartError::unavailable(
            "camera capture unavailable on this sidecar",
        ))
    }

    fn camera_stop(&self, _session_id: &str) {}

    fn tcc_permissions_status(&self) -> TccPermissionsStatus {
        TccPermissionsStatus {
            accessibility: if self.ax_status().trusted {
                TccPermissionState::Granted
            } else {
                TccPermissionState::Denied
            },
            screen_recording: if self.capture_permission(false) {
                TccPermissionState::Granted
            } else {
                TccPermissionState::Denied
            },
            location: TccPermissionState::parse(&self.location_auth()),
            bluetooth: TccPermissionState::Unknown,
            camera: self.camera_permission(),
            helper_app_path: String::new(),
        }
    }

    fn tcc_open_settings(&self, permission: &str) -> Result<(), String> {
        if !is_valid_tcc_permission(permission) {
            return Err(format!("unknown tcc permission: {permission}"));
        }
        Err("tcc_open_settings unavailable on this sidecar".to_string())
    }

    fn virtual_display_ensure(&self) -> Option<VirtualDisplayInfo> {
        None
    }

    fn virtual_display_ensure_custom(&self, _cfg: VirtualDisplayConfig) -> Option<VirtualDisplayInfo> {
        self.virtual_display_ensure()
    }

    fn virtual_display_release(&self) {}

    fn virtual_display_screenshot(
        &self,
        _display_id: Option<u32>,
        _path: &Path,
    ) -> Result<VirtualDisplayScreenshotResult, String> {
        Err("virtual_display_screenshot unavailable on this sidecar".to_string())
    }

    fn virtual_display_input(&self, _req: &VirtualDisplayInputRequest) -> Result<(), String> {
        Err("virtual_display_input unavailable on this sidecar".to_string())
    }

    /// Update or show the Liquid Glass compositor backdrop window positioned
    /// immediately behind a staged macOS window on `"Waycompose Stage"`.
    fn update_glass_backdrop(&self, _update: &GlassBackdropUpdate) -> Result<(), String> {
        Ok(())
    }

    /// Hide and destroy the Liquid Glass backdrop window for `window_id`
    /// (`0` clears all active backdrops).
    fn clear_glass_backdrop(&self, _window_id: u32) {}

    fn frontmost_app(&self) -> Option<FrontmostAppInfo> {
        None
    }

    fn activate_face_for_target(&self, _target: &str) -> Result<bool, String> {
        Ok(false)
    }

    fn activate_app(&self, _pid: Option<i32>, _bundle_id: Option<&str>) -> Result<bool, String> {
        Ok(false)
    }

    fn set_focus_sync_hosted_pid(&self, _pid: i32, _target: Option<&str>) -> Result<(), String> {
        Ok(())
    }

    /// Request a graceful self-restart of `WaycomposeHardwareHelper.app`.
    fn restart_helper(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Bind a `0600` Unix domain socket for the TCC sidecar helper.
pub fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

struct LocationHub<P: SidecarProvider> {
    provider: Arc<P>,
    subscribers: Mutex<BTreeMap<u64, Arc<Mutex<UnixStream>>>>,
    next_id: AtomicU64,
    active: AtomicBool,
}

impl<P: SidecarProvider> LocationHub<P> {
    fn new(provider: Arc<P>) -> Self {
        Self {
            provider,
            subscribers: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            active: AtomicBool::new(false),
        }
    }

    fn subscribe(self: &Arc<Self>, writer: Arc<Mutex<UnixStream>>) -> Result<u64, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let should_start = {
            let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = subs.is_empty();
            subs.insert(id, writer);
            was_empty
        };
        if should_start && !self.active.swap(true, Ordering::SeqCst) {
            let (tx, rx) = mpsc::channel::<LocationEvent>();
            if let Err(err) = self.provider.start_location(tx) {
                self.active.store(false, Ordering::SeqCst);
                self.subscribers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                return Err(err);
            }
            let hub = Arc::clone(self);
            let _ = thread::Builder::new()
                .name("wc-hw-helper-loc-fanout".to_string())
                .spawn(move || {
                    while let Ok(LocationEvent::FixUpdated(fix)) = rx.recv() {
                        hub.broadcast_fix(&fix);
                    }
                });
        }
        Ok(id)
    }

    fn unsubscribe(&self, id: u64) {
        let became_empty = {
            let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subs.remove(&id);
            subs.is_empty()
        };
        if became_empty && self.active.swap(false, Ordering::SeqCst) {
            self.provider.stop_location();
        }
    }

    fn stop_all(&self) {
        self.subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if self.active.swap(false, Ordering::SeqCst) {
            self.provider.stop_location();
        }
    }

    fn broadcast_fix(&self, fix: &LocationFix) {
        let line = format!("{}\n", encode_location_event_json(fix));
        let targets: Vec<(u64, Arc<Mutex<UnixStream>>)> = self
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (*k, Arc::clone(v)))
            .collect();
        let mut dead = Vec::new();
        for (id, writer) in targets {
            let ok = writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .write_all(line.as_bytes())
                .is_ok();
            if !ok {
                dead.push(id);
            }
        }
        for id in dead {
            self.unsubscribe(id);
        }
    }
}

struct AxEventHub<P: SidecarProvider> {
    provider: Arc<P>,
    subscribers: Mutex<BTreeMap<u64, Arc<Mutex<UnixStream>>>>,
    next_id: AtomicU64,
    active: AtomicBool,
}

impl<P: SidecarProvider> AxEventHub<P> {
    fn new(provider: Arc<P>) -> Self {
        Self {
            provider,
            subscribers: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            active: AtomicBool::new(false),
        }
    }

    fn subscribe(self: &Arc<Self>, writer: Arc<Mutex<UnixStream>>) -> Result<u64, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let should_start = {
            let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = subs.is_empty();
            subs.insert(id, writer);
            was_empty
        };
        if should_start && !self.active.swap(true, Ordering::SeqCst) {
            let (tx, rx) = mpsc::channel::<AxStreamEvent>();
            if let Err(err) = self.provider.ax_start_events(tx) {
                self.active.store(false, Ordering::SeqCst);
                self.subscribers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                return Err(err);
            }
            let hub = Arc::clone(self);
            let _ = thread::Builder::new()
                .name("wc-hw-helper-ax-fanout".to_string())
                .spawn(move || {
                    while let Ok(ev) = rx.recv() {
                        hub.broadcast_event(&ev);
                    }
                });
        }
        Ok(id)
    }

    fn unsubscribe(&self, id: u64) {
        let became_empty = {
            let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subs.remove(&id);
            subs.is_empty()
        };
        if became_empty && self.active.swap(false, Ordering::SeqCst) {
            self.provider.ax_stop_events();
        }
    }

    fn stop_all(&self) {
        self.subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if self.active.swap(false, Ordering::SeqCst) {
            self.provider.ax_stop_events();
        }
    }

    fn broadcast_event(&self, ev: &AxStreamEvent) {
        let line = format!("{}\n", encode_ax_event_json(ev));
        let targets: Vec<(u64, Arc<Mutex<UnixStream>>)> = self
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (*k, Arc::clone(v)))
            .collect();
        let mut dead = Vec::new();
        for (id, writer) in targets {
            let ok = writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .write_all(line.as_bytes())
                .is_ok();
            if !ok {
                dead.push(id);
            }
        }
        for id in dead {
            self.unsubscribe(id);
        }
    }
}

fn write_json_line(writer: &Arc<Mutex<UnixStream>>, line: &str) -> io::Result<()> {
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    guard.write_all(line.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

fn handle_sidecar_connection<P: SidecarProvider>(
    stream: UnixStream,
    provider: Arc<P>,
    loc_hub: Arc<LocationHub<P>>,
    ax_hub: Arc<AxEventHub<P>>,
    shutdown: Option<SidecarShutdownHandle>,
) {
    if verify_peer_same_uid(&stream).is_err() {
        return;
    }
    configure_sidecar_stream(&stream, Some(RPC_TIMEOUT));
    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    configure_sidecar_stream(&write_stream, Some(RPC_TIMEOUT));
    let writer = Arc::new(Mutex::new(write_stream));
    let mut reader = BufReader::new(stream);
    let mut loc_sub_id: Option<u64> = None;
    let mut ax_sub_id: Option<u64> = None;
    let mut active_captures: Vec<u32> = Vec::new();
    let mut active_cameras: Vec<String> = Vec::new();

    let mut line = String::new();
    loop {
        match read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES) {
            Ok(0) => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let _ = write_json_line(&writer, &encode_err_json(&e.to_string()));
                break;
            }
            Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(req) = mini_json::parse(trimmed) else {
            if write_json_line(&writer, &encode_err_json("invalid json")).is_err() {
                break;
            }
            continue;
        };
        let Some(op) = req
            .get("op")
            .or_else(|| req.get("cmd"))
            .and_then(JsonValue::as_str)
        else {
            if write_json_line(&writer, &encode_err_json("missing op")).is_err() {
                break;
            }
            continue;
        };
        match op {
            "ping" => {
                let resp = format!(
                    "{{\"ok\":true,\"bundle_id\":{},\"location_auth\":{}}}",
                    json_escape(&provider.bundle_id()),
                    json_escape(&provider.location_auth()),
                );
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "wifi_snapshot" => {
                let resp = match provider.wifi_snapshot() {
                    Ok((cw, aps)) => encode_wifi_reply_json(&cw, &aps),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "wifi_scan" => {
                let resp = match provider.wifi_scan() {
                    Ok((cw, aps)) => encode_wifi_reply_json(&cw, &aps),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "bt_snapshot" => {
                let resp = match provider.bt_snapshot() {
                    Ok(snap) => encode_bt_snapshot_json(&snap),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "location_start" => {
                if loc_sub_id.is_none() {
                    match loc_hub.subscribe(Arc::clone(&writer)) {
                        Ok(id) => {
                            loc_sub_id = Some(id);
                            if write_json_line(&writer, "{\"ok\":true}").is_err() {
                                break;
                            }
                            if let Some(fix) = provider.cached_location()
                                && write_json_line(&writer, &encode_location_event_json(&fix))
                                    .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            if write_json_line(&writer, &encode_err_json(&e)).is_err() {
                                break;
                            }
                        }
                    }
                } else if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "location_stop" => {
                if let Some(id) = loc_sub_id.take() {
                    loc_hub.unsubscribe(id);
                }
                if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "capture_permission" => {
                let request = req
                    .get("request")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let granted = provider.capture_permission(request);
                let resp = format!("{{\"ok\":true,\"granted\":{granted}}}");
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "capture_start" => {
                let window_id = req
                    .get("window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok());
                let width = req
                    .get("width")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(1)
                    .max(1);
                let height = req
                    .get("height")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(1)
                    .max(1);
                let Some(window_id) = window_id else {
                    if write_json_line(&writer, &encode_err_json("capture_start missing window_id"))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                if active_captures.contains(&window_id) {
                    provider.stop_capture(window_id);
                    active_captures.retain(|&id| id != window_id);
                }
                let (tx, rx) = mpsc::channel::<CaptureStreamEvent>();
                match provider.start_capture(window_id, width, height, tx) {
                    Ok(info) => {
                        active_captures.push(window_id);
                        let ack = format!(
                            "{{\"ok\":true,\"status\":\"active\",\"window_id\":{},\"shm_path\":{},\"slots\":{},\"slot_bytes\":{}}}",
                            info.window_id,
                            json_escape(&info.shm_path),
                            info.slots,
                            info.slot_bytes,
                        );
                        if write_json_line(&writer, &ack).is_err() {
                            break;
                        }
                        let fanout_writer = Arc::clone(&writer);
                        let fanout_provider = Arc::clone(&provider);
                        let _ = thread::Builder::new()
                            .name(format!("wc-hw-cap-{window_id}"))
                            .spawn(move || {
                                while let Ok(ev) = rx.recv() {
                                    let encoded = match ev {
                                        CaptureStreamEvent::Frame(notice) => {
                                            encode_capture_frame_event_json(&notice)
                                        }
                                        CaptureStreamEvent::Stopped { window_id, reason } => {
                                            encode_capture_stopped_event_json(window_id, &reason)
                                        }
                                    };
                                    if write_json_line(&fanout_writer, &encoded).is_err() {
                                        fanout_provider.stop_capture(window_id);
                                        break;
                                    }
                                }
                            });
                    }
                    Err(err) => {
                        if write_json_line(&writer, &encode_capture_err_json(&err)).is_err() {
                            break;
                        }
                    }
                }
            }
            "capture_stop" => {
                if let Some(window_id) = req
                    .get("window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok())
                {
                    provider.stop_capture(window_id);
                    active_captures.retain(|&id| id != window_id);
                } else {
                    for id in active_captures.drain(..) {
                        provider.stop_capture(id);
                    }
                }
                if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "ax_status" => {
                let st = provider.ax_status();
                let resp = format!(
                    "{{\"ok\":true,\"trusted\":{},\"detail\":{}}}",
                    st.trusted,
                    json_escape(&st.detail),
                );
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_list_windows" => {
                let filter_pids = decode_i32_array(req.get("filter_pids"));
                let filter_bundles = decode_str_array(req.get("filter_bundles"));
                let resp = match provider.ax_list_windows(&filter_pids, &filter_bundles) {
                    Ok(wins) => encode_ax_windows_reply_json(&wins),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_query_tracked_windows" => {
                let tracked_ids = decode_u32_array(req.get("tracked_ids"));
                let filter_pids = decode_i32_array(req.get("filter_pids"));
                let filter_bundles = decode_str_array(req.get("filter_bundles"));
                let resp = match provider.ax_query_tracked_windows(
                    &tracked_ids,
                    &filter_pids,
                    &filter_bundles,
                ) {
                    Ok(wins) => encode_ax_windows_reply_json(&wins),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_set_geometry" => {
                let wid = req
                    .get("cg_window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok());
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let x = req.get("x").and_then(JsonValue::as_f64);
                let y = req.get("y").and_then(JsonValue::as_f64);
                let width = req.get("width").and_then(JsonValue::as_f64);
                let height = req.get("height").and_then(JsonValue::as_f64);
                let resp = match (wid, pid, x, y, width, height) {
                    (Some(wid), Some(pid), Some(x), Some(y), Some(w), Some(h)) => {
                        match provider.ax_set_geometry(wid, pid, x, y, w, h) {
                            Ok(()) => "{\"ok\":true}".to_string(),
                            Err(e) => encode_err_json(&e),
                        }
                    }
                    _ => encode_err_json("ax_set_geometry missing fields"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_set_minimized" => {
                let wid = req
                    .get("cg_window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok());
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let minimized = req.get("minimized").and_then(JsonValue::as_bool);
                let resp = match (wid, pid, minimized) {
                    (Some(wid), Some(pid), Some(minimized)) => {
                        match provider.ax_set_minimized(wid, pid, minimized) {
                            Ok(()) => "{\"ok\":true}".to_string(),
                            Err(e) => encode_err_json(&e),
                        }
                    }
                    _ => encode_err_json("ax_set_minimized missing fields"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_raise_and_focus" => {
                let wid = req
                    .get("cg_window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok());
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let resp = match (wid, pid) {
                    (Some(wid), Some(pid)) => match provider.ax_raise_and_focus(wid, pid) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    _ => encode_err_json("ax_raise_and_focus missing fields"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_close_window" => {
                let wid = req
                    .get("cg_window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok());
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let resp = match (wid, pid) {
                    (Some(wid), Some(pid)) => match provider.ax_close_window(wid, pid) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    _ => encode_err_json("ax_close_window missing fields"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_window_crop_top" => {
                let wid = req
                    .get("cg_window_id")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok());
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let resp = match (wid, pid) {
                    (Some(wid), Some(pid)) => match provider.ax_window_crop_top(wid, pid) {
                        Ok(crop_top) => format!(
                            "{{\"ok\":true,\"crop_top\":{}}}",
                            json_f64(crop_top, 0.0)
                        ),
                        Err(e) => encode_err_json(&e),
                    },
                    _ => encode_err_json("ax_window_crop_top missing fields"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_watch_pid" => {
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let resp = match pid {
                    Some(pid) => match provider.ax_watch_pid(pid) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    None => encode_err_json("ax_watch_pid missing host_pid"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_unwatch_pid" => {
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let resp = match pid {
                    Some(pid) => match provider.ax_unwatch_pid(pid) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    None => encode_err_json("ax_unwatch_pid missing host_pid"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_subscribe" => {
                if ax_sub_id.is_none() {
                    match ax_hub.subscribe(Arc::clone(&writer)) {
                        Ok(id) => {
                            ax_sub_id = Some(id);
                            if write_json_line(&writer, "{\"ok\":true}").is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            if write_json_line(&writer, &encode_err_json(&e)).is_err() {
                                break;
                            }
                        }
                    }
                } else if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "ax_unsubscribe" => {
                if let Some(id) = ax_sub_id.take() {
                    ax_hub.unsubscribe(id);
                }
                if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "ax_get_menubar" => {
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let resp = match pid {
                    Some(pid) => match provider.ax_get_menubar(pid) {
                        Ok(items) => encode_menubar_reply_json(&items),
                        Err(e) => encode_err_json(&e),
                    },
                    None => encode_err_json("ax_get_menubar missing host_pid"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_press_menu_item" => {
                let pid = req
                    .get("host_pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let path = decode_u32_array(req.get("path"));
                let resp = match pid {
                    Some(pid) if !path.is_empty() => match provider.ax_press_menu_item(pid, &path) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    _ => encode_err_json("ax_press_menu_item missing host_pid or path"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_list_running_apps" => {
                let resp = match provider.ax_list_running_apps() {
                    Ok(apps) => encode_running_apps_reply_json(&apps),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_quit_app" => {
                let pid = req
                    .get("pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let force = req
                    .get("force")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let resp = match pid {
                    Some(pid) if pid <= 0 => encode_err_json(&format!("invalid pid {pid}")),
                    Some(pid) if pid == std::process::id() as i32 => {
                        encode_err_json(PROTECTED_SYSTEM_APP_ERR)
                    }
                    Some(pid) => match provider.ax_quit_app(pid, force) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    None => encode_err_json("ax_quit_app missing pid"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "ax_reopen_app" => {
                let bundle_id = req.get("bundle_id").and_then(JsonValue::as_str);
                let resp = match bundle_id {
                    Some(b) if !b.is_empty() => match provider.ax_reopen_app(b) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    _ => encode_err_json("ax_reopen_app missing bundle_id"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "camera_permission" => {
                let state = provider.camera_permission();
                let resp = format!(
                    "{{\"ok\":true,\"state\":{},\"granted\":{}}}",
                    json_escape(state.as_str()),
                    state.is_granted(),
                );
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "camera_list" => {
                let resp = match provider.camera_list() {
                    Ok(devices) => encode_camera_list_reply_json(&devices),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "camera_start" => {
                let device_id = req
                    .get("device_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let width = req
                    .get("width")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(1280);
                let height = req
                    .get("height")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(720);
                let fps = req
                    .get("fps")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(30);
                let resp = match provider.camera_start(device_id, width, height, fps) {
                    Ok(info) => {
                        active_cameras.push(info.session_id.clone());
                        format!(
                            "{{\"ok\":true,\"status\":\"active\",\"session_id\":{},\"device_id\":{},\"shm_path\":{},\"width\":{},\"height\":{},\"fps\":{},\"pixel_format\":{},\"slots\":{},\"slot_bytes\":{}}}",
                            json_escape(&info.session_id),
                            json_escape(&info.device_id),
                            json_escape(&info.shm_path),
                            info.width,
                            info.height,
                            info.fps,
                            json_escape(info.pixel_format.as_str()),
                            info.slots,
                            info.slot_bytes,
                        )
                    }
                    Err(err) => encode_camera_err_json(&err),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "camera_stop" => {
                if let Some(session_id) = req
                    .get("session_id")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                {
                    provider.camera_stop(session_id);
                    active_cameras.retain(|s| s != session_id);
                } else {
                    for sid in active_cameras.drain(..) {
                        provider.camera_stop(&sid);
                    }
                }
                if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "tcc_permissions_status" => {
                let st = provider.tcc_permissions_status();
                let resp = encode_tcc_permissions_reply_json(&st);
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "tcc_open_settings" => {
                let permission = req.get("permission").and_then(JsonValue::as_str);
                let resp = match permission {
                    Some(p) if is_valid_tcc_permission(p) => match provider.tcc_open_settings(p) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    Some(p) => encode_err_json(&format!("unknown tcc permission: {p}")),
                    None => encode_err_json("tcc_open_settings missing permission"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "virtual_display_ensure" => {
                let resp = if req.get("width").is_some()
                    || req.get("w").is_some()
                    || req.get("height").is_some()
                    || req.get("h").is_some()
                {
                    match decode_virtual_display_config_json(&req) {
                        Ok(cfg) => encode_virtual_display_reply_json(
                            provider.virtual_display_ensure_custom(cfg),
                        ),
                        Err(e) => encode_err_json(&e),
                    }
                } else {
                    encode_virtual_display_reply_json(provider.virtual_display_ensure())
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "virtual_display_ensure_custom" => {
                let resp = match decode_virtual_display_config_json(&req) {
                    Ok(cfg) => encode_virtual_display_reply_json(
                        provider.virtual_display_ensure_custom(cfg),
                    ),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "virtual_display_release" => {
                provider.virtual_display_release();
                if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "virtual_display_screenshot" => {
                let resp = match decode_virtual_display_screenshot_request_json(&req) {
                    Ok(shot_req) => match provider
                        .virtual_display_screenshot(shot_req.display_id, Path::new(&shot_req.path))
                    {
                        Ok(res) => encode_virtual_display_screenshot_reply_json(&res),
                        Err(e) => encode_err_json(&e),
                    },
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "virtual_display_input" => {
                let resp = match decode_virtual_display_input_request_json(&req) {
                    Ok(input_req) => match provider.virtual_display_input(&input_req) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "update_glass_backdrop" => {
                let resp = match decode_update_glass_backdrop_request_json(&req) {
                    Some(update) => match provider.update_glass_backdrop(&update) {
                        Ok(()) => "{\"ok\":true}".to_string(),
                        Err(e) => encode_err_json(&e),
                    },
                    None => encode_err_json("update_glass_backdrop missing or invalid fields"),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "clear_glass_backdrop" => {
                let wid = decode_clear_glass_backdrop_request_json(&req).unwrap_or(0);
                provider.clear_glass_backdrop(wid);
                if write_json_line(&writer, "{\"ok\":true}").is_err() {
                    break;
                }
            }
            "frontmost_app" => {
                let info = provider.frontmost_app();
                let resp = encode_frontmost_app_reply_json(info.as_ref());
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "activate_face_for_target" => {
                let target = req
                    .get("target")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("auto");
                let resp = match provider.activate_face_for_target(target) {
                    Ok(activated) => format!("{{\"ok\":true,\"activated\":{activated}}}"),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "activate_app" => {
                let pid = req
                    .get("pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .filter(|&p| p > 0);
                let bundle_id = req
                    .get("bundle_id")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.trim().is_empty());
                let resp = if pid.is_none() && bundle_id.is_none() {
                    encode_err_json("activate_app requires pid or bundle_id")
                } else {
                    match provider.activate_app(pid, bundle_id) {
                        Ok(activated) => format!("{{\"ok\":true,\"activated\":{activated}}}"),
                        Err(e) => encode_err_json(&e),
                    }
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "set_focus_sync_hosted_pid" => {
                let pid = req
                    .get("pid")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(0);
                let target = req
                    .get("target")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.trim().is_empty());
                let resp = match provider.set_focus_sync_hosted_pid(pid, target) {
                    Ok(()) => format!("{{\"ok\":true,\"pid\":{pid}}}"),
                    Err(e) => encode_err_json(&e),
                };
                if write_json_line(&writer, &resp).is_err() {
                    break;
                }
            }
            "restart_helper" => {
                match provider.restart_helper() {
                    Ok(()) => {
                        let _ = write_json_line(&writer, "{\"ok\":true,\"restarting\":true}");
                        if let Some(ref sd) = shutdown {
                            sd.shutdown();
                        }
                        break;
                    }
                    Err(e) => {
                        if write_json_line(&writer, &encode_err_json(&e)).is_err() {
                            break;
                        }
                    }
                }
            }
            "shutdown" => {
                let _ = write_json_line(&writer, "{\"ok\":true}");
                if let Some(ref sd) = shutdown {
                    sd.shutdown();
                }
                break;
            }
            other => {
                if write_json_line(&writer, &encode_err_json(&format!("unknown op: {other}")))
                    .is_err()
                {
                    break;
                }
            }
        }
    }

    if let Some(id) = loc_sub_id.take() {
        loc_hub.unsubscribe(id);
    }
    if let Some(id) = ax_sub_id.take() {
        ax_hub.unsubscribe(id);
    }
    for wid in active_captures.drain(..) {
        provider.stop_capture(wid);
    }
    for sid in active_cameras.drain(..) {
        provider.camera_stop(&sid);
    }
}

/// Handle to stop a running [`serve_with_shutdown`] sidecar server cleanly.
#[derive(Clone)]
pub struct SidecarShutdownHandle {
    flag: Arc<AtomicBool>,
    wake_tx: Arc<UnixStream>,
}

impl SidecarShutdownHandle {
    pub fn shutdown(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let mut s: &UnixStream = &self.wake_tx;
        let _ = s.write(&[1u8]);
    }
}

#[cfg(target_os = "macos")]
struct SocketVnodeWatcher {
    kq_fd: OwnedFd,
    _dir_fd: OwnedFd,
    socket_path: PathBuf,
    sock_dev: u64,
    sock_ino: u64,
}

#[cfg(target_os = "macos")]
impl SocketVnodeWatcher {
    fn new(socket_path: &Path) -> io::Result<Self> {
        let initial_meta = std::fs::symlink_metadata(socket_path)?;
        let sock_dev = initial_meta.dev();
        let sock_ino = initial_meta.ino();

        // XNU returns EOPNOTSUPP on open(O_EVTONLY) for a Unix socket vnode directly,
        // so watch the socket's parent directory via EVFILT_VNODE (NOTE_WRITE | NOTE_DELETE
        // | NOTE_RENAME | NOTE_REVOKE) and re-stat our socket's (dev, ino) on wakeup.
        let parent_dir = match socket_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let c_parent = CString::new(parent_dir.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket parent contains NUL"))?;
        // SAFETY: `c_parent` is NUL-terminated; `O_EVTONLY` opens directories on macOS for kqueue.
        let dir_raw = unsafe { libc::open(c_parent.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
        if dir_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dir_raw` is a freshly opened valid file descriptor.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

        // SAFETY: `kqueue()` takes no arguments and returns a new fd or -1.
        let kq_raw = unsafe { libc::kqueue() };
        if kq_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `kq_raw` is valid; set FD_CLOEXEC so children never inherit it.
        unsafe {
            let _ = libc::fcntl(kq_raw, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        // SAFETY: `kq_raw` is a freshly opened valid kqueue descriptor.
        let kq_fd = unsafe { OwnedFd::from_raw_fd(kq_raw) };

        let changelist = libc::kevent {
            ident: dir_fd.as_raw_fd() as libc::uintptr_t,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: libc::NOTE_WRITE | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: `kq_fd` is valid and `changelist` points to 1 valid `kevent`.
        let rc = unsafe {
            libc::kevent(
                kq_fd.as_raw_fd(),
                &changelist,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let watcher = Self {
            kq_fd,
            _dir_fd: dir_fd,
            socket_path: socket_path.to_path_buf(),
            sock_dev,
            sock_ino,
        };
        // Close TOCTOU race if socket was unlinked/replaced before kevent attached.
        if !watcher.socket_still_matches() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "socket unlinked or replaced before vnode watch attached",
            ));
        }
        Ok(watcher)
    }

    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.kq_fd.as_fd()
    }

    fn socket_still_matches(&self) -> bool {
        matches!(
            std::fs::symlink_metadata(&self.socket_path),
            Ok(meta) if meta.dev() == self.sock_dev && meta.ino() == self.sock_ino
        )
    }

    fn socket_unlinked(&self) -> bool {
        let mut ev = libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let zero_timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // Drain pending kqueue events (EV_CLEAR resets edge state).
        loop {
            // SAFETY: `kq_fd` is valid, `ev` and `zero_timeout` are valid stack structs.
            let n = unsafe {
                libc::kevent(
                    self.kq_fd.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    &mut ev,
                    1,
                    &zero_timeout,
                )
            };
            if n <= 0 {
                break;
            }
            if ev.filter == libc::EVFILT_VNODE
                && (ev.fflags & (libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE)) != 0
            {
                return true;
            }
        }
        !self.socket_still_matches()
    }
}

fn run_accept_loop<P: SidecarProvider>(
    listener: UnixListener,
    socket_path: Option<&Path>,
    provider: Arc<P>,
    flag: Arc<AtomicBool>,
    wake_rx: UnixStream,
    shutdown_handle: SidecarShutdownHandle,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let loc_hub = Arc::new(LocationHub::new(Arc::clone(&provider)));
    let ax_hub = Arc::new(AxEventHub::new(Arc::clone(&provider)));
    let active_clients: Arc<Mutex<BTreeMap<u64, UnixStream>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let next_client_id = AtomicU64::new(1);

    #[cfg(target_os = "macos")]
    let vnode_watcher = match socket_path {
        Some(path) => match SocketVnodeWatcher::new(path) {
            Ok(w) => Some(w),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                loc_hub.stop_all();
                ax_hub.stop_all();
                return Ok(());
            }
            Err(e) => {
                eprintln!(
                    "wc-macos-hw-helper: unable to attach kqueue vnode watch on {}: {e}",
                    path.display()
                );
                None
            }
        },
        None => None,
    };
    #[cfg(not(target_os = "macos"))]
    let _ = socket_path;

    let mut wake_buf = [0u8; 32];
    loop {
        if flag.load(Ordering::SeqCst) {
            break;
        }
        let mut entries = Vec::with_capacity(3);
        entries.push(PollEntry::new(listener.as_fd(), libc::POLLIN));
        entries.push(PollEntry::new(wake_rx.as_fd(), libc::POLLIN));
        #[cfg(target_os = "macos")]
        if let Some(ref watcher) = vnode_watcher {
            entries.push(PollEntry::new(watcher.as_fd(), libc::POLLIN));
        }

        poll_fds(&mut entries, -1)?;

        if entries[1].revents & libc::POLLIN != 0 {
            let mut rx = &wake_rx;
            let _ = rx.read(&mut wake_buf);
            if flag.load(Ordering::SeqCst) {
                break;
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(ref watcher) = vnode_watcher
            && entries
                .get(2)
                .is_some_and(|e| (e.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0)
            && watcher.socket_unlinked()
        {
            flag.store(true, Ordering::SeqCst);
            break;
        }
        if entries[0].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let cid = next_client_id.fetch_add(1, Ordering::SeqCst);
                        if let Ok(closer) = stream.try_clone() {
                            active_clients
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(cid, closer);
                        }
                        let clients_ref = Arc::clone(&active_clients);
                        let prov = Arc::clone(&provider);
                        let hub = Arc::clone(&loc_hub);
                        let axh = Arc::clone(&ax_hub);
                        let sd = shutdown_handle.clone();
                        let _ = thread::Builder::new()
                            .name("wc-hw-helper-conn".to_string())
                            .spawn(move || {
                                handle_sidecar_connection(stream, prov, hub, axh, Some(sd));
                                clients_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&cid);
                            });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        let remaining: Vec<UnixStream> = std::mem::take(
                            &mut *active_clients.lock().unwrap_or_else(|e| e.into_inner()),
                        )
                        .into_values()
                        .collect();
                        for s in remaining {
                            let _ = s.shutdown(Shutdown::Both);
                        }
                        loc_hub.stop_all();
                        ax_hub.stop_all();
                        return Err(e);
                    }
                }
            }
        }
    }
    let remaining: Vec<UnixStream> = std::mem::take(
        &mut *active_clients.lock().unwrap_or_else(|e| e.into_inner()),
    )
    .into_values()
    .collect();
    for s in remaining {
        let _ = s.shutdown(Shutdown::Both);
    }
    loc_hub.stop_all();
    ax_hub.stop_all();
    Ok(())
}

/// Run the peer-UID-authenticated JSON-lines sidecar server at 0% idle CPU.
pub fn serve_with_shutdown<P: SidecarProvider>(
    listener: UnixListener,
    provider: Arc<P>,
) -> io::Result<(SidecarShutdownHandle, thread::JoinHandle<io::Result<()>>)> {
    let (wake_rx, wake_tx) = UnixStream::pair()?;
    wake_rx.set_nonblocking(true)?;
    wake_tx.set_nonblocking(true)?;
    listener.set_nonblocking(true)?;

    let flag = Arc::new(AtomicBool::new(false));
    let shutdown = SidecarShutdownHandle {
        flag: Arc::clone(&flag),
        wake_tx: Arc::new(wake_tx),
    };
    let shutdown_bg = shutdown.clone();

    let handle = thread::Builder::new()
        .name("wc-hw-helper-accept".to_string())
        .spawn(move || run_accept_loop(listener, None, provider, flag, wake_rx, shutdown_bg))?;

    Ok((shutdown, handle))
}

/// Blocking foreground sidecar server loop (supports `{"op":"shutdown"}`).
pub fn serve_blocking<P: SidecarProvider>(
    listener: UnixListener,
    provider: Arc<P>,
) -> io::Result<()> {
    let (wake_rx, wake_tx) = UnixStream::pair()?;
    wake_rx.set_nonblocking(true)?;
    wake_tx.set_nonblocking(true)?;
    let flag = Arc::new(AtomicBool::new(false));
    let shutdown = SidecarShutdownHandle {
        flag: Arc::clone(&flag),
        wake_tx: Arc::new(wake_tx),
    };
    run_accept_loop(listener, None, provider, flag, wake_rx, shutdown)
}

/// Blocking sidecar server loop that also exits immediately on macOS (`kqueue` `EVFILT_VNODE`)
/// if `socket_path` is unlinked, renamed, or revoked, preventing leaked orphan helper processes.
pub fn serve_blocking_watching_socket<P: SidecarProvider>(
    listener: UnixListener,
    socket_path: &Path,
    provider: Arc<P>,
) -> io::Result<()> {
    let (wake_rx, wake_tx) = UnixStream::pair()?;
    wake_rx.set_nonblocking(true)?;
    wake_tx.set_nonblocking(true)?;
    let flag = Arc::new(AtomicBool::new(false));
    let shutdown = SidecarShutdownHandle {
        flag: Arc::clone(&flag),
        wake_tx: Arc::new(wake_tx),
    };
    run_accept_loop(
        listener,
        Some(socket_path),
        provider,
        flag,
        wake_rx,
        shutdown,
    )
}

// -------------------------------------------------- Sidecar client ---

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarPingReply {
    pub bundle_id: String,
    pub location_auth: String,
}

/// Active streaming session guard for sidecar `camera_start`.
///
/// Keeps the authenticated Unix socket open for the lifetime of the stream so that
/// either dropping the guard (sending `camera_stop`) or an abrupt client crash
/// immediately stops the sidecar `AVCaptureSession` and turns off the macOS green LED.
pub struct CameraSubscriptionGuard {
    session_id: String,
    stream: Option<UnixStream>,
}

impl CameraSubscriptionGuard {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn stop(mut self) -> io::Result<()> {
        if let Some(mut s) = self.stream.take() {
            let stop_req = format!(
                "{{\"op\":\"camera_stop\",\"session_id\":{}}}\n",
                json_escape(&self.session_id),
            );
            let res = s.write_all(stop_req.as_bytes()).and_then(|()| s.flush());
            let _ = s.shutdown(Shutdown::Both);
            return res;
        }
        Ok(())
    }
}

impl Drop for CameraSubscriptionGuard {
    fn drop(&mut self) {
        if let Some(mut s) = self.stream.take() {
            let stop_req = format!(
                "{{\"op\":\"camera_stop\",\"session_id\":{}}}\n",
                json_escape(&self.session_id),
            );
            let _ = s.write_all(stop_req.as_bytes());
            let _ = s.flush();
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

/// Active streaming subscription to sidecar `capture_start` frame events.
pub struct CaptureSubscriptionGuard {
    window_id: u32,
    stream: Option<UnixStream>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for CaptureSubscriptionGuard {
    fn drop(&mut self) {
        if let Some(mut s) = self.stream.take() {
            let stop = format!("{{\"op\":\"capture_stop\",\"window_id\":{}}}\n", self.window_id);
            let _ = s.write_all(stop.as_bytes());
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Active streaming subscription to sidecar `location_start` events.
pub struct LocationSubscriptionGuard {
    stream: Option<UnixStream>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for LocationSubscriptionGuard {
    fn drop(&mut self) {
        if let Some(mut s) = self.stream.take() {
            let _ = s.write_all(b"{\"op\":\"location_stop\"}\n");
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Active streaming subscription to sidecar `ax_subscribe` Accessibility events.
pub struct AxSubscriptionGuard {
    stream: Option<UnixStream>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for AxSubscriptionGuard {
    fn drop(&mut self) {
        if let Some(mut s) = self.stream.take() {
            let _ = s.write_all(b"{\"op\":\"ax_unsubscribe\"}\n");
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Resolve the sidecar socket path from `WC_HW_HELPER_SOCKET` or `<system-bus-parent>/hw-sidecar.sock`.
pub fn default_socket_path_for_bus(system_bus_path: &Path) -> PathBuf {
    if let Ok(env_path) = std::env::var(HW_HELPER_SOCKET_ENV)
        && !env_path.trim().is_empty()
    {
        return PathBuf::from(env_path);
    }
    match system_bus_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(DEFAULT_SIDECAR_SOCKET_NAME),
        _ => PathBuf::from(DEFAULT_SIDECAR_SOCKET_NAME),
    }
}

/// Exclusive non-blocking `flock` guard preventing duplicate launches of
/// `WaycomposeHardwareHelper.app` for the same sidecar socket.
pub struct HelperLaunchLock {
    _file: std::fs::File,
}

/// Path to the sidecar launch lockfile paired with `socket_path`.
pub fn helper_launch_lock_path(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".launch.lock");
    PathBuf::from(os)
}

/// Path to the sidecar PID file paired with `socket_path`.
pub fn helper_pid_file_path(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".pid");
    PathBuf::from(os)
}

/// Try to acquire an exclusive non-blocking `flock` on `<socket_path>.launch.lock`.
/// Returns `Ok(None)` when another supervisor or launcher already holds the lock.
pub fn try_acquire_helper_launch_lock(socket_path: &Path) -> io::Result<Option<HelperLaunchLock>> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let lock_path = helper_launch_lock_path(socket_path);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600));
    // SAFETY: `file` is a valid open file descriptor; `LOCK_EX | LOCK_NB` is non-blocking.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(Some(HelperLaunchLock { _file: file }))
    } else {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            Ok(None)
        } else {
            Err(err)
        }
    }
}

/// Record the current helper PID alongside `socket_path` (`0600`).
pub fn write_helper_pid_file(socket_path: &Path) {
    let pid_path = helper_pid_file_path(socket_path);
    if std::fs::write(&pid_path, format!("{}\n", std::process::id())).is_ok() {
        let _ = std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600));
    }
}

/// Remove `<socket_path>.pid` only if it still points to the current process.
pub fn remove_helper_pid_file_if_owned(socket_path: &Path) {
    let pid_path = helper_pid_file_path(socket_path);
    if let Ok(raw) = std::fs::read_to_string(&pid_path)
        && raw.trim().parse::<u32>().ok() == Some(std::process::id())
    {
        let _ = std::fs::remove_file(&pid_path);
    }
}

/// Check whether the PID recorded in `<socket_path>.pid` is still alive.
pub fn is_helper_pid_alive(socket_path: &Path) -> bool {
    let pid_path = helper_pid_file_path(socket_path);
    let Ok(raw) = std::fs::read_to_string(&pid_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<i32>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    // SAFETY: signal 0 only checks process existence without delivering a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        true
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Probe whether a same-UID sidecar helper is currently listening and answering `ping`.
pub fn is_sidecar_socket_responsive(socket_path: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(socket_path) else {
        return false;
    };
    if verify_peer_same_uid(&stream).is_err() {
        return false;
    }
    let timeout = Some(Duration::from_millis(500));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    if stream.write_all(b"{\"op\":\"ping\"}\n").is_err() || stream.flush().is_err() {
        return false;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES) {
        Ok(n) if n > 0 => mini_json::parse(line.trim())
            .and_then(|v| v.get("ok").and_then(JsonValue::as_bool))
            == Some(true),
        _ => false,
    }
}

/// Resolve the macOS `WaycomposeHardwareHelper.app` bundle path from env or default location.
pub fn resolve_helper_app_path() -> Option<PathBuf> {
    std::env::var(HW_HELPER_APP_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| {
                PathBuf::from(home)
                    .join("Library/Application Support/Waycompose/WaycomposeHardwareHelper.app")
            })
        })
}

/// Spawn `WaycomposeHardwareHelper.app` via `/usr/bin/open` on macOS.
#[cfg(target_os = "macos")]
pub fn launch_macos_helper_app(socket_path: &Path) -> bool {
    let Some(app_path) = resolve_helper_app_path() else {
        return false;
    };
    if !app_path.exists() {
        return false;
    }
    std::process::Command::new("/usr/bin/open")
        .arg("-g")
        .arg("-n")
        .arg(&app_path)
        .arg("--args")
        .arg("--socket")
        .arg(socket_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

/// No-op launcher on non-macOS hosts.
#[cfg(not(target_os = "macos"))]
pub fn launch_macos_helper_app(_socket_path: &Path) -> bool {
    false
}

/// Guard owning the 0%-idle-CPU background auto-relaunch supervisor thread for
/// `WaycomposeHardwareHelper.app`.
pub struct HelperSupervisorGuard {
    stop: Arc<AtomicBool>,
    active_watch_stream: Arc<Mutex<Option<UnixStream>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl HelperSupervisorGuard {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(stream) = self
            .active_watch_stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for HelperSupervisorGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let step = (deadline - now).min(Duration::from_millis(25));
        thread::sleep(step);
    }
    false
}

/// Start a 0%-idle-CPU supervisor that watches `hw-sidecar.sock` for helper exit
/// or disconnect (such as macOS "Quit & Reopen" after a TCC grant or a clean
/// self-restart) and relaunches the helper with `flock`/PID duplicate protection
/// and bounded exponential backoff when it does not return within `grace_delay`.
pub fn start_helper_supervisor<F>(
    client: Arc<HwSidecarClient>,
    grace_delay: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
    launch_fn: F,
) -> io::Result<HelperSupervisorGuard>
where
    F: Fn(&Path) -> bool + Send + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let active_watch_stream: Arc<Mutex<Option<UnixStream>>> = Arc::new(Mutex::new(None));
    let watch_bg = Arc::clone(&active_watch_stream);
    let min_backoff = initial_backoff.max(Duration::from_millis(20));
    let cap_backoff = max_backoff.max(min_backoff);

    let handle = thread::Builder::new()
        .name("wc-hw-helper-supervisor".to_string())
        .spawn(move || {
            let mut backoff = min_backoff;
            while !stop_bg.load(Ordering::Acquire) {
                let sock_path = client.socket_path().to_path_buf();
                let connected = (|| -> io::Result<UnixStream> {
                    let mut stream = UnixStream::connect(&sock_path)?;
                    verify_peer_same_uid(&stream)?;
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                    stream.write_all(b"{\"op\":\"ping\"}\n")?;
                    stream.flush()?;
                    let mut reader = BufReader::new(stream.try_clone()?);
                    let mut ack = String::new();
                    let n = read_bounded_line(&mut reader, &mut ack, MAX_SIDECAR_LINE_BYTES)?;
                    if n == 0
                        || mini_json::parse(ack.trim())
                            .and_then(|v| v.get("ok").and_then(JsonValue::as_bool))
                            != Some(true)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "sidecar ping failed",
                        ));
                    }
                    stream.set_read_timeout(None)?;
                    Ok(stream)
                })();

                match connected {
                    Ok(stream) => {
                        backoff = min_backoff;
                        client.clear_connect_cooldown();
                        if let Ok(closer) = stream.try_clone() {
                            *watch_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(closer);
                        }
                        // Close stop() TOCTOU race: if stop() ran before `watch_bg` was
                        // published, exit immediately instead of blocking forever in read.
                        if stop_bg.load(Ordering::Acquire) {
                            *watch_bg.lock().unwrap_or_else(|e| e.into_inner()) = None;
                            break;
                        }
                        // Block at 0% idle CPU until the helper closes the connection or exits.
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        loop {
                            match read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    if stop_bg.load(Ordering::Acquire) {
                                        break;
                                    }
                                }
                            }
                        }
                        *watch_bg.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        client.clear_connect_cooldown();
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        // Give a self-restarting helper or macOS "Quit & Reopen" a short grace
                        // window to rebind the socket on its own before relaunching.
                        if !sleep_interruptible(grace_delay, &stop_bg) {
                            break;
                        }
                    }
                    Err(_) => {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        if let Ok(Some(_lock)) = try_acquire_helper_launch_lock(&sock_path)
                            && !is_sidecar_socket_responsive(&sock_path)
                            && !is_helper_pid_alive(&sock_path)
                        {
                            let _ = launch_fn(&sock_path);
                        }
                        if !sleep_interruptible(backoff, &stop_bg) {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(cap_backoff);
                    }
                }
            }
        })?;

    Ok(HelperSupervisorGuard {
        stop,
        active_watch_stream,
        thread: Some(handle),
    })
}

/// Client talking JSON-lines over a peer-UID-authenticated Unix socket to `wc-macos-hw-helper`.
pub struct HwSidecarClient {
    socket_path: PathBuf,
    auto_launch_app: bool,
    last_failed_connect: Mutex<Option<Instant>>,
    last_launch_attempt: Mutex<Option<Instant>>,
}

impl HwSidecarClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            auto_launch_app: false,
            last_failed_connect: Mutex::new(None),
            last_launch_attempt: Mutex::new(None),
        }
    }

    pub fn with_auto_launch(socket_path: PathBuf, auto_launch_app: bool) -> Self {
        Self {
            socket_path,
            auto_launch_app,
            last_failed_connect: Mutex::new(None),
            last_launch_attempt: Mutex::new(None),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Clear any transient connect failure cooldown so the next RPC immediately
    /// attempts to reconnect after a helper restart.
    pub fn clear_connect_cooldown(&self) {
        *self
            .last_failed_connect
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    #[cfg(target_os = "macos")]
    fn maybe_launch_helper_app(&self) {
        if !self.auto_launch_app {
            return;
        }
        {
            let mut guard = self
                .last_launch_attempt
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ts) = *guard
                && ts.elapsed() < APP_LAUNCH_COOLDOWN
            {
                return;
            }
            *guard = Some(Instant::now());
        }
        let Ok(Some(_lock)) = try_acquire_helper_launch_lock(&self.socket_path) else {
            return;
        };
        if is_sidecar_socket_responsive(&self.socket_path)
            || is_helper_pid_alive(&self.socket_path)
        {
            return;
        }
        let _ = launch_macos_helper_app(&self.socket_path);
    }

    #[cfg(not(target_os = "macos"))]
    fn maybe_launch_helper_app(&self) {
        let _ = (&self.auto_launch_app, &self.last_launch_attempt);
    }

    fn connect_authenticated(&self, timeout: Option<Duration>) -> io::Result<UnixStream> {
        {
            let guard = self
                .last_failed_connect
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ts) = *guard
                && ts.elapsed() < CONNECT_RETRY_COOLDOWN
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "sidecar connect cooldown active",
                ));
            }
        }
        match UnixStream::connect(&self.socket_path) {
            Ok(stream) => {
                verify_peer_same_uid(&stream)?;
                configure_sidecar_stream(&stream, timeout);
                stream.set_read_timeout(timeout)?;
                *self
                    .last_failed_connect
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                Ok(stream)
            }
            Err(err) => {
                *self
                    .last_failed_connect
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
                self.maybe_launch_helper_app();
                Err(err)
            }
        }
    }

    fn rpc_line(&self, req_line: &str, timeout: Duration) -> io::Result<JsonValue> {
        let mut stream = self.connect_authenticated(Some(timeout))?;
        stream.write_all(req_line.as_bytes())?;
        if !req_line.ends_with('\n') {
            stream.write_all(b"\n")?;
        }
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed connection",
            ));
        }
        let val = mini_json::parse(line.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid json from sidecar")
        })?;
        if val.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let msg = val
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("sidecar request failed");
            return Err(io::Error::other(msg.to_string()));
        }
        Ok(val)
    }

    fn rpc(&self, op: &str, timeout: Duration) -> io::Result<JsonValue> {
        let req = format!("{{\"op\":{}}}\n", json_escape(op));
        self.rpc_line(&req, timeout)
    }

    pub fn ping(&self) -> io::Result<SidecarPingReply> {
        let val = self.rpc("ping", RPC_TIMEOUT)?;
        Ok(SidecarPingReply {
            bundle_id: val
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            location_auth: val
                .get("location_auth")
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown")
                .to_string(),
        })
    }

    pub fn wifi_snapshot(&self) -> io::Result<(CwInterfaceReading, Vec<AccessPointInfo>)> {
        let val = self.rpc("wifi_snapshot", RPC_TIMEOUT)?;
        Self::parse_wifi_reply(&val)
    }

    pub fn wifi_scan(&self) -> io::Result<(CwInterfaceReading, Vec<AccessPointInfo>)> {
        let val = self.rpc("wifi_scan", SCAN_RPC_TIMEOUT)?;
        Self::parse_wifi_reply(&val)
    }

    fn parse_wifi_reply(val: &JsonValue) -> io::Result<(CwInterfaceReading, Vec<AccessPointInfo>)> {
        let cw = val
            .get("cw")
            .and_then(decode_cw_reading_json)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing cw reading"))?;
        let mut aps = Vec::new();
        if let Some(arr) = val.get("aps").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(ap) = decode_ap_json(item) {
                    aps.push(ap);
                }
            }
        }
        Ok((cw, aps))
    }

    pub fn bt_snapshot(&self) -> io::Result<BtSnapshot> {
        let val = self.rpc("bt_snapshot", RPC_TIMEOUT)?;
        decode_bt_snapshot_json(&val)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing bt snapshot"))
    }

    pub fn shutdown_server(&self) -> io::Result<()> {
        let _ = self.rpc("shutdown", RPC_TIMEOUT)?;
        Ok(())
    }

    /// Ask `WaycomposeHardwareHelper.app` to perform a clean self-restart.
    pub fn restart_helper(&self) -> Result<(), String> {
        self.clear_connect_cooldown();
        let val = self
            .rpc_line("{\"cmd\":\"restart_helper\"}\n", RPC_TIMEOUT)
            .map_err(|e| e.to_string())?;
        if val.get("restarting").and_then(JsonValue::as_bool) != Some(true) {
            return Err("sidecar did not confirm helper restart".to_string());
        }
        self.clear_connect_cooldown();
        Ok(())
    }

    pub fn capture_permission(&self, request: bool) -> io::Result<bool> {
        let mut stream = self.connect_authenticated(Some(RPC_TIMEOUT))?;
        let req = format!("{{\"op\":\"capture_permission\",\"request\":{request}}}\n");
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed connection",
            ));
        }
        let val = mini_json::parse(line.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid json from sidecar")
        })?;
        if val.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let msg = val
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("capture_permission failed");
            return Err(io::Error::other(msg.to_string()));
        }
        Ok(val
            .get("granted")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false))
    }

    pub fn subscribe_capture(
        &self,
        window_id: u32,
        width: i32,
        height: i32,
        tx: mpsc::Sender<CaptureStreamEvent>,
    ) -> io::Result<(CaptureSessionInfo, CaptureSubscriptionGuard)> {
        let mut stream = self.connect_authenticated(Some(RPC_TIMEOUT))?;
        let req = format!(
            "{{\"op\":\"capture_start\",\"window_id\":{window_id},\"width\":{},\"height\":{}}}\n",
            width.max(1),
            height.max(1),
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let read_stream = stream.try_clone()?;
        let mut reader = BufReader::new(read_stream);
        let mut ack_line = String::new();
        let n = read_bounded_line(&mut reader, &mut ack_line, MAX_SIDECAR_LINE_BYTES)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed before capture_start ack",
            ));
        }
        let ack = mini_json::parse(ack_line.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid capture_start ack")
        })?;
        if ack.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let status = ack
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("failed");
            let msg = ack
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("capture_start rejected");
            let kind = if status == "permission_denied" {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::Other
            };
            return Err(io::Error::new(kind, msg.to_string()));
        }

        let info = CaptureSessionInfo {
            window_id: ack
                .get("window_id")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(window_id),
            shm_path: ack
                .get("shm_path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            slots: ack
                .get("slots")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(CAPTURE_RING_SLOTS),
            slot_bytes: ack
                .get("slot_bytes")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
        };

        reader.get_ref().set_read_timeout(None)?;
        stream.set_write_timeout(Some(RPC_TIMEOUT))?;

        let handle = thread::Builder::new()
            .name(format!("wc-sidecar-cap-rx-{window_id}"))
            .spawn(move || {
                let mut line = String::new();
                loop {
                    match read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Some(val) = mini_json::parse(line.trim())
                                && let Some(ev) = decode_capture_event_json(&val)
                                && tx.send(ev).is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })?;

        Ok((
            info,
            CaptureSubscriptionGuard {
                window_id,
                stream: Some(stream),
                thread: Some(handle),
            },
        ))
    }

    pub fn subscribe_location(
        &self,
        tx: mpsc::Sender<LocationEvent>,
    ) -> io::Result<LocationSubscriptionGuard> {
        let mut stream = self.connect_authenticated(Some(RPC_TIMEOUT))?;
        stream.write_all(b"{\"op\":\"location_start\"}\n")?;
        stream.flush()?;

        let read_stream = stream.try_clone()?;
        let mut reader = BufReader::new(read_stream);
        let mut ack_line = String::new();
        let n = read_bounded_line(&mut reader, &mut ack_line, MAX_SIDECAR_LINE_BYTES)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed before location_start ack",
            ));
        }
        let ack = mini_json::parse(ack_line.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid location_start ack")
        })?;
        if ack.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let msg = ack
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("location_start rejected");
            return Err(io::Error::other(msg.to_string()));
        }

        // Remove read timeout for idle 0% CPU streaming.
        reader.get_ref().set_read_timeout(None)?;
        stream.set_write_timeout(Some(RPC_TIMEOUT))?;

        let handle = thread::Builder::new()
            .name("wc-sidecar-loc-rx".to_string())
            .spawn(move || {
                let mut line = String::new();
                loop {
                    match read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Some(val) = mini_json::parse(line.trim())
                                && let Some(fix) = decode_location_event_json(&val)
                                && tx.send(LocationEvent::FixUpdated(fix)).is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })?;

        Ok(LocationSubscriptionGuard {
            stream: Some(stream),
            thread: Some(handle),
        })
    }

    pub fn ax_status(&self) -> io::Result<AxStatusInfo> {
        let val = self.rpc("ax_status", RPC_TIMEOUT)?;
        Ok(AxStatusInfo {
            trusted: val
                .get("trusted")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            detail: val
                .get("detail")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }

    pub fn ax_list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<AxWindowInfo>> {
        let req = format!(
            "{{\"op\":\"ax_list_windows\",\"filter_pids\":{},\"filter_bundles\":{}}}\n",
            encode_i32_array_json(filter_pids),
            encode_str_array_json(filter_bundles),
        );
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("windows").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(w) = decode_ax_window_json(item) {
                    out.push(w);
                }
            }
        }
        Ok(out)
    }

    pub fn ax_query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<AxWindowInfo>> {
        let req = format!(
            "{{\"op\":\"ax_query_tracked_windows\",\"tracked_ids\":{},\"filter_pids\":{},\"filter_bundles\":{}}}\n",
            encode_u32_array_json(tracked_ids),
            encode_i32_array_json(filter_pids),
            encode_str_array_json(filter_bundles),
        );
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("windows").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(w) = decode_ax_window_json(item) {
                    out.push(w);
                }
            }
        }
        Ok(out)
    }

    pub fn ax_set_geometry(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    ) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_set_geometry\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"x\":{},\"y\":{},\"width\":{},\"height\":{}}}\n",
            json_f64(x, 0.0),
            json_f64(y, 0.0),
            json_f64(width, 1.0),
            json_f64(height, 1.0),
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_set_minimized(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_set_minimized\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"minimized\":{minimized}}}\n"
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_raise_and_focus(&self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_raise_and_focus\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}\n"
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_close_window(&self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_close_window\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}\n"
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> io::Result<f64> {
        let req = format!(
            "{{\"op\":\"ax_window_crop_top\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}\n"
        );
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(val
            .get("crop_top")
            .and_then(JsonValue::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.0))
    }

    pub fn ax_watch_pid(&self, host_pid: i32) -> io::Result<()> {
        let req = format!("{{\"op\":\"ax_watch_pid\",\"host_pid\":{host_pid}}}\n");
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_unwatch_pid(&self, host_pid: i32) -> io::Result<()> {
        let req = format!("{{\"op\":\"ax_unwatch_pid\",\"host_pid\":{host_pid}}}\n");
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_get_menubar(&self, host_pid: i32) -> io::Result<Vec<MenuNode>> {
        let req = format!("{{\"op\":\"ax_get_menubar\",\"host_pid\":{host_pid}}}\n");
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("items").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(node) = decode_menu_node_json(item) {
                    out.push(node);
                }
            }
        }
        Ok(out)
    }

    pub fn ax_press_menu_item(&self, host_pid: i32, path: &[u32]) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_press_menu_item\",\"host_pid\":{host_pid},\"path\":{}}}\n",
            encode_u32_array_json(path),
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
        let val = self.rpc("ax_list_running_apps", RPC_TIMEOUT)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("apps").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(app) = decode_running_app_json(item) {
                    out.push(app);
                }
            }
        }
        Ok(out)
    }

    pub fn ax_quit_app(&self, pid: i32, force: bool) -> io::Result<()> {
        let req = format!("{{\"op\":\"ax_quit_app\",\"pid\":{pid},\"force\":{force}}}\n");
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn ax_reopen_app(&self, bundle_id: &str) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_reopen_app\",\"bundle_id\":{}}}\n",
            json_escape(bundle_id),
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn camera_permission(&self) -> io::Result<TccPermissionState> {
        let val = self.rpc("camera_permission", RPC_TIMEOUT)?;
        let state = val
            .get("state")
            .and_then(JsonValue::as_str)
            .map(TccPermissionState::parse)
            .unwrap_or_else(|| {
                if val
                    .get("granted")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false)
                {
                    TccPermissionState::Granted
                } else {
                    TccPermissionState::Unknown
                }
            });
        Ok(state)
    }

    pub fn camera_list(&self) -> io::Result<Vec<CameraDevice>> {
        let val = self.rpc("camera_list", RPC_TIMEOUT)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("devices").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(dev) = decode_camera_device_json(item) {
                    out.push(dev);
                }
            }
        }
        Ok(out)
    }

    pub fn camera_start(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> io::Result<(CameraSessionInfo, CameraSubscriptionGuard)> {
        let mut stream = self.connect_authenticated(Some(RPC_TIMEOUT))?;
        let req = format!(
            "{{\"op\":\"camera_start\",\"device_id\":{},\"width\":{width},\"height\":{height},\"fps\":{fps}}}\n",
            json_escape(device_id),
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let read_stream = stream.try_clone()?;
        let mut reader = BufReader::new(read_stream);
        let mut ack_line = String::new();
        let n = read_bounded_line(&mut reader, &mut ack_line, MAX_SIDECAR_LINE_BYTES)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed before camera_start ack",
            ));
        }
        let ack = mini_json::parse(ack_line.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid camera_start ack")
        })?;
        if ack.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let status = ack
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("failed");
            let msg = ack
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("camera_start rejected");
            let kind = match status {
                "permission_denied" => io::ErrorKind::PermissionDenied,
                "not_found" => io::ErrorKind::NotFound,
                _ => io::ErrorKind::Other,
            };
            return Err(io::Error::new(kind, msg.to_string()));
        }

        let session_id = ack
            .get("session_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "camera_start missing session_id")
            })?
            .to_string();
        let resolved_device_id = ack
            .get("device_id")
            .and_then(JsonValue::as_str)
            .unwrap_or(device_id)
            .to_string();
        let shm_path = ack
            .get("shm_path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "camera_start missing shm_path")
            })?
            .to_string();
        let out_width = ack
            .get("width")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(width);
        let out_height = ack
            .get("height")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(height);
        let out_fps = ack
            .get("fps")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(fps);
        let pixel_format = ack
            .get("pixel_format")
            .and_then(JsonValue::as_str)
            .and_then(CameraPixelFormat::parse)
            .unwrap_or(CameraPixelFormat::Bgra32);
        let slots = ack
            .get("slots")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(CAMERA_SHM_SLOTS);
        let slot_bytes = ack
            .get("slot_bytes")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);

        stream.set_write_timeout(Some(RPC_TIMEOUT))?;
        let info = CameraSessionInfo {
            session_id: session_id.clone(),
            device_id: resolved_device_id,
            shm_path,
            width: out_width,
            height: out_height,
            fps: out_fps,
            pixel_format,
            slots,
            slot_bytes,
        };
        Ok((
            info,
            CameraSubscriptionGuard {
                session_id,
                stream: Some(stream),
            },
        ))
    }

    pub fn camera_stop(&self, session_id: &str) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"camera_stop\",\"session_id\":{}}}\n",
            json_escape(session_id),
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
        let val = self.rpc("tcc_permissions_status", RPC_TIMEOUT)?;
        decode_tcc_permissions_status_json(&val).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing tcc_permissions_status fields",
            )
        })
    }

    pub fn tcc_open_settings(&self, permission: &str) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"tcc_open_settings\",\"permission\":{}}}\n",
            json_escape(permission),
        );
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn virtual_display_ensure(&self) -> io::Result<Option<VirtualDisplayInfo>> {
        let val = self.rpc("virtual_display_ensure", RPC_TIMEOUT)?;
        Ok(decode_virtual_display_reply_json(&val))
    }

    pub fn virtual_display_ensure_custom(
        &self,
        width: u32,
        height: u32,
        scale: f64,
    ) -> io::Result<Option<VirtualDisplayInfo>> {
        let req = format!(
            "{}\n",
            encode_virtual_display_ensure_custom_request_json(VirtualDisplayConfig {
                width,
                height,
                scale,
            })
        );
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(decode_virtual_display_reply_json(&val))
    }

    pub fn virtual_display_release(&self) -> io::Result<()> {
        let _ = self.rpc("virtual_display_release", RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn virtual_display_screenshot(
        &self,
        display_id: Option<u32>,
        path: &Path,
    ) -> io::Result<VirtualDisplayScreenshotResult> {
        let req = format!(
            "{}\n",
            encode_virtual_display_screenshot_request_json(
                display_id,
                &path.to_string_lossy(),
            )
        );
        let val = self.rpc_line(&req, Duration::from_secs(10))?;
        decode_virtual_display_screenshot_reply_json(&val).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid virtual_display_screenshot reply",
            )
        })
    }

    pub fn virtual_display_input(&self, req: &VirtualDisplayInputRequest) -> io::Result<()> {
        let line = format!("{}\n", encode_virtual_display_input_request_json(req));
        let _ = self.rpc_line(&line, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn update_glass_backdrop(&self, update: &GlassBackdropUpdate) -> io::Result<()> {
        let req = format!("{}\n", encode_update_glass_backdrop_request_json(update));
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn clear_glass_backdrop(&self, window_id: u32) -> io::Result<()> {
        let req = format!("{}\n", encode_clear_glass_backdrop_request_json(window_id));
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn frontmost_app(&self) -> io::Result<Option<FrontmostAppInfo>> {
        let val = self.rpc("frontmost_app", RPC_TIMEOUT)?;
        Ok(decode_frontmost_app_reply_json(&val))
    }

    pub fn activate_face_for_target(&self, target: &str) -> io::Result<bool> {
        let req = format!(
            "{{\"op\":\"activate_face_for_target\",\"target\":{}}}\n",
            json_escape(target),
        );
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(val
            .get("activated")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false))
    }

    pub fn activate_app(&self, pid: Option<i32>, bundle_id: Option<&str>) -> io::Result<bool> {
        let mut fields = String::from("\"op\":\"activate_app\"");
        if let Some(p) = pid.filter(|&p| p > 0) {
            let _ = write!(fields, ",\"pid\":{p}");
        }
        if let Some(b) = bundle_id.filter(|s| !s.trim().is_empty()) {
            let _ = write!(fields, ",\"bundle_id\":{}", json_escape(b));
        }
        let req = format!("{{{fields}}}\n");
        let val = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(val
            .get("activated")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false))
    }

    pub fn set_focus_sync_hosted_pid(&self, pid: i32, target: Option<&str>) -> io::Result<()> {
        let req = match target.filter(|s| !s.trim().is_empty()) {
            Some(t) => format!(
                "{{\"op\":\"set_focus_sync_hosted_pid\",\"pid\":{pid},\"target\":{}}}\n",
                json_escape(t),
            ),
            None => format!("{{\"op\":\"set_focus_sync_hosted_pid\",\"pid\":{pid}}}\n"),
        };
        let _ = self.rpc_line(&req, RPC_TIMEOUT)?;
        Ok(())
    }

    pub fn subscribe_ax(
        &self,
        tx: mpsc::Sender<AxStreamEvent>,
    ) -> io::Result<AxSubscriptionGuard> {
        let mut stream = self.connect_authenticated(Some(RPC_TIMEOUT))?;
        stream.write_all(b"{\"op\":\"ax_subscribe\"}\n")?;
        stream.flush()?;

        let read_stream = stream.try_clone()?;
        let mut reader = BufReader::new(read_stream);
        let mut ack_line = String::new();
        let n = read_bounded_line(&mut reader, &mut ack_line, MAX_SIDECAR_LINE_BYTES)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed before ax_subscribe ack",
            ));
        }
        let ack = mini_json::parse(ack_line.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid ax_subscribe ack")
        })?;
        if ack.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let msg = ack
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("ax_subscribe rejected");
            return Err(io::Error::other(msg.to_string()));
        }

        // Remove read timeout for 0% idle CPU streaming.
        reader.get_ref().set_read_timeout(None)?;
        stream.set_write_timeout(Some(RPC_TIMEOUT))?;

        let handle = thread::Builder::new()
            .name("wc-sidecar-ax-rx".to_string())
            .spawn(move || {
                let mut line = String::new();
                loop {
                    match read_bounded_line(&mut reader, &mut line, MAX_SIDECAR_LINE_BYTES) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Some(val) = mini_json::parse(line.trim())
                                && let Some(ev) = decode_ax_event_json(&val)
                                && tx.send(ev).is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })?;

        Ok(AxSubscriptionGuard {
            stream: Some(stream),
            thread: Some(handle),
        })
    }
}

// -------------------------------------------- Sidecar-backed host wrappers ---

/// Overlay a sidecar `.app` CoreWLAN reading + scan results onto a base [`WifiState`]
/// while preserving IPv4/SCDynamicStore/saved-profile metadata.
pub fn merge_sidecar_wifi_reading(
    mut base: WifiState,
    cw: &CwInterfaceReading,
    mut scan_aps: Vec<AccessPointInfo>,
) -> WifiState {
    if !is_redacted_wifi_value(&cw.hw_address) {
        base.hw_address = cw.hw_address.to_ascii_uppercase();
    }
    base.wireless_enabled = cw.power_on;

    for ap in &mut scan_aps {
        ap.bssid = ap.bssid.to_ascii_uppercase();
    }

    let clean_ssid = cw
        .ssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s) && !is_synthetic_fallback_ssid(s))
        .map(str::to_string);
    let clean_bssid = cw
        .bssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(|s| s.to_ascii_uppercase());

    let sidecar_has_valid_reading = !cw.power_on || clean_ssid.is_some() || !scan_aps.is_empty();
    if sidecar_has_valid_reading {
        base.saved_profiles
            .retain(|p| !is_synthetic_fallback_ssid(&p.ssid));
        base.access_points
            .retain(|ap| !is_synthetic_fallback_ssid(&ap.ssid));
    }

    for profile in &mut base.saved_profiles {
        if let Some(ap) = scan_aps.iter().find(|ap| ap.ssid == profile.ssid) {
            profile.security = ap.security;
        }
    }

    let is_associated = cw.power_on
        && (clean_ssid.is_some()
            || cw.service_active
            || cw.has_wlan_channel
            || cw.bitrate_kbps > 0
            || cw.rssi_dbm != 0
            || cw.interface_mode != 0
            || base.active_ssid.is_some());

    let mut active_ap: Option<AccessPointInfo> = None;
    if is_associated {
        let resolved_ssid = clean_ssid.or_else(|| base.active_ssid.clone());
        if let Some(ssid) = resolved_ssid {
            let bsd = cw.bsd_name.as_deref().unwrap_or("en0");
            let bssid = clean_bssid
                .or_else(|| {
                    base.active_bssid
                        .as_deref()
                        .filter(|b| !is_redacted_wifi_value(b))
                        .map(|b| b.to_ascii_uppercase())
                })
                .unwrap_or_else(|| synthetic_bssid(&format!("active:{bsd}:{ssid}")));
            let rssi = if cw.rssi_dbm != 0 { cw.rssi_dbm } else { -55 };
            let freq = if cw.channel > 0 {
                channel_to_freq_mhz_with_band(cw.channel, cw.channel_band)
            } else {
                5180
            };
            let bitrate = cw.bitrate_kbps.max(base.bitrate_kbps).max(54_000);
            let ap = AccessPointInfo::new(
                ssid.clone(),
                bssid.clone(),
                rssi,
                freq,
                bitrate,
                cw.security,
            );
            if let Some(existing) = base.saved_profiles.iter_mut().find(|p| p.ssid == ssid) {
                existing.security = cw.security;
            } else {
                base.saved_profiles
                    .push(SavedProfile::new(ssid.clone(), cw.security));
            }
            base.active_ssid = Some(ssid);
            base.active_bssid = Some(bssid);
            base.bitrate_kbps = bitrate;
            active_ap = Some(ap);
        }
    } else {
        base.active_ssid = None;
        base.active_bssid = None;
        base.bitrate_kbps = 0;
    }

    let has_live_scan = !scan_aps.is_empty();
    base.access_points = if cw.power_on {
        let fallback_aps: &[AccessPointInfo] = if has_live_scan {
            &[]
        } else {
            &base.access_points
        };
        merge_scan_access_points(scan_aps, fallback_aps, active_ap.as_ref())
    } else {
        Vec::new()
    };
    base.recompute_derived_states();
    base
}

fn is_redacted_or_synthetic_ssid(ssid: &str) -> bool {
    is_redacted_wifi_value(ssid)
        || is_synthetic_fallback_ssid(ssid)
        || ssid.starts_with("Hidden/Redacted Wi-Fi")
}

/// Filter and re-merge a fallback [`WifiEvent`] through the live sidecar snapshot so
/// redacted/synthetic CLI labels never overwrite unredacted sidecar state.
fn filter_sidecar_wifi_event<F: WifiBackend>(
    client: &HwSidecarClient,
    fallback: &F,
    event: WifiEvent,
) -> Option<WifiEvent> {
    match event {
        WifiEvent::StateChanged(base_state) => match client.wifi_snapshot() {
            Ok((cw, aps)) => {
                let base_was_synthetic = base_state
                    .active_ssid
                    .as_deref()
                    .is_some_and(is_redacted_or_synthetic_ssid);
                let merged = merge_sidecar_wifi_reading(*base_state, &cw, aps);
                if base_was_synthetic
                    && merged
                        .active_ssid
                        .as_deref()
                        .is_some_and(is_redacted_or_synthetic_ssid)
                {
                    return None;
                }
                Some(WifiEvent::StateChanged(Box::new(merged)))
            }
            Err(_) => Some(WifiEvent::StateChanged(base_state)),
        },
        WifiEvent::ScanCompleted(fallback_aps) => match client.wifi_snapshot() {
            Ok((cw, aps)) => {
                let had_fallback_aps = !fallback_aps.is_empty();
                let mut base = fallback.snapshot();
                base.access_points = fallback_aps;
                let mut merged = merge_sidecar_wifi_reading(base, &cw, aps);
                merged
                    .access_points
                    .retain(|ap| !is_redacted_or_synthetic_ssid(&ap.ssid));
                if cw.power_on && had_fallback_aps && merged.access_points.is_empty() {
                    return None;
                }
                Some(WifiEvent::ScanCompleted(merged.access_points))
            }
            Err(_) => Some(WifiEvent::ScanCompleted(fallback_aps)),
        },
        WifiEvent::SsidChanged(fallback_ssid) => match client.wifi_snapshot() {
            Ok((cw, _)) => {
                if !cw.power_on {
                    return Some(WifiEvent::SsidChanged(None));
                }
                if let Some(real_ssid) = cw
                    .ssid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !is_redacted_or_synthetic_ssid(s))
                {
                    return Some(WifiEvent::SsidChanged(Some(real_ssid.to_string())));
                }
                if fallback_ssid
                    .as_deref()
                    .is_some_and(is_redacted_or_synthetic_ssid)
                {
                    return None;
                }
                Some(WifiEvent::SsidChanged(fallback_ssid))
            }
            Err(_) => Some(WifiEvent::SsidChanged(fallback_ssid)),
        },
        WifiEvent::BssidChanged(fallback_bssid) => match client.wifi_snapshot() {
            Ok((cw, _)) => {
                if !cw.power_on {
                    return Some(WifiEvent::BssidChanged(None));
                }
                if let Some(real_bssid) = cw
                    .bssid
                    .as_deref()
                    .map(str::trim)
                    .filter(|b| !is_redacted_wifi_value(b))
                {
                    return Some(WifiEvent::BssidChanged(Some(
                        real_bssid.to_ascii_uppercase(),
                    )));
                }
                if fallback_bssid
                    .as_deref()
                    .is_some_and(is_redacted_wifi_value)
                {
                    return None;
                }
                Some(WifiEvent::BssidChanged(
                    fallback_bssid.map(|b| b.to_ascii_uppercase()),
                ))
            }
            Err(_) => Some(WifiEvent::BssidChanged(fallback_bssid)),
        },
        other @ (WifiEvent::PowerChanged(_)
        | WifiEvent::LinkQualityChanged { .. }
        | WifiEvent::ConnectivityChanged { .. }) => Some(other),
    }
}

/// [`WifiBackend`] wrapper that queries [`HwSidecarClient`] for unredacted SSIDs/RSSIs
/// and falls back cleanly to `fallback` when the sidecar is unavailable.
pub struct SidecarWifiBackend<F: WifiBackend + 'static> {
    fallback: Arc<F>,
    client: Arc<HwSidecarClient>,
    subscribers: Arc<Mutex<Vec<mpsc::Sender<WifiEvent>>>>,
    scan_in_flight: Arc<AtomicBool>,
    snapshot_cache: Arc<Mutex<Option<(Instant, WifiState)>>>,
}

impl<F: WifiBackend + 'static> SidecarWifiBackend<F> {
    pub fn new(fallback: Arc<F>, client: Arc<HwSidecarClient>) -> Self {
        #[cfg(target_os = "macos")]
        if let Some(macos) = (&*fallback as &dyn std::any::Any)
            .downcast_ref::<crate::hw_wifi::macos::MacOsWifiBackend>()
        {
            macos.set_sidecar_active(true);
        }
        Self {
            fallback,
            client,
            subscribers: Arc::new(Mutex::new(Vec::new())),
            scan_in_flight: Arc::new(AtomicBool::new(false)),
            snapshot_cache: Arc::new(Mutex::new(None)),
        }
    }

    fn invalidate_cache(&self) {
        *self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn store_cache(&self, state: &WifiState) {
        *self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), state.clone()));
    }

    fn merge_with_sidecar(&self, base: WifiState) -> WifiState {
        match self.client.wifi_snapshot() {
            Ok((cw, aps)) => merge_sidecar_wifi_reading(base, &cw, aps),
            Err(_) => base,
        }
    }
}

impl<F: WifiBackend + 'static> WifiBackend for SidecarWifiBackend<F> {
    fn snapshot(&self) -> WifiState {
        {
            let guard = self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, ref cached)) = *guard
                && ts.elapsed() < SIDECAR_SNAPSHOT_CACHE_TTL
            {
                return cached.clone();
            }
        }
        let base = self.fallback.snapshot();
        let merged = self.merge_with_sidecar(base);
        self.store_cache(&merged);
        merged
    }

    fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
        self.invalidate_cache();
        match self.client.wifi_scan() {
            Ok((cw, aps)) => {
                let st = merge_sidecar_wifi_reading(self.fallback.snapshot(), &cw, aps);
                self.store_cache(&st);
                Ok(st.access_points)
            }
            Err(_) => self.fallback.request_scan(),
        }
    }

    fn request_scan_async(&self) -> Result<Option<Vec<AccessPointInfo>>, WifiError> {
        if self.scan_in_flight.swap(true, Ordering::AcqRel) {
            return Ok(None);
        }
        let client = Arc::clone(&self.client);
        let fallback = Arc::clone(&self.fallback);
        let subscribers = Arc::clone(&self.subscribers);
        let in_flight = Arc::clone(&self.scan_in_flight);
        let snapshot_cache = Arc::clone(&self.snapshot_cache);

        let spawned = thread::Builder::new()
            .name("wc-sidecar-wifi-scan".to_string())
            .spawn(move || {
                struct Reset(Arc<AtomicBool>);
                impl Drop for Reset {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _reset = Reset(in_flight);
                match client.wifi_scan() {
                    Ok((cw, aps)) => {
                        let st = merge_sidecar_wifi_reading(fallback.snapshot(), &cw, aps);
                        *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((Instant::now(), st.clone()));
                        let merged_aps = st.access_points.clone();
                        let mut subs = subscribers.lock().unwrap_or_else(|e| e.into_inner());
                        subs.retain(|tx| tx.send(WifiEvent::StateChanged(Box::new(st.clone()))).is_ok());
                        subs.retain(|tx| tx.send(WifiEvent::ScanCompleted(merged_aps.clone())).is_ok());
                    }
                    Err(_) => {
                        *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        if let Ok(aps) = fallback.request_scan() {
                            let mut subs = subscribers.lock().unwrap_or_else(|e| e.into_inner());
                            subs.retain(|tx| tx.send(WifiEvent::ScanCompleted(aps.clone())).is_ok());
                        }
                    }
                }
            });
        if spawned.is_err() {
            self.scan_in_flight.store(false, Ordering::Release);
            return self.fallback.request_scan_async();
        }
        Ok(None)
    }

    fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError> {
        self.invalidate_cache();
        let actual = self.fallback.set_wireless_enabled(enabled)?;
        if let Ok((cw, aps)) = self.client.wifi_snapshot()
            && cw.power_on == actual
        {
            let merged = merge_sidecar_wifi_reading(self.fallback.snapshot(), &cw, aps);
            self.store_cache(&merged);
            let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subs.retain(|tx| {
                tx.send(WifiEvent::StateChanged(Box::new(merged.clone())))
                    .is_ok()
            });
        }
        Ok(actual)
    }

    fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError> {
        self.invalidate_cache();
        let state = self.fallback.associate(ssid, password)?;
        let merged = self.merge_with_sidecar(state);
        self.store_cache(&merged);
        Ok(merged)
    }

    fn disassociate(&self) -> Result<WifiState, WifiError> {
        self.invalidate_cache();
        let state = self.fallback.disassociate()?;
        let merged = self.merge_with_sidecar(state);
        self.store_cache(&merged);
        Ok(merged)
    }

    fn saved_profiles(&self) -> Vec<SavedProfile> {
        {
            let guard = self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, ref cached)) = *guard
                && ts.elapsed() < SIDECAR_SNAPSHOT_CACHE_TTL
            {
                return cached.saved_profiles.clone();
            }
        }
        let profiles = self.fallback.saved_profiles();
        match self.client.wifi_snapshot() {
            Ok((cw, aps)) => {
                let base = WifiState {
                    saved_profiles: profiles,
                    ..WifiState::default()
                };
                merge_sidecar_wifi_reading(base, &cw, aps).saved_profiles
            }
            Err(_) => profiles,
        }
    }

    fn check_connectivity(&self) -> NetworkConnectivity {
        self.fallback.check_connectivity()
    }

    fn start_observing(&self, tx: mpsc::Sender<WifiEvent>) -> Result<WifiObserverGuard, WifiError> {
        self.subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tx.clone());
        let (inner_tx, inner_rx) = mpsc::channel::<WifiEvent>();
        let fallback_guard = self.fallback.start_observing(inner_tx)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop_flag);
        let client = Arc::clone(&self.client);
        let fallback = Arc::clone(&self.fallback);
        let snapshot_cache = Arc::clone(&self.snapshot_cache);
        thread::Builder::new()
            .name("wc-sidecar-wifi-obs".to_string())
            .spawn(move || {
                while let Ok(evt) = inner_rx.recv() {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    let Some(clean_evt) =
                        filter_sidecar_wifi_event(&client, fallback.as_ref(), evt)
                    else {
                        continue;
                    };
                    if let WifiEvent::StateChanged(ref st) = clean_evt {
                        *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((Instant::now(), (**st).clone()));
                    }
                    if tx.send(clean_evt).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| WifiError::Backend(format!("spawn sidecar wifi observer: {e}")))?;
        Ok(WifiObserverGuard::new(
            stop_flag,
            Box::new(move || {
                drop(fallback_guard);
            }),
        ))
    }
}

/// [`BluetoothBackend`] wrapper that merges live `IOBluetooth` snapshots from [`HwSidecarClient`]
/// and falls back cleanly to `fallback` when the sidecar is unavailable.
pub struct SidecarBluetoothBackend<F: BluetoothBackend + 'static> {
    fallback: Arc<F>,
    client: Arc<HwSidecarClient>,
    pending_power: Arc<Mutex<Option<(bool, Instant)>>>,
    snapshot_cache: Arc<Mutex<Option<(Instant, BtSnapshot)>>>,
}

impl<F: BluetoothBackend + 'static> SidecarBluetoothBackend<F> {
    pub fn new(fallback: Arc<F>, client: Arc<HwSidecarClient>) -> Self {
        #[cfg(target_os = "macos")]
        if let Some(macos) = (&*fallback as &dyn std::any::Any)
            .downcast_ref::<crate::hw_bluetooth::macos::MacOsBluetoothBackend>()
        {
            macos.set_sidecar_active(true);
        }
        Self {
            fallback,
            client,
            pending_power: Arc::new(Mutex::new(None)),
            snapshot_cache: Arc::new(Mutex::new(None)),
        }
    }

    fn invalidate_cache(&self) {
        *self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn active_pending_power_slot(slot: &Mutex<Option<(bool, Instant)>>) -> Option<bool> {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((target, ts)) = *guard {
            if ts.elapsed() < PENDING_POWER_TTL {
                return Some(target);
            }
            *guard = None;
        }
        None
    }

    fn active_pending_power(&self) -> Option<bool> {
        Self::active_pending_power_slot(&self.pending_power)
    }
}

impl<F: BluetoothBackend + 'static> BluetoothBackend for SidecarBluetoothBackend<F> {
    fn snapshot(&self) -> BtSnapshot {
        {
            let guard = self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, ref cached)) = *guard
                && ts.elapsed() < SIDECAR_SNAPSHOT_CACHE_TTL
            {
                return cached.clone();
            }
        }
        let base = self.fallback.snapshot();
        let pending = self.active_pending_power();
        let merged = match self.client.bt_snapshot() {
            Ok(sidecar_bt) => merge_bt_snapshots(Some(&sidecar_bt), Some(&base), &[], pending),
            Err(_) => base,
        };
        *self.snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), merged.clone()));
        merged
    }

    fn set_powered(&self, powered: bool) -> Result<bool, BtError> {
        self.invalidate_cache();
        *self.pending_power.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((powered, Instant::now()));
        self.fallback.set_powered(powered)
    }

    fn start_discovery(&self) -> Result<(), BtError> {
        let res = self.fallback.start_discovery();
        if res.is_ok() {
            self.invalidate_cache();
        }
        res
    }

    fn stop_discovery(&self) -> Result<(), BtError> {
        self.invalidate_cache();
        self.fallback.stop_discovery()
    }

    fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        self.invalidate_cache();
        self.fallback.pair_device(address)
    }

    fn remove_device(&self, address: &str) -> Result<(), BtError> {
        self.invalidate_cache();
        self.fallback.remove_device(address)
    }

    fn connect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        let norm = crate::hw_bluetooth::normalize_bt_address(address);
        if let Some(dev) = self
            .snapshot()
            .devices
            .into_iter()
            .find(|d| crate::hw_bluetooth::normalize_bt_address(&d.address) == norm && d.connected)
        {
            return Ok(dev);
        }
        let res = self.fallback.connect_device(address);
        if res.is_ok() {
            self.invalidate_cache();
        }
        res
    }

    fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        let res = self.fallback.disconnect_device(address);
        if res.is_ok() {
            self.invalidate_cache();
        }
        res
    }

    fn set_trusted(&self, address: &str, trusted: bool) -> Result<BtDeviceInfo, BtError> {
        self.invalidate_cache();
        self.fallback.set_trusted(address, trusted)
    }

    fn set_alias(&self, address: &str, alias: &str) -> Result<BtDeviceInfo, BtError> {
        self.invalidate_cache();
        self.fallback.set_alias(address, alias)
    }

    fn start_observing(&self, tx: mpsc::Sender<BtEvent>) -> Result<BtObserverGuard, BtError> {
        let (inner_tx, inner_rx) = mpsc::channel::<BtEvent>();
        let fallback_guard = self.fallback.start_observing(inner_tx)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop_flag);
        let client = Arc::clone(&self.client);
        let pending_power = Arc::clone(&self.pending_power);
        let snapshot_cache = Arc::clone(&self.snapshot_cache);
        thread::Builder::new()
            .name("wc-sidecar-bt-obs".to_string())
            .spawn(move || {
                while let Ok(evt) = inner_rx.recv() {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let forwarded = match evt {
                        BtEvent::SnapshotRefreshed(base_snap) => {
                            let pending = Self::active_pending_power_slot(&pending_power);
                            let merged = match client.bt_snapshot() {
                                Ok(sidecar_bt) => merge_bt_snapshots(
                                    Some(&sidecar_bt),
                                    Some(&base_snap),
                                    &[],
                                    pending,
                                ),
                                Err(_) => *base_snap,
                            };
                            *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some((Instant::now(), merged.clone()));
                            BtEvent::SnapshotRefreshed(Box::new(merged))
                        }
                        other => {
                            *snapshot_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
                            other
                        }
                    };
                    if tx.send(forwarded).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| BtError::Failed(format!("spawn sidecar bt observer: {e}")))?;
        Ok(BtObserverGuard::new(
            stop_flag,
            Box::new(move || {
                drop(fallback_guard);
            }),
        ))
    }
}

/// [`LocationBackend`] wrapper that streams `CoreLocation` fixes from [`HwSidecarClient`]
/// and falls back cleanly to `fallback` when the sidecar is unavailable.
pub struct SidecarLocationBackend<F: LocationBackend> {
    fallback: Arc<F>,
    client: Arc<HwSidecarClient>,
    cached_fix: Arc<Mutex<Option<LocationFix>>>,
    subscription: Arc<Mutex<Option<LocationSubscriptionGuard>>>,
    updates_active: Arc<AtomicBool>,
    using_fallback: AtomicBool,
}

impl<F: LocationBackend> SidecarLocationBackend<F> {
    pub fn new(fallback: Arc<F>, client: Arc<HwSidecarClient>) -> Self {
        Self {
            fallback,
            client,
            cached_fix: Arc::new(Mutex::new(None)),
            subscription: Arc::new(Mutex::new(None)),
            updates_active: Arc::new(AtomicBool::new(false)),
            using_fallback: AtomicBool::new(false),
        }
    }
}

impl<F: LocationBackend> Drop for SidecarLocationBackend<F> {
    fn drop(&mut self) {
        self.stop_updates();
    }
}

impl<F: LocationBackend> LocationBackend for SidecarLocationBackend<F> {
    fn is_available(&self) -> bool {
        self.client.ping().is_ok() || self.fallback.is_available()
    }

    fn authorization_status_label(&self) -> String {
        if let Ok(pong) = self.client.ping() {
            return pong.location_auth;
        }
        self.fallback.authorization_status_label()
    }

    fn request_authorization(&self) -> Result<(), LocationError> {
        if self.client.ping().is_ok() {
            return Ok(());
        }
        self.fallback.request_authorization()
    }

    fn start_updates(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), LocationError> {
        self.updates_active.store(true, Ordering::SeqCst);
        let (tap_tx, tap_rx) = mpsc::channel::<LocationEvent>();
        match self.client.subscribe_location(tap_tx) {
            Ok(guard) => {
                *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = Some(guard);
                self.using_fallback.store(false, Ordering::SeqCst);
                let cache = Arc::clone(&self.cached_fix);
                let client = Arc::clone(&self.client);
                let sub_slot = Arc::clone(&self.subscription);
                let active = Arc::clone(&self.updates_active);
                let _ = thread::Builder::new()
                    .name("wc-sidecar-loc-cache".to_string())
                    .spawn(move || {
                        let mut rx = tap_rx;
                        loop {
                            while let Ok(evt) = rx.recv() {
                                let LocationEvent::FixUpdated(ref fix) = evt;
                                *cache.lock().unwrap_or_else(|e| e.into_inner()) =
                                    Some(fix.clone());
                                if tx.send(evt).is_err() {
                                    active.store(false, Ordering::SeqCst);
                                    return;
                                }
                            }
                            if !active.load(Ordering::Acquire) {
                                return;
                            }
                            // Sidecar disconnected (e.g. helper restart): attempt bounded reconnect.
                            let mut backoff = Duration::from_millis(250);
                            let mut reconnected = None;
                            for _ in 0..20 {
                                if !active.load(Ordering::Acquire) {
                                    return;
                                }
                                thread::sleep(backoff);
                                if !active.load(Ordering::Acquire) {
                                    return;
                                }
                                client.clear_connect_cooldown();
                                let (new_tx, new_rx) = mpsc::channel::<LocationEvent>();
                                if let Ok(new_guard) = client.subscribe_location(new_tx) {
                                    *sub_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                                        Some(new_guard);
                                    reconnected = Some(new_rx);
                                    break;
                                }
                                backoff = (backoff * 2).min(Duration::from_secs(2));
                            }
                            match reconnected {
                                Some(next_rx) => rx = next_rx,
                                None => return,
                            }
                        }
                    });
                Ok(())
            }
            Err(_) => {
                self.using_fallback.store(true, Ordering::SeqCst);
                self.fallback.start_updates(tx)
            }
        }
    }

    fn stop_updates(&self) {
        self.updates_active.store(false, Ordering::SeqCst);
        *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if self.using_fallback.swap(false, Ordering::SeqCst) {
            self.fallback.stop_updates();
        }
    }

    fn cached_fix(&self) -> Option<LocationFix> {
        self.cached_fix
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| self.fallback.cached_fix())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw_bluetooth::MockBluetoothBackend;
    use crate::hw_location::MockLocationBackend;
    use crate::hw_wifi::MockWifiBackend;

    struct TestProvider {
        loc: Arc<MockLocationBackend>,
    }

    impl SidecarProvider for TestProvider {
        fn bundle_id(&self) -> String {
            HW_HELPER_BUNDLE_ID.to_string()
        }

        fn location_auth(&self) -> String {
            "authorized_when_in_use".to_string()
        }

        fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
            let cw = CwInterfaceReading {
                bsd_name: Some("en0".to_string()),
                hw_address: "7C:D1:AD:72:B9:0D".to_string(),
                power_on: true,
                service_active: true,
                interface_mode: 1,
                has_wlan_channel: true,
                channel: 36,
                channel_band: Some(2),
                ssid: Some("RealOffice5G".to_string()),
                bssid: Some("AA:BB:CC:11:22:33".to_string()),
                rssi_dbm: -55,
                bitrate_kbps: 866_700,
                security: WifiSecurity::Wpa3Sae,
            };
            let ap = AccessPointInfo::new(
                "RealOffice5G",
                "AA:BB:CC:11:22:33",
                -55,
                5180,
                866_700,
                WifiSecurity::Wpa3Sae,
            );
            Ok((cw, vec![ap]))
        }

        fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
            let (cw, mut aps) = self.wifi_snapshot()?;
            aps.push(AccessPointInfo::new(
                "LouisaCoffee",
                "DD:EE:FF:44:55:66",
                -68,
                2437,
                144_400,
                WifiSecurity::Wpa2Psk,
            ));
            Ok((cw, aps))
        }

        fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
            let mut dev = BtDeviceInfo::new("AC:80:0A:11:22:33", "WH-1000XM5", 0x240404, 0);
            dev.paired = true;
            dev.bonded = true;
            dev.trusted = true;
            dev.connected = true;
            dev.battery_percentage = Some(95);
            Ok(BtSnapshot {
                adapter: BtAdapterInfo {
                    address: "7C:D1:AD:55:D2:6A".to_string(),
                    name: "MacBook Neo".to_string(),
                    alias: "MacBook Neo".to_string(),
                    powered: true,
                    power_control_supported: true,
                    ..BtAdapterInfo::default()
                },
                devices: vec![dev],
            })
        }

        fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
            self.loc.start_updates(tx).map_err(|e| e.to_string())
        }

        fn stop_location(&self) {
            self.loc.stop_updates();
        }

        fn cached_location(&self) -> Option<LocationFix> {
            self.loc.cached_fix()
        }
    }

    fn temp_sock_path(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "wc-sidecar-test-{}-{}-{n}.sock",
            std::process::id(),
            tag
        ))
    }

    #[test]
    fn sidecar_roundtrip_serves_wifi_bt_and_streaming_location_over_unix_socket() {
        let sock_path = temp_sock_path("roundtrip");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(TestProvider {
            loc: Arc::clone(&loc_mock),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();

        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));
        let pong = client.ping().unwrap();
        assert_eq!(pong.bundle_id, HW_HELPER_BUNDLE_ID);
        assert_eq!(pong.location_auth, "authorized_when_in_use");

        // Wi-Fi wrapper gets unredacted RealOffice5G + LouisaCoffee scan from sidecar.
        let mut fallback_wifi_state = MockWifiBackend::with_sample_environment().snapshot();
        fallback_wifi_state.active_ssid = Some("Connected Wi-Fi (en0)".to_string());
        let fallback_wifi = Arc::new(MockWifiBackend::new(fallback_wifi_state));
        let wifi = SidecarWifiBackend::new(fallback_wifi, Arc::clone(&client));
        let snap = wifi.snapshot();
        assert_eq!(snap.active_ssid.as_deref(), Some("RealOffice5G"));
        let scanned = wifi.request_scan().unwrap();
        assert!(scanned.iter().any(|ap| ap.ssid == "LouisaCoffee"));

        // Bluetooth wrapper merges Powered=true and WH-1000XM5 from sidecar.
        let fallback_bt = Arc::new(MockBluetoothBackend::new(
            BtAdapterInfo {
                address: "00:00:00:00:00:00".to_string(),
                powered: false,
                ..BtAdapterInfo::default()
            },
            Vec::new(),
        ));
        let bt = SidecarBluetoothBackend::new(fallback_bt, Arc::clone(&client));
        let bt_snap = bt.snapshot();
        assert!(bt_snap.adapter.powered);
        assert!(bt_snap.devices.iter().any(|d| d.name == "WH-1000XM5" && d.connected));

        // Location wrapper receives cached fix immediately and live updates via JSON-lines stream.
        let fallback_loc = Arc::new(MockLocationBackend::unavailable());
        let loc = SidecarLocationBackend::new(fallback_loc, Arc::clone(&client));
        assert!(loc.is_available());
        let (tx, rx) = mpsc::channel();
        loc.start_updates(tx).unwrap();
        let LocationEvent::FixUpdated(first) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!((first.latitude - 37.3346).abs() < 1e-6);
        assert!(loc_mock.is_updating());

        loc_mock.inject_fix(LocationFix {
            latitude: 47.3769,
            longitude: 8.5417,
            accuracy_m: 12.0,
            altitude_m: 408.0,
            speed_mps: 0.5,
            heading_deg: 180.0,
            description: "Zurich".to_string(),
            timestamp_sec: 1_700_002_000,
            timestamp_usec: 42,
        });
        let LocationEvent::FixUpdated(second) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!((second.latitude - 47.3769).abs() < 1e-6);

        loc.stop_updates();
        thread::sleep(Duration::from_millis(50));
        assert!(!loc_mock.is_updating());

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_wrappers_fall_back_cleanly_when_helper_socket_is_absent() {
        let missing = temp_sock_path("missing");
        let client = Arc::new(HwSidecarClient::new(missing));

        let wifi = SidecarWifiBackend::new(
            Arc::new(MockWifiBackend::with_sample_environment()),
            Arc::clone(&client),
        );
        assert_eq!(wifi.snapshot().active_ssid.as_deref(), Some("HomeNet-5G"));

        let bt = SidecarBluetoothBackend::new(
            Arc::new(MockBluetoothBackend::with_sample_devices()),
            Arc::clone(&client),
        );
        assert!(bt.snapshot().adapter.powered);

        let loc_inner = Arc::new(MockLocationBackend::with_sample_fix());
        let loc = SidecarLocationBackend::new(Arc::clone(&loc_inner), Arc::clone(&client));
        let (tx, _rx) = mpsc::channel();
        loc.start_updates(tx).unwrap();
        assert!(loc_inner.is_updating());
        loc.stop_updates();
        assert!(!loc_inner.is_updating());
    }

    #[test]
    fn sidecar_shutdown_op_stops_server_and_location_updates_cleanly() {
        let sock_path = temp_sock_path("shutdown-op");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(TestProvider {
            loc: Arc::clone(&loc_mock),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let sock_bg = sock_path.clone();
        let join = thread::spawn(move || serve_blocking_watching_socket(listener, &sock_bg, provider));

        let client = HwSidecarClient::new(sock_path.clone());
        let (tx, rx) = mpsc::channel();
        let _sub = client.subscribe_location(tx).unwrap();
        let _ = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(loc_mock.is_updating());

        client.shutdown_server().unwrap();
        join.join().unwrap().unwrap();
        assert!(!loc_mock.is_updating());
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_capture_protocol_roundtrip_publishes_shm_frames_and_cleans_up_on_stop() {
        struct CaptureTestProvider {
            inner: TestProvider,
            granted: AtomicBool,
            active: Mutex<BTreeMap<u32, (CaptureShmRing, mpsc::Sender<CaptureStreamEvent>)>>,
            stopped_ids: Mutex<Vec<u32>>,
        }

        impl SidecarProvider for CaptureTestProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
            fn capture_permission(&self, _request: bool) -> bool {
                self.granted.load(Ordering::Acquire)
            }
            fn start_capture(
                &self,
                window_id: u32,
                width: i32,
                height: i32,
                tx: mpsc::Sender<CaptureStreamEvent>,
            ) -> Result<CaptureSessionInfo, CaptureStartError> {
                if !self.granted.load(Ordering::Acquire) {
                    return Err(CaptureStartError::permission_denied(
                        "screen recording permission denied",
                    ));
                }
                let mut ring = CaptureShmRing::create(window_id, width, height)
                    .map_err(|e| CaptureStartError::failed(e.to_string()))?;
                let info = CaptureSessionInfo {
                    window_id,
                    shm_path: ring.path_str(),
                    slots: ring.slots(),
                    slot_bytes: ring.slot_bytes(),
                };
                // Publish an initial 4x2 BGRA frame immediately.
                let mut pixels = vec![0u8; (width.max(1) * height.max(1) * 4) as usize];
                for px in pixels.chunks_exact_mut(4) {
                    px.copy_from_slice(&[0x11, 0x22, 0x33, 0xFF]);
                }
                let notice = ring
                    .write_bgra_slice(width, height, (width as usize) * 4, &pixels)
                    .map_err(|e| CaptureStartError::failed(e.to_string()))?;
                let _ = tx.send(CaptureStreamEvent::Frame(notice));
                self.active
                    .lock()
                    .unwrap()
                    .insert(window_id, (ring, tx));
                Ok(info)
            }
            fn stop_capture(&self, window_id: u32) {
                if self.active.lock().unwrap().remove(&window_id).is_some() {
                    self.stopped_ids.lock().unwrap().push(window_id);
                }
            }
        }

        let sock_path = temp_sock_path("capture-roundtrip");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(CaptureTestProvider {
            inner: TestProvider { loc: loc_mock },
            granted: AtomicBool::new(false),
            active: Mutex::new(BTreeMap::new()),
            stopped_ids: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        assert!(!client.capture_permission(false).unwrap());
        let (tx_denied, _rx_denied) = mpsc::channel();
        let err = client
            .subscribe_capture(77, 16, 8, tx_denied)
            .err()
            .expect("denied permission must fail capture_start");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Grant permission -> capture_start succeeds and publishes a real BGRA frame.
        provider.granted.store(true, Ordering::Release);
        assert!(client.capture_permission(false).unwrap());

        let (tx, rx) = mpsc::channel();
        let (info, guard) = client.subscribe_capture(77, 16, 8, tx).unwrap();
        assert_eq!(info.window_id, 77);
        assert_eq!(info.slots, CAPTURE_RING_SLOTS);
        assert!(Path::new(&info.shm_path).exists());

        let CaptureStreamEvent::Frame(frame) = rx.recv_timeout(Duration::from_secs(2)).unwrap()
        else {
            panic!("expected initial capture_frame event");
        };
        assert_eq!(frame.window_id, 77);
        assert_eq!(frame.seq, 1);
        assert_eq!(frame.width, 16);
        assert_eq!(frame.height, 8);
        assert_eq!(frame.stride, 64);
        assert_eq!(frame.format, WL_SHM_FORMAT_ARGB8888);

        // Verify the pixels directly from the shared memory ring file.
        let bytes = std::fs::read(&frame.shm_path).unwrap();
        let off = frame.offset as usize;
        assert_eq!(&bytes[off..off + 4], &[0x11, 0x22, 0x33, 0xFF]);

        // Dropping the guard sends capture_stop and unlinks the temporary shm file.
        let shm_path = PathBuf::from(&info.shm_path);
        drop(guard);
        for _ in 0..40 {
            if provider.stopped_ids.lock().unwrap().contains(&77) && !shm_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(provider.stopped_ids.lock().unwrap().contains(&77));
        assert!(!shm_path.exists(), "capture_stop must unlink shm ring file");

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_ax_protocol_roundtrip_serves_rpcs_and_streaming_events() {
        struct AxTestProvider {
            inner: TestProvider,
            windows: Mutex<Vec<AxWindowInfo>>,
            watched_pids: Mutex<Vec<i32>>,
            events_tx: Mutex<Option<mpsc::Sender<AxStreamEvent>>>,
            events_stopped: AtomicBool,
            actions: Mutex<Vec<String>>,
        }

        impl SidecarProvider for AxTestProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
            fn ax_status(&self) -> AxStatusInfo {
                AxStatusInfo {
                    trusted: true,
                    detail: "AXIsProcessTrusted() == true (WaycomposeHardwareHelper.app)"
                        .to_string(),
                }
            }
            fn ax_list_windows(
                &self,
                filter_pids: &[i32],
                filter_bundles: &[String],
            ) -> Result<Vec<AxWindowInfo>, String> {
                let wins = self.windows.lock().unwrap();
                Ok(wins
                    .iter()
                    .filter(|w| {
                        let pid_ok = filter_pids.is_empty() || filter_pids.contains(&w.host_pid);
                        let bundle_ok = filter_bundles.is_empty()
                            || filter_bundles.iter().any(|b| b == &w.bundle_id);
                        pid_ok && bundle_ok
                    })
                    .cloned()
                    .collect())
            }
            fn ax_set_geometry(
                &self,
                cg_window_id: u32,
                host_pid: i32,
                x: f64,
                y: f64,
                width: f64,
                height: f64,
            ) -> Result<(), String> {
                self.actions.lock().unwrap().push(format!(
                    "geom:{cg_window_id}:{host_pid}:{x}:{y}:{width}:{height}"
                ));
                Ok(())
            }
            fn ax_set_minimized(
                &self,
                cg_window_id: u32,
                host_pid: i32,
                minimized: bool,
            ) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("min:{cg_window_id}:{host_pid}:{minimized}"));
                Ok(())
            }
            fn ax_raise_and_focus(&self, cg_window_id: u32, host_pid: i32) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("raise:{cg_window_id}:{host_pid}"));
                Ok(())
            }
            fn ax_close_window(&self, cg_window_id: u32, host_pid: i32) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("close:{cg_window_id}:{host_pid}"));
                Ok(())
            }
            fn ax_window_crop_top(&self, cg_window_id: u32, _host_pid: i32) -> Result<f64, String> {
                Ok(if cg_window_id == 101 { 38.0 } else { 0.0 })
            }
            fn ax_watch_pid(&self, host_pid: i32) -> Result<(), String> {
                self.watched_pids.lock().unwrap().push(host_pid);
                Ok(())
            }
            fn ax_unwatch_pid(&self, host_pid: i32) -> Result<(), String> {
                self.watched_pids.lock().unwrap().retain(|&p| p != host_pid);
                Ok(())
            }
            fn ax_start_events(&self, tx: mpsc::Sender<AxStreamEvent>) -> Result<(), String> {
                self.events_stopped.store(false, Ordering::Release);
                *self.events_tx.lock().unwrap() = Some(tx);
                Ok(())
            }
            fn ax_stop_events(&self) {
                self.events_stopped.store(true, Ordering::Release);
                *self.events_tx.lock().unwrap() = None;
            }
        }

        let sample_win = AxWindowInfo {
            cg_window_id: 101,
            host_pid: 4242,
            bundle_id: "com.apple.Safari".to_string(),
            title: "Example — Safari".to_string(),
            x: 100.0,
            y: 120.0,
            width: 1024.0,
            height: 768.0,
            crop_top: 38.0,
            on_screen: true,
            minimized: false,
            active: true,
        };
        let sock_path = temp_sock_path("ax-roundtrip");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(AxTestProvider {
            inner: TestProvider { loc: loc_mock },
            windows: Mutex::new(vec![sample_win.clone()]),
            watched_pids: Mutex::new(Vec::new()),
            events_tx: Mutex::new(None),
            events_stopped: AtomicBool::new(false),
            actions: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        let st = client.ax_status().unwrap();
        assert!(st.trusted);
        assert!(st.detail.contains("WaycomposeHardwareHelper.app"));

        let listed = client
            .ax_list_windows(&[4242], &["com.apple.Safari".to_string()])
            .unwrap();
        assert_eq!(listed, vec![sample_win.clone()]);
        let tracked = client.ax_query_tracked_windows(&[101], &[], &[]).unwrap();
        assert_eq!(tracked, vec![sample_win.clone()]);

        client
            .ax_set_geometry(101, 4242, 10.0, 20.0, 800.0, 600.0)
            .unwrap();
        client.ax_set_minimized(101, 4242, true).unwrap();
        client.ax_raise_and_focus(101, 4242).unwrap();
        client.ax_close_window(101, 4242).unwrap();
        assert!((client.ax_window_crop_top(101, 4242).unwrap() - 38.0).abs() < 1e-6);
        client.ax_watch_pid(4242).unwrap();
        assert_eq!(*provider.watched_pids.lock().unwrap(), vec![4242]);
        client.ax_unwatch_pid(4242).unwrap();
        assert!(provider.watched_pids.lock().unwrap().is_empty());

        let (tx, rx) = mpsc::channel();
        let sub = client.subscribe_ax(tx).unwrap();
        let events_to_send = vec![
            AxStreamEvent::WindowMoved {
                cg_window_id: 101,
                host_pid: 4242,
                x: 50.0,
                y: 60.0,
                width: 800.0,
                height: 600.0,
            },
            AxStreamEvent::WindowResized {
                cg_window_id: 101,
                host_pid: 4242,
                x: 50.0,
                y: 60.0,
                width: 900.0,
                height: 700.0,
                crop_top: 38.0,
            },
            AxStreamEvent::WindowMiniaturized {
                cg_window_id: 101,
                host_pid: 4242,
                minimized: true,
            },
            AxStreamEvent::WindowTitleChanged {
                cg_window_id: 101,
                host_pid: 4242,
                title: "Updated".to_string(),
            },
            AxStreamEvent::FocusedWindowChanged {
                cg_window_id: Some(101),
                host_pid: 4242,
            },
            AxStreamEvent::WindowCreated {
                info: sample_win.clone(),
            },
            AxStreamEvent::WindowDestroyed {
                cg_window_id: 101,
                host_pid: 4242,
            },
            AxStreamEvent::AppLaunched {
                host_pid: 4242,
                bundle_id: "com.apple.Safari".to_string(),
            },
            AxStreamEvent::AppActivated {
                host_pid: 4242,
                bundle_id: "com.apple.Safari".to_string(),
            },
            AxStreamEvent::AppTerminated {
                host_pid: 4242,
                bundle_id: "com.apple.Safari".to_string(),
            },
        ];
        {
            let guard = provider.events_tx.lock().unwrap();
            let sender = guard.as_ref().expect("ax_start_events must install sender");
            for ev in &events_to_send {
                sender.send(ev.clone()).unwrap();
            }
        }
        for expected in &events_to_send {
            let got = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(&got, expected);
        }

        drop(sub);
        for _ in 0..40 {
            if provider.events_stopped.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(provider.events_stopped.load(Ordering::Acquire));

        let actions = provider.actions.lock().unwrap().clone();
        assert_eq!(
            actions,
            vec![
                "geom:101:4242:10:20:800:600",
                "min:101:4242:true",
                "raise:101:4242",
                "close:101:4242",
            ]
        );

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_menubar_and_running_apps_roundtrip() {
        struct MenuAppsProvider {
            inner: TestProvider,
            menu_items: Mutex<Vec<MenuNode>>,
            apps: Mutex<Vec<RunningAppInfo>>,
            actions: Mutex<Vec<String>>,
        }

        impl SidecarProvider for MenuAppsProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
            fn ax_get_menubar(&self, host_pid: i32) -> Result<Vec<MenuNode>, String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("menubar:{host_pid}"));
                Ok(self.menu_items.lock().unwrap().clone())
            }
            fn ax_press_menu_item(&self, host_pid: i32, path: &[u32]) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("press:{host_pid}:{path:?}"));
                Ok(())
            }
            fn ax_list_running_apps(&self) -> Result<Vec<RunningAppInfo>, String> {
                Ok(self.apps.lock().unwrap().clone())
            }
            fn ax_quit_app(&self, pid: i32, force: bool) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("quit:{pid}:{force}"));
                Ok(())
            }
            fn ax_reopen_app(&self, bundle_id: &str) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("reopen:{bundle_id}"));
                Ok(())
            }
        }

        let sample_menu = vec![MenuNode {
            id: 1,
            path: vec![2],
            label: "File".to_string(),
            enabled: true,
            checked: false,
            is_separator: false,
            shortcut: None,
            children: vec![
                MenuNode {
                    id: 2,
                    path: vec![2, 0],
                    label: "New Window".to_string(),
                    enabled: true,
                    checked: false,
                    is_separator: false,
                    shortcut: Some("Cmd+N".to_string()),
                    children: Vec::new(),
                },
                MenuNode {
                    id: 3,
                    path: vec![2, 1],
                    label: String::new(),
                    enabled: false,
                    checked: false,
                    is_separator: true,
                    shortcut: None,
                    children: Vec::new(),
                },
                MenuNode {
                    id: 4,
                    path: vec![2, 2],
                    label: "Show Sidebar".to_string(),
                    enabled: true,
                    checked: true,
                    is_separator: false,
                    shortcut: Some("Ctrl+Cmd+S".to_string()),
                    children: Vec::new(),
                },
            ],
        }];
        let sample_apps = vec![RunningAppInfo {
            pid: 5150,
            bundle_id: "com.apple.Safari".to_string(),
            name: "Safari".to_string(),
            bundle_path: Some("/Applications/Safari.app".to_string()),
            active: true,
            hidden: false,
            window_count: 2,
            phys_footprint_bytes: 256 * 1024 * 1024,
            resident_bytes: 310 * 1024 * 1024,
            compressed_swap_bytes: 18 * 1024 * 1024,
            cpu_time_ns: 4_500_000_000,
        }];

        let sock_path = temp_sock_path("menubar-apps-roundtrip");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(MenuAppsProvider {
            inner: TestProvider { loc: loc_mock },
            menu_items: Mutex::new(sample_menu.clone()),
            apps: Mutex::new(sample_apps.clone()),
            actions: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        let menu = client.ax_get_menubar(5150).unwrap();
        assert_eq!(menu, sample_menu);

        client.ax_press_menu_item(5150, &[2, 0]).unwrap();
        let apps = client.ax_list_running_apps().unwrap();
        assert_eq!(apps, sample_apps);

        client.ax_quit_app(5150, false).unwrap();
        client.ax_quit_app(5150, true).unwrap();
        client.ax_reopen_app("com.apple.Safari").unwrap();

        assert_eq!(
            *provider.actions.lock().unwrap(),
            vec![
                "menubar:5150",
                "press:5150:[2, 0]",
                "quit:5150:false",
                "quit:5150:true",
                "reopen:com.apple.Safari",
            ]
        );

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn merge_sidecar_wifi_reading_strips_synthetic_fallback_syncs_security_and_normalizes_bssid() {
        let mut base = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            active_ssid: Some("Android Hotspot (en0)".to_string()),
            active_bssid: Some("02:aa:bb:cc:dd:ee".to_string()),
            access_points: vec![
                AccessPointInfo::new(
                    "Android Hotspot (en0)",
                    "02:aa:bb:cc:dd:ee",
                    -58,
                    5180,
                    54_000,
                    WifiSecurity::Wpa2Psk,
                ),
                AccessPointInfo::new(
                    "StaleFallbackAP",
                    "02:11:22:33:44:55",
                    -82,
                    2412,
                    54_000,
                    WifiSecurity::Open,
                ),
            ],
            saved_profiles: vec![
                SavedProfile::new("Android Hotspot (en0)", WifiSecurity::Wpa2Psk),
                SavedProfile::new("sirati", WifiSecurity::Wpa2Psk),
                SavedProfile::new("NeighborNet", WifiSecurity::Wpa2Psk),
            ],
            ..WifiState::default()
        };
        base.recompute_derived_states();

        let cw = CwInterfaceReading {
            bsd_name: Some("en0".to_string()),
            hw_address: "7c:d1:ad:72:b9:0d".to_string(),
            power_on: true,
            service_active: true,
            interface_mode: 1,
            has_wlan_channel: true,
            channel: 36,
            channel_band: Some(2),
            ssid: Some("sirati".to_string()),
            bssid: Some("aa:bb:cc:11:22:33".to_string()),
            rssi_dbm: -51,
            bitrate_kbps: 1_201_000,
            security: WifiSecurity::Wpa3Sae,
        };
        let scan_aps = vec![
            AccessPointInfo::new(
                "sirati",
                "aa:bb:cc:11:22:33",
                -51,
                5180,
                1_201_000,
                WifiSecurity::Wpa3Sae,
            ),
            AccessPointInfo::new(
                "NeighborNet",
                "dd:ee:ff:44:55:66",
                -69,
                2437,
                144_400,
                WifiSecurity::Wpa2Wpa3Transition,
            ),
        ];

        let merged = merge_sidecar_wifi_reading(base, &cw, scan_aps);
        assert_eq!(merged.active_ssid.as_deref(), Some("sirati"));
        assert_eq!(merged.active_bssid.as_deref(), Some("AA:BB:CC:11:22:33"));
        assert_eq!(merged.hw_address, "7C:D1:AD:72:B9:0D");

        // Synthetic fallback labels stripped from both APs and saved profiles.
        assert!(
            !merged
                .access_points
                .iter()
                .any(|ap| ap.ssid == "Android Hotspot (en0)")
        );
        assert!(
            !merged
                .saved_profiles
                .iter()
                .any(|p| p.ssid == "Android Hotspot (en0)")
        );
        // Non-empty sidecar scan must NOT merge stale fallback APs.
        assert!(
            !merged
                .access_points
                .iter()
                .any(|ap| ap.ssid == "StaleFallbackAP")
        );
        assert_eq!(merged.access_points.len(), 2);
        assert!(
            merged
                .access_points
                .iter()
                .any(|ap| ap.ssid == "sirati" && ap.bssid == "AA:BB:CC:11:22:33")
        );
        assert!(
            merged
                .access_points
                .iter()
                .any(|ap| ap.ssid == "NeighborNet" && ap.bssid == "DD:EE:FF:44:55:66")
        );

        // Existing saved profiles upgraded to match sidecar active & scanned security.
        let sirati_profiles: Vec<_> = merged
            .saved_profiles
            .iter()
            .filter(|p| p.ssid == "sirati")
            .collect();
        assert_eq!(sirati_profiles.len(), 1);
        assert_eq!(sirati_profiles[0].security, WifiSecurity::Wpa3Sae);

        let neighbor = merged
            .saved_profiles
            .iter()
            .find(|p| p.ssid == "NeighborNet")
            .expect("NeighborNet profile preserved");
        assert_eq!(neighbor.security, WifiSecurity::Wpa2Wpa3Transition);

        // Power-off sidecar reading also strips synthetic fallback profiles.
        let mut off_base = WifiState {
            saved_profiles: vec![
                SavedProfile::new("Android Hotspot (en0)", WifiSecurity::Wpa2Psk),
                SavedProfile::new("sirati", WifiSecurity::Wpa3Sae),
            ],
            ..WifiState::default()
        };
        off_base.recompute_derived_states();
        let cw_off = CwInterfaceReading {
            power_on: false,
            ..CwInterfaceReading::default()
        };
        let off_merged = merge_sidecar_wifi_reading(off_base, &cw_off, Vec::new());
        assert!(!off_merged.wireless_enabled);
        assert!(off_merged.access_points.is_empty());
        assert_eq!(off_merged.saved_profiles.len(), 1);
        assert_eq!(off_merged.saved_profiles[0].ssid, "sirati");
    }

    #[test]
    fn sidecar_wifi_start_observing_intercepts_redacted_fallback_events() {
        struct SiratiProvider {
            inner: TestProvider,
            cw: Mutex<CwInterfaceReading>,
            aps: Mutex<Vec<AccessPointInfo>>,
        }

        impl SidecarProvider for SiratiProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Ok((
                    self.cw.lock().unwrap().clone(),
                    self.aps.lock().unwrap().clone(),
                ))
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.wifi_snapshot()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
        }

        struct InjectableFallback {
            state: Mutex<WifiState>,
            subscribers: Mutex<Vec<mpsc::Sender<WifiEvent>>>,
        }

        impl InjectableFallback {
            fn emit(&self, evt: WifiEvent) {
                self.subscribers
                    .lock()
                    .unwrap()
                    .retain(|tx| tx.send(evt.clone()).is_ok());
            }
        }

        impl WifiBackend for InjectableFallback {
            fn snapshot(&self) -> WifiState {
                self.state.lock().unwrap().clone()
            }
            fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
                Ok(self.state.lock().unwrap().access_points.clone())
            }
            fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, WifiError> {
                self.state.lock().unwrap().wireless_enabled = enabled;
                Ok(enabled)
            }
            fn associate(&self, _ssid: &str, _password: Option<&str>) -> Result<WifiState, WifiError> {
                Ok(self.state.lock().unwrap().clone())
            }
            fn disassociate(&self) -> Result<WifiState, WifiError> {
                Ok(self.state.lock().unwrap().clone())
            }
            fn saved_profiles(&self) -> Vec<SavedProfile> {
                self.state.lock().unwrap().saved_profiles.clone()
            }
            fn check_connectivity(&self) -> NetworkConnectivity {
                NetworkConnectivity::Full
            }
            fn start_observing(
                &self,
                tx: mpsc::Sender<WifiEvent>,
            ) -> Result<WifiObserverGuard, WifiError> {
                self.subscribers.lock().unwrap().push(tx);
                Ok(WifiObserverGuard::noop())
            }
        }

        let sock_path = temp_sock_path("wifi-obs-intercept");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let cw_sirati = CwInterfaceReading {
            bsd_name: Some("en0".to_string()),
            hw_address: "7c:d1:ad:72:b9:0d".to_string(),
            power_on: true,
            service_active: true,
            interface_mode: 1,
            has_wlan_channel: true,
            channel: 36,
            channel_band: Some(2),
            ssid: Some("sirati".to_string()),
            bssid: Some("aa:bb:cc:11:22:33".to_string()),
            rssi_dbm: -52,
            bitrate_kbps: 866_700,
            security: WifiSecurity::Wpa3Sae,
        };
        let ap_sirati = AccessPointInfo::new(
            "sirati",
            "aa:bb:cc:11:22:33",
            -52,
            5180,
            866_700,
            WifiSecurity::Wpa3Sae,
        );
        let provider = Arc::new(SiratiProvider {
            inner: TestProvider { loc: loc_mock },
            cw: Mutex::new(cw_sirati),
            aps: Mutex::new(vec![ap_sirati]),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let redacted_state = WifiState {
            wireless_enabled: true,
            wireless_hardware_enabled: true,
            connectivity: NetworkConnectivity::Full,
            active_ssid: Some("Android Hotspot (en0)".to_string()),
            active_bssid: Some("02:11:22:33:44:55".to_string()),
            access_points: vec![AccessPointInfo::new(
                "Android Hotspot (en0)",
                "02:11:22:33:44:55",
                -58,
                5180,
                54_000,
                WifiSecurity::Wpa2Psk,
            )],
            saved_profiles: vec![
                SavedProfile::new("Android Hotspot (en0)", WifiSecurity::Wpa2Psk),
                SavedProfile::new("sirati", WifiSecurity::Wpa2Psk),
            ],
            ..WifiState::default()
        };
        let fallback = Arc::new(InjectableFallback {
            state: Mutex::new(redacted_state.clone()),
            subscribers: Mutex::new(Vec::new()),
        });
        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));
        let wifi = SidecarWifiBackend::new(Arc::clone(&fallback), client);

        let (tx, rx) = mpsc::channel();
        let guard = wifi.start_observing(tx).unwrap();

        // 1. Redacted fallback StateChanged is intercepted and emitted as clean "sirati" state.
        fallback.emit(WifiEvent::StateChanged(Box::new(redacted_state.clone())));
        let evt = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let WifiEvent::StateChanged(clean) = evt else {
            panic!("expected StateChanged, got {evt:?}");
        };
        assert_eq!(clean.active_ssid.as_deref(), Some("sirati"));
        assert_eq!(clean.active_bssid.as_deref(), Some("AA:BB:CC:11:22:33"));
        assert!(
            !clean
                .access_points
                .iter()
                .any(|ap| is_synthetic_fallback_ssid(&ap.ssid))
        );
        assert!(
            !clean
                .saved_profiles
                .iter()
                .any(|p| is_synthetic_fallback_ssid(&p.ssid))
        );
        assert_eq!(
            clean
                .saved_profiles
                .iter()
                .find(|p| p.ssid == "sirati")
                .unwrap()
                .security,
            WifiSecurity::Wpa3Sae
        );

        // 2. Redacted fallback SsidChanged is rewritten to "sirati".
        fallback.emit(WifiEvent::SsidChanged(Some(
            "Android Hotspot (en0)".to_string(),
        )));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            WifiEvent::SsidChanged(Some("sirati".to_string()))
        );

        // 3. associate() / disassociate() re-merge sidecar snapshot so returned state is unredacted.
        let assoc = wifi.associate("sirati", None).unwrap();
        assert_eq!(assoc.active_ssid.as_deref(), Some("sirati"));
        assert_eq!(assoc.active_bssid.as_deref(), Some("AA:BB:CC:11:22:33"));

        // 4. When sidecar is healthy but returns no SSID, synthetic-only fallback events are dropped.
        {
            let mut cw = provider.cw.lock().unwrap();
            cw.ssid = None;
            cw.bssid = None;
            provider.aps.lock().unwrap().clear();
        }
        fallback.emit(WifiEvent::SsidChanged(Some(
            "Android Hotspot (en0)".to_string(),
        )));
        fallback.emit(WifiEvent::StateChanged(Box::new(redacted_state)));
        fallback.emit(WifiEvent::PowerChanged(true));
        // The synthetic SsidChanged and StateChanged must be dropped, so PowerChanged arrives first.
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            WifiEvent::PowerChanged(true)
        );

        drop(guard);
        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_tcc_permissions_status_and_open_settings_roundtrip_and_allowlist() {
        struct TccProvider {
            inner: TestProvider,
            status: Mutex<TccPermissionsStatus>,
            opened: Mutex<Vec<String>>,
        }

        impl SidecarProvider for TccProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location()
            }
            fn tcc_permissions_status(&self) -> TccPermissionsStatus {
                self.status.lock().unwrap().clone()
            }
            fn tcc_open_settings(&self, permission: &str) -> Result<(), String> {
                if !is_valid_tcc_permission(permission) {
                    return Err(format!("invalid permission {permission}"));
                }
                self.opened.lock().unwrap().push(permission.to_string());
                Ok(())
            }
        }

        let sock_path = temp_sock_path("tcc-perms");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let expected = TccPermissionsStatus {
            accessibility: TccPermissionState::Denied,
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::NotDetermined,
            bluetooth: TccPermissionState::Unknown,
            camera: TccPermissionState::NotDetermined,
            helper_app_path: "/Users/test/Library/Application Support/Waycompose/WaycomposeHardwareHelper.app".to_string(),
        };
        let provider = Arc::new(TccProvider {
            inner: TestProvider { loc: loc_mock },
            status: Mutex::new(expected.clone()),
            opened: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        let got = client.tcc_permissions_status().unwrap();
        assert_eq!(got, expected);

        for perm in ALLOWED_TCC_PERMISSIONS {
            client.tcc_open_settings(perm).unwrap();
        }
        assert_eq!(
            *provider.opened.lock().unwrap(),
            vec![
                "accessibility".to_string(),
                "screen_recording".to_string(),
                "location".to_string(),
                "bluetooth".to_string(),
                "camera".to_string(),
            ]
        );

        // Allowlist rejection for unknown permission strings & shell injection attempts.
        let err1 = client.tcc_open_settings("microphone").unwrap_err();
        assert!(err1.to_string().contains("unknown tcc permission"), "{err1}");
        let err2 = client
            .tcc_open_settings("accessibility; rm -rf /")
            .unwrap_err();
        assert!(err2.to_string().contains("unknown tcc permission"), "{err2}");
        assert_eq!(provider.opened.lock().unwrap().len(), 5);

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_camera_roundtrip_lists_starts_reads_shm_and_stops() {
        use crate::hw_camera::{CameraBackend, CameraShmReader, MockCameraBackend};

        struct CameraTestProvider {
            inner: TestProvider,
            cam: MockCameraBackend,
        }

        impl SidecarProvider for CameraTestProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
            fn camera_permission(&self) -> TccPermissionState {
                self.cam.permission_state()
            }
            fn camera_list(&self) -> Result<Vec<CameraDevice>, String> {
                self.cam.list_devices().map_err(|e| e.to_string())
            }
            fn camera_start(
                &self,
                device_id: &str,
                width: u32,
                height: u32,
                fps: u32,
            ) -> Result<CameraSessionInfo, CameraStartError> {
                self.cam.start_session_raw(device_id, width, height, fps)
            }
            fn camera_stop(&self, session_id: &str) {
                self.cam.stop_session_raw(session_id);
            }
        }

        let sock_path = temp_sock_path("camera-roundtrip");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(CameraTestProvider {
            inner: TestProvider { loc: loc_mock },
            cam: MockCameraBackend::with_sample_camera(),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        assert_eq!(
            client.camera_permission().unwrap(),
            TccPermissionState::Granted
        );
        let status = client.tcc_permissions_status().unwrap();
        assert_eq!(status.camera, TccPermissionState::Granted);

        let devices = client.camera_list().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "mock-facetime-hd");
        assert_eq!(devices[0].name, "FaceTime HD Camera");

        // Start stream and verify SHM frame read.
        let (info, guard) = client
            .camera_start(&devices[0].id, 64, 32, 30)
            .unwrap();
        assert_eq!(info.device_id, "mock-facetime-hd");
        assert_eq!(info.width, 64);
        assert_eq!(info.height, 32);
        assert_eq!(provider.cam.active_stream_count(), 1);
        assert!(Path::new(&info.shm_path).exists());

        let reader = CameraShmReader::open(Path::new(&info.shm_path)).unwrap();
        let mut frame = Vec::new();
        let hdr = reader.read_latest_frame(&mut frame).unwrap().unwrap();
        assert_eq!(hdr.width, 64);
        assert_eq!(hdr.height, 32);
        assert_eq!(hdr.frame_seq, 1);
        assert_eq!(frame.len(), 64 * 32 * 4);
        assert_eq!(frame[2], 0xC0);
        assert_eq!(frame[3], 0xFF);

        // Explicit camera_stop shuts down stream and unlinks SHM file.
        let shm_path = PathBuf::from(&info.shm_path);
        client.camera_stop(&info.session_id).unwrap();
        assert_eq!(provider.cam.active_stream_count(), 0);
        drop(reader);
        drop(guard);
        assert!(!shm_path.exists());

        // Dropping guard without explicit camera_stop auto-stops on disconnect.
        let (info2, guard2) = client.camera_start("", 32, 16, 15).unwrap();
        assert_eq!(provider.cam.active_stream_count(), 1);
        let shm_path2 = PathBuf::from(&info2.shm_path);
        drop(guard2);
        for _ in 0..40 {
            if provider.cam.active_stream_count() == 0 && !shm_path2.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(provider.cam.active_stream_count(), 0);
        assert!(!shm_path2.exists());

        // Denied camera permission returns PermissionDenied.
        provider.cam.set_permission(TccPermissionState::Denied);
        let err = client.camera_start("", 64, 32, 30).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_virtual_display_frontmost_and_face_activation_roundtrip() {
        struct StageFocusProvider {
            inner: TestProvider,
            stage_active: AtomicBool,
            released_count: AtomicU64,
            frontmost: Mutex<Option<FrontmostAppInfo>>,
            actions: Mutex<Vec<String>>,
        }

        impl SidecarProvider for StageFocusProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
            fn virtual_display_ensure(&self) -> Option<VirtualDisplayInfo> {
                self.stage_active.store(true, Ordering::Release);
                Some(VirtualDisplayInfo {
                    display_id: 777,
                    x: 1728.0,
                    y: 0.0,
                    w: 1920.0,
                    h: 1200.0,
                    scale: 2.0,
                })
            }
            fn virtual_display_release(&self) {
                self.stage_active.store(false, Ordering::Release);
                self.released_count.fetch_add(1, Ordering::AcqRel);
            }
            fn frontmost_app(&self) -> Option<FrontmostAppInfo> {
                self.frontmost.lock().unwrap().clone()
            }
            fn activate_face_for_target(&self, target: &str) -> Result<bool, String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("activate_face:{target}"));
                Ok(true)
            }
            fn activate_app(
                &self,
                pid: Option<i32>,
                bundle_id: Option<&str>,
            ) -> Result<bool, String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("activate_app:{pid:?}:{bundle_id:?}"));
                Ok(true)
            }
            fn set_focus_sync_hosted_pid(
                &self,
                pid: i32,
                target: Option<&str>,
            ) -> Result<(), String> {
                self.actions
                    .lock()
                    .unwrap()
                    .push(format!("focus_tap:{pid}:{target:?}"));
                Ok(())
            }
        }

        let sock_path = temp_sock_path("virtual-display-focus");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(StageFocusProvider {
            inner: TestProvider { loc: loc_mock },
            stage_active: AtomicBool::new(false),
            released_count: AtomicU64::new(0),
            frontmost: Mutex::new(Some(FrontmostAppInfo {
                pid: 4321,
                bundle_id: "com.apple.Safari".to_string(),
            })),
            actions: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        let stage = client
            .virtual_display_ensure()
            .unwrap()
            .expect("virtual display must be available");
        assert_eq!(stage.display_id, 777);
        assert_eq!(stage.x, 1728.0);
        assert_eq!(stage.y, 0.0);
        assert_eq!(stage.w, 1920.0);
        assert_eq!(stage.h, 1200.0);
        assert_eq!(stage.scale, 2.0);
        assert!(provider.stage_active.load(Ordering::Acquire));

        let front = client.frontmost_app().unwrap().expect("frontmost app");
        assert_eq!(front.pid, 4321);
        assert_eq!(front.bundle_id, "com.apple.Safari");

        assert!(client.activate_face_for_target("kwin").unwrap());
        assert!(client.activate_app(Some(4321), None).unwrap());
        assert!(
            client
                .activate_app(None, Some(WAYCOMPOSE_FACE_BUNDLE_PREFIX))
                .unwrap()
        );
        client
            .set_focus_sync_hosted_pid(4321, Some("kwin"))
            .unwrap();
        client.set_focus_sync_hosted_pid(0, None).unwrap();

        client.virtual_display_release().unwrap();
        assert!(!provider.stage_active.load(Ordering::Acquire));
        assert_eq!(provider.released_count.load(Ordering::Acquire), 1);

        // Also verify `{"cmd":"..."}` protocol alias directly over the Unix socket.
        {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            stream
                .write_all(b"{\"cmd\":\"virtual_display_ensure\"}\n{\"cmd\":\"frontmost_app\"}\n{\"cmd\":\"activate_face_for_target\",\"target\":\"gnome\"}\n{\"cmd\":\"virtual_display_release\"}\n")
                .unwrap();
            stream.flush().unwrap();
            let mut reader = BufReader::new(stream);
            let mut l1 = String::new();
            let mut l2 = String::new();
            let mut l3 = String::new();
            let mut l4 = String::new();
            reader.read_line(&mut l1).unwrap();
            reader.read_line(&mut l2).unwrap();
            reader.read_line(&mut l3).unwrap();
            reader.read_line(&mut l4).unwrap();
            assert!(l1.contains("\"available\":true") && l1.contains("\"display_id\":777"), "{l1}");
            assert!(l2.contains("\"pid\":4321") && l2.contains("\"bundle_id\":\"com.apple.Safari\""), "{l2}");
            assert!(l3.contains("\"ok\":true") && l3.contains("\"activated\":true"), "{l3}");
            assert!(l4.contains("\"ok\":true"), "{l4}");
        }
        assert_eq!(provider.released_count.load(Ordering::Acquire), 2);
        assert_eq!(
            *provider.actions.lock().unwrap(),
            vec![
                "activate_face:kwin",
                "activate_app:Some(4321):None",
                "activate_app:None:Some(\"org.waycompose.hl-app.\")",
                "focus_tap:4321:Some(\"kwin\")",
                "focus_tap:0:None",
                "activate_face:gnome",
            ]
        );

        // Pure WM chord filter checks: catch Alt+Tab / Alt+F4 / Ctrl+Alt+Arrow, never Cmd+Tab or normal typing.
        const FLAG_CTRL: u64 = 1 << 18;
        const FLAG_ALT: u64 = 1 << 19;
        const FLAG_CMD: u64 = 1 << 20;
        assert!(is_wm_handback_chord(48, FLAG_ALT)); // Alt+Tab
        assert!(is_wm_handback_chord(118, FLAG_ALT)); // Alt+F4
        assert!(is_wm_handback_chord(123, FLAG_CTRL | FLAG_ALT)); // Ctrl+Alt+Left
        assert!(is_wm_handback_chord(124, FLAG_CTRL | FLAG_ALT)); // Ctrl+Alt+Right
        assert!(!is_wm_handback_chord(48, FLAG_CMD)); // Cmd+Tab stays native macOS
        assert!(!is_wm_handback_chord(8, FLAG_CMD)); // Cmd+C stays native macOS
        assert!(!is_wm_handback_chord(0, 0)); // Plain 'a' typing never intercepted

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_virtual_display_custom_screenshot_and_input_roundtrip() {
        struct CustomStageProvider {
            inner: TestProvider,
            active: Mutex<Option<VirtualDisplayInfo>>,
            inputs: Mutex<Vec<VirtualDisplayInputRequest>>,
        }
        impl SidecarProvider for CustomStageProvider {
            fn bundle_id(&self) -> String {
                self.inner.bundle_id()
            }
            fn location_auth(&self) -> String {
                self.inner.location_auth()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_snapshot()
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.inner.wifi_scan()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.inner.bt_snapshot()
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.inner.start_location(tx)
            }
            fn stop_location(&self) {
                self.inner.stop_location();
            }
            fn virtual_display_ensure(&self) -> Option<VirtualDisplayInfo> {
                self.virtual_display_ensure_custom(VirtualDisplayConfig {
                    width: 1920,
                    height: 1200,
                    scale: 2.0,
                })
            }
            fn virtual_display_ensure_custom(
                &self,
                cfg: VirtualDisplayConfig,
            ) -> Option<VirtualDisplayInfo> {
                let info = VirtualDisplayInfo {
                    display_id: 4242,
                    x: 1728.0,
                    y: 0.0,
                    w: f64::from(cfg.width),
                    h: f64::from(cfg.height),
                    scale: cfg.scale,
                };
                *self.active.lock().unwrap() = Some(info);
                Some(info)
            }
            fn virtual_display_release(&self) {
                *self.active.lock().unwrap() = None;
            }
            fn virtual_display_screenshot(
                &self,
                display_id: Option<u32>,
                path: &Path,
            ) -> Result<VirtualDisplayScreenshotResult, String> {
                let active = *self.active.lock().unwrap();
                let resolved_id = display_id
                    .or_else(|| active.map(|a| a.display_id))
                    .ok_or_else(|| "no active display".to_string())?;
                std::fs::write(path, b"\x89PNG\r\n\x1a\n").map_err(|e| e.to_string())?;
                Ok(VirtualDisplayScreenshotResult {
                    display_id: resolved_id,
                    width: 3200,
                    height: 2000,
                    path: path.to_string_lossy().into_owned(),
                })
            }
            fn virtual_display_input(
                &self,
                req: &VirtualDisplayInputRequest,
            ) -> Result<(), String> {
                let _ = resolve_virtual_display_input_point(req, *self.active.lock().unwrap())?;
                self.inputs.lock().unwrap().push(*req);
                Ok(())
            }
        }

        // Pure encoding/decoding & validation checks.
        let cfg = VirtualDisplayConfig {
            width: 1600,
            height: 1000,
            scale: 2.0,
        };
        let cfg_json =
            mini_json::parse(&encode_virtual_display_ensure_custom_request_json(cfg)).unwrap();
        assert_eq!(decode_virtual_display_config_json(&cfg_json).unwrap(), cfg);
        assert!(
            decode_virtual_display_config_json(
                &mini_json::parse(r#"{"width":100,"height":100}"#).unwrap()
            )
            .is_err()
        );
        assert!(
            decode_virtual_display_config_json(
                &mini_json::parse(r#"{"width":1600,"height":1000,"scale":9.0}"#).unwrap()
            )
            .is_err()
        );

        let shot_json = mini_json::parse(&encode_virtual_display_screenshot_request_json(
            None,
            "/tmp/vd.png",
        ))
        .unwrap();
        assert_eq!(
            decode_virtual_display_screenshot_request_json(&shot_json).unwrap(),
            VirtualDisplayScreenshotRequest {
                display_id: None,
                path: "/tmp/vd.png".to_string(),
            }
        );
        assert!(
            decode_virtual_display_screenshot_request_json(
                &mini_json::parse(r#"{"path":""}"#).unwrap()
            )
            .is_err()
        );

        let stage = VirtualDisplayInfo {
            display_id: 4242,
            x: 1728.0,
            y: 0.0,
            w: 1600.0,
            h: 1000.0,
            scale: 2.0,
        };
        let click_req = VirtualDisplayInputRequest {
            kind: VirtualDisplayInputKind::MouseClick,
            display_id: Some(4242),
            local: true,
            x: 5000.0,
            y: -25.0,
            button: 0,
            keycode: 0,
            flags: 0,
        };
        assert_eq!(
            resolve_virtual_display_input_point(&click_req, Some(stage)).unwrap(),
            (1728.0 + 1599.0, 0.0)
        );
        assert!(resolve_virtual_display_input_point(&click_req, None).is_err());

        let sock_path = temp_sock_path("vd-custom-shot");
        let shot_path = sock_path.with_extension("png");
        let loc_mock = Arc::new(MockLocationBackend::with_sample_fix());
        let provider = Arc::new(CustomStageProvider {
            inner: TestProvider { loc: loc_mock },
            active: Mutex::new(None),
            inputs: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();

        let client = HwSidecarClient::new(sock_path.clone());
        let info = client
            .virtual_display_ensure_custom(1600, 1000, 2.0)
            .unwrap()
            .expect("custom virtual display");
        assert_eq!(info.display_id, 4242);
        assert_eq!((info.w, info.h, info.scale), (1600.0, 1000.0, 2.0));

        // Screenshot defaults to active virtual display when display_id is None.
        let shot = client.virtual_display_screenshot(None, &shot_path).unwrap();
        assert_eq!(shot.display_id, 4242);
        assert_eq!((shot.width, shot.height), (3200, 2000));
        assert_eq!(std::fs::read(&shot_path).unwrap(), b"\x89PNG\r\n\x1a\n");

        client.virtual_display_input(&click_req).unwrap();
        assert_eq!(provider.inputs.lock().unwrap().len(), 1);

        client.virtual_display_release().unwrap();
        assert!(provider.active.lock().unwrap().is_none());

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(&shot_path);
    }

    #[test]
    fn virtual_display_source_rect_clamping_and_primary_fallback() {
        let stage = CaptureRect::new(1920.0, 0.0, 1920.0, 1200.0);

        // Staged window cleanly inside virtual display -> exact display-local sourceRect.
        let staged = CaptureRect::new(1944.0, 24.0, 800.0, 600.0);
        assert_eq!(
            compute_virtual_display_source_rect(staged, stage),
            Some(CaptureRect::new(24.0, 24.0, 800.0, 600.0))
        );

        // Staged window slightly overhanging right/bottom edges -> clamped within stage bounds.
        let overhanging = CaptureRect::new(3000.0, 700.0, 1000.0, 600.0);
        assert_eq!(
            compute_virtual_display_source_rect(overhanging, stage),
            Some(CaptureRect::new(1080.0, 700.0, 840.0, 500.0))
        );

        // Staged window slightly overhanging left/top edges (center still inside) -> clamped to (0, 0).
        let left_overhang = CaptureRect::new(1910.0, -10.0, 400.0, 300.0);
        assert_eq!(
            compute_virtual_display_source_rect(left_overhang, stage),
            Some(CaptureRect::new(0.0, 0.0, 390.0, 290.0))
        );

        // Window on primary display -> None (keeps initWithDesktopIndependentWindow: path).
        let primary = CaptureRect::new(100.0, 80.0, 900.0, 650.0);
        assert_eq!(compute_virtual_display_source_rect(primary, stage), None);

        // Primary display window touching/overhanging stage edge by 10px (center still on primary) -> None.
        let primary_edge = CaptureRect::new(1130.0, 100.0, 800.0, 600.0);
        assert_eq!(
            compute_virtual_display_source_rect(primary_edge, stage),
            None
        );

        // Invalid / zero / non-finite dimensions -> None.
        assert_eq!(
            compute_virtual_display_source_rect(CaptureRect::new(1920.0, 0.0, 0.0, 500.0), stage),
            None
        );
        assert_eq!(
            compute_virtual_display_source_rect(
                CaptureRect::new(f64::NAN, 0.0, 800.0, 600.0),
                stage
            ),
            None
        );
        assert_eq!(
            compute_virtual_display_source_rect(staged, CaptureRect::new(1920.0, 0.0, 0.0, 1200.0)),
            None
        );
    }

    #[test]
    fn virtual_display_excluded_windows_keeps_popups_menus_and_tooltips() {
        let windows = vec![
            // Target main Safari window (layer 0) -> MUST NOT be excluded.
            CaptureWindowCandidate {
                window_id: 100,
                owner_pid: 4200,
                window_layer: 0,
            },
            // Sibling standard Safari window (layer 0) -> MUST be excluded so it never bleeds through.
            CaptureWindowCandidate {
                window_id: 101,
                owner_pid: 4200,
                window_layer: 0,
            },
            // NSMenu / <select> dropdown (kCGPopUpMenuWindowLevel = 101) -> KEPT!
            CaptureWindowCandidate {
                window_id: 102,
                owner_pid: 4200,
                window_layer: 101,
            },
            // Floating popover / tooltip (kCGFloatingWindowLevel = 3) -> KEPT!
            CaptureWindowCandidate {
                window_id: 103,
                owner_pid: 4200,
                window_layer: 3,
            },
            // Modal sheet / dialog (kCGModalPanelWindowLevel = 8) -> KEPT!
            CaptureWindowCandidate {
                window_id: 104,
                owner_pid: 4200,
                window_layer: 8,
            },
            // Another sibling standard window of Safari -> excluded.
            CaptureWindowCandidate {
                window_id: 105,
                owner_pid: 4200,
                window_layer: 0,
            },
            // Window owned by a different app (Notes, PID 4300) -> ignored (already excluded by app filter).
            CaptureWindowCandidate {
                window_id: 200,
                owner_pid: 4300,
                window_layer: 0,
            },
        ];

        assert_eq!(
            select_virtual_display_excluded_windows(100, 4200, &windows),
            vec![101, 105]
        );
        assert!(select_virtual_display_excluded_windows(100, 0, &windows).is_empty());
        assert!(select_virtual_display_excluded_windows(100, -1, &windows).is_empty());
    }

    #[test]
    fn restart_helper_protocol_request_reply_roundtrip_and_shutdown() {
        struct RestartProvider {
            restarts: AtomicU64,
            fail: AtomicBool,
        }
        impl SidecarProvider for RestartProvider {
            fn bundle_id(&self) -> String {
                HW_HELPER_BUNDLE_ID.to_string()
            }
            fn location_auth(&self) -> String {
                "authorized_always".to_string()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".into())
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".into())
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                Err("unused".into())
            }
            fn start_location(&self, _tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                Ok(())
            }
            fn stop_location(&self) {}
            fn restart_helper(&self) -> Result<(), String> {
                if self.fail.load(Ordering::Acquire) {
                    return Err("helper busy".to_string());
                }
                self.restarts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let sock_path = std::env::temp_dir().join(format!(
            "wc-sidecar-restart-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let listener = bind_socket(&sock_path).unwrap();
        let provider = Arc::new(RestartProvider {
            restarts: AtomicU64::new(0),
            fail: AtomicBool::new(true),
        });
        let (_shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();
        let client = HwSidecarClient::new(sock_path.clone());

        // When provider rejects restart, error propagates and server keeps running.
        let err = client.restart_helper().unwrap_err();
        assert!(err.contains("helper busy"), "unexpected err: {err}");
        assert_eq!(provider.restarts.load(Ordering::SeqCst), 0);
        assert!(client.ping().is_ok());

        // When provider accepts restart, client receives ok+restarting and accept loop exits cleanly.
        provider.fail.store(false, Ordering::Release);
        client.restart_helper().unwrap();
        assert_eq!(provider.restarts.load(Ordering::SeqCst), 1);
        join.join().unwrap().unwrap();

        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn helper_supervisor_auto_relaunches_and_prevents_duplicates_with_flock() {
        let sock_path = std::env::temp_dir().join(format!(
            "wc-sidecar-sup-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));

        // 1. flock prevents concurrent duplicate launchers.
        let lock1 = try_acquire_helper_launch_lock(&sock_path).unwrap();
        assert!(lock1.is_some());
        let lock2 = try_acquire_helper_launch_lock(&sock_path).unwrap();
        assert!(lock2.is_none(), "second flock acquisition must return None while held");
        drop(lock1);
        let lock3 = try_acquire_helper_launch_lock(&sock_path).unwrap();
        assert!(lock3.is_some(), "lock must be re-acquirable after drop");
        drop(lock3);

        // 2. Start an initial helper server, attach supervisor, then shut it down unexpectedly.
        let loc = Arc::new(MockLocationBackend::with_sample_fix());
        let prov1 = Arc::new(TestProvider {
            loc: Arc::clone(&loc),
        });
        let listener1 = bind_socket(&sock_path).unwrap();
        let (sd1, join1) = serve_with_shutdown(listener1, prov1).unwrap();

        type ServerHandlePair = (SidecarShutdownHandle, thread::JoinHandle<io::Result<()>>);
        let relaunch_count = Arc::new(AtomicU64::new(0));
        let relaunch_bg = Arc::clone(&relaunch_count);
        let relaunched_handles: Arc<Mutex<Vec<ServerHandlePair>>> =
            Arc::new(Mutex::new(Vec::new()));
        let handles_bg = Arc::clone(&relaunched_handles);
        let loc_bg = Arc::clone(&loc);

        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));
        let mut supervisor = start_helper_supervisor(
            Arc::clone(&client),
            Duration::from_millis(60),
            Duration::from_millis(40),
            Duration::from_millis(120),
            move |path| {
                relaunch_bg.fetch_add(1, Ordering::SeqCst);
                let Ok(l) = bind_socket(path) else {
                    return false;
                };
                let p = Arc::new(TestProvider {
                    loc: Arc::clone(&loc_bg),
                });
                if let Ok(pair) = serve_with_shutdown(l, p) {
                    handles_bg.lock().unwrap().push(pair);
                    true
                } else {
                    false
                }
            },
        )
        .unwrap();

        // Give supervisor a moment to attach its passive watch stream.
        thread::sleep(Duration::from_millis(40));
        assert_eq!(relaunch_count.load(Ordering::SeqCst), 0);

        // Unexpected exit of helper 1: unlink stale socket and stop server 1.
        sd1.shutdown();
        join1.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);

        // Wait for supervisor to detect EOF, wait grace_delay, and relaunch helper 2.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if relaunch_count.load(Ordering::SeqCst) >= 1 && client.ping().is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            relaunch_count.load(Ordering::SeqCst),
            1,
            "supervisor must relaunch helper exactly once after unexpected exit"
        );
        assert!(client.ping().is_ok(), "relaunched helper must answer ping");

        supervisor.stop();
        for (sd, jh) in relaunched_handles.lock().unwrap().drain(..) {
            sd.shutdown();
            let _ = jh.join();
        }
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(helper_launch_lock_path(&sock_path));
        let _ = std::fs::remove_file(helper_pid_file_path(&sock_path));
    }

    #[test]
    fn sidecar_wifi_and_bt_snapshot_caches_coalesce_bursts_and_invalidate_on_mutation() {
        use std::sync::atomic::AtomicUsize;

        struct CountingProvider {
            wifi_calls: Arc<AtomicUsize>,
            bt_calls: Arc<AtomicUsize>,
            loc: Arc<MockLocationBackend>,
        }

        impl SidecarProvider for CountingProvider {
            fn bundle_id(&self) -> String {
                HW_HELPER_BUNDLE_ID.to_string()
            }
            fn location_auth(&self) -> String {
                "authorized_when_in_use".to_string()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.wifi_calls.fetch_add(1, Ordering::SeqCst);
                Ok((
                    CwInterfaceReading {
                        bsd_name: Some("en0".to_string()),
                        hw_address: "aa:bb:cc:dd:ee:ff".to_string(),
                        power_on: true,
                        service_active: true,
                        interface_mode: 1,
                        has_wlan_channel: true,
                        channel: 36,
                        channel_band: Some(2),
                        ssid: Some("CachedWifi".to_string()),
                        bssid: Some("11:22:33:44:55:66".to_string()),
                        rssi_dbm: -55,
                        bitrate_kbps: 576_000,
                        security: WifiSecurity::Wpa2Psk,
                    },
                    vec![AccessPointInfo::new(
                        "CachedWifi",
                        "11:22:33:44:55:66",
                        -55,
                        5180,
                        576_000,
                        WifiSecurity::Wpa2Psk,
                    )],
                ))
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                self.wifi_snapshot()
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.bt_calls.fetch_add(1, Ordering::SeqCst);
                Ok(BtSnapshot {
                    adapter: BtAdapterInfo {
                        address: "00:11:22:33:44:55".to_string(),
                        powered: true,
                        ..BtAdapterInfo::default()
                    },
                    devices: Vec::new(),
                })
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.loc.start_updates(tx).map_err(|e| e.to_string())
            }
            fn stop_location(&self) {
                self.loc.stop_updates();
            }
            fn cached_location(&self) -> Option<LocationFix> {
                self.loc.cached_fix()
            }
        }

        let sock_path = temp_sock_path("snapshot-cache");
        let wifi_calls = Arc::new(AtomicUsize::new(0));
        let bt_calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(CountingProvider {
            wifi_calls: Arc::clone(&wifi_calls),
            bt_calls: Arc::clone(&bt_calls),
            loc: Arc::new(MockLocationBackend::with_sample_fix()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();
        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));

        let wifi = SidecarWifiBackend::new(
            Arc::new(MockWifiBackend::with_sample_environment()),
            Arc::clone(&client),
        );
        for _ in 0..10 {
            assert_eq!(wifi.snapshot().active_ssid.as_deref(), Some("CachedWifi"));
        }
        assert_eq!(wifi_calls.load(Ordering::SeqCst), 1);
        let _ = wifi.request_scan().unwrap();
        assert_eq!(wifi_calls.load(Ordering::SeqCst), 2);
        // Subsequent snapshot uses cache populated by request_scan.
        let _ = wifi.snapshot();
        assert_eq!(wifi_calls.load(Ordering::SeqCst), 2);

        let bt = SidecarBluetoothBackend::new(
            Arc::new(MockBluetoothBackend::with_sample_devices()),
            Arc::clone(&client),
        );
        for _ in 0..10 {
            assert!(bt.snapshot().adapter.powered);
        }
        assert_eq!(bt_calls.load(Ordering::SeqCst), 1);
        let _ = bt.set_powered(false).unwrap();
        let _ = bt.snapshot();
        assert_eq!(bt_calls.load(Ordering::SeqCst), 2);

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_bt_observer_merges_fallback_snapshot_refresh_without_dropping_sidecar_devices() {
        struct PairedSidecarProvider {
            loc: Arc<MockLocationBackend>,
        }

        impl SidecarProvider for PairedSidecarProvider {
            fn bundle_id(&self) -> String {
                HW_HELPER_BUNDLE_ID.to_string()
            }
            fn location_auth(&self) -> String {
                "authorized_when_in_use".to_string()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".to_string())
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".to_string())
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                let mut dev = BtDeviceInfo::new("88:C9:E8:9F:AF:2A", "WH-1000XM5", 0x240404, 0);
                dev.paired = true;
                dev.trusted = true;
                Ok(BtSnapshot {
                    adapter: BtAdapterInfo {
                        address: "00:00:00:00:00:00".to_string(),
                        powered: false,
                        ..BtAdapterInfo::default()
                    },
                    devices: vec![dev],
                })
            }
            fn start_location(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                self.loc.start_updates(tx).map_err(|e| e.to_string())
            }
            fn stop_location(&self) {
                self.loc.stop_updates();
            }
        }

        let sock_path = temp_sock_path("bt-obs-merge");
        let provider = Arc::new(PairedSidecarProvider {
            loc: Arc::new(MockLocationBackend::with_sample_fix()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();
        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));

        let fallback = Arc::new(MockBluetoothBackend::new(
            BtAdapterInfo {
                address: "00:00:00:00:00:00".to_string(),
                name: "MTK_7932".to_string(),
                alias: "MTK_7932".to_string(),
                powered: false,
                ..BtAdapterInfo::default()
            },
            Vec::new(),
        ));
        let bt = SidecarBluetoothBackend::new(Arc::clone(&fallback), Arc::clone(&client));
        let (tx, rx) = mpsc::channel();
        let _guard = bt.start_observing(tx).unwrap();

        // Simulate fallback system_profiler refresh returning 0 devices while Bluetooth is Off.
        fallback.inject_event(BtEvent::SnapshotRefreshed(Box::new(BtSnapshot {
            adapter: BtAdapterInfo {
                address: "00:00:00:00:00:00".to_string(),
                name: "MTK_7932".to_string(),
                alias: "MTK_7932".to_string(),
                powered: false,
                ..BtAdapterInfo::default()
            },
            devices: Vec::new(),
        })));

        let evt = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        match evt {
            BtEvent::SnapshotRefreshed(snap) => {
                assert_eq!(snap.adapter.name, "MTK_7932");
                assert!(!snap.adapter.powered);
                assert_eq!(snap.devices.len(), 1);
                assert_eq!(snap.devices[0].address, "88:C9:E8:9F:AF:2A");
            }
            other => panic!("expected merged SnapshotRefreshed, got {other:?}"),
        }

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn glass_backdrop_json_roundtrip_and_cocoa_conversion() {
        let update = GlassBackdropUpdate {
            window_id: 777,
            x: 1637.0,
            y: 48.0,
            width: 320.0,
            height: 480.0,
            shm_path: "/tmp/wc-glass-777.bgra".to_string(),
            iosurface_id: 42,
            pw: 640,
            ph: 960,
            stride: 2560,
            visible: true,
        };
        let encoded = encode_update_glass_backdrop_request_json(&update);
        let parsed = mini_json::parse(&encoded).expect("valid json");
        assert_eq!(
            decode_update_glass_backdrop_request_json(&parsed),
            Some(update.clone())
        );

        // Missing optional visible defaults to true; invalid dimensions rejected.
        let minimal = mini_json::parse(
            "{\"op\":\"update_glass_backdrop\",\"window_id\":55,\"x\":10,\"y\":20,\"width\":100,\"height\":80,\"shm_path\":\"/tmp/x\"}",
        )
        .unwrap();
        let decoded_min = decode_update_glass_backdrop_request_json(&minimal).unwrap();
        assert!(decoded_min.visible);
        assert_eq!(decoded_min.iosurface_id, 0);

        let bad = mini_json::parse(
            "{\"op\":\"update_glass_backdrop\",\"window_id\":55,\"x\":10,\"y\":20,\"width\":0,\"height\":80}",
        )
        .unwrap();
        assert!(decode_update_glass_backdrop_request_json(&bad).is_none());

        let clear_json = encode_clear_glass_backdrop_request_json(777);
        let clear_parsed = mini_json::parse(&clear_json).unwrap();
        assert_eq!(
            decode_clear_glass_backdrop_request_json(&clear_parsed),
            Some(777)
        );

        let (cx, cy, cw, ch) = quartz_rect_to_cocoa_rect(1080.0, 1637.0, 48.0, 320.0, 480.0);
        assert_eq!((cx, cy, cw, ch), (1637.0, 552.0, 320.0, 480.0));
    }

    #[test]
    fn virtual_display_filter_keeps_target_popups_and_matching_backdrop_only() {
        let candidates = vec![
            CaptureWindowCandidate {
                window_id: 100,
                owner_pid: 500,
                window_layer: 0,
            },
            CaptureWindowCandidate {
                window_id: 101,
                owner_pid: 500,
                window_layer: 0, // sibling window of target app -> exclude
            },
            CaptureWindowCandidate {
                window_id: 102,
                owner_pid: 500,
                window_layer: 101, // popup menu of target app -> keep
            },
            CaptureWindowCandidate {
                window_id: 900,
                owner_pid: 999, // helper backdrop for window 100 -> keep
                window_layer: 0,
            },
            CaptureWindowCandidate {
                window_id: 901,
                owner_pid: 999, // helper backdrop for another window -> exclude
                window_layer: 0,
            },
        ];
        let excluded = select_virtual_display_excluded_windows_with_backdrop(
            100,
            500,
            Some(900),
            999,
            &candidates,
        );
        assert_eq!(excluded, vec![101, 901]);
    }

    #[test]
    fn sidecar_socket_roundtrips_glass_backdrop_ops() {
        struct BackdropProvider {
            updates: Mutex<Vec<GlassBackdropUpdate>>,
            clears: Mutex<Vec<u32>>,
        }

        impl SidecarProvider for BackdropProvider {
            fn bundle_id(&self) -> String {
                HW_HELPER_BUNDLE_ID.to_string()
            }
            fn location_auth(&self) -> String {
                "authorized".to_string()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".to_string())
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".to_string())
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                Err("unused".to_string())
            }
            fn start_location(&self, _tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                Ok(())
            }
            fn stop_location(&self) {}
            fn update_glass_backdrop(&self, update: &GlassBackdropUpdate) -> Result<(), String> {
                self.updates.lock().unwrap().push(update.clone());
                Ok(())
            }
            fn clear_glass_backdrop(&self, window_id: u32) {
                self.clears.lock().unwrap().push(window_id);
            }
        }

        let sock_path = temp_sock_path("glass-backdrop-rpc");
        let provider = Arc::new(BackdropProvider {
            updates: Mutex::new(Vec::new()),
            clears: Mutex::new(Vec::new()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, Arc::clone(&provider)).unwrap();
        let client = HwSidecarClient::new(sock_path.clone());

        let upd = GlassBackdropUpdate {
            window_id: 303,
            x: 1660.0,
            y: 24.0,
            width: 240.0,
            height: 360.0,
            shm_path: "/tmp/wc-backdrop-303.bgra".to_string(),
            iosurface_id: 0,
            pw: 240,
            ph: 360,
            stride: 960,
            visible: true,
        };
        client.update_glass_backdrop(&upd).unwrap();
        client.clear_glass_backdrop(303).unwrap();

        assert_eq!(provider.updates.lock().unwrap().as_slice(), &[upd]);
        assert_eq!(provider.clears.lock().unwrap().as_slice(), &[303]);

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn sidecar_bt_connect_already_connected_short_circuits_without_fallback_open_connection() {
        use std::sync::atomic::AtomicUsize;

        struct ConnectedSidecarProvider {
            bt_calls: Arc<AtomicUsize>,
        }

        impl SidecarProvider for ConnectedSidecarProvider {
            fn bundle_id(&self) -> String {
                HW_HELPER_BUNDLE_ID.to_string()
            }
            fn location_auth(&self) -> String {
                "authorized".to_string()
            }
            fn wifi_snapshot(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".to_string())
            }
            fn wifi_scan(&self) -> Result<(CwInterfaceReading, Vec<AccessPointInfo>), String> {
                Err("unused".to_string())
            }
            fn bt_snapshot(&self) -> Result<BtSnapshot, String> {
                self.bt_calls.fetch_add(1, Ordering::SeqCst);
                let mut xm5 = BtDeviceInfo::new("AC:80:0A:11:22:33", "WH-1000XM5", 0x240404, 0);
                xm5.paired = true;
                xm5.trusted = true;
                xm5.connected = true;
                Ok(BtSnapshot {
                    adapter: BtAdapterInfo {
                        address: "7C:D1:AD:55:D2:6A".to_string(),
                        powered: true,
                        ..BtAdapterInfo::default()
                    },
                    devices: vec![xm5],
                })
            }
            fn start_location(&self, _tx: mpsc::Sender<LocationEvent>) -> Result<(), String> {
                Ok(())
            }
            fn stop_location(&self) {}
        }

        struct FailingFallbackBt {
            connect_calls: Arc<AtomicUsize>,
        }

        impl BluetoothBackend for FailingFallbackBt {
            fn snapshot(&self) -> BtSnapshot {
                BtSnapshot::default()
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

        let sock_path = temp_sock_path("bt-already-connected");
        let bt_calls = Arc::new(AtomicUsize::new(0));
        let connect_calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(ConnectedSidecarProvider {
            bt_calls: Arc::clone(&bt_calls),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();
        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));
        let fallback = Arc::new(FailingFallbackBt {
            connect_calls: Arc::clone(&connect_calls),
        });
        let bt = SidecarBluetoothBackend::new(fallback, client);

        let connected = bt.connect_device("AC:80:0A:11:22:33").unwrap();
        assert!(connected.connected);
        assert_eq!(connect_calls.load(Ordering::SeqCst), 0);
        // Second call hits snapshot cache without another sidecar IPC round-trip.
        let connected2 = bt.connect_device("ac-80-0a-11-22-33").unwrap();
        assert!(connected2.connected);
        assert_eq!(connect_calls.load(Ordering::SeqCst), 0);
        assert_eq!(bt_calls.load(Ordering::SeqCst), 1);

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn protected_system_app_and_self_pid_quit_guard() {
        assert!(is_protected_system_app("org.waycompose", "Anything"));
        assert!(is_protected_system_app(
            "org.waycompose.hardware-helper",
            "WaycomposeHardwareHelper"
        ));
        assert!(is_protected_system_app("", "sv-hostd"));
        assert!(is_protected_system_app("", "sv-gpu-server"));
        assert!(is_protected_system_app("", "wc-net-broker"));
        assert!(is_protected_system_app("", "wc-dsl-launch"));
        assert!(is_protected_system_app("", "wc-macos-session-services"));
        assert!(is_protected_system_app("", "Waycompose.app"));
        assert!(!is_protected_system_app("com.apple.Safari", "Safari"));

        let sock_path = temp_sock_path("quit-self-guard");
        let provider = Arc::new(TestProvider {
            loc: Arc::new(MockLocationBackend::with_sample_fix()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();
        let client = HwSidecarClient::new(sock_path.clone());

        let self_pid = std::process::id() as i32;
        let err = client.ax_quit_app(self_pid, true).unwrap_err();
        assert!(
            err.to_string().contains("cannot quit"),
            "expected self-protection error, got: {err}"
        );
        let bad_err = client.ax_quit_app(0, false).unwrap_err();
        assert!(bad_err.to_string().contains("invalid pid"));

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn oversized_sidecar_line_is_rejected_without_oom() {
        let mut cursor = io::Cursor::new(vec![b'a'; 128]);
        let mut out = String::new();
        let err = read_bounded_line(&mut cursor, &mut out, 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let sock_path = temp_sock_path("oversized-line");
        let provider = Arc::new(TestProvider {
            loc: Arc::new(MockLocationBackend::with_sample_fix()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();

        let mut raw = UnixStream::connect(&sock_path).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        raw.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        let huge = vec![b'x'; MAX_SIDECAR_LINE_BYTES + 64];
        let _ = raw.write_all(&huge);
        let _ = raw.write_all(b"\n");
        let mut reply = String::new();
        let mut reader = BufReader::new(raw);
        let n = read_bounded_line(&mut reader, &mut reply, 4096).unwrap_or(0);
        if n > 0 {
            assert!(reply.contains("\"ok\":false"), "unexpected reply: {reply}");
        }

        // Server must still serve healthy clients afterwards.
        let client = HwSidecarClient::new(sock_path.clone());
        let pong = client.ping().unwrap();
        assert_eq!(pong.bundle_id, HW_HELPER_BUNDLE_ID);

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn helper_supervisor_stops_promptly_under_repeated_start_stop() {
        let sock_path = temp_sock_path("sup-stop-race");
        let provider = Arc::new(TestProvider {
            loc: Arc::new(MockLocationBackend::with_sample_fix()),
        });
        let listener = bind_socket(&sock_path).unwrap();
        let (shutdown, join) = serve_with_shutdown(listener, provider).unwrap();
        let client = Arc::new(HwSidecarClient::new(sock_path.clone()));

        for _ in 0..8 {
            let mut guard = start_helper_supervisor(
                Arc::clone(&client),
                Duration::from_millis(50),
                Duration::from_millis(20),
                Duration::from_millis(100),
                |_| false,
            )
            .unwrap();
            let started = Instant::now();
            guard.stop();
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "supervisor stop() deadlocked or stalled"
            );
        }

        shutdown.shutdown();
        join.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }
}
