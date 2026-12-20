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
use crate::hw_location::{LocationBackend, LocationError, LocationEvent, LocationFix};
use crate::hw_wifi::{
    AccessPointInfo, CwInterfaceReading, NetworkConnectivity, SavedProfile, WifiBackend, WifiError,
    WifiEvent, WifiObserverGuard, WifiSecurity, WifiState, channel_to_freq_mhz_with_band,
    is_redacted_wifi_value, merge_scan_access_points, synthetic_bssid,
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

const CONNECT_RETRY_COOLDOWN: Duration = Duration::from_secs(2);
#[cfg(target_os = "macos")]
const APP_LAUNCH_COOLDOWN: Duration = Duration::from_secs(30);
const RPC_TIMEOUT: Duration = Duration::from_secs(2);
const SCAN_RPC_TIMEOUT: Duration = Duration::from_secs(12);
const PENDING_POWER_TTL: Duration = Duration::from_secs(10);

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
    shutdown: Option<SidecarShutdownHandle>,
) {
    if verify_peer_same_uid(&stream).is_err() {
        return;
    }
    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(write_stream));
    let mut reader = BufReader::new(stream);
    let mut loc_sub_id: Option<u64> = None;

    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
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
        let Some(op) = req.get("op").and_then(JsonValue::as_str) else {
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

    #[cfg(target_os = "macos")]
    let vnode_watcher = match socket_path {
        Some(path) => match SocketVnodeWatcher::new(path) {
            Ok(w) => Some(w),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                loc_hub.stop_all();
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
                        let prov = Arc::clone(&provider);
                        let hub = Arc::clone(&loc_hub);
                        let sd = shutdown_handle.clone();
                        let _ = thread::Builder::new()
                            .name("wc-hw-helper-conn".to_string())
                            .spawn(move || handle_sidecar_connection(stream, prov, hub, Some(sd)));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        loc_hub.stop_all();
                        return Err(e);
                    }
                }
            }
        }
    }
    loc_hub.stop_all();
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
        let app_path = std::env::var(HW_HELPER_APP_ENV)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| {
                    PathBuf::from(home)
                        .join("Library/Application Support/Waycompose/WaycomposeHardwareHelper.app")
                })
            });
        let Some(app_path) = app_path else {
            return;
        };
        if !app_path.exists() {
            return;
        }
        let _ = std::process::Command::new("/usr/bin/open")
            .arg("-g")
            .arg("-n")
            .arg(&app_path)
            .arg("--args")
            .arg("--socket")
            .arg(&self.socket_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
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
                stream.set_read_timeout(timeout)?;
                stream.set_write_timeout(timeout)?;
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

    fn rpc(&self, op: &str, timeout: Duration) -> io::Result<JsonValue> {
        let mut stream = self.connect_authenticated(Some(timeout))?;
        let req = format!("{{\"op\":{}}}\n", json_escape(op));
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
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
        let n = reader.read_line(&mut ack_line)?;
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
                    line.clear();
                    match reader.read_line(&mut line) {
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
}

// -------------------------------------------- Sidecar-backed host wrappers ---

/// Overlay a sidecar `.app` CoreWLAN reading + scan results onto a base [`WifiState`]
/// while preserving IPv4/SCDynamicStore/saved-profile metadata.
pub fn merge_sidecar_wifi_reading(
    mut base: WifiState,
    cw: &CwInterfaceReading,
    scan_aps: Vec<AccessPointInfo>,
) -> WifiState {
    if !is_redacted_wifi_value(&cw.hw_address) {
        base.hw_address = cw.hw_address.to_ascii_uppercase();
    }
    base.wireless_enabled = cw.power_on;

    let clean_ssid = cw
        .ssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(str::to_string);
    let clean_bssid = cw
        .bssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !is_redacted_wifi_value(s))
        .map(|s| s.to_ascii_uppercase());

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
                        .map(str::to_string)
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
            if !base.saved_profiles.iter().any(|p| p.ssid == ssid) {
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

    base.access_points = if cw.power_on {
        merge_scan_access_points(scan_aps, &base.access_points, active_ap.as_ref())
    } else {
        Vec::new()
    };
    base.recompute_derived_states();
    base
}

/// [`WifiBackend`] wrapper that queries [`HwSidecarClient`] for unredacted SSIDs/RSSIs
/// and falls back cleanly to `fallback` when the sidecar is unavailable.
pub struct SidecarWifiBackend<F: WifiBackend + 'static> {
    fallback: Arc<F>,
    client: Arc<HwSidecarClient>,
    subscribers: Arc<Mutex<Vec<mpsc::Sender<WifiEvent>>>>,
    scan_in_flight: Arc<AtomicBool>,
}

impl<F: WifiBackend + 'static> SidecarWifiBackend<F> {
    pub fn new(fallback: Arc<F>, client: Arc<HwSidecarClient>) -> Self {
        Self {
            fallback,
            client,
            subscribers: Arc::new(Mutex::new(Vec::new())),
            scan_in_flight: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl<F: WifiBackend + 'static> WifiBackend for SidecarWifiBackend<F> {
    fn snapshot(&self) -> WifiState {
        let base = self.fallback.snapshot();
        match self.client.wifi_snapshot() {
            Ok((cw, aps)) => merge_sidecar_wifi_reading(base, &cw, aps),
            Err(_) => base,
        }
    }

    fn request_scan(&self) -> Result<Vec<AccessPointInfo>, WifiError> {
        match self.client.wifi_scan() {
            Ok((cw, aps)) => {
                let st = merge_sidecar_wifi_reading(self.fallback.snapshot(), &cw, aps);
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
                        let merged_aps = st.access_points.clone();
                        let mut subs = subscribers.lock().unwrap_or_else(|e| e.into_inner());
                        subs.retain(|tx| tx.send(WifiEvent::StateChanged(Box::new(st.clone()))).is_ok());
                        subs.retain(|tx| tx.send(WifiEvent::ScanCompleted(merged_aps.clone())).is_ok());
                    }
                    Err(_) => {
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
        self.fallback.set_wireless_enabled(enabled)
    }

    fn associate(&self, ssid: &str, password: Option<&str>) -> Result<WifiState, WifiError> {
        self.fallback.associate(ssid, password)
    }

    fn disassociate(&self) -> Result<WifiState, WifiError> {
        self.fallback.disassociate()
    }

    fn saved_profiles(&self) -> Vec<SavedProfile> {
        self.fallback.saved_profiles()
    }

    fn check_connectivity(&self) -> NetworkConnectivity {
        self.fallback.check_connectivity()
    }

    fn start_observing(&self, tx: mpsc::Sender<WifiEvent>) -> Result<WifiObserverGuard, WifiError> {
        self.subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tx.clone());
        self.fallback.start_observing(tx)
    }
}

/// [`BluetoothBackend`] wrapper that merges live `IOBluetooth` snapshots from [`HwSidecarClient`]
/// and falls back cleanly to `fallback` when the sidecar is unavailable.
pub struct SidecarBluetoothBackend<F: BluetoothBackend + 'static> {
    fallback: Arc<F>,
    client: Arc<HwSidecarClient>,
    pending_power: Mutex<Option<(bool, Instant)>>,
}

impl<F: BluetoothBackend + 'static> SidecarBluetoothBackend<F> {
    pub fn new(fallback: Arc<F>, client: Arc<HwSidecarClient>) -> Self {
        Self {
            fallback,
            client,
            pending_power: Mutex::new(None),
        }
    }

    fn active_pending_power(&self) -> Option<bool> {
        let mut guard = self.pending_power.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((target, ts)) = *guard {
            if ts.elapsed() < PENDING_POWER_TTL {
                return Some(target);
            }
            *guard = None;
        }
        None
    }
}

impl<F: BluetoothBackend + 'static> BluetoothBackend for SidecarBluetoothBackend<F> {
    fn snapshot(&self) -> BtSnapshot {
        let base = self.fallback.snapshot();
        let pending = self.active_pending_power();
        match self.client.bt_snapshot() {
            Ok(sidecar_bt) => merge_bt_snapshots(Some(&sidecar_bt), Some(&base), &[], pending),
            Err(_) => base,
        }
    }

    fn set_powered(&self, powered: bool) -> Result<bool, BtError> {
        *self.pending_power.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((powered, Instant::now()));
        self.fallback.set_powered(powered)
    }

    fn start_discovery(&self) -> Result<(), BtError> {
        self.fallback.start_discovery()
    }

    fn stop_discovery(&self) -> Result<(), BtError> {
        self.fallback.stop_discovery()
    }

    fn pair_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        self.fallback.pair_device(address)
    }

    fn remove_device(&self, address: &str) -> Result<(), BtError> {
        self.fallback.remove_device(address)
    }

    fn connect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        self.fallback.connect_device(address)
    }

    fn disconnect_device(&self, address: &str) -> Result<BtDeviceInfo, BtError> {
        self.fallback.disconnect_device(address)
    }

    fn set_trusted(&self, address: &str, trusted: bool) -> Result<BtDeviceInfo, BtError> {
        self.fallback.set_trusted(address, trusted)
    }

    fn set_alias(&self, address: &str, alias: &str) -> Result<BtDeviceInfo, BtError> {
        self.fallback.set_alias(address, alias)
    }

    fn start_observing(&self, tx: mpsc::Sender<BtEvent>) -> Result<BtObserverGuard, BtError> {
        self.fallback.start_observing(tx)
    }
}

/// [`LocationBackend`] wrapper that streams `CoreLocation` fixes from [`HwSidecarClient`]
/// and falls back cleanly to `fallback` when the sidecar is unavailable.
pub struct SidecarLocationBackend<F: LocationBackend> {
    fallback: Arc<F>,
    client: Arc<HwSidecarClient>,
    cached_fix: Arc<Mutex<Option<LocationFix>>>,
    subscription: Mutex<Option<LocationSubscriptionGuard>>,
    using_fallback: AtomicBool,
}

impl<F: LocationBackend> SidecarLocationBackend<F> {
    pub fn new(fallback: Arc<F>, client: Arc<HwSidecarClient>) -> Self {
        Self {
            fallback,
            client,
            cached_fix: Arc::new(Mutex::new(None)),
            subscription: Mutex::new(None),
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
        let (tap_tx, tap_rx) = mpsc::channel::<LocationEvent>();
        match self.client.subscribe_location(tap_tx) {
            Ok(guard) => {
                let cache = Arc::clone(&self.cached_fix);
                let _ = thread::Builder::new()
                    .name("wc-sidecar-loc-cache".to_string())
                    .spawn(move || {
                        while let Ok(evt) = tap_rx.recv() {
                            let LocationEvent::FixUpdated(ref fix) = evt;
                            *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(fix.clone());
                            if tx.send(evt).is_err() {
                                break;
                            }
                        }
                    });
                *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = Some(guard);
                self.using_fallback.store(false, Ordering::SeqCst);
                Ok(())
            }
            Err(_) => {
                self.using_fallback.store(true, Ordering::SeqCst);
                self.fallback.start_updates(tx)
            }
        }
    }

    fn stop_updates(&self) {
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
}
