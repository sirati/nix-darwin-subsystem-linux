#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Lightweight macOS `.app` TCC sidecar (`WaycomposeHardwareHelper.app`).
//!
//! Runs inside an `LSUIElement` macOS application bundle (`org.waycompose.hardware-helper`)
//! so macOS Location Services and Bluetooth TCC grants apply cleanly while `wc-macos-hw-dbus`
//! remains a plain CLI binary. Listens on a `0600` peer-UID-authenticated Unix domain socket
//! and serves JSON-lines requests at 0% idle CPU.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use wc_hl_container::hw_bluetooth as bt;
use wc_hl_container::hw_location::{self as loc, LocationBackend, LocationEvent, LocationFix};
use wc_hl_container::hw_sidecar::{self, HW_HELPER_SOCKET_ENV, SidecarProvider};
use wc_hl_container::hw_wifi as nm;

#[cfg(target_os = "macos")]
struct MacOsHelperProvider {
    location: Arc<loc::macos::MacOsLocationBackend>,
}

#[cfg(target_os = "macos")]
impl MacOsHelperProvider {
    fn new_on_main_thread() -> Self {
        let location = Arc::new(loc::macos::MacOsLocationBackend::new_on_main_runloop());
        Self { location }
    }
}

#[cfg(target_os = "macos")]
impl SidecarProvider for MacOsHelperProvider {
    fn bundle_id(&self) -> String {
        loc::macos::bundle_identifier().unwrap_or_default()
    }

    fn location_auth(&self) -> String {
        self.location.authorization_status_label()
    }

    fn wifi_snapshot(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        nm::macos::helper_wifi_snapshot().map_err(|e| e.to_string())
    }

    fn wifi_scan(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        nm::macos::helper_wifi_scan().map_err(|e| e.to_string())
    }

    fn bt_snapshot(&self) -> Result<bt::BtSnapshot, String> {
        bt::macos::helper_bt_snapshot().map_err(|e| e.to_string())
    }

    fn start_location(&self, tx: std::sync::mpsc::Sender<LocationEvent>) -> Result<(), String> {
        self.location.start_updates(tx).map_err(|e| e.to_string())
    }

    fn stop_location(&self) {
        self.location.stop_updates();
    }

    fn cached_location(&self) -> Option<LocationFix> {
        self.location.cached_fix()
    }
}

#[cfg(not(target_os = "macos"))]
struct MockHelperProvider {
    wifi: nm::MockWifiBackend,
    bluetooth: bt::MockBluetoothBackend,
    location: loc::MockLocationBackend,
}

#[cfg(not(target_os = "macos"))]
impl MockHelperProvider {
    fn new() -> Self {
        Self {
            wifi: nm::MockWifiBackend::with_sample_environment(),
            bluetooth: bt::MockBluetoothBackend::with_sample_devices(),
            location: loc::MockLocationBackend::with_sample_fix(),
        }
    }
}

#[cfg(not(target_os = "macos"))]
impl SidecarProvider for MockHelperProvider {
    fn bundle_id(&self) -> String {
        hw_sidecar::HW_HELPER_BUNDLE_ID.to_string()
    }

    fn location_auth(&self) -> String {
        self.location.authorization_status_label()
    }

    fn wifi_snapshot(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        use nm::WifiBackend as _;
        let snap = self.wifi.snapshot();
        let active_ap = snap.access_points.first();
        let cw = nm::CwInterfaceReading {
            bsd_name: Some("en0".to_string()),
            hw_address: snap.hw_address,
            power_on: snap.wireless_enabled,
            service_active: snap.active_ssid.is_some(),
            interface_mode: i32::from(snap.active_ssid.is_some()) as isize,
            has_wlan_channel: snap.active_ssid.is_some(),
            channel: 36,
            channel_band: Some(2),
            ssid: snap.active_ssid,
            bssid: snap.active_bssid,
            rssi_dbm: active_ap.map_or(0, |a| a.rssi_dbm),
            bitrate_kbps: snap.bitrate_kbps,
            security: active_ap.map_or(nm::WifiSecurity::Wpa2Psk, |a| a.security),
        };
        Ok((cw, snap.access_points))
    }

    fn wifi_scan(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        use nm::WifiBackend as _;
        let aps = self.wifi.request_scan().map_err(|e| e.to_string())?;
        let (cw, _) = self.wifi_snapshot()?;
        Ok((cw, aps))
    }

    fn bt_snapshot(&self) -> Result<bt::BtSnapshot, String> {
        use bt::BluetoothBackend as _;
        Ok(self.bluetooth.snapshot())
    }

    fn start_location(&self, tx: std::sync::mpsc::Sender<LocationEvent>) -> Result<(), String> {
        self.location.start_updates(tx).map_err(|e| e.to_string())
    }

    fn stop_location(&self) {
        self.location.stop_updates();
    }

    fn cached_location(&self) -> Option<LocationFix> {
        self.location.cached_fix()
    }
}

fn parse_socket_arg() -> io::Result<PathBuf> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 2 && args[0] == "--socket" {
        return Ok(PathBuf::from(&args[1]));
    }
    if args.is_empty()
        && let Ok(env_path) = std::env::var(HW_HELPER_SOCKET_ENV)
        && !env_path.trim().is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    Err(io::Error::other("usage: wc-macos-hw-helper --socket PATH"))
}

fn main() -> io::Result<()> {
    let socket_path = parse_socket_arg()?;
    // SAFETY: restore default signal dispositions so termination closes the socket cleanly.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }

    let listener = hw_sidecar::bind_socket(&socket_path)?;
    #[cfg(target_os = "macos")]
    {
        let provider = Arc::new(MacOsHelperProvider::new_on_main_thread());
        let ipc_provider = Arc::clone(&provider);
        let ipc_socket_path = socket_path.clone();
        let ipc_thread = std::thread::Builder::new()
            .name("wc-hw-sidecar-ipc".to_string())
            .spawn(move || {
                let res = hw_sidecar::serve_blocking_watching_socket(
                    listener,
                    &ipc_socket_path,
                    ipc_provider,
                );
                loc::macos::stop_main_runloop();
                res
            })?;

        println!("ready");
        let _ = io::stdout().flush();

        // Keep the main thread parked inside CFRunLoopGetMain() at 0% idle CPU so
        // macOS CoreLocation XPC callbacks deliver reliably.
        loc::macos::run_main_runloop();

        let res = ipc_thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("sidecar IPC thread panicked")));
        drop(provider);
        res
    }
    #[cfg(not(target_os = "macos"))]
    {
        let provider = Arc::new(MockHelperProvider::new());
        println!("ready");
        let _ = io::stdout().flush();
        hw_sidecar::serve_blocking_watching_socket(listener, &socket_path, provider)
    }
}
