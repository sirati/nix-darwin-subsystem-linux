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

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use wc_hl_container::hw_bluetooth as bt;
use wc_hl_container::hw_location::{self as loc, LocationBackend, LocationEvent, LocationFix};
use wc_hl_container::hw_sidecar::{
    self, CaptureSessionInfo, CaptureShmRing, CaptureStartError, CaptureStreamEvent,
    HW_HELPER_SOCKET_ENV, SidecarProvider,
};
use wc_hl_container::hw_wifi as nm;

#[cfg(target_os = "macos")]
mod macos_capture {
    use super::*;
    use block2::RcBlock;
    use objc2::{
        AnyThread, DefinedClass, Encode, Encoding, define_class, extern_protocol, msg_send,
        rc::{Allocated, Retained},
        runtime::{AnyObject, NSObject, NSObjectProtocol},
    };
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use wc_macos_abi::cf::CfRef;

    type CFTypeRef = *const c_void;
    type IOSurfaceRef = *mut c_void;

    const BGRA_FOURCC: u32 = u32::from_be_bytes(*b"BGRA");
    const K_IOSURFACE_LOCK_READ_ONLY: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CMTime {
        value: i64,
        timescale: i32,
        flags: u32,
        epoch: i64,
    }

    // SAFETY: Matches CoreMedia's `CMTime` C struct layout on Darwin (`{?=qiIq}`).
    unsafe impl Encode for CMTime {
        const ENCODING: Encoding = Encoding::Struct(
            "?",
            &[
                <i64 as Encode>::ENCODING,
                <i32 as Encode>::ENCODING,
                <u32 as Encode>::ENCODING,
                <i64 as Encode>::ENCODING,
            ],
        );
    }

    const FRAME_INTERVAL_60FPS: CMTime = CMTime {
        value: 1,
        timescale: 60,
        flags: 1, // kCMTimeFlags_Valid
        epoch: 0,
    };

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
        fn CGRequestScreenCaptureAccess() -> bool;
    }

    #[link(name = "CoreMedia", kind = "framework")]
    unsafe extern "C" {
        fn CMSampleBufferGetImageBuffer(sample: CFTypeRef) -> *mut c_void;
        fn CMSampleBufferGetSampleAttachmentsArray(
            sample: CFTypeRef,
            create: u8,
        ) -> *mut AnyObject;
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVPixelBufferGetIOSurface(pixel_buffer: *mut c_void) -> IOSurfaceRef;
    }

    #[link(name = "IOSurface", kind = "framework")]
    unsafe extern "C" {
        fn IOSurfaceLock(buffer: IOSurfaceRef, options: u32, seed: *mut u32) -> i32;
        fn IOSurfaceUnlock(buffer: IOSurfaceRef, options: u32, seed: *mut u32) -> i32;
        fn IOSurfaceGetBaseAddress(buffer: IOSurfaceRef) -> *mut c_void;
        fn IOSurfaceGetWidth(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetHeight(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetBytesPerRow(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetPixelFormat(buffer: IOSurfaceRef) -> u32;
    }

    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        static SCStreamFrameInfoStatus: *mut AnyObject;
    }

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const libc::c_char,
            attr: *const c_void,
        ) -> *mut AnyObject;
        fn dispatch_release(queue: *mut AnyObject);
    }

    struct OutputState {
        window_id: u32,
        ring: Mutex<CaptureShmRing>,
        tx: Mutex<mpsc::Sender<CaptureStreamEvent>>,
        cancelled: AtomicBool,
    }

    impl OutputState {
        fn send_stopped(&self, reason: &str) {
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            if let Ok(tx) = self.tx.lock() {
                let _ = tx.send(CaptureStreamEvent::Stopped {
                    window_id: self.window_id,
                    reason: reason.to_string(),
                });
            }
        }
    }

    extern_protocol!(
        /// # Safety
        /// Implement the sample output selector with the ScreenCaptureKit ABI.
        #[expect(
            clippy::missing_safety_doc,
            reason = "Clippy misses the docs on objc2 macro-generated protocols"
        )]
        unsafe trait SCStreamOutput: NSObjectProtocol {}
    );
    extern_protocol!(
        /// # Safety
        /// Delegate selectors must match their ScreenCaptureKit signatures.
        #[expect(
            clippy::missing_safety_doc,
            reason = "Clippy misses the docs on objc2 macro-generated protocols"
        )]
        unsafe trait SCStreamDelegate: NSObjectProtocol {}
    );

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "WcHelperCaptureOutput"]
        #[ivars = OutputState]
        struct HelperOutput;

        // SAFETY: HelperOutput inherits NSObject.
        unsafe impl NSObjectProtocol for HelperOutput {}
        // SAFETY: HelperOutput implements SCStreamOutput selectors with matching ABI.
        unsafe impl SCStreamOutput for HelperOutput {}
        // SAFETY: HelperOutput implements SCStreamDelegate selectors with matching ABI.
        unsafe impl SCStreamDelegate for HelperOutput {}

        impl HelperOutput {
            #[unsafe(method(stream:didStopWithError:))]
            fn stopped(&self, _stream: &AnyObject, _error: &AnyObject) {
                self.ivars().send_stopped("ScreenCaptureKit stopped");
            }

            #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
            fn sample(&self, _stream: &AnyObject, sample: CFTypeRef, kind: isize) {
                if kind != 0 || sample.is_null() {
                    return;
                }
                let state = self.ivars();
                if state.cancelled.load(Ordering::Acquire) {
                    return;
                }
                // SAFETY: ScreenCaptureKit lends the sample buffer and attachments for this callback.
                unsafe {
                    let array = CMSampleBufferGetSampleAttachmentsArray(sample, 0);
                    if array.is_null() {
                        return;
                    }
                    let count: usize = msg_send![array, count];
                    if count == 0 {
                        return;
                    }
                    let dict: *mut AnyObject = msg_send![array, objectAtIndex: 0usize];
                    let number: *mut AnyObject =
                        msg_send![dict, objectForKey: SCStreamFrameInfoStatus];
                    if number.is_null() {
                        return;
                    }
                    let status: isize = msg_send![number, integerValue];
                    match status {
                        0 => {} // SCFrameStatusComplete
                        2 => return state.send_stopped("SCFrameStatusBlank"),
                        5 => return state.send_stopped("SCFrameStatusStopped"),
                        _ => return, // idle, suspended, starting
                    }
                    let pixel = CMSampleBufferGetImageBuffer(sample);
                    if pixel.is_null() {
                        return;
                    }
                    let Some(surf) = CfRef::<()>::from_borrowed(CVPixelBufferGetIOSurface(pixel))
                    else {
                        return;
                    };
                    if IOSurfaceGetPixelFormat(surf.as_ptr()) != BGRA_FOURCC {
                        return;
                    }
                    if IOSurfaceLock(surf.as_ptr(), K_IOSURFACE_LOCK_READ_ONLY, null_mut()) != 0 {
                        return;
                    }
                    let w = IOSurfaceGetWidth(surf.as_ptr()) as i32;
                    let h = IOSurfaceGetHeight(surf.as_ptr()) as i32;
                    let bpr = IOSurfaceGetBytesPerRow(surf.as_ptr());
                    let base = IOSurfaceGetBaseAddress(surf.as_ptr()).cast::<u8>();
                    let write_res = if !base.is_null() && w > 0 && h > 0 {
                        state
                            .ring
                            .lock()
                            .ok()
                            .and_then(|mut ring| ring.write_bgra_frame(w, h, bpr, base).ok())
                    } else {
                        None
                    };
                    let _ =
                        IOSurfaceUnlock(surf.as_ptr(), K_IOSURFACE_LOCK_READ_ONLY, null_mut());
                    if let Some(notice) = write_res
                        && !state.cancelled.load(Ordering::Acquire)
                        && let Ok(tx) = state.tx.lock()
                    {
                        let _ = tx.send(CaptureStreamEvent::Frame(notice));
                    }
                }
            }
        }
    );

    struct RunningStream {
        stream: Retained<AnyObject>,
        output: Retained<HelperOutput>,
    }

    // SAFETY: SCStream supports cross-queue stop and release; HelperOutput uses synchronized state.
    unsafe impl Send for RunningStream {}

    impl Drop for RunningStream {
        fn drop(&mut self) {
            self.output.ivars().cancelled.store(true, Ordering::Release);
            // SAFETY: The retained SCStream accepts a nullable completion block.
            unsafe {
                let _: () = msg_send![
                    &*self.stream,
                    stopCaptureWithCompletionHandler:
                        None::<&block2::DynBlock<dyn Fn(*mut AnyObject)>>
                ];
            }
        }
    }

    struct CaptureSession {
        cancelled: AtomicBool,
        ring_holder: Mutex<Option<CaptureShmRing>>,
        tx: Mutex<mpsc::Sender<CaptureStreamEvent>>,
        running: Mutex<Option<RunningStream>>,
    }

    impl CaptureSession {
        fn cancel(&self) {
            self.cancelled.store(true, Ordering::Release);
            if let Ok(mut guard) = self.running.lock() {
                *guard = None;
            }
            if let Ok(mut holder) = self.ring_holder.lock() {
                *holder = None;
            }
        }

        fn start(self: &Arc<Self>, window_id: u32, width: i32, height: i32) {
            let weak = Arc::downgrade(self);
            let ready = RcBlock::new(move |content: *mut AnyObject, error: *mut AnyObject| {
                let Some(session) = weak.upgrade() else {
                    return;
                };
                if session.cancelled.load(Ordering::Acquire) {
                    return;
                }
                if !error.is_null()
                    || content.is_null()
                    || !session.configure(content, window_id, width, height)
                {
                    if let Ok(tx) = session.tx.lock() {
                        let _ = tx.send(CaptureStreamEvent::Stopped {
                            window_id,
                            reason: "SCWindow unavailable".to_string(),
                        });
                    }
                }
            });
            // SAFETY: Completion handler signature matches SCShareableContent API.
            unsafe {
                let _: () = msg_send![
                    objc2::class!(SCShareableContent),
                    getShareableContentExcludingDesktopWindows: true,
                    onScreenWindowsOnly: false,
                    completionHandler: &*ready
                ];
            }
        }

        fn configure(&self, content: *mut AnyObject, window_id: u32, width: i32, height: i32) -> bool {
            if self.cancelled.load(Ordering::Acquire) {
                return false;
            }
            let Some(ring) = self.ring_holder.lock().ok().and_then(|mut g| g.take()) else {
                return false;
            };
            let Some(tx_clone) = self.tx.lock().ok().map(|g| g.clone()) else {
                return false;
            };
            // SAFETY: Completion lends SCShareableContent and window indices are bounded by count.
            unsafe {
                let windows: *mut AnyObject = msg_send![content, windows];
                if windows.is_null() {
                    return false;
                }
                let count: usize = msg_send![windows, count];
                for i in 0..count {
                    let window: *mut AnyObject = msg_send![windows, objectAtIndex: i];
                    if window.is_null() {
                        continue;
                    }
                    let wid: u32 = msg_send![window, windowID];
                    if wid != window_id {
                        continue;
                    }
                    let filter: Allocated<AnyObject> =
                        msg_send![objc2::class!(SCContentFilter), alloc];
                    let filter: Retained<AnyObject> =
                        msg_send![filter, initWithDesktopIndependentWindow: window];
                    let config: Retained<AnyObject> =
                        msg_send![objc2::class!(SCStreamConfiguration), new];
                    let _: () = msg_send![&*config, setWidth: width.max(1) as usize];
                    let _: () = msg_send![&*config, setHeight: height.max(1) as usize];
                    let _: () = msg_send![&*config, setPixelFormat: BGRA_FOURCC];
                    let _: () = msg_send![&*config, setShowsCursor: false];
                    let _: () = msg_send![&*config, setQueueDepth: 3isize];
                    let _: () = msg_send![&*config, setMinimumFrameInterval: FRAME_INTERVAL_60FPS];
                    let output = HelperOutput::alloc().set_ivars(OutputState {
                        window_id,
                        ring: Mutex::new(ring),
                        tx: Mutex::new(tx_clone),
                        cancelled: AtomicBool::new(false),
                    });
                    let output: Retained<HelperOutput> = msg_send![super(output), init];
                    let stream: Allocated<AnyObject> = msg_send![objc2::class!(SCStream), alloc];
                    let stream: Retained<AnyObject> = msg_send![
                        stream,
                        initWithFilter: &*filter,
                        configuration: &*config,
                        delegate: &*output
                    ];
                    let mut error: *mut AnyObject = null_mut();
                    let queue =
                        dispatch_queue_create(c"org.waycompose.hw-helper.capture".as_ptr(), null());
                    if queue.is_null() {
                        return false;
                    }
                    let ok: bool = msg_send![
                        &*stream,
                        addStreamOutput: &*output,
                        type: 0isize,
                        sampleHandlerQueue: queue,
                        error: &mut error
                    ];
                    dispatch_release(queue);
                    if !ok {
                        return false;
                    }
                    let tx_started = self.tx.lock().ok().map(|g| g.clone());
                    let started = RcBlock::new(move |err: *mut AnyObject| {
                        if !err.is_null()
                            && let Some(ref tx) = tx_started
                        {
                            let _ = tx.send(CaptureStreamEvent::Stopped {
                                window_id,
                                reason: "SCStream start failed".to_string(),
                            });
                        }
                    });
                    let _: () = msg_send![&*stream, startCaptureWithCompletionHandler: &*started];
                    if let Ok(mut running) = self.running.lock() {
                        if self.cancelled.load(Ordering::Acquire) {
                            return false;
                        }
                        *running = Some(RunningStream { stream, output });
                        return true;
                    }
                    return false;
                }
            }
            false
        }
    }

    pub struct MacOsCaptureManager {
        sessions: Mutex<HashMap<u32, Arc<CaptureSession>>>,
        prompted_once: AtomicBool,
    }

    impl MacOsCaptureManager {
        pub fn new() -> Self {
            Self {
                sessions: Mutex::new(HashMap::new()),
                prompted_once: AtomicBool::new(false),
            }
        }

        pub fn permission(&self, request: bool) -> bool {
            // SAFETY: Non-prompting Screen Recording TCC preflight query.
            let granted = unsafe { CGPreflightScreenCaptureAccess() };
            if granted {
                return true;
            }
            if request && !self.prompted_once.swap(true, Ordering::AcqRel) {
                // SAFETY: One-shot macOS TCC Screen Recording prompt for WaycomposeHardwareHelper.app.
                return unsafe { CGRequestScreenCaptureAccess() };
            }
            false
        }

        pub fn start_capture(
            &self,
            window_id: u32,
            width: i32,
            height: i32,
            tx: mpsc::Sender<CaptureStreamEvent>,
        ) -> Result<CaptureSessionInfo, CaptureStartError> {
            if !self.permission(true) {
                return Err(CaptureStartError::permission_denied(
                    "macOS Screen Recording permission not granted for WaycomposeHardwareHelper.app",
                ));
            }
            self.stop_capture(window_id);
            let ring = CaptureShmRing::create(window_id, width, height)
                .map_err(|e| CaptureStartError::failed(format!("create capture shm: {e}")))?;
            let info = CaptureSessionInfo {
                window_id,
                shm_path: ring.path_str(),
                slots: ring.slots(),
                slot_bytes: ring.slot_bytes(),
            };
            let session = Arc::new(CaptureSession {
                cancelled: AtomicBool::new(false),
                ring_holder: Mutex::new(Some(ring)),
                tx: Mutex::new(tx),
                running: Mutex::new(None),
            });
            if let Ok(mut map) = self.sessions.lock() {
                map.insert(window_id, Arc::clone(&session));
            }
            session.start(window_id, width, height);
            Ok(info)
        }

        pub fn stop_capture(&self, window_id: u32) {
            if let Ok(mut map) = self.sessions.lock()
                && let Some(session) = map.remove(&window_id)
            {
                session.cancel();
            }
        }
    }

    impl Drop for MacOsCaptureManager {
        fn drop(&mut self) {
            if let Ok(mut map) = self.sessions.lock() {
                for (_, session) in map.drain() {
                    session.cancel();
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
struct MacOsHelperProvider {
    location: Arc<loc::macos::MacOsLocationBackend>,
    capture: macos_capture::MacOsCaptureManager,
}

#[cfg(target_os = "macos")]
impl MacOsHelperProvider {
    fn new_on_main_thread() -> Self {
        let location = Arc::new(loc::macos::MacOsLocationBackend::new_on_main_runloop());
        let capture = macos_capture::MacOsCaptureManager::new();
        Self { location, capture }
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

    fn capture_permission(&self, request: bool) -> bool {
        self.capture.permission(request)
    }

    fn start_capture(
        &self,
        window_id: u32,
        width: i32,
        height: i32,
        tx: mpsc::Sender<CaptureStreamEvent>,
    ) -> Result<CaptureSessionInfo, CaptureStartError> {
        self.capture.start_capture(window_id, width, height, tx)
    }

    fn stop_capture(&self, window_id: u32) {
        self.capture.stop_capture(window_id);
    }
}

#[cfg(not(target_os = "macos"))]
struct MockHelperProvider {
    wifi: nm::MockWifiBackend,
    bluetooth: bt::MockBluetoothBackend,
    location: loc::MockLocationBackend,
    captures: Mutex<HashMap<u32, CaptureShmRing>>,
}

#[cfg(not(target_os = "macos"))]
impl MockHelperProvider {
    fn new() -> Self {
        Self {
            wifi: nm::MockWifiBackend::with_sample_environment(),
            bluetooth: bt::MockBluetoothBackend::with_sample_devices(),
            location: loc::MockLocationBackend::with_sample_fix(),
            captures: Mutex::new(HashMap::new()),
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

    fn capture_permission(&self, _request: bool) -> bool {
        true
    }

    fn start_capture(
        &self,
        window_id: u32,
        width: i32,
        height: i32,
        tx: mpsc::Sender<CaptureStreamEvent>,
    ) -> Result<CaptureSessionInfo, CaptureStartError> {
        let w = width.max(1);
        let h = height.max(1);
        let mut ring = CaptureShmRing::create(window_id, w, h)
            .map_err(|e| CaptureStartError::failed(e.to_string()))?;
        let info = CaptureSessionInfo {
            window_id,
            shm_path: ring.path_str(),
            slots: ring.slots(),
            slot_bytes: ring.slot_bytes(),
        };
        let stride = (w as usize).saturating_mul(4);
        let bytes = vec![0xFFu8; stride.saturating_mul(h as usize)];
        if let Ok(notice) = ring.write_bgra_slice(w, h, stride, &bytes) {
            let _ = tx.send(CaptureStreamEvent::Frame(notice));
        }
        if let Ok(mut map) = self.captures.lock() {
            map.insert(window_id, ring);
        }
        Ok(info)
    }

    fn stop_capture(&self, window_id: u32) {
        if let Ok(mut map) = self.captures.lock() {
            map.remove(&window_id);
        }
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
