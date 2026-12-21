//! Native macOS Display Brightness -> Linux `org.freedesktop.login1` D-Bus bridge.
//!
//! Architecture:
//! - Platform-neutral types ([`BrightnessBackend`], [`MockBrightnessBackend`],
//!   float `[0.0..=1.0]` <-> integer `0..=1000` conversion helpers) for deterministic
//!   unit tests on Linux and headless hosts.
//! - macOS backend (`#[cfg(target_os = "macos")]` [`macos::MacOsBrightnessBackend`])
//!   dynamically loading `/System/Library/PrivateFrameworks/DisplayServices.framework`
//!   (`DisplayServicesGetBrightness` / `DisplayServicesSetBrightness`), with
//!   `CoreDisplay.framework` (`CoreDisplay_Display_GetUserBrightness` /
//!   `CoreDisplay_Display_SetUserBrightness`) and `IOKit` (`IODisplayGetFloatParameter` /
//!   `IODisplaySetFloatParameter`) fallbacks — 0 Hz idle polling, no root/TCC required.
//! - Pure-Rust `org.freedesktop.login1` D-Bus v1 binary protocol service
//!   ([`BrightnessService`]) implementing `org.freedesktop.login1.Manager`,
//!   `org.freedesktop.login1.Session` (including `SetBrightness(s, s, u)` used by
//!   unmodified KDE Plasma 6 `PowerDevil` and GNOME `gsd-power`),
//!   `org.freedesktop.login1.Seat`, `org.freedesktop.DBus.Properties`,
//!   `org.freedesktop.DBus.Introspectable`, and `org.freedesktop.DBus.Peer`.

#[path = "hw_sleep.rs"]
pub mod sleep;

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub use crate::hw_wifi::{
    DbusEndian, DbusMessage, DbusReader, DbusWriter, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL,
    MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL, error_reply_for_raw_call,
};

pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

// ------------------------------------------------------ login1 constants ---

pub const LOGIN1_SERVICE: &str = "org.freedesktop.login1";
pub const LOGIN1_ROOT_PATH: &str = "/";
pub const LOGIN1_ORG_PATH: &str = "/org";
pub const LOGIN1_FREEDESKTOP_PATH: &str = "/org/freedesktop";
pub const LOGIN1_MANAGER_PATH: &str = "/org/freedesktop/login1";
pub const LOGIN1_SESSION_PARENT_PATH: &str = "/org/freedesktop/login1/session";
pub const LOGIN1_SESSION_AUTO_PATH: &str = "/org/freedesktop/login1/session/auto";
pub const LOGIN1_SESSION_1_PATH: &str = "/org/freedesktop/login1/session/_31";
pub const LOGIN1_SESSION_SELF_PATH: &str = "/org/freedesktop/login1/session/self";
pub const LOGIN1_SEAT_PARENT_PATH: &str = "/org/freedesktop/login1/seat";
pub const LOGIN1_SEAT_AUTO_PATH: &str = "/org/freedesktop/login1/seat/auto";
pub const LOGIN1_SEAT_0_PATH: &str = "/org/freedesktop/login1/seat/seat0";
pub const LOGIN1_USER_SELF_PATH: &str = "/org/freedesktop/login1/user/self";

pub const LOGIN1_MANAGER_IFACE: &str = "org.freedesktop.login1.Manager";
pub const LOGIN1_SESSION_IFACE: &str = "org.freedesktop.login1.Session";
pub const LOGIN1_SEAT_IFACE: &str = "org.freedesktop.login1.Seat";

pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

pub const BACKLIGHT_SUBSYSTEM: &str = "backlight";
pub const BACKLIGHT_DEVICE_NAME: &str = "apple-panel-bl";
pub const MAX_BRIGHTNESS: u32 = 1000;
pub const DEFAULT_BRIGHTNESS: u32 = 750;

const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";
const ERR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const ERR_FAILED: &str = "org.freedesktop.DBus.Error.Failed";
const ERR_NO_SUCH_SESSION: &str = "org.freedesktop.login1.NoSuchSession";
const ERR_NO_SUCH_SEAT: &str = "org.freedesktop.login1.NoSuchSeat";

const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";

// ------------------------------------------------ Linear scale conversion ---

/// Clamp a guest brightness value to `0..=MAX_BRIGHTNESS`.
#[inline]
pub const fn clamp_brightness(value: u32) -> u32 {
    if value > MAX_BRIGHTNESS {
        MAX_BRIGHTNESS
    } else {
        value
    }
}

/// Convert normalized macOS brightness `[0.0..=1.0]` linearly to `0..=1000`.
///
/// `NaN` maps to `0`; out-of-range values are clamped to `[0.0, 1.0]`.
#[inline]
pub fn float_to_brightness(value: f32) -> u32 {
    if value.is_nan() {
        return 0;
    }
    let clamped = value.clamp(0.0, 1.0);
    let scaled = (clamped * (MAX_BRIGHTNESS as f32)).round();
    if scaled <= 0.0 {
        0
    } else if scaled >= (MAX_BRIGHTNESS as f32) {
        MAX_BRIGHTNESS
    } else {
        scaled as u32
    }
}

/// Convert integer brightness `0..=1000` linearly to `[0.0..=1.0]`.
#[inline]
pub fn brightness_to_float(value: u32) -> f32 {
    (clamp_brightness(value) as f32) / (MAX_BRIGHTNESS as f32)
}

// -------------------------------------------------- Platform-neutral trait ---

/// Platform-neutral display backlight backend.
pub trait BrightnessBackend: Send + Sync + 'static {
    /// Read the current display brightness in `0..=max_brightness()`.
    fn get_brightness(&self) -> io::Result<u32>;

    /// Apply display brightness in `0..=max_brightness()` (clamped) and return the applied value.
    fn set_brightness(&self, value: u32) -> io::Result<u32>;

    /// Maximum supported brightness level (defaults to [`MAX_BRIGHTNESS`] = 1000).
    fn max_brightness(&self) -> u32 {
        MAX_BRIGHTNESS
    }
}

// --------------------------------------------------- Linux / mock backend ---

/// Deterministic in-memory brightness backend for Linux and unit tests.
pub struct MockBrightnessBackend {
    current: AtomicU32,
    history: Mutex<Vec<u32>>,
    forced_error: Mutex<Option<String>>,
}

impl Default for MockBrightnessBackend {
    fn default() -> Self {
        Self::new(DEFAULT_BRIGHTNESS)
    }
}

impl MockBrightnessBackend {
    pub fn new(initial: u32) -> Self {
        Self {
            current: AtomicU32::new(clamp_brightness(initial)),
            history: Mutex::new(Vec::new()),
            forced_error: Mutex::new(None),
        }
    }

    pub fn current(&self) -> u32 {
        self.current.load(Ordering::SeqCst)
    }

    pub fn history(&self) -> Vec<u32> {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_forced_error(&self, err: Option<String>) {
        *self.forced_error.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }
}

impl BrightnessBackend for MockBrightnessBackend {
    fn get_brightness(&self) -> io::Result<u32> {
        if let Some(msg) = self
            .forced_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Err(io::Error::other(msg.clone()));
        }
        Ok(self.current.load(Ordering::SeqCst))
    }

    fn set_brightness(&self, value: u32) -> io::Result<u32> {
        if let Some(msg) = self
            .forced_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Err(io::Error::other(msg.clone()));
        }
        let clamped = clamp_brightness(value);
        self.current.store(clamped, Ordering::SeqCst);
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(clamped);
        Ok(clamped)
    }
}

// ------------------------------------------------------ macOS live backend ---

#[cfg(target_os = "macos")]
pub mod macos {
    use super::{
        BrightnessBackend, DEFAULT_BRIGHTNESS, brightness_to_float, clamp_brightness,
        float_to_brightness,
    };
    use std::ffi::{c_char, c_void};
    use std::io;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};

    type DisplayServicesGetBrightnessFn = unsafe extern "C" fn(u32, *mut f32) -> i32;
    type DisplayServicesSetBrightnessFn = unsafe extern "C" fn(u32, f32) -> i32;
    type CgMainDisplayIdFn = unsafe extern "C" fn() -> u32;
    type CoreDisplayGetUserBrightnessFn = unsafe extern "C" fn(u32) -> f64;
    type CoreDisplaySetUserBrightnessFn = unsafe extern "C" fn(u32, f64);

    type IoServiceMatchingFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type IoServiceGetMatchingServicesFn = unsafe extern "C" fn(u32, *mut c_void, *mut u32) -> i32;
    type IoIteratorNextFn = unsafe extern "C" fn(u32) -> u32;
    type IoObjectReleaseFn = unsafe extern "C" fn(u32) -> i32;
    type IoDisplayGetFloatParameterFn =
        unsafe extern "C" fn(u32, u32, *const c_void, *mut f32) -> i32;
    type IoDisplaySetFloatParameterFn = unsafe extern "C" fn(u32, u32, *const c_void, f32) -> i32;
    type CfStringCreateWithCStringFn =
        unsafe extern "C" fn(*const c_void, *const c_char, u32) -> *const c_void;
    type CfReleaseFn = unsafe extern "C" fn(*const c_void);

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    struct ResolvedApis {
        cg_main_display_id: Option<CgMainDisplayIdFn>,
        ds_get: Option<DisplayServicesGetBrightnessFn>,
        ds_set: Option<DisplayServicesSetBrightnessFn>,
        cd_get: Option<CoreDisplayGetUserBrightnessFn>,
        cd_set: Option<CoreDisplaySetUserBrightnessFn>,
        io_matching: Option<IoServiceMatchingFn>,
        io_get_services: Option<IoServiceGetMatchingServicesFn>,
        io_iter_next: Option<IoIteratorNextFn>,
        io_release: Option<IoObjectReleaseFn>,
        io_get_float: Option<IoDisplayGetFloatParameterFn>,
        io_set_float: Option<IoDisplaySetFloatParameterFn>,
        cf_string_create: Option<CfStringCreateWithCStringFn>,
        cf_release: Option<CfReleaseFn>,
    }

    // SAFETY: ResolvedApis stores only immutable process-lifetime function pointers
    // returned by dlsym on system frameworks.
    unsafe impl Send for ResolvedApis {}
    unsafe impl Sync for ResolvedApis {}

    unsafe fn open_lib(path: &[u8]) -> *mut c_void {
        // SAFETY: `path` is a NUL-terminated static byte slice.
        unsafe { libc::dlopen(path.as_ptr().cast::<c_char>(), libc::RTLD_LAZY) }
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
                let cg = open_lib(
                    b"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics\0",
                );
                let ds = open_lib(
                    b"/System/Library/PrivateFrameworks/DisplayServices.framework/DisplayServices\0",
                );
                let cd = open_lib(
                    b"/System/Library/PrivateFrameworks/CoreDisplay.framework/CoreDisplay\0",
                );
                let iokit = open_lib(b"/System/Library/Frameworks/IOKit.framework/IOKit\0");
                let cf = open_lib(
                    b"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\0",
                );

                Self {
                    cg_main_display_id: sym(cg, b"CGMainDisplayID\0"),
                    ds_get: sym(ds, b"DisplayServicesGetBrightness\0"),
                    ds_set: sym(ds, b"DisplayServicesSetBrightness\0"),
                    cd_get: sym(cd, b"CoreDisplay_Display_GetUserBrightness\0"),
                    cd_set: sym(cd, b"CoreDisplay_Display_SetUserBrightness\0"),
                    io_matching: sym(iokit, b"IOServiceMatching\0"),
                    io_get_services: sym(iokit, b"IOServiceGetMatchingServices\0"),
                    io_iter_next: sym(iokit, b"IOIteratorNext\0"),
                    io_release: sym(iokit, b"IOObjectRelease\0"),
                    io_get_float: sym(iokit, b"IODisplayGetFloatParameter\0"),
                    io_set_float: sym(iokit, b"IODisplaySetFloatParameter\0"),
                    cf_string_create: sym(cf, b"CFStringCreateWithCString\0"),
                    cf_release: sym(cf, b"CFRelease\0"),
                }
            }
        }

        fn main_display_id(&self) -> u32 {
            if let Some(f) = self.cg_main_display_id {
                // SAFETY: `CGMainDisplayID` takes no arguments and returns `CGDirectDisplayID`.
                unsafe { f() }
            } else {
                0
            }
        }

        fn iokit_get(&self) -> Option<f32> {
            let (matching_fn, get_services, iter_next, release, get_float, cf_str, cf_rel) = (
                self.io_matching?,
                self.io_get_services?,
                self.io_iter_next?,
                self.io_release?,
                self.io_get_float?,
                self.cf_string_create?,
                self.cf_release?,
            );
            // SAFETY: Standard IOKit display enumeration and float parameter lookup.
            unsafe {
                let matching = matching_fn(b"IODisplayConnect\0".as_ptr().cast::<c_char>());
                if matching.is_null() {
                    return None;
                }
                let mut iter: u32 = 0;
                if get_services(0, matching, &mut iter) != 0 || iter == 0 {
                    return None;
                }
                let key = cf_str(
                    ptr::null(),
                    b"brightness\0".as_ptr().cast::<c_char>(),
                    K_CF_STRING_ENCODING_UTF8,
                );
                let mut result = None;
                if !key.is_null() {
                    loop {
                        let service = iter_next(iter);
                        if service == 0 {
                            break;
                        }
                        let mut val: f32 = 0.0;
                        let rc = get_float(service, 0, key, &mut val);
                        let _ = release(service);
                        if rc == 0 && val.is_finite() {
                            result = Some(val);
                            break;
                        }
                    }
                    cf_rel(key);
                }
                let _ = release(iter);
                result
            }
        }

        fn iokit_set(&self, brightness: f32) -> bool {
            let Some(matching_fn) = self.io_matching else {
                return false;
            };
            let Some(get_services) = self.io_get_services else {
                return false;
            };
            let Some(iter_next) = self.io_iter_next else {
                return false;
            };
            let Some(release) = self.io_release else {
                return false;
            };
            let Some(set_float) = self.io_set_float else {
                return false;
            };
            let Some(cf_str) = self.cf_string_create else {
                return false;
            };
            let Some(cf_rel) = self.cf_release else {
                return false;
            };
            // SAFETY: Standard IOKit display enumeration and float parameter write.
            unsafe {
                let matching = matching_fn(b"IODisplayConnect\0".as_ptr().cast::<c_char>());
                if matching.is_null() {
                    return false;
                }
                let mut iter: u32 = 0;
                if get_services(0, matching, &mut iter) != 0 || iter == 0 {
                    return false;
                }
                let key = cf_str(
                    ptr::null(),
                    b"brightness\0".as_ptr().cast::<c_char>(),
                    K_CF_STRING_ENCODING_UTF8,
                );
                let mut ok = false;
                if !key.is_null() {
                    loop {
                        let service = iter_next(iter);
                        if service == 0 {
                            break;
                        }
                        let rc = set_float(service, 0, key, brightness);
                        let _ = release(service);
                        if rc == 0 {
                            ok = true;
                        }
                    }
                    cf_rel(key);
                }
                let _ = release(iter);
                ok
            }
        }
    }

    /// Real macOS display brightness backend (Apple Silicon `DisplayServices`,
    /// with `CoreDisplay` and `IOKit` fallbacks).
    pub struct MacOsBrightnessBackend {
        apis: ResolvedApis,
        cached: AtomicU32,
    }

    impl Default for MacOsBrightnessBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsBrightnessBackend {
        pub fn new() -> Self {
            Self {
                apis: ResolvedApis::load(),
                cached: AtomicU32::new(DEFAULT_BRIGHTNESS),
            }
        }
    }

    impl BrightnessBackend for MacOsBrightnessBackend {
        fn get_brightness(&self) -> io::Result<u32> {
            let display = self.apis.main_display_id();

            if let Some(ds_get) = self.apis.ds_get {
                let mut val: f32 = 0.0;
                // SAFETY: `DisplayServicesGetBrightness` writes a normalized float into `val`.
                let rc = unsafe { ds_get(display, &mut val) };
                if rc == 0 && val.is_finite() {
                    let level = float_to_brightness(val);
                    self.cached.store(level, Ordering::Relaxed);
                    return Ok(level);
                }
            }

            if let Some(cd_get) = self.apis.cd_get {
                // SAFETY: `CoreDisplay_Display_GetUserBrightness` returns normalized double.
                let val = unsafe { cd_get(display) };
                if val.is_finite() && (0.0..=1.0).contains(&val) {
                    let level = float_to_brightness(val as f32);
                    self.cached.store(level, Ordering::Relaxed);
                    return Ok(level);
                }
            }

            if let Some(val) = self.apis.iokit_get() {
                let level = float_to_brightness(val);
                self.cached.store(level, Ordering::Relaxed);
                return Ok(level);
            }

            Ok(self.cached.load(Ordering::Relaxed))
        }

        fn set_brightness(&self, value: u32) -> io::Result<u32> {
            let clamped = clamp_brightness(value);
            let f = brightness_to_float(clamped);
            let display = self.apis.main_display_id();
            self.cached.store(clamped, Ordering::Relaxed);

            if let Some(ds_set) = self.apis.ds_set {
                // SAFETY: `DisplayServicesSetBrightness` takes a display ID and normalized float.
                let rc = unsafe { ds_set(display, f) };
                if rc == 0 {
                    return Ok(clamped);
                }
            }

            if let Some(cd_set) = self.apis.cd_set {
                // SAFETY: `CoreDisplay_Display_SetUserBrightness` takes display ID and normalized double.
                unsafe { cd_set(display, f64::from(f)) };
                return Ok(clamped);
            }

            if self.apis.iokit_set(f) {
                return Ok(clamped);
            }

            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no macOS display brightness backend available",
            ))
        }
    }
}

// ----------------------------------------- login1 D-Bus object tree service ---

/// Pure-Rust `org.freedesktop.login1` D-Bus service backed by any [`BrightnessBackend`]
/// and [`sleep::SleepInhibitBackend`].
pub struct BrightnessService<
    B: BrightnessBackend,
    S: sleep::SleepInhibitBackend = sleep::MockSleepInhibitBackend,
> {
    backend: Arc<B>,
    sleep: sleep::SleepInhibitorManager<S>,
    power_policy: sleep::HostPowerPolicy,
    power_backend: Arc<dyn sleep::HostPowerBackend>,
    next_serial: u32,
    session_uid: u32,
    session_user: String,
    locked_hint: bool,
    idle_hint: bool,
}

impl<B: BrightnessBackend> BrightnessService<B, sleep::MockSleepInhibitBackend> {
    pub fn new(backend: Arc<B>) -> Self {
        Self::with_sleep_backend(backend, Arc::new(sleep::MockSleepInhibitBackend::new()))
    }

    pub fn with_session_user(backend: Arc<B>, uid: u32, user: String) -> Self {
        Self::with_session_user_and_sleep(
            backend,
            Arc::new(sleep::MockSleepInhibitBackend::new()),
            uid,
            user,
        )
    }
}

impl<B: BrightnessBackend, S: sleep::SleepInhibitBackend> BrightnessService<B, S> {
    pub fn with_sleep_backend(backend: Arc<B>, sleep_backend: Arc<S>) -> Self {
        let uid = std::env::var("HL_VIRTUAL_UID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1000);
        let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
        Self::with_session_user_and_sleep(backend, sleep_backend, uid, user)
    }

    pub fn with_session_user_and_sleep(
        backend: Arc<B>,
        sleep_backend: Arc<S>,
        uid: u32,
        user: String,
    ) -> Self {
        Self {
            backend,
            sleep: sleep::SleepInhibitorManager::new(sleep_backend),
            power_policy: sleep::HostPowerPolicy::from_env(),
            power_backend: sleep::default_host_power_backend(),
            next_serial: 1,
            session_uid: uid,
            session_user: user,
            locked_hint: false,
            idle_hint: false,
        }
    }

    pub fn with_host_power(
        mut self,
        policy: sleep::HostPowerPolicy,
        backend: Arc<dyn sleep::HostPowerBackend>,
    ) -> Self {
        self.power_policy = policy;
        self.power_backend = backend;
        self
    }

    pub fn host_power_policy(&self) -> sleep::HostPowerPolicy {
        self.power_policy
    }

    pub fn set_host_power_policy(&mut self, policy: sleep::HostPowerPolicy) {
        self.power_policy = policy;
    }

    pub fn set_host_power_backend(&mut self, backend: Arc<dyn sleep::HostPowerBackend>) {
        self.power_backend = backend;
    }

    pub fn backend(&self) -> &Arc<B> {
        &self.backend
    }

    pub fn sleep_manager(&self) -> &sleep::SleepInhibitorManager<S> {
        &self.sleep
    }

    pub fn sleep_manager_mut(&mut self) -> &mut sleep::SleepInhibitorManager<S> {
        &mut self.sleep
    }

    /// Borrow all active inhibitor pipe read-end FDs for `poll_fds` monitoring.
    pub fn inhibitor_poll_fds(&self) -> Vec<(u64, BorrowedFd<'_>)> {
        self.sleep.poll_fds()
    }

    /// Process a `poll` readiness event for an inhibitor lock FD and return any
    /// `PropertiesChanged` signals to emit on the system bus.
    pub fn handle_inhibitor_poll_event(&mut self, lock_id: u64, revents: i16) -> Vec<DbusMessage> {
        let prev_block = self.sleep.block_inhibited();
        let prev_delay = self.sleep.delay_inhibited();
        if !self.sleep.check_and_reap(lock_id, revents) {
            return Vec::new();
        }
        self.inhibited_changed_signals(&prev_block, &prev_delay)
    }

    /// Reap all closed inhibitor locks via non-blocking poll and return any
    /// `PropertiesChanged` signals to emit.
    pub fn reap_closed_inhibitors(&mut self) -> Vec<DbusMessage> {
        let prev_block = self.sleep.block_inhibited();
        let prev_delay = self.sleep.delay_inhibited();
        if self.sleep.reap_closed().is_empty() {
            return Vec::new();
        }
        self.inhibited_changed_signals(&prev_block, &prev_delay)
    }

    fn inhibited_changed_signals(
        &mut self,
        prev_block: &str,
        prev_delay: &str,
    ) -> Vec<DbusMessage> {
        let cur_block = self.sleep.block_inhibited();
        let cur_delay = self.sleep.delay_inhibited();
        let block_opt = (cur_block != prev_block).then_some(cur_block.as_str());
        let delay_opt = (cur_delay != prev_delay).then_some(cur_delay.as_str());
        if block_opt.is_none() && delay_opt.is_none() {
            return Vec::new();
        }
        let serial = self.alloc_serial();
        vec![sleep::build_inhibited_properties_changed_signal(
            serial, block_opt, delay_opt,
        )]
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn make_reply(
        &mut self,
        req: &DbusMessage,
        sig: Option<&str>,
        body: Vec<u8>,
    ) -> Option<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return None;
        }
        Some(DbusMessage {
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
            signature: sig.map(str::to_string),
            body,
        })
    }

    fn make_error(&mut self, req: &DbusMessage, err_name: &str, text: &str) -> Option<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return None;
        }
        let mut w = DbusWriter::new_le();
        w.put_str(text);
        Some(DbusMessage {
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
        })
    }

    fn is_session_path(path: &str) -> bool {
        matches!(
            path,
            LOGIN1_SESSION_AUTO_PATH | LOGIN1_SESSION_1_PATH | LOGIN1_SESSION_SELF_PATH
        )
    }

    fn is_seat_path(path: &str) -> bool {
        matches!(path, LOGIN1_SEAT_0_PATH | LOGIN1_SEAT_AUTO_PATH)
    }

    fn is_known_path(path: &str) -> bool {
        matches!(
            path,
            LOGIN1_ROOT_PATH
                | LOGIN1_ORG_PATH
                | LOGIN1_FREEDESKTOP_PATH
                | LOGIN1_MANAGER_PATH
                | LOGIN1_SESSION_PARENT_PATH
                | LOGIN1_SEAT_PARENT_PATH
        ) || Self::is_session_path(path)
            || Self::is_seat_path(path)
    }

    /// Decode a raw D-Bus message frame, dispatch it, and return encoded reply frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        Ok(self
            .handle_message(&msg)
            .into_iter()
            .map(|m| m.encode())
            .collect())
    }

    /// Decode a raw D-Bus message frame, dispatch it, and return encoded reply frames
    /// paired with any Unix FDs to transfer via `SCM_RIGHTS` (such as `Inhibit` locks).
    pub fn handle_raw_with_fds(&mut self, raw: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<OwnedFd>)>> {
        let msg = DbusMessage::decode(raw)?;
        Ok(self
            .handle_message_with_fds(&msg)
            .into_iter()
            .map(sleep::DbusReply::encode_with_fds)
            .collect())
    }

    /// Dispatch a decoded D-Bus message and return reply messages (dropping any attached FDs).
    pub fn handle_message(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        self.handle_message_with_fds(msg)
            .into_iter()
            .map(|r| r.message)
            .collect()
    }

    /// Dispatch a decoded D-Bus message and return replies with any attached Unix FDs.
    pub fn handle_message_with_fds(&mut self, msg: &DbusMessage) -> Vec<sleep::DbusReply> {
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Vec::new();
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        if !Self::is_known_path(path) {
            return self
                .make_error(msg, ERR_UNKNOWN_OBJECT, &format!("No such object: {path}"))
                .into_iter()
                .map(sleep::DbusReply::plain)
                .collect();
        }

        // Standard org.freedesktop.DBus.Peer
        if iface == DBUS_PEER_IFACE || (iface.is_empty() && matches!(member, "Ping" | "GetMachineId"))
        {
            return self
                .handle_peer(msg, member)
                .into_iter()
                .map(sleep::DbusReply::plain)
                .collect();
        }

        // Standard org.freedesktop.DBus.Introspectable
        if iface == DBUS_INTROSPECT_IFACE || (iface.is_empty() && member == "Introspect") {
            return self
                .handle_introspect(msg, path, member)
                .into_iter()
                .map(sleep::DbusReply::plain)
                .collect();
        }

        // Standard org.freedesktop.DBus.Properties
        if iface == DBUS_PROPS_IFACE
            || (iface.is_empty() && matches!(member, "Get" | "GetAll" | "Set"))
        {
            return self
                .handle_properties(msg, path, member)
                .into_iter()
                .map(sleep::DbusReply::plain)
                .collect();
        }

        if path == LOGIN1_MANAGER_PATH
            && (iface == LOGIN1_MANAGER_IFACE || iface.is_empty())
        {
            return self.handle_manager(msg, member);
        }

        if Self::is_session_path(path)
            && (iface == LOGIN1_SESSION_IFACE || iface.is_empty())
        {
            return self
                .handle_session(msg, member)
                .into_iter()
                .map(sleep::DbusReply::plain)
                .collect();
        }

        if Self::is_seat_path(path) && (iface == LOGIN1_SEAT_IFACE || iface.is_empty()) {
            return self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown Seat method: {member}"),
                )
                .into_iter()
                .map(sleep::DbusReply::plain)
                .collect();
        }

        self.make_error(
            msg,
            ERR_UNKNOWN_INTERFACE,
            &format!("No interface {iface} on {path}"),
        )
        .into_iter()
        .map(sleep::DbusReply::plain)
        .collect()
    }

    fn handle_peer(&mut self, msg: &DbusMessage, member: &str) -> Option<DbusMessage> {
        match member {
            "Ping" => self.make_reply(msg, None, Vec::new()),
            "GetMachineId" => {
                let mut w = DbusWriter::new_le();
                w.put_str(MACHINE_ID);
                self.make_reply(msg, Some("s"), w.finish())
            }
            _ => self.make_error(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("Unknown Peer method: {member}"),
            ),
        }
    }

    fn handle_introspect(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
    ) -> Option<DbusMessage> {
        if member != "Introspect" {
            return self.make_error(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("Unknown Introspectable method: {member}"),
            );
        }
        let xml = match path {
            LOGIN1_ROOT_PATH => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="org"/>
</node>"#
            }
            LOGIN1_ORG_PATH => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="freedesktop"/>
</node>"#
            }
            LOGIN1_FREEDESKTOP_PATH => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="login1"/>
</node>"#
            }
            LOGIN1_MANAGER_PATH => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
    <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
    <method name="Set"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/></method>
  </interface>
  <interface name="org.freedesktop.login1.Manager">
    <method name="GetSession"><arg name="session_id" type="s" direction="in"/><arg name="object_path" type="o" direction="out"/></method>
    <method name="GetSessionByPID"><arg name="pid" type="u" direction="in"/><arg name="object_path" type="o" direction="out"/></method>
    <method name="GetSeat"><arg name="seat_id" type="s" direction="in"/><arg name="object_path" type="o" direction="out"/></method>
    <method name="ListSessions"><arg name="sessions" type="a(susso)" direction="out"/></method>
    <method name="ListSeats"><arg name="seats" type="a(so)" direction="out"/></method>
    <method name="CanSuspend"><arg name="result" type="s" direction="out"/></method>
    <method name="CanPowerOff"><arg name="result" type="s" direction="out"/></method>
    <method name="CanReboot"><arg name="result" type="s" direction="out"/></method>
    <method name="CanHibernate"><arg name="result" type="s" direction="out"/></method>
    <method name="CanHybridSleep"><arg name="result" type="s" direction="out"/></method>
    <method name="CanSuspendThenHibernate"><arg name="result" type="s" direction="out"/></method>
    <method name="CanHalt"><arg name="result" type="s" direction="out"/></method>
    <method name="PowerOff"><arg name="interactive" type="b" direction="in"/></method>
    <method name="Reboot"><arg name="interactive" type="b" direction="in"/></method>
    <method name="Suspend"><arg name="interactive" type="b" direction="in"/></method>
    <method name="Inhibit">
      <arg name="what" type="s" direction="in"/>
      <arg name="who" type="s" direction="in"/>
      <arg name="why" type="s" direction="in"/>
      <arg name="mode" type="s" direction="in"/>
      <arg name="pipe_fd" type="h" direction="out"/>
    </method>
    <method name="ListInhibitors"><arg name="inhibitors" type="a(ssssuu)" direction="out"/></method>
    <property name="Docked" type="b" access="read"/>
    <property name="LidClosed" type="b" access="read"/>
    <property name="OnExternalPower" type="b" access="read"/>
    <property name="PreparingForShutdown" type="b" access="read"/>
    <property name="PreparingForSleep" type="b" access="read"/>
    <property name="BlockInhibited" type="s" access="read"/>
    <property name="DelayInhibited" type="s" access="read"/>
  </interface>
  <node name="session"/>
  <node name="seat"/>
</node>"#
            }
            LOGIN1_SESSION_PARENT_PATH => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="auto"/>
  <node name="_31"/>
  <node name="self"/>
</node>"#
            }
            LOGIN1_SEAT_PARENT_PATH => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <node name="auto"/>
  <node name="seat0"/>
</node>"#
            }
            p if Self::is_session_path(p) => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
    <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
    <method name="Set"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/></method>
  </interface>
  <interface name="org.freedesktop.login1.Session">
    <method name="SetBrightness">
      <arg name="subsystem" type="s" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="brightness" type="u" direction="in"/>
    </method>
    <method name="SetLockedHint"><arg name="locked" type="b" direction="in"/></method>
    <method name="SetIdleHint"><arg name="idle" type="b" direction="in"/></method>
    <property name="Id" type="s" access="read"/>
    <property name="Name" type="s" access="read"/>
    <property name="Active" type="b" access="read"/>
    <property name="State" type="s" access="read"/>
    <property name="Type" type="s" access="read"/>
    <property name="Class" type="s" access="read"/>
    <property name="Seat" type="(so)" access="read"/>
    <property name="User" type="(uo)" access="read"/>
    <property name="VTNr" type="u" access="read"/>
    <property name="Remote" type="b" access="read"/>
    <property name="Desktop" type="s" access="read"/>
    <property name="Display" type="s" access="read"/>
    <property name="LockedHint" type="b" access="read"/>
    <property name="IdleHint" type="b" access="read"/>
  </interface>
</node>"#
            }
            p if Self::is_seat_path(p) => {
                r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
    <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
    <method name="Set"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/></method>
  </interface>
  <interface name="org.freedesktop.login1.Seat">
    <property name="Id" type="s" access="read"/>
    <property name="ActiveSession" type="(so)" access="read"/>
    <property name="CanGraphical" type="b" access="read"/>
    <property name="CanTTY" type="b" access="read"/>
    <property name="CanMultiSession" type="b" access="read"/>
  </interface>
</node>"#
            }
            _ => "<node/>",
        };
        let mut w = DbusWriter::new_le();
        w.put_str(xml);
        self.make_reply(msg, Some("s"), w.finish())
    }

    fn handle_manager(&mut self, msg: &DbusMessage, member: &str) -> Vec<sleep::DbusReply> {
        let plain = |m: Option<DbusMessage>| m.into_iter().map(sleep::DbusReply::plain).collect();
        match member {
            "GetSession" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(id) = r.get_str() else {
                    return plain(self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        "expected session_id string",
                    ));
                };
                if !matches!(id.as_str(), "" | "1" | "auto" | "self") {
                    return plain(self.make_error(
                        msg,
                        ERR_NO_SUCH_SESSION,
                        &format!("No session '{id}' known"),
                    ));
                }
                let mut w = DbusWriter::new_le();
                w.put_obj_path(LOGIN1_SESSION_1_PATH);
                plain(self.make_reply(msg, Some("o"), w.finish()))
            }
            "GetSessionByPID" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(_pid) = r.get_u32() else {
                    return plain(self.make_error(msg, ERR_INVALID_ARGS, "expected pid u32"));
                };
                let mut w = DbusWriter::new_le();
                w.put_obj_path(LOGIN1_SESSION_1_PATH);
                plain(self.make_reply(msg, Some("o"), w.finish()))
            }
            "GetSeat" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(seat) = r.get_str() else {
                    return plain(self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        "expected seat_id string",
                    ));
                };
                if !matches!(seat.as_str(), "" | "seat0" | "auto" | "self") {
                    return plain(self.make_error(
                        msg,
                        ERR_NO_SUCH_SEAT,
                        &format!("No seat '{seat}' known"),
                    ));
                }
                let mut w = DbusWriter::new_le();
                w.put_obj_path(LOGIN1_SEAT_0_PATH);
                plain(self.make_reply(msg, Some("o"), w.finish()))
            }
            "ListSessions" => {
                let uid = self.session_uid;
                let user = self.session_user.clone();
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    w.align_to(8);
                    w.put_str("1");
                    w.put_u32(uid);
                    w.put_str(&user);
                    w.put_str("seat0");
                    w.put_obj_path(LOGIN1_SESSION_1_PATH);
                });
                plain(self.make_reply(msg, Some("a(susso)"), w.finish()))
            }
            "ListSeats" => {
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    w.align_to(8);
                    w.put_str("seat0");
                    w.put_obj_path(LOGIN1_SEAT_0_PATH);
                });
                plain(self.make_reply(msg, Some("a(so)"), w.finish()))
            }
            "CanSuspend" | "CanPowerOff" | "CanReboot" => {
                let mut w = DbusWriter::new_le();
                w.put_str(if self.power_policy.is_allowed() {
                    "yes"
                } else {
                    "no"
                });
                plain(self.make_reply(msg, Some("s"), w.finish()))
            }
            "CanHibernate" | "CanHybridSleep" | "CanSuspendThenHibernate" | "CanHalt" => {
                let mut w = DbusWriter::new_le();
                w.put_str("no");
                plain(self.make_reply(msg, Some("s"), w.finish()))
            }
            "PowerOff" => self.handle_host_power(msg, sleep::HostPowerAction::PowerOff, "PowerOff"),
            "Reboot" => self.handle_host_power(msg, sleep::HostPowerAction::Reboot, "Reboot"),
            "Suspend" => self.handle_host_power(msg, sleep::HostPowerAction::Suspend, "Suspend"),
            "Inhibit" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let (Ok(what), Ok(who), Ok(why), Ok(mode)) =
                    (r.get_str(), r.get_str(), r.get_str(), r.get_str())
                else {
                    return plain(self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        "Inhibit requires (s what, s who, s why, s mode)",
                    ));
                };
                let prev_block = self.sleep.block_inhibited();
                let prev_delay = self.sleep.delay_inhibited();
                let write_fd = match self.sleep.inhibit(
                    &what,
                    &who,
                    &why,
                    &mode,
                    self.session_uid,
                    0,
                ) {
                    Ok((fd, _lock_id)) => fd,
                    Err(err) => {
                        let code = if err.kind() == io::ErrorKind::InvalidInput {
                            ERR_INVALID_ARGS
                        } else {
                            ERR_FAILED
                        };
                        return plain(self.make_error(msg, code, &err.to_string()));
                    }
                };
                let mut out = Vec::new();
                let mut w = DbusWriter::new_le();
                w.put_u32(0); // FD index 0 in SCM_RIGHTS control payload
                if let Some(reply) = self.make_reply(msg, Some("h"), w.finish()) {
                    out.push(sleep::DbusReply::with_fd(reply, write_fd));
                }
                for sig in self.inhibited_changed_signals(&prev_block, &prev_delay) {
                    out.push(sleep::DbusReply::plain(sig));
                }
                out
            }
            "ListInhibitors" => {
                let inhibitors = self.sleep.list_inhibitors();
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    for inh in &inhibitors {
                        w.align_to(8);
                        w.put_str(&inh.what);
                        w.put_str(&inh.who);
                        w.put_str(&inh.why);
                        w.put_str(&inh.mode);
                        w.put_u32(inh.uid);
                        w.put_u32(inh.pid);
                    }
                });
                plain(self.make_reply(msg, Some("a(ssssuu)"), w.finish()))
            }
            _ => plain(self.make_error(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("Unknown Manager method: {member}"),
            )),
        }
    }

    fn handle_host_power(
        &mut self,
        msg: &DbusMessage,
        action: sleep::HostPowerAction,
        method_name: &str,
    ) -> Vec<sleep::DbusReply> {
        let plain = |m: Option<DbusMessage>| m.into_iter().map(sleep::DbusReply::plain).collect();
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(_interactive) = r.get_bool() else {
            return plain(self.make_error(
                msg,
                ERR_INVALID_ARGS,
                &format!("{method_name} requires (b interactive)"),
            ));
        };
        if !self.power_policy.is_allowed() {
            return plain(self.make_error(
                msg,
                ERR_ACCESS_DENIED,
                "Host power actions are disabled in windowed mode; set WC_ALLOW_HOST_POWER=1 or run in sole-WM shell mode",
            ));
        }
        if let Err(err) = self.power_backend.execute(action) {
            let code = if err.kind() == io::ErrorKind::PermissionDenied {
                ERR_ACCESS_DENIED
            } else {
                ERR_FAILED
            };
            return plain(self.make_error(
                msg,
                code,
                &format!("Failed to execute host {method_name}: {err}"),
            ));
        }
        plain(self.make_reply(msg, None, Vec::new()))
    }

    fn handle_session(&mut self, msg: &DbusMessage, member: &str) -> Option<DbusMessage> {
        match member {
            "SetBrightness" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let (Ok(subsystem), Ok(name), Ok(brightness)) =
                    (r.get_str(), r.get_str(), r.get_u32())
                else {
                    return self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        "SetBrightness requires (s subsystem, s name, u brightness)",
                    );
                };
                if subsystem != BACKLIGHT_SUBSYSTEM {
                    return self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        &format!("Unsupported brightness subsystem '{subsystem}'"),
                    );
                }
                if name.is_empty() || name != BACKLIGHT_DEVICE_NAME {
                    return self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        &format!("Unknown backlight device '{name}'"),
                    );
                }
                let clamped = brightness.min(self.backend.max_brightness());
                if let Err(err) = self.backend.set_brightness(clamped) {
                    return self.make_error(
                        msg,
                        ERR_FAILED,
                        &format!("Failed to set display brightness: {err}"),
                    );
                }
                self.make_reply(msg, None, Vec::new())
            }
            "SetLockedHint" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(locked) = r.get_bool() else {
                    return self.make_error(msg, ERR_INVALID_ARGS, "expected boolean locked");
                };
                self.locked_hint = locked;
                self.make_reply(msg, None, Vec::new())
            }
            "SetIdleHint" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(idle) = r.get_bool() else {
                    return self.make_error(msg, ERR_INVALID_ARGS, "expected boolean idle");
                };
                self.idle_hint = idle;
                self.make_reply(msg, None, Vec::new())
            }
            _ => self.make_error(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("Unknown Session method: {member}"),
            ),
        }
    }

    fn write_variant_str_obj(w: &mut DbusWriter, s: &str, obj: &str) {
        w.put_sig("(so)");
        w.align_to(8);
        w.put_str(s);
        w.put_obj_path(obj);
    }

    fn write_variant_u32_obj(w: &mut DbusWriter, v: u32, obj: &str) {
        w.put_sig("(uo)");
        w.align_to(8);
        w.put_u32(v);
        w.put_obj_path(obj);
    }

    fn write_manager_prop(&self, w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "Docked" | "LidClosed" | "PreparingForShutdown" | "PreparingForSleep" => {
                w.put_variant_bool(false);
                true
            }
            "OnExternalPower" => {
                w.put_variant_bool(true);
                true
            }
            "BlockInhibited" => {
                w.put_variant_str(&self.sleep.block_inhibited());
                true
            }
            "DelayInhibited" => {
                w.put_variant_str(&self.sleep.delay_inhibited());
                true
            }
            _ => false,
        }
    }

    fn write_session_prop(&self, w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "Id" => {
                w.put_variant_str("1");
                true
            }
            "Name" => {
                w.put_variant_str(&self.session_user);
                true
            }
            "Active" => {
                w.put_variant_bool(true);
                true
            }
            "State" => {
                w.put_variant_str("active");
                true
            }
            "Type" => {
                w.put_variant_str("wayland");
                true
            }
            "Class" => {
                w.put_variant_str("user");
                true
            }
            "Seat" => {
                Self::write_variant_str_obj(w, "seat0", LOGIN1_SEAT_0_PATH);
                true
            }
            "User" => {
                Self::write_variant_u32_obj(w, self.session_uid, LOGIN1_USER_SELF_PATH);
                true
            }
            "VTNr" => {
                w.put_variant_u32(1);
                true
            }
            "Remote" => {
                w.put_variant_bool(false);
                true
            }
            "Desktop" => {
                w.put_variant_str("KDE");
                true
            }
            "Display" => {
                w.put_variant_str("");
                true
            }
            "LockedHint" => {
                w.put_variant_bool(self.locked_hint);
                true
            }
            "IdleHint" => {
                w.put_variant_bool(self.idle_hint);
                true
            }
            _ => false,
        }
    }

    fn write_seat_prop(&self, w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "Id" => {
                w.put_variant_str("seat0");
                true
            }
            "ActiveSession" => {
                Self::write_variant_str_obj(w, "1", LOGIN1_SESSION_1_PATH);
                true
            }
            "CanGraphical" | "CanMultiSession" => {
                w.put_variant_bool(true);
                true
            }
            "CanTTY" => {
                w.put_variant_bool(false);
                true
            }
            _ => false,
        }
    }

    fn handle_properties(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
    ) -> Option<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        match member {
            "Get" => {
                let (Ok(req_iface), Ok(prop)) = (r.get_str(), r.get_str()) else {
                    return self.make_error(msg, ERR_INVALID_ARGS, "Get requires (s iface, s prop)");
                };
                let mut w = DbusWriter::new_le();
                let ok = if path == LOGIN1_MANAGER_PATH
                    && (req_iface == LOGIN1_MANAGER_IFACE || req_iface.is_empty())
                {
                    self.write_manager_prop(&mut w, &prop)
                } else if Self::is_session_path(path)
                    && (req_iface == LOGIN1_SESSION_IFACE || req_iface.is_empty())
                {
                    self.write_session_prop(&mut w, &prop)
                } else if Self::is_seat_path(path)
                    && (req_iface == LOGIN1_SEAT_IFACE || req_iface.is_empty())
                {
                    self.write_seat_prop(&mut w, &prop)
                } else {
                    return self.make_error(
                        msg,
                        ERR_UNKNOWN_INTERFACE,
                        &format!("No interface {req_iface} on {path}"),
                    );
                };
                if !ok {
                    return self.make_error(
                        msg,
                        ERR_UNKNOWN_PROPERTY,
                        &format!("No property {prop} on {req_iface}"),
                    );
                }
                self.make_reply(msg, Some("v"), w.finish())
            }
            "GetAll" => {
                let Ok(req_iface) = r.get_str() else {
                    return self.make_error(msg, ERR_INVALID_ARGS, "GetAll requires (s iface)");
                };
                let mut w = DbusWriter::new_le();
                if path == LOGIN1_MANAGER_PATH
                    && (req_iface == LOGIN1_MANAGER_IFACE || req_iface.is_empty())
                {
                    w.put_array(8, |w| {
                        for prop in [
                            "Docked",
                            "LidClosed",
                            "OnExternalPower",
                            "PreparingForShutdown",
                            "PreparingForSleep",
                            "BlockInhibited",
                            "DelayInhibited",
                        ] {
                            w.put_dict_entry_sv(prop, |w| {
                                let _ = self.write_manager_prop(w, prop);
                            });
                        }
                    });
                } else if Self::is_session_path(path)
                    && (req_iface == LOGIN1_SESSION_IFACE || req_iface.is_empty())
                {
                    w.put_array(8, |w| {
                        for prop in [
                            "Id",
                            "Name",
                            "Active",
                            "State",
                            "Type",
                            "Class",
                            "Seat",
                            "User",
                            "VTNr",
                            "Remote",
                            "Desktop",
                            "Display",
                            "LockedHint",
                            "IdleHint",
                        ] {
                            w.put_dict_entry_sv(prop, |w| {
                                let _ = self.write_session_prop(w, prop);
                            });
                        }
                    });
                } else if Self::is_seat_path(path)
                    && (req_iface == LOGIN1_SEAT_IFACE || req_iface.is_empty())
                {
                    w.put_array(8, |w| {
                        for prop in ["Id", "ActiveSession", "CanGraphical", "CanTTY", "CanMultiSession"] {
                            w.put_dict_entry_sv(prop, |w| {
                                let _ = self.write_seat_prop(w, prop);
                            });
                        }
                    });
                } else {
                    return self.make_error(
                        msg,
                        ERR_UNKNOWN_INTERFACE,
                        &format!("No interface {req_iface} on {path}"),
                    );
                }
                self.make_reply(msg, Some("a{sv}"), w.finish())
            }
            "Set" => self.make_error(
                msg,
                ERR_PROPERTY_READ_ONLY,
                "org.freedesktop.login1 properties are read-only",
            ),
            _ => self.make_error(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("Unknown Properties method: {member}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(
        serial: u32,
        path: &str,
        iface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(LOGIN1_SERVICE.to_string()),
            sender: Some(":1.42".to_string()),
            signature: signature.map(str::to_string),
            body,
        }
    }

    #[test]
    fn float_and_integer_brightness_conversion_and_clamping() {
        assert_eq!(float_to_brightness(0.0), 0);
        assert_eq!(float_to_brightness(0.5), 500);
        assert_eq!(float_to_brightness(0.753), 753);
        assert_eq!(float_to_brightness(1.0), 1000);
        assert_eq!(float_to_brightness(-0.25), 0);
        assert_eq!(float_to_brightness(1.75), 1000);
        assert_eq!(float_to_brightness(f32::NAN), 0);
        assert_eq!(float_to_brightness(f32::NEG_INFINITY), 0);
        assert_eq!(float_to_brightness(f32::INFINITY), 1000);

        assert!((brightness_to_float(0) - 0.0).abs() < 1e-6);
        assert!((brightness_to_float(500) - 0.5).abs() < 1e-6);
        assert!((brightness_to_float(1000) - 1.0).abs() < 1e-6);
        assert!((brightness_to_float(5000) - 1.0).abs() < 1e-6);

        assert_eq!(clamp_brightness(0), 0);
        assert_eq!(clamp_brightness(420), 420);
        assert_eq!(clamp_brightness(1000), 1000);
        assert_eq!(clamp_brightness(9999), 1000);
    }

    #[test]
    fn manager_get_session_pid_list_and_power_queries() {
        let backend = Arc::new(MockBrightnessBackend::new(600));
        let mut svc = BrightnessService::with_session_user(backend, 1000, "alice".to_string());

        // GetSession("1") and GetSession("auto") -> /org/freedesktop/login1/session/_31
        for id in ["", "1", "auto", "self"] {
            let mut w = DbusWriter::new_le();
            w.put_str(id);
            let replies = svc.handle_message(&call(
                1,
                LOGIN1_MANAGER_PATH,
                LOGIN1_MANAGER_IFACE,
                "GetSession",
                Some("s"),
                w.finish(),
            ));
            assert_eq!(replies.len(), 1);
            assert_eq!(replies[0].msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(replies[0].signature.as_deref(), Some("o"));
            let p = DbusReader::new(&replies[0].body, replies[0].endian)
                .get_str()
                .unwrap();
            assert_eq!(p, LOGIN1_SESSION_1_PATH);
        }

        // Unknown session -> NoSuchSession error
        let mut bad_w = DbusWriter::new_le();
        bad_w.put_str("999");
        let bad_rep = svc.handle_message(&call(
            2,
            LOGIN1_MANAGER_PATH,
            LOGIN1_MANAGER_IFACE,
            "GetSession",
            Some("s"),
            bad_w.finish(),
        ));
        assert_eq!(bad_rep[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(bad_rep[0].error_name.as_deref(), Some(ERR_NO_SUCH_SESSION));

        // GetSessionByPID(1234) -> /org/freedesktop/login1/session/_31
        let mut pid_w = DbusWriter::new_le();
        pid_w.put_u32(1234);
        let pid_rep = svc.handle_message(&call(
            3,
            LOGIN1_MANAGER_PATH,
            LOGIN1_MANAGER_IFACE,
            "GetSessionByPID",
            Some("u"),
            pid_w.finish(),
        ));
        assert_eq!(pid_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            DbusReader::new(&pid_rep[0].body, pid_rep[0].endian)
                .get_str()
                .unwrap(),
            LOGIN1_SESSION_1_PATH
        );

        // ListSessions() -> a(susso)
        let list_rep = svc.handle_message(&call(
            4,
            LOGIN1_MANAGER_PATH,
            LOGIN1_MANAGER_IFACE,
            "ListSessions",
            None,
            vec![],
        ));
        assert_eq!(list_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(list_rep[0].signature.as_deref(), Some("a(susso)"));
        let sessions = DbusReader::new(&list_rep[0].body, list_rep[0].endian)
            .read_array(8, |r| {
                r.align_to(8)?;
                Ok((
                    r.get_str()?,
                    r.get_u32()?,
                    r.get_str()?,
                    r.get_str()?,
                    r.get_str()?,
                ))
            })
            .unwrap();
        assert_eq!(
            sessions,
            vec![(
                "1".to_string(),
                1000u32,
                "alice".to_string(),
                "seat0".to_string(),
                LOGIN1_SESSION_1_PATH.to_string(),
            )]
        );

        // Power capabilities -> "no"
        for method in ["CanSuspend", "CanPowerOff", "CanReboot", "CanHibernate"] {
            let rep = svc.handle_message(&call(
                5,
                LOGIN1_MANAGER_PATH,
                LOGIN1_MANAGER_IFACE,
                method,
                None,
                vec![],
            ));
            assert_eq!(rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(
                DbusReader::new(&rep[0].body, rep[0].endian)
                    .get_str()
                    .unwrap(),
                "no"
            );
        }
    }

    #[test]
    fn session_set_brightness_clamping_and_validation() {
        let backend = Arc::new(MockBrightnessBackend::new(750));
        let mut svc = BrightnessService::new(Arc::clone(&backend));

        // Normal set on /session/auto
        let mut w = DbusWriter::new_le();
        w.put_str(BACKLIGHT_SUBSYSTEM);
        w.put_str(BACKLIGHT_DEVICE_NAME);
        w.put_u32(420);
        let raw_replies = svc
            .handle_raw(
                &call(
                    10,
                    LOGIN1_SESSION_AUTO_PATH,
                    LOGIN1_SESSION_IFACE,
                    "SetBrightness",
                    Some("ssu"),
                    w.finish(),
                )
                .encode(),
            )
            .unwrap();
        assert_eq!(raw_replies.len(), 1);
        let rep = DbusMessage::decode(&raw_replies[0]).unwrap();
        assert_eq!(rep.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(rep.reply_serial, Some(10));
        assert_eq!(backend.current(), 420);

        // Over-range value clamps to 1000 on /session/_31
        let mut w2 = DbusWriter::new_le();
        w2.put_str(BACKLIGHT_SUBSYSTEM);
        w2.put_str(BACKLIGHT_DEVICE_NAME);
        w2.put_u32(2500);
        let rep2 = svc.handle_message(&call(
            11,
            LOGIN1_SESSION_1_PATH,
            LOGIN1_SESSION_IFACE,
            "SetBrightness",
            Some("ssu"),
            w2.finish(),
        ));
        assert_eq!(rep2[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(backend.current(), MAX_BRIGHTNESS);
        assert_eq!(backend.history(), vec![420, 1000]);

        // Invalid subsystem returns InvalidArgs and does not touch backend
        let mut bad_sub = DbusWriter::new_le();
        bad_sub.put_str("leds");
        bad_sub.put_str("kbd_backlight");
        bad_sub.put_u32(50);
        let bad_rep = svc.handle_message(&call(
            12,
            LOGIN1_SESSION_AUTO_PATH,
            LOGIN1_SESSION_IFACE,
            "SetBrightness",
            Some("ssu"),
            bad_sub.finish(),
        ));
        assert_eq!(bad_rep[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(bad_rep[0].error_name.as_deref(), Some(ERR_INVALID_ARGS));
        assert_eq!(backend.current(), MAX_BRIGHTNESS);

        // Unknown device name returns InvalidArgs
        let mut bad_dev = DbusWriter::new_le();
        bad_dev.put_str(BACKLIGHT_SUBSYSTEM);
        bad_dev.put_str("intel_backlight");
        bad_dev.put_u32(50);
        let bad_dev_rep = svc.handle_message(&call(
            13,
            LOGIN1_SESSION_1_PATH,
            LOGIN1_SESSION_IFACE,
            "SetBrightness",
            Some("ssu"),
            bad_dev.finish(),
        ));
        assert_eq!(bad_dev_rep[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(bad_dev_rep[0].error_name.as_deref(), Some(ERR_INVALID_ARGS));

        // Backend error returns org.freedesktop.DBus.Error.Failed
        backend.set_forced_error(Some("panel offline".to_string()));
        let mut fail_w = DbusWriter::new_le();
        fail_w.put_str(BACKLIGHT_SUBSYSTEM);
        fail_w.put_str(BACKLIGHT_DEVICE_NAME);
        fail_w.put_u32(300);
        let fail_rep = svc.handle_message(&call(
            14,
            LOGIN1_SESSION_AUTO_PATH,
            LOGIN1_SESSION_IFACE,
            "SetBrightness",
            Some("ssu"),
            fail_w.finish(),
        ));
        assert_eq!(fail_rep[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(fail_rep[0].error_name.as_deref(), Some(ERR_FAILED));
    }

    #[test]
    fn properties_introspectable_and_peer_work_across_tree() {
        let backend = Arc::new(MockBrightnessBackend::default());
        let mut svc = BrightnessService::new(backend);

        // Peer.Ping & Peer.GetMachineId
        let ping = svc.handle_message(&call(
            20,
            LOGIN1_MANAGER_PATH,
            DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        ));
        assert_eq!(ping[0].msg_type, MSG_TYPE_METHOD_RETURN);

        let mid = svc.handle_message(&call(
            21,
            LOGIN1_SESSION_AUTO_PATH,
            DBUS_PEER_IFACE,
            "GetMachineId",
            None,
            vec![],
        ));
        assert_eq!(
            DbusReader::new(&mid[0].body, mid[0].endian)
                .get_str()
                .unwrap(),
            MACHINE_ID
        );

        // Introspectable on manager, session, and seat
        for (path, expected) in [
            (LOGIN1_MANAGER_PATH, "org.freedesktop.login1.Manager"),
            (LOGIN1_SESSION_AUTO_PATH, "SetBrightness"),
            (LOGIN1_SEAT_0_PATH, "org.freedesktop.login1.Seat"),
        ] {
            let rep = svc.handle_message(&call(
                22,
                path,
                DBUS_INTROSPECT_IFACE,
                "Introspect",
                None,
                vec![],
            ));
            assert_eq!(rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
            let xml = DbusReader::new(&rep[0].body, rep[0].endian)
                .get_str()
                .unwrap();
            assert!(xml.contains(expected), "{path} xml missing {expected}");
        }

        // Session Properties.Get (Id, Active, State, Type, Class, Seat)
        let mut get_seat = DbusWriter::new_le();
        get_seat.put_str(LOGIN1_SESSION_IFACE);
        get_seat.put_str("Seat");
        let seat_rep = svc.handle_message(&call(
            23,
            LOGIN1_SESSION_1_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            get_seat.finish(),
        ));
        assert_eq!(seat_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(seat_rep[0].signature.as_deref(), Some("v"));
        let mut sr = DbusReader::new(&seat_rep[0].body, seat_rep[0].endian);
        assert_eq!(sr.get_sig().unwrap(), "(so)");
        sr.align_to(8).unwrap();
        assert_eq!(sr.get_str().unwrap(), "seat0");
        assert_eq!(sr.get_str().unwrap(), LOGIN1_SEAT_0_PATH);

        // Session Properties.GetAll includes Id, Active, State, Type, Class, Seat
        let mut ga = DbusWriter::new_le();
        ga.put_str(LOGIN1_SESSION_IFACE);
        let ga_rep = svc.handle_message(&call(
            24,
            LOGIN1_SESSION_AUTO_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            ga.finish(),
        ));
        assert_eq!(ga_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(ga_rep[0].signature.as_deref(), Some("a{sv}"));
        for key in ["Id", "Active", "State", "Type", "Class", "Seat"] {
            assert!(
                ga_rep[0]
                    .body
                    .windows(key.len())
                    .any(|w| w == key.as_bytes()),
                "GetAll missing {key}"
            );
        }

        // Properties.Set returns PropertyReadOnly
        let mut set_w = DbusWriter::new_le();
        set_w.put_str(LOGIN1_SESSION_IFACE);
        set_w.put_str("Active");
        set_w.put_variant_bool(false);
        let set_rep = svc.handle_message(&call(
            25,
            LOGIN1_SESSION_1_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_w.finish(),
        ));
        assert_eq!(set_rep[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            set_rep[0].error_name.as_deref(),
            Some(ERR_PROPERTY_READ_ONLY)
        );
    }

    #[test]
    fn login1_dbus_inhibit_and_list_inhibitors_wire_format() {
        let brightness_backend = Arc::new(MockBrightnessBackend::default());
        let sleep_backend = Arc::new(sleep::MockSleepInhibitBackend::new());
        let mut svc = BrightnessService::with_session_user_and_sleep(
            brightness_backend,
            Arc::clone(&sleep_backend),
            1000,
            "alice".to_string(),
        );

        // Call Inhibit("sleep:idle", "PowerDevil", "Presentation", "block")
        let mut w = DbusWriter::new_le();
        w.put_str("sleep:idle");
        w.put_str("PowerDevil");
        w.put_str("Presentation");
        w.put_str("block");
        let replies = svc.handle_message_with_fds(&call(
            30,
            LOGIN1_MANAGER_PATH,
            LOGIN1_MANAGER_IFACE,
            "Inhibit",
            Some("ssss"),
            w.finish(),
        ));
        // Reply 0: MethodReturn ("h", fd index 0) + 1 pipe write FD; Reply 1: PropertiesChanged
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0].message.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(replies[0].message.reply_serial, Some(30));
        assert_eq!(replies[0].message.signature.as_deref(), Some("h"));
        assert_eq!(replies[0].fds.len(), 1);
        assert_eq!(
            DbusReader::new(&replies[0].message.body, replies[0].message.endian)
                .get_u32()
                .unwrap(),
            0
        );
        assert_eq!(replies[1].message.msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(
            replies[1].message.member.as_deref(),
            Some("PropertiesChanged")
        );
        assert!(sleep_backend.has_active(sleep::SleepInhibitKind::SystemSleep));
        assert!(sleep_backend.has_active(sleep::SleepInhibitKind::DisplayIdle));

        let write_fd = replies.into_iter().next().unwrap().fds.pop().unwrap();

        // Call ListInhibitors() -> a(ssssuu)
        let list_rep = svc.handle_message(&call(
            31,
            LOGIN1_MANAGER_PATH,
            LOGIN1_MANAGER_IFACE,
            "ListInhibitors",
            None,
            vec![],
        ));
        assert_eq!(list_rep.len(), 1);
        assert_eq!(list_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(list_rep[0].signature.as_deref(), Some("a(ssssuu)"));
        let inhibitors = DbusReader::new(&list_rep[0].body, list_rep[0].endian)
            .read_array(8, |r| {
                r.align_to(8)?;
                Ok((
                    r.get_str()?,
                    r.get_str()?,
                    r.get_str()?,
                    r.get_str()?,
                    r.get_u32()?,
                    r.get_u32()?,
                ))
            })
            .unwrap();
        assert_eq!(
            inhibitors,
            vec![(
                "sleep:idle".to_string(),
                "PowerDevil".to_string(),
                "Presentation".to_string(),
                "block".to_string(),
                1000u32,
                0u32,
            )]
        );

        // Call Properties.Get("org.freedesktop.login1.Manager", "BlockInhibited") -> "sleep:idle"
        let mut get_w = DbusWriter::new_le();
        get_w.put_str(LOGIN1_MANAGER_IFACE);
        get_w.put_str("BlockInhibited");
        let prop_rep = svc.handle_message(&call(
            32,
            LOGIN1_MANAGER_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            get_w.finish(),
        ));
        assert_eq!(prop_rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let mut pr = DbusReader::new(&prop_rep[0].body, prop_rep[0].endian);
        assert_eq!(pr.get_sig().unwrap(), "s");
        assert_eq!(pr.get_str().unwrap(), "sleep:idle");

        // Drop the returned FD -> reap emits PropertiesChanged("BlockInhibited" = "") and releases assertions.
        drop(write_fd);
        let signals = svc.reap_closed_inhibitors();
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(sleep_backend.active_count(), 0);

        let mut get_w2 = DbusWriter::new_le();
        get_w2.put_str(LOGIN1_MANAGER_IFACE);
        get_w2.put_str("BlockInhibited");
        let prop_rep2 = svc.handle_message(&call(
            33,
            LOGIN1_MANAGER_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            get_w2.finish(),
        ));
        let mut pr2 = DbusReader::new(&prop_rep2[0].body, prop_rep2[0].endian);
        assert_eq!(pr2.get_sig().unwrap(), "s");
        assert_eq!(pr2.get_str().unwrap(), "");
    }

    #[test]
    fn host_power_dbus_capabilities_denied_by_default_and_allowed_when_opted_in() {
        let brightness_backend = Arc::new(MockBrightnessBackend::default());
        let power_backend = Arc::new(sleep::MockHostPowerBackend::new());

        // 1. Windowed default (disabled): Can* return "no", PowerOff/Reboot/Suspend return AccessDenied.
        let mut denied_svc = BrightnessService::with_session_user(
            Arc::clone(&brightness_backend),
            1000,
            "alice".to_string(),
        )
        .with_host_power(
            sleep::HostPowerPolicy::from_env_values(None, None),
            Arc::clone(&power_backend) as Arc<dyn sleep::HostPowerBackend>,
        );

        for method in [
            "CanPowerOff",
            "CanReboot",
            "CanSuspend",
            "CanHibernate",
            "CanHybridSleep",
        ] {
            let rep = denied_svc.handle_message(&call(
                40,
                LOGIN1_MANAGER_PATH,
                LOGIN1_MANAGER_IFACE,
                method,
                None,
                vec![],
            ));
            assert_eq!(rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(
                DbusReader::new(&rep[0].body, rep[0].endian)
                    .get_str()
                    .unwrap(),
                "no",
                "{method} must be 'no' in windowed mode"
            );
        }

        for method in ["PowerOff", "Reboot", "Suspend"] {
            let mut w = DbusWriter::new_le();
            w.put_bool(true);
            let rep = denied_svc.handle_message(&call(
                41,
                LOGIN1_MANAGER_PATH,
                LOGIN1_MANAGER_IFACE,
                method,
                Some("b"),
                w.finish(),
            ));
            assert_eq!(rep[0].msg_type, MSG_TYPE_ERROR);
            assert_eq!(rep[0].error_name.as_deref(), Some(ERR_ACCESS_DENIED));
            let msg_text = DbusReader::new(&rep[0].body, rep[0].endian)
                .get_str()
                .unwrap();
            assert!(
                msg_text.contains("WC_ALLOW_HOST_POWER=1"),
                "unexpected error text: {msg_text}"
            );
        }
        assert!(power_backend.executed_actions().is_empty());

        // 2. Explicit WC_ALLOW_HOST_POWER=0 overrides WC_MAC_SOLE_WM=1 -> still denied!
        denied_svc.set_host_power_policy(sleep::HostPowerPolicy::from_env_values(
            Some("0"),
            Some("1"),
        ));
        let can_rep = denied_svc.handle_message(&call(
            42,
            LOGIN1_MANAGER_PATH,
            LOGIN1_MANAGER_IFACE,
            "CanPowerOff",
            None,
            vec![],
        ));
        assert_eq!(
            DbusReader::new(&can_rep[0].body, can_rep[0].endian)
                .get_str()
                .unwrap(),
            "no"
        );

        // 3. Opt-in via WC_ALLOW_HOST_POWER=1 or WC_MAC_SOLE_WM=1 -> Can* return "yes",
        //    CanHibernate/CanHybridSleep stay "no", and PowerOff/Reboot/Suspend invoke backend.
        for policy in [
            sleep::HostPowerPolicy::from_env_values(Some("1"), None),
            sleep::HostPowerPolicy::from_env_values(None, Some("1")),
        ] {
            let power_mock = Arc::new(sleep::MockHostPowerBackend::new());
            let mut allowed_svc = BrightnessService::with_session_user(
                Arc::clone(&brightness_backend),
                1000,
                "alice".to_string(),
            )
            .with_host_power(
                policy,
                Arc::clone(&power_mock) as Arc<dyn sleep::HostPowerBackend>,
            );

            for method in ["CanPowerOff", "CanReboot", "CanSuspend"] {
                let rep = allowed_svc.handle_message(&call(
                    50,
                    LOGIN1_MANAGER_PATH,
                    LOGIN1_MANAGER_IFACE,
                    method,
                    None,
                    vec![],
                ));
                assert_eq!(
                    DbusReader::new(&rep[0].body, rep[0].endian)
                        .get_str()
                        .unwrap(),
                    "yes",
                    "{method} must be 'yes' when host power is allowed"
                );
            }
            for method in ["CanHibernate", "CanHybridSleep"] {
                let rep = allowed_svc.handle_message(&call(
                    51,
                    LOGIN1_MANAGER_PATH,
                    LOGIN1_MANAGER_IFACE,
                    method,
                    None,
                    vec![],
                ));
                assert_eq!(
                    DbusReader::new(&rep[0].body, rep[0].endian)
                        .get_str()
                        .unwrap(),
                    "no"
                );
            }

            for method in ["Suspend", "Reboot", "PowerOff"] {
                let mut w = DbusWriter::new_le();
                w.put_bool(false);
                let rep = allowed_svc.handle_message(&call(
                    52,
                    LOGIN1_MANAGER_PATH,
                    LOGIN1_MANAGER_IFACE,
                    method,
                    Some("b"),
                    w.finish(),
                ));
                assert_eq!(rep[0].msg_type, MSG_TYPE_METHOD_RETURN);
            }
            assert_eq!(
                power_mock.executed_actions(),
                vec![
                    sleep::HostPowerAction::Suspend,
                    sleep::HostPowerAction::Reboot,
                    sleep::HostPowerAction::PowerOff,
                ]
            );
        }

        // 4. Introspection XML advertises CanPowerOff/CanReboot/CanSuspend and PowerOff/Reboot/Suspend.
        let intro_rep = denied_svc.handle_message(&call(
            60,
            LOGIN1_MANAGER_PATH,
            DBUS_INTROSPECT_IFACE,
            "Introspect",
            None,
            vec![],
        ));
        let xml = DbusReader::new(&intro_rep[0].body, intro_rep[0].endian)
            .get_str()
            .unwrap();
        for method in [
            "CanPowerOff",
            "CanReboot",
            "CanSuspend",
            "PowerOff",
            "Reboot",
            "Suspend",
        ] {
            assert!(
                xml.contains(&format!(r#"<method name="{method}""#)),
                "login1 Manager introspection missing {method}"
            );
        }
    }
}
