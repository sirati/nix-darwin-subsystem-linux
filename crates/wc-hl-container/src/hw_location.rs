//! Native macOS Location Services (`CoreLocation`) -> Linux `org.freedesktop.GeoClue2` D-Bus bridge.
//!
//! Architecture:
//! - Platform-neutral types ([`LocationFix`], [`LocationEvent`], [`LocationError`],
//!   [`LocationBackend`]) plus [`MockLocationBackend`] for deterministic unit tests on Linux
//!   and headless hosts.
//! - macOS backend (`#[cfg(target_os = "macos")]` [`macos::MacOsLocationBackend`]) dynamically
//!   loading `/System/Library/Frameworks/CoreLocation.framework/CoreLocation` via `dlopen` with
//!   a lazy `CFRunLoop` thread that sleeps at 0% idle CPU when inactive.
//! - Pure-Rust `org.freedesktop.GeoClue2` D-Bus v1 binary protocol service ([`GeoClue2Service`])
//!   implementing `org.freedesktop.GeoClue2.Manager`, `org.freedesktop.GeoClue2.Client`,
//!   `org.freedesktop.GeoClue2.Location`, `org.freedesktop.DBus.Properties`,
//!   `org.freedesktop.DBus.Introspectable`, `org.freedesktop.DBus.Peer`, and
//!   `org.freedesktop.DBus.NameOwnerChanged` disconnect cleanup.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

pub use crate::hw_wifi::{
    DbusEndian, DbusMessage, DbusReader, DbusVal, DbusWriter, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL,
    MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL, error_reply_for_raw_call,
};

pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

// ------------------------------------------------------ GeoClue2 constants ---

pub const GEOCLUE_SERVICE: &str = "org.freedesktop.GeoClue2";
pub const GEOCLUE_ROOT_PATH: &str = "/";
pub const GEOCLUE_ORG_PATH: &str = "/org";
pub const GEOCLUE_FREEDESKTOP_PATH: &str = "/org/freedesktop";
pub const GEOCLUE_BASE_PATH: &str = "/org/freedesktop/GeoClue2";
pub const GEOCLUE_MANAGER_PATH: &str = "/org/freedesktop/GeoClue2/Manager";
pub const GEOCLUE_CLIENT_PARENT_PATH: &str = "/org/freedesktop/GeoClue2/Client";
pub const GEOCLUE_CLIENT_PREFIX: &str = "/org/freedesktop/GeoClue2/Client/";
pub const GEOCLUE_LOCATION_PARENT_PATH: &str = "/org/freedesktop/GeoClue2/Location";
pub const GEOCLUE_LOCATION_PREFIX: &str = "/org/freedesktop/GeoClue2/Location/";

pub const GEOCLUE_MANAGER_IFACE: &str = "org.freedesktop.GeoClue2.Manager";
pub const GEOCLUE_CLIENT_IFACE: &str = "org.freedesktop.GeoClue2.Client";
pub const GEOCLUE_LOCATION_IFACE: &str = "org.freedesktop.GeoClue2.Location";

pub const DBUS_IFACE: &str = "org.freedesktop.DBus";
pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

/// Match rule for receiving client disconnect notifications so orphaned clients
/// are stopped and deleted (stopping host location updates when active count drops to 0).
pub const DBUS_NAME_OWNER_CHANGED_MATCH: &str =
    "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged'";

// GClueAccuracyLevel
pub const GCLUE_ACCURACY_LEVEL_NONE: u32 = 0;
pub const GCLUE_ACCURACY_LEVEL_COUNTRY: u32 = 1;
pub const GCLUE_ACCURACY_LEVEL_CITY: u32 = 4;
pub const GCLUE_ACCURACY_LEVEL_NEIGHBORHOOD: u32 = 5;
pub const GCLUE_ACCURACY_LEVEL_STREET: u32 = 6;
pub const GCLUE_ACCURACY_LEVEL_EXACT: u32 = 8;

// Standard D-Bus error names
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";
const ERR_FAILED: &str = "org.freedesktop.DBus.Error.Failed";
const ERR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";
const MAX_RETAINED_LOCATIONS: usize = 64;

// -------------------------------------------------- Platform-neutral types ---

/// Single geographic position fix exposed as `org.freedesktop.GeoClue2.Location`.
#[derive(Clone, Debug, PartialEq)]
pub struct LocationFix {
    pub latitude: f64,
    pub longitude: f64,
    pub accuracy_m: f64,
    pub altitude_m: f64,
    pub speed_mps: f64,
    pub heading_deg: f64,
    pub description: String,
    pub timestamp_sec: u64,
    pub timestamp_usec: u64,
}

impl Default for LocationFix {
    fn default() -> Self {
        Self {
            latitude: 0.0,
            longitude: 0.0,
            accuracy_m: 0.0,
            altitude_m: -f64::MAX,
            speed_mps: -1.0,
            heading_deg: -1.0,
            description: String::new(),
            timestamp_sec: 0,
            timestamp_usec: 0,
        }
    }
}

/// Asynchronous location event pushed into the D-Bus service loop.
#[derive(Clone, Debug, PartialEq)]
pub enum LocationEvent {
    FixUpdated(LocationFix),
}

/// Errors returned by a [`LocationBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocationError {
    Unsupported(String),
    PermissionDenied(String),
    Backend(String),
}

impl LocationError {
    pub const fn dbus_error_name(&self) -> &'static str {
        match self {
            Self::PermissionDenied(_) => ERR_ACCESS_DENIED,
            Self::Unsupported(_) | Self::Backend(_) => ERR_FAILED,
        }
    }
}

impl fmt::Display for LocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(s) => write!(f, "location services unsupported: {s}"),
            Self::PermissionDenied(s) => write!(f, "location permission denied: {s}"),
            Self::Backend(s) => write!(f, "location backend error: {s}"),
        }
    }
}

impl std::error::Error for LocationError {}

/// Platform-neutral host location provider trait.
pub trait LocationBackend: Send + Sync + 'static {
    /// Returns true when the host location backend is supported and usable.
    fn is_available(&self) -> bool;

    /// Human-readable authorization state (`"authorized"`, `"not_determined"`, `"denied"`, etc.).
    fn authorization_status_label(&self) -> String {
        if self.is_available() {
            "authorized".to_string()
        } else {
            "unavailable".to_string()
        }
    }

    /// Trigger a non-blocking OS location authorization prompt if needed.
    fn request_authorization(&self) -> Result<(), LocationError> {
        Ok(())
    }

    /// Start delivering asynchronous [`LocationEvent`] updates to `tx` while >=1 client is active.
    fn start_updates(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), LocationError>;

    /// Stop background location updates (must achieve 0% idle CPU when inactive).
    fn stop_updates(&self);

    /// Return the most recent cached fix if one already exists.
    fn cached_fix(&self) -> Option<LocationFix> {
        None
    }
}

// -------------------------------------------------- Linux / test mock backend ---

struct MockLocationInner {
    available: bool,
    cached_fix: Option<LocationFix>,
    tx: Option<mpsc::Sender<LocationEvent>>,
}

/// Deterministic in-memory location backend for Linux and unit tests.
pub struct MockLocationBackend {
    inner: Mutex<MockLocationInner>,
    updating: AtomicBool,
    start_count: AtomicUsize,
    stop_count: AtomicUsize,
    auth_requests: AtomicUsize,
}

impl Default for MockLocationBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockLocationBackend {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MockLocationInner {
                available: true,
                cached_fix: None,
                tx: None,
            }),
            updating: AtomicBool::new(false),
            start_count: AtomicUsize::new(0),
            stop_count: AtomicUsize::new(0),
            auth_requests: AtomicUsize::new(0),
        }
    }

    pub fn with_sample_fix() -> Self {
        let fix = LocationFix {
            latitude: 37.3346,
            longitude: -122.0090,
            accuracy_m: 15.0,
            altitude_m: 22.5,
            speed_mps: 0.0,
            heading_deg: -1.0,
            description: "Cupertino".to_string(),
            timestamp_sec: 1_700_000_000,
            timestamp_usec: 123_456,
        };
        let backend = Self::new();
        backend.inner.lock().unwrap_or_else(|e| e.into_inner()).cached_fix = Some(fix);
        backend
    }

    pub fn unavailable() -> Self {
        let backend = Self::new();
        backend.inner.lock().unwrap_or_else(|e| e.into_inner()).available = false;
        backend
    }

    pub fn set_available(&self, available: bool) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).available = available;
    }

    pub fn inject_fix(&self, fix: LocationFix) {
        let tx = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.cached_fix = Some(fix.clone());
            g.tx.clone()
        };
        if let Some(tx) = tx {
            let _ = tx.send(LocationEvent::FixUpdated(fix));
        }
    }

    pub fn is_updating(&self) -> bool {
        self.updating.load(Ordering::SeqCst)
    }

    pub fn start_count(&self) -> usize {
        self.start_count.load(Ordering::SeqCst)
    }

    pub fn stop_count(&self) -> usize {
        self.stop_count.load(Ordering::SeqCst)
    }

    pub fn auth_request_count(&self) -> usize {
        self.auth_requests.load(Ordering::SeqCst)
    }
}

impl LocationBackend for MockLocationBackend {
    fn is_available(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).available
    }

    fn request_authorization(&self) -> Result<(), LocationError> {
        if !self.is_available() {
            return Err(LocationError::Unsupported(
                "mock location backend unavailable".to_string(),
            ));
        }
        self.auth_requests.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn start_updates(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), LocationError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.available {
            return Err(LocationError::Unsupported(
                "mock location backend unavailable".to_string(),
            ));
        }
        g.tx = Some(tx);
        self.updating.store(true, Ordering::SeqCst);
        self.start_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn stop_updates(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tx = None;
        if self.updating.swap(false, Ordering::SeqCst) {
            self.stop_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn cached_fix(&self) -> Option<LocationFix> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cached_fix
            .clone()
    }
}

// ----------------------------------------- macOS CoreLocation backend ---

#[cfg(target_os = "macos")]
pub mod macos {
    //! Native macOS `CoreLocation` backend dynamically loaded via `dlopen`.
    //!
    //! Uses a lazily spawned `CFRunLoop` thread with a `CFRunLoopSource` command wake
    //! mechanism so idle CPU is 0% when no clients are active.

    use super::*;
    use std::collections::VecDeque;
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::ptr;
    use std::sync::OnceLock;
    use std::thread;

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;

    // CLAuthorizationStatus values on macOS
    const CL_AUTH_NOT_DETERMINED: i32 = 0;
    const CL_AUTH_RESTRICTED: i32 = 1;
    const CL_AUTH_DENIED: i32 = 2;
    const CL_AUTH_AUTHORIZED_ALWAYS: i32 = 3;
    const CL_AUTH_AUTHORIZED_WHEN_IN_USE: i32 = 4;

    // kCLLocationAccuracyHundredMeters (fast Wi-Fi positioning on macOS)
    const K_CL_LOCATION_ACCURACY_HUNDRED_METERS: f64 = 100.0;

    // NSApplicationActivationPolicyAccessory = 1 (UIElement helper, no Dock icon)
    const NS_APP_ACTIVATION_POLICY_ACCESSORY: isize = 1;

    // OBJC_ASSOCIATION_ASSIGN
    const OBJC_ASSOCIATION_ASSIGN: usize = 0;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    type CFStringRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct CLLocationCoordinate2D {
        latitude: f64,
        longitude: f64,
    }

    #[repr(C)]
    struct CFRunLoopSourceContext {
        version: isize,
        info: *mut c_void,
        retain: Option<extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<extern "C" fn(*const c_void)>,
        copy_description: Option<extern "C" fn(*const c_void) -> CFStringRef>,
        equal: Option<extern "C" fn(*const c_void, *const c_void) -> u8>,
        hash: Option<extern "C" fn(*const c_void) -> usize>,
        schedule: Option<extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        cancel: Option<extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        perform: Option<extern "C" fn(*mut c_void)>,
    }

    unsafe fn open_lib(path: &CStr) -> *mut c_void {
        // SAFETY: Caller passes a static NUL-terminated system framework path.
        unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) }
    }

    unsafe fn sym<T>(handle: *mut c_void, name: &CStr) -> Option<T> {
        // SAFETY: Handle remains loaded for process lifetime and `name` is NUL-terminated.
        let p = unsafe { dlsym(handle, name.as_ptr()) };
        if p.is_null() {
            None
        } else {
            // SAFETY: Caller supplies the exact matching C function pointer type.
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }
    }

    struct CoreLocationApi {
        _objc: *mut c_void,
        _foundation: *mut c_void,
        _corelocation: *mut c_void,
        _cf: *mut c_void,
        _appkit: *mut c_void,
        objc_get_class: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        objc_allocate_class_pair:
            unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> *mut c_void,
        objc_register_class_pair: unsafe extern "C" fn(*mut c_void),
        class_add_method:
            unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void, *const c_char) -> i8,
        objc_set_associated_object:
            unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void, usize),
        objc_get_associated_object:
            unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void,
        sel_register_name: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        objc_msg_send: *mut c_void,
        // CoreFoundation
        cf_release: unsafe extern "C" fn(*const c_void),
        cf_run_loop_get_current: unsafe extern "C" fn() -> CFRunLoopRef,
        cf_run_loop_get_main: unsafe extern "C" fn() -> CFRunLoopRef,
        cf_run_loop_add_source:
            unsafe extern "C" fn(CFRunLoopRef, CFRunLoopSourceRef, CFStringRef),
        cf_run_loop_remove_source:
            unsafe extern "C" fn(CFRunLoopRef, CFRunLoopSourceRef, CFStringRef),
        cf_run_loop_run: unsafe extern "C" fn(),
        cf_run_loop_stop: unsafe extern "C" fn(CFRunLoopRef),
        cf_run_loop_wake_up: unsafe extern "C" fn(CFRunLoopRef),
        cf_run_loop_source_create: unsafe extern "C" fn(
            *const c_void,
            isize,
            *mut CFRunLoopSourceContext,
        ) -> CFRunLoopSourceRef,
        cf_run_loop_source_signal: unsafe extern "C" fn(CFRunLoopSourceRef),
        k_cf_run_loop_default_mode: CFStringRef,
        k_cf_run_loop_common_modes: CFStringRef,
    }

    // SAFETY: Function pointers and framework handles are immutable for process lifetime.
    unsafe impl Send for CoreLocationApi {}
    // SAFETY: Shared reads access only immutable function pointers.
    unsafe impl Sync for CoreLocationApi {}

    static CL_API: OnceLock<Option<Arc<CoreLocationApi>>> = OnceLock::new();
    static DELEGATE_CLS: OnceLock<usize> = OnceLock::new();
    static DELEGATE_CTX_KEY: u8 = 0;

    impl CoreLocationApi {
        fn shared() -> Option<Arc<Self>> {
            CL_API
                .get_or_init(|| Self::load().map(Arc::new))
                .as_ref()
                .map(Arc::clone)
        }

        fn load() -> Option<Self> {
            // SAFETY: Only system frameworks are opened and kept loaded for process lifetime.
            unsafe {
                let objc = open_lib(c"/usr/lib/libobjc.A.dylib");
                let foundation =
                    open_lib(c"/System/Library/Frameworks/Foundation.framework/Foundation");
                let corelocation = open_lib(
                    c"/System/Library/Frameworks/CoreLocation.framework/CoreLocation",
                );
                let cf = open_lib(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                );
                let appkit = open_lib(c"/System/Library/Frameworks/AppKit.framework/AppKit");
                if objc.is_null() || foundation.is_null() || corelocation.is_null() || cf.is_null() {
                    return None;
                }
                let objc_msg_send = dlsym(objc, c"objc_msgSend".as_ptr());
                if objc_msg_send.is_null() {
                    return None;
                }
                let mode_sym: *const CFStringRef =
                    dlsym(cf, c"kCFRunLoopDefaultMode".as_ptr()).cast();
                let common_sym: *const CFStringRef =
                    dlsym(cf, c"kCFRunLoopCommonModes".as_ptr()).cast();
                if mode_sym.is_null() || common_sym.is_null() {
                    return None;
                }
                Some(Self {
                    _objc: objc,
                    _foundation: foundation,
                    _corelocation: corelocation,
                    _cf: cf,
                    _appkit: appkit,
                    objc_get_class: sym(objc, c"objc_getClass")?,
                    objc_allocate_class_pair: sym(objc, c"objc_allocateClassPair")?,
                    objc_register_class_pair: sym(objc, c"objc_registerClassPair")?,
                    class_add_method: sym(objc, c"class_addMethod")?,
                    objc_set_associated_object: sym(objc, c"objc_setAssociatedObject")?,
                    objc_get_associated_object: sym(objc, c"objc_getAssociatedObject")?,
                    sel_register_name: sym(objc, c"sel_registerName")?,
                    objc_msg_send,
                    cf_release: sym(cf, c"CFRelease")?,
                    cf_run_loop_get_current: sym(cf, c"CFRunLoopGetCurrent")?,
                    cf_run_loop_get_main: sym(cf, c"CFRunLoopGetMain")?,
                    cf_run_loop_add_source: sym(cf, c"CFRunLoopAddSource")?,
                    cf_run_loop_remove_source: sym(cf, c"CFRunLoopRemoveSource")?,
                    cf_run_loop_run: sym(cf, c"CFRunLoopRun")?,
                    cf_run_loop_stop: sym(cf, c"CFRunLoopStop")?,
                    cf_run_loop_wake_up: sym(cf, c"CFRunLoopWakeUp")?,
                    cf_run_loop_source_create: sym(cf, c"CFRunLoopSourceCreate")?,
                    cf_run_loop_source_signal: sym(cf, c"CFRunLoopSourceSignal")?,
                    k_cf_run_loop_default_mode: *mode_sym,
                    k_cf_run_loop_common_modes: *common_sym,
                })
            }
        }

        unsafe fn msg0_ptr(&self, obj: *mut c_void, sel: &CStr) -> *mut c_void {
            // SAFETY: Caller supplies a live ObjC receiver and zero-arg selector returning an object.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_void(&self, obj: *mut c_void, sel: &CStr) {
            // SAFETY: Caller supplies a live ObjC receiver and zero-arg void selector.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()));
            }
        }

        unsafe fn msg0_i32(&self, obj: *mut c_void, sel: &CStr) -> i32 {
            // SAFETY: Caller supplies a live ObjC receiver and zero-arg selector returning int32.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_isize(&self, obj: *mut c_void, sel: &CStr) -> isize {
            // SAFETY: Caller supplies a live ObjC receiver and zero-arg selector returning NSInteger.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_bool(&self, obj: *mut c_void, sel: &CStr) -> bool {
            // SAFETY: Caller supplies a live ObjC receiver and zero-arg selector returning BOOL.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr())) != 0
            }
        }

        unsafe fn msg1_isize_bool(&self, obj: *mut c_void, sel: &CStr, arg: isize) -> bool {
            // SAFETY: Caller supplies a live ObjC receiver and 1-NSInteger-arg BOOL selector.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), arg) != 0
            }
        }

        unsafe fn responds_to_selector(&self, obj: *mut c_void, target_sel: &CStr) -> bool {
            // SAFETY: Caller supplies a live ObjC receiver and static selector name.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(
                    obj,
                    (self.sel_register_name)(c"respondsToSelector:".as_ptr()),
                    (self.sel_register_name)(target_sel.as_ptr()),
                ) != 0
            }
        }

        unsafe fn msg0_f64(&self, obj: *mut c_void, sel: &CStr) -> f64 {
            // SAFETY: Caller supplies a live ObjC receiver and zero-arg selector returning double.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_coord(&self, obj: *mut c_void, sel: &CStr) -> CLLocationCoordinate2D {
            // SAFETY: CLLocationCoordinate2D is two f64s returned in registers on arm64 and x86_64.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> CLLocationCoordinate2D =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg1_ptr_void(&self, obj: *mut c_void, sel: &CStr, arg: *mut c_void) {
            // SAFETY: Caller supplies a live ObjC receiver and 1-pointer-arg void selector.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), arg);
            }
        }

        unsafe fn msg1_f64_void(&self, obj: *mut c_void, sel: &CStr, arg: f64) {
            // SAFETY: Caller supplies a live ObjC receiver and 1-double-arg void selector.
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void, f64) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()), arg);
            }
        }

        unsafe fn ns_string_to_rust(&self, obj: *mut c_void) -> Option<String> {
            if obj.is_null() {
                return None;
            }
            // SAFETY: Caller lends an NSString and UTF8String is copied immediately.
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

        unsafe fn parse_cl_location(&self, loc: *mut c_void) -> Option<LocationFix> {
            if loc.is_null() {
                return None;
            }
            // SAFETY: `loc` is a live CLLocation instance in the current autorelease pool.
            unsafe {
                let h_acc = self.msg0_f64(loc, c"horizontalAccuracy");
                if !h_acc.is_finite() || h_acc < 0.0 {
                    return None;
                }
                let coord = self.msg0_coord(loc, c"coordinate");
                if !coord.latitude.is_finite() || !coord.longitude.is_finite() {
                    return None;
                }
                let v_acc = self.msg0_f64(loc, c"verticalAccuracy");
                let altitude_m = if v_acc.is_finite() && v_acc >= 0.0 {
                    let alt = self.msg0_f64(loc, c"altitude");
                    if alt.is_finite() { alt } else { -f64::MAX }
                } else {
                    -f64::MAX
                };
                let raw_speed = self.msg0_f64(loc, c"speed");
                let speed_mps = if raw_speed.is_finite() && raw_speed >= 0.0 {
                    raw_speed
                } else {
                    -1.0
                };
                let raw_course = self.msg0_f64(loc, c"course");
                let heading_deg = if raw_course.is_finite() && raw_course >= 0.0 {
                    raw_course
                } else {
                    -1.0
                };
                let ts_obj = self.msg0_ptr(loc, c"timestamp");
                let (timestamp_sec, timestamp_usec) = if !ts_obj.is_null() {
                    let secs = self.msg0_f64(ts_obj, c"timeIntervalSince1970");
                    if secs.is_finite() && secs >= 0.0 {
                        let whole = secs.trunc() as u64;
                        let frac = ((secs - secs.trunc()) * 1_000_000.0).round() as u64;
                        (whole, frac.min(999_999))
                    } else {
                        (0, 0)
                    }
                } else {
                    (0, 0)
                };
                Some(LocationFix {
                    latitude: coord.latitude,
                    longitude: coord.longitude,
                    accuracy_m: h_acc,
                    altitude_m,
                    speed_mps,
                    heading_deg,
                    description: "macOS CoreLocation".to_string(),
                    timestamp_sec,
                    timestamp_usec,
                })
            }
        }
    }

    /// Return `NSBundle.mainBundle.bundleIdentifier` when running inside a macOS `.app` bundle.
    pub fn bundle_identifier() -> Option<String> {
        let api = CoreLocationApi::shared()?;
        // SAFETY: NSBundle.mainBundle is safe to query on any thread.
        objc2::rc::autoreleasepool(|_| unsafe {
            let cls = (api.objc_get_class)(c"NSBundle".as_ptr());
            if cls.is_null() {
                return None;
            }
            let main_bundle = api.msg0_ptr(cls, c"mainBundle");
            if main_bundle.is_null() {
                return None;
            }
            let ident = api.msg0_ptr(main_bundle, c"bundleIdentifier");
            api.ns_string_to_rust(ident).filter(|s| !s.trim().is_empty())
        })
    }

    /// Initialize `NSApplication.sharedApplication` in accessory (LSUIElement) mode on the main thread.
    pub fn init_macos_accessory_app() {
        let Some(api) = CoreLocationApi::shared() else {
            return;
        };
        // SAFETY: Called on the main thread of the macOS helper `.app`.
        objc2::rc::autoreleasepool(|_| unsafe {
            let cls = (api.objc_get_class)(c"NSApplication".as_ptr());
            if cls.is_null() {
                return;
            }
            let app = api.msg0_ptr(cls, c"sharedApplication");
            if !app.is_null() {
                let _ = api.msg1_isize_bool(
                    app,
                    c"setActivationPolicy:",
                    NS_APP_ACTIVATION_POLICY_ACCESSORY,
                );
            }
        });
    }

    /// Run `CFRunLoopGetMain()` on the main thread at 0% idle CPU until [`stop_main_runloop`] is called.
    pub fn run_main_runloop() {
        if let Some(api) = CoreLocationApi::shared() {
            // SAFETY: Invoked on the main thread after attaching the CoreLocation runloop source.
            unsafe {
                (api.cf_run_loop_run)();
            }
        }
    }

    /// Stop `CFRunLoopGetMain()` from any thread so `wc-macos-hw-helper` exits cleanly.
    pub fn stop_main_runloop() {
        if let Some(api) = CoreLocationApi::shared() {
            // SAFETY: `CFRunLoopGetMain`, `CFRunLoopStop`, and `CFRunLoopWakeUp` are thread-safe.
            unsafe {
                let main_rl = (api.cf_run_loop_get_main)();
                if !main_rl.is_null() {
                    (api.cf_run_loop_stop)(main_rl);
                    (api.cf_run_loop_wake_up)(main_rl);
                }
            }
        }
    }

    fn auth_status_to_label(status: i32) -> &'static str {
        match status {
            CL_AUTH_NOT_DETERMINED => "not_determined",
            CL_AUTH_RESTRICTED => "restricted",
            CL_AUTH_DENIED => "denied",
            CL_AUTH_AUTHORIZED_ALWAYS => "authorized_always",
            CL_AUTH_AUTHORIZED_WHEN_IN_USE => "authorized_when_in_use",
            _ => "unknown",
        }
    }

    enum LocationCmd {
        RequestAuth,
        StartUpdates,
        StopUpdates,
        Shutdown,
    }

    struct SharedLocationState {
        cached_fix: Option<LocationFix>,
        tx: Option<mpsc::Sender<LocationEvent>>,
        updates_active: bool,
        auth_status: i32,
        commands: VecDeque<LocationCmd>,
        first_fix_logged: bool,
        last_error_logged: Option<(String, isize)>,
        last_auth_logged: Option<i32>,
    }

    struct RunLoopCtx {
        api: Arc<CoreLocationApi>,
        shared: Arc<Mutex<SharedLocationState>>,
        manager: *mut c_void,
        runloop: CFRunLoopRef,
    }

    fn emit_fix(shared: &Arc<Mutex<SharedLocationState>>, fix: LocationFix, source_tag: &str) {
        let (tx, log_first) = {
            let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
            g.cached_fix = Some(fix.clone());
            let first = !g.first_fix_logged;
            if first {
                g.first_fix_logged = true;
            }
            (g.tx.clone(), first)
        };
        if log_first {
            eprintln!(
                "wc-corelocation: first fix ({source_tag}) lat={:.2} lon={:.2} acc={:.1}m",
                fix.latitude, fix.longitude, fix.accuracy_m
            );
        }
        if let Some(tx) = tx {
            let _ = tx.send(LocationEvent::FixUpdated(fix));
        }
    }

    extern "C" fn cl_did_update_locations(
        this: *mut c_void,
        _cmd: *mut c_void,
        _manager: *mut c_void,
        locations: *mut c_void,
    ) {
        let Some(api) = CoreLocationApi::shared() else {
            return;
        };
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `this` carries an associated pointer to `RunLoopCtx` owned by the live backend.
            unsafe {
                let raw =
                    (api.objc_get_associated_object)(this, (&raw const DELEGATE_CTX_KEY).cast());
                if raw.is_null() || locations.is_null() {
                    return;
                }
                let ctx = &*(raw as *const RunLoopCtx);
                let last = ctx.api.msg0_ptr(locations, c"lastObject");
                if let Some(fix) = ctx.api.parse_cl_location(last) {
                    emit_fix(&ctx.shared, fix, "didUpdateLocations");
                }
            }
        });
    }

    extern "C" fn cl_did_fail_with_error(
        this: *mut c_void,
        _cmd: *mut c_void,
        _manager: *mut c_void,
        error: *mut c_void,
    ) {
        let Some(api) = CoreLocationApi::shared() else {
            return;
        };
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `this` carries `RunLoopCtx` and `error` is an `NSError *` (nullable).
            unsafe {
                let raw =
                    (api.objc_get_associated_object)(this, (&raw const DELEGATE_CTX_KEY).cast());
                if raw.is_null() || error.is_null() {
                    return;
                }
                let ctx = &*(raw as *const RunLoopCtx);
                let domain = ctx
                    .api
                    .ns_string_to_rust(ctx.api.msg0_ptr(error, c"domain"))
                    .unwrap_or_else(|| "unknown".to_string());
                let code = ctx.api.msg0_isize(error, c"code");
                let desc = ctx
                    .api
                    .ns_string_to_rust(ctx.api.msg0_ptr(error, c"localizedDescription"))
                    .unwrap_or_default();
                let should_log = {
                    let mut g = ctx.shared.lock().unwrap_or_else(|e| e.into_inner());
                    let key = (domain.clone(), code);
                    if g.last_error_logged.as_ref() != Some(&key) {
                        g.last_error_logged = Some(key);
                        true
                    } else {
                        false
                    }
                };
                if should_log {
                    eprintln!(
                        "wc-corelocation: didFailWithError domain={domain} code={code} desc={desc}"
                    );
                }
            }
        });
    }

    fn handle_auth_change(ctx: &RunLoopCtx, manager: *mut c_void, status: i32) {
        let (should_start, should_log) = {
            let mut g = ctx.shared.lock().unwrap_or_else(|e| e.into_inner());
            g.auth_status = status;
            let log = g.last_auth_logged != Some(status);
            if log {
                g.last_auth_logged = Some(status);
            }
            let start = g.updates_active
                && matches!(
                    status,
                    CL_AUTH_AUTHORIZED_ALWAYS | CL_AUTH_AUTHORIZED_WHEN_IN_USE
                );
            (start, log)
        };
        if should_log {
            eprintln!(
                "wc-corelocation: authorizationStatus -> {} ({status})",
                auth_status_to_label(status)
            );
        }
        if should_start && !manager.is_null() {
            // SAFETY: `manager` is a live `CLLocationManager` on its owning runloop thread.
            unsafe {
                ctx.api.msg0_void(manager, c"startUpdatingLocation");
            }
        }
    }

    extern "C" fn cl_did_change_authorization(
        this: *mut c_void,
        _cmd: *mut c_void,
        manager: *mut c_void,
    ) {
        let Some(api) = CoreLocationApi::shared() else {
            return;
        };
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `this` carries `RunLoopCtx` and `manager` is a live CLLocationManager.
            unsafe {
                let raw =
                    (api.objc_get_associated_object)(this, (&raw const DELEGATE_CTX_KEY).cast());
                if raw.is_null() || manager.is_null() {
                    return;
                }
                let ctx = &*(raw as *const RunLoopCtx);
                let status = ctx.api.msg0_i32(manager, c"authorizationStatus");
                handle_auth_change(ctx, manager, status);
            }
        });
    }

    extern "C" fn cl_did_change_authorization_legacy(
        this: *mut c_void,
        _cmd: *mut c_void,
        manager: *mut c_void,
        status: i32,
    ) {
        let Some(api) = CoreLocationApi::shared() else {
            return;
        };
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `this` carries `RunLoopCtx` and `manager` is a live CLLocationManager.
            unsafe {
                let raw =
                    (api.objc_get_associated_object)(this, (&raw const DELEGATE_CTX_KEY).cast());
                if raw.is_null() || manager.is_null() {
                    return;
                }
                let ctx = &*(raw as *const RunLoopCtx);
                handle_auth_change(ctx, manager, status);
            }
        });
    }

    extern "C" fn runloop_command_perform(info: *mut c_void) {
        if info.is_null() {
            return;
        }
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `info` points to `RunLoopCtx` owned by the live runloop thread / backend.
            unsafe {
                let ctx = &*(info as *const RunLoopCtx);
                loop {
                    let cmd = ctx
                        .shared
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .commands
                        .pop_front();
                    let Some(cmd) = cmd else {
                        break;
                    };
                    match cmd {
                        LocationCmd::RequestAuth => {
                            if !ctx.manager.is_null() {
                                let status = ctx.api.msg0_i32(ctx.manager, c"authorizationStatus");
                                if status == CL_AUTH_NOT_DETERMINED {
                                    ctx.api
                                        .msg0_void(ctx.manager, c"requestWhenInUseAuthorization");
                                }
                                let status = ctx.api.msg0_i32(ctx.manager, c"authorizationStatus");
                                ctx.shared.lock().unwrap_or_else(|e| e.into_inner()).auth_status =
                                    status;
                            }
                        }
                        LocationCmd::StartUpdates => {
                            if !ctx.manager.is_null() {
                                let status = ctx.api.msg0_i32(ctx.manager, c"authorizationStatus");
                                ctx.shared.lock().unwrap_or_else(|e| e.into_inner()).auth_status =
                                    status;
                                // 1) Emit macOS's cached last known CLLocation immediately if valid.
                                let loc = ctx.api.msg0_ptr(ctx.manager, c"location");
                                if let Some(fix) = ctx.api.parse_cl_location(loc) {
                                    emit_fix(&ctx.shared, fix, "cached-location");
                                }
                                // 2) Request authorization if undetermined, then start updates (+ one-shot requestLocation).
                                if status == CL_AUTH_NOT_DETERMINED {
                                    ctx.api
                                        .msg0_void(ctx.manager, c"requestWhenInUseAuthorization");
                                }
                                ctx.api.msg0_void(ctx.manager, c"startUpdatingLocation");
                                if ctx
                                    .api
                                    .responds_to_selector(ctx.manager, c"requestLocation")
                                {
                                    ctx.api.msg0_void(ctx.manager, c"requestLocation");
                                }
                            }
                        }
                        LocationCmd::StopUpdates => {
                            if !ctx.manager.is_null() {
                                ctx.api.msg0_void(ctx.manager, c"stopUpdatingLocation");
                            }
                        }
                        LocationCmd::Shutdown => {
                            if !ctx.manager.is_null() {
                                ctx.api.msg0_void(ctx.manager, c"stopUpdatingLocation");
                            }
                            if !ctx.runloop.is_null() {
                                (ctx.api.cf_run_loop_stop)(ctx.runloop);
                            }
                        }
                    }
                }
            }
        });
    }

    fn ensure_delegate_class(api: &CoreLocationApi) -> *mut c_void {
        let addr = *DELEGATE_CLS.get_or_init(|| {
            // SAFETY: Allocates and registers a fresh NSObject subclass once per process.
            unsafe {
                let existing = (api.objc_get_class)(c"WcCoreLocationDelegate".as_ptr());
                if !existing.is_null() {
                    return existing as usize;
                }
                let super_cls = (api.objc_get_class)(c"NSObject".as_ptr());
                if super_cls.is_null() {
                    return 0;
                }
                let cls =
                    (api.objc_allocate_class_pair)(super_cls, c"WcCoreLocationDelegate".as_ptr(), 0);
                if cls.is_null() {
                    return 0;
                }
                let _ = (api.class_add_method)(
                    cls,
                    (api.sel_register_name)(c"locationManager:didUpdateLocations:".as_ptr()),
                    cl_did_update_locations as *const c_void,
                    c"v@:@@".as_ptr(),
                );
                let _ = (api.class_add_method)(
                    cls,
                    (api.sel_register_name)(c"locationManager:didFailWithError:".as_ptr()),
                    cl_did_fail_with_error as *const c_void,
                    c"v@:@@".as_ptr(),
                );
                let _ = (api.class_add_method)(
                    cls,
                    (api.sel_register_name)(c"locationManagerDidChangeAuthorization:".as_ptr()),
                    cl_did_change_authorization as *const c_void,
                    c"v@:@".as_ptr(),
                );
                let _ = (api.class_add_method)(
                    cls,
                    (api.sel_register_name)(
                        c"locationManager:didChangeAuthorizationStatus:".as_ptr(),
                    ),
                    cl_did_change_authorization_legacy as *const c_void,
                    c"v@:@i".as_ptr(),
                );
                (api.objc_register_class_pair)(cls);
                cls as usize
            }
        });
        addr as *mut c_void
    }

    struct MainThreadResources {
        manager: usize,
        delegate: usize,
        ctx_ptr: usize,
    }

    struct WorkerHandle {
        runloop: usize,
        source: usize,
        thread: Option<thread::JoinHandle<()>>,
        main_resources: Option<MainThreadResources>,
    }

    /// Host macOS `CoreLocation` backend with main-thread or lazy `CFRunLoop` worker at 0% idle CPU.
    pub struct MacOsLocationBackend {
        api: Option<Arc<CoreLocationApi>>,
        shared: Arc<Mutex<SharedLocationState>>,
        worker: Mutex<Option<WorkerHandle>>,
    }

    impl Default for MacOsLocationBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsLocationBackend {
        pub fn new() -> Self {
            Self {
                api: CoreLocationApi::shared(),
                shared: Arc::new(Mutex::new(SharedLocationState {
                    cached_fix: None,
                    tx: None,
                    updates_active: false,
                    auth_status: CL_AUTH_NOT_DETERMINED,
                    commands: VecDeque::new(),
                    first_fix_logged: false,
                    last_error_logged: None,
                    last_auth_logged: None,
                })),
                worker: Mutex::new(None),
            }
        }

        /// Construct and bind `CLLocationManager` directly to `CFRunLoopGetMain()`.
        ///
        /// Must be called on the process's main thread (before calling [`run_main_runloop`]),
        /// so `locationd` XPC callbacks deliver reliably on macOS Sequoia/Tahoe.
        pub fn new_on_main_runloop() -> Self {
            init_macos_accessory_app();
            let backend = Self::new();
            let Some(ref api) = backend.api else {
                return backend;
            };
            let shared_bg = Arc::clone(&backend.shared);
            objc2::rc::autoreleasepool(|_| {
                // SAFETY: Invoked on the main thread; all ObjC/CF objects stay bound to CFRunLoopGetMain().
                unsafe {
                    let mgr_cls = (api.objc_get_class)(c"CLLocationManager".as_ptr());
                    if mgr_cls.is_null() {
                        eprintln!("wc-corelocation: CLLocationManager class unavailable");
                        return;
                    }
                    let enabled = api.msg0_bool(mgr_cls, c"locationServicesEnabled");
                    let mgr_alloc = api.msg0_ptr(mgr_cls, c"alloc");
                    let manager = api.msg0_ptr(mgr_alloc, c"init");
                    if manager.is_null() {
                        eprintln!("wc-corelocation: CLLocationManager init returned nil");
                        return;
                    }
                    api.msg1_f64_void(
                        manager,
                        c"setDesiredAccuracy:",
                        K_CL_LOCATION_ACCURACY_HUNDRED_METERS,
                    );

                    let del_cls = ensure_delegate_class(api);
                    let delegate = if !del_cls.is_null() {
                        let d_alloc = api.msg0_ptr(del_cls, c"alloc");
                        api.msg0_ptr(d_alloc, c"init")
                    } else {
                        ptr::null_mut()
                    };

                    let rl = (api.cf_run_loop_get_main)();
                    let status = api.msg0_i32(manager, c"authorizationStatus");
                    {
                        let mut g = shared_bg.lock().unwrap_or_else(|e| e.into_inner());
                        g.auth_status = status;
                        g.last_auth_logged = Some(status);
                    }
                    eprintln!(
                        "wc-corelocation: main-runloop init enabled={enabled} auth={} ({status})",
                        auth_status_to_label(status)
                    );

                    let ctx_box = Box::new(RunLoopCtx {
                        api: Arc::clone(api),
                        shared: Arc::clone(&shared_bg),
                        manager,
                        runloop: rl,
                    });
                    let ctx_ptr = Box::into_raw(ctx_box);

                    if !delegate.is_null() {
                        (api.objc_set_associated_object)(
                            delegate,
                            (&raw const DELEGATE_CTX_KEY).cast(),
                            ctx_ptr.cast(),
                            OBJC_ASSOCIATION_ASSIGN,
                        );
                        api.msg1_ptr_void(manager, c"setDelegate:", delegate);
                    }

                    let mut src_ctx = CFRunLoopSourceContext {
                        version: 0,
                        info: ctx_ptr.cast(),
                        retain: None,
                        release: None,
                        copy_description: None,
                        equal: None,
                        hash: None,
                        schedule: None,
                        cancel: None,
                        perform: Some(runloop_command_perform),
                    };
                    let source = (api.cf_run_loop_source_create)(ptr::null(), 0, &mut src_ctx);
                    if source.is_null() {
                        api.msg1_ptr_void(manager, c"setDelegate:", ptr::null_mut());
                        if !delegate.is_null() {
                            (api.objc_set_associated_object)(
                                delegate,
                                (&raw const DELEGATE_CTX_KEY).cast(),
                                ptr::null_mut(),
                                OBJC_ASSOCIATION_ASSIGN,
                            );
                            api.msg0_void(delegate, c"release");
                        }
                        api.msg0_void(manager, c"release");
                        drop(Box::from_raw(ctx_ptr));
                        eprintln!("wc-corelocation: CFRunLoopSourceCreate failed on main runloop");
                        return;
                    }
                    (api.cf_run_loop_add_source)(rl, source, api.k_cf_run_loop_common_modes);

                    // Seed cached fix if macOS already has a valid last known location.
                    let loc = api.msg0_ptr(manager, c"location");
                    if let Some(fix) = api.parse_cl_location(loc) {
                        shared_bg
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .cached_fix = Some(fix);
                    }
                    if status == CL_AUTH_NOT_DETERMINED {
                        api.msg0_void(manager, c"requestWhenInUseAuthorization");
                    }

                    *backend.worker.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(WorkerHandle {
                            runloop: rl as usize,
                            source: source as usize,
                            thread: None,
                            main_resources: Some(MainThreadResources {
                                manager: manager as usize,
                                delegate: delegate as usize,
                                ctx_ptr: ctx_ptr as usize,
                            }),
                        });
                }
            });
            backend
        }

        fn ensure_worker_started(&self) -> Result<(usize, usize), LocationError> {
            let api = self.api.as_ref().ok_or_else(|| {
                LocationError::Unsupported("CoreLocation.framework unavailable".to_string())
            })?;
            let mut guard = self.worker.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref handle) = *guard {
                return Ok((handle.runloop, handle.source));
            }

            let (ready_tx, ready_rx) = mpsc::channel::<Result<(usize, usize), String>>();
            let api_bg = Arc::clone(api);
            let shared_bg = Arc::clone(&self.shared);

            let join = thread::Builder::new()
                .name("wc-corelocation-rl".to_string())
                .spawn(move || {
                    objc2::rc::autoreleasepool(|_| {
                        // SAFETY: All ObjC and CF objects live on this dedicated CFRunLoop thread.
                        unsafe {
                            let mgr_cls =
                                (api_bg.objc_get_class)(c"CLLocationManager".as_ptr());
                            if mgr_cls.is_null() {
                                let _ = ready_tx
                                    .send(Err("CLLocationManager class unavailable".to_string()));
                                return;
                            }
                            let mgr_alloc = api_bg.msg0_ptr(mgr_cls, c"alloc");
                            let manager = api_bg.msg0_ptr(mgr_alloc, c"init");
                            if manager.is_null() {
                                let _ = ready_tx
                                    .send(Err("CLLocationManager init returned nil".to_string()));
                                return;
                            }
                            api_bg.msg1_f64_void(
                                manager,
                                c"setDesiredAccuracy:",
                                K_CL_LOCATION_ACCURACY_HUNDRED_METERS,
                            );

                            let del_cls = ensure_delegate_class(&api_bg);
                            let delegate = if !del_cls.is_null() {
                                let d_alloc = api_bg.msg0_ptr(del_cls, c"alloc");
                                api_bg.msg0_ptr(d_alloc, c"init")
                            } else {
                                ptr::null_mut()
                            };

                            let rl = (api_bg.cf_run_loop_get_current)();
                            let status = api_bg.msg0_i32(manager, c"authorizationStatus");
                            shared_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .auth_status = status;

                            let ctx_box = Box::new(RunLoopCtx {
                                api: Arc::clone(&api_bg),
                                shared: Arc::clone(&shared_bg),
                                manager,
                                runloop: rl,
                            });
                            let ctx_ptr = Box::into_raw(ctx_box);

                            if !delegate.is_null() {
                                (api_bg.objc_set_associated_object)(
                                    delegate,
                                    (&raw const DELEGATE_CTX_KEY).cast(),
                                    ctx_ptr.cast(),
                                    OBJC_ASSOCIATION_ASSIGN,
                                );
                                api_bg.msg1_ptr_void(manager, c"setDelegate:", delegate);
                            }

                            let mut src_ctx = CFRunLoopSourceContext {
                                version: 0,
                                info: ctx_ptr.cast(),
                                retain: None,
                                release: None,
                                copy_description: None,
                                equal: None,
                                hash: None,
                                schedule: None,
                                cancel: None,
                                perform: Some(runloop_command_perform),
                            };
                            let source =
                                (api_bg.cf_run_loop_source_create)(ptr::null(), 0, &mut src_ctx);
                            if source.is_null() {
                                api_bg.msg1_ptr_void(manager, c"setDelegate:", ptr::null_mut());
                                if !delegate.is_null() {
                                    api_bg.msg0_void(delegate, c"release");
                                }
                                api_bg.msg0_void(manager, c"release");
                                drop(Box::from_raw(ctx_ptr));
                                let _ = ready_tx
                                    .send(Err("CFRunLoopSourceCreate failed".to_string()));
                                return;
                            }
                            (api_bg.cf_run_loop_add_source)(
                                rl,
                                source,
                                api_bg.k_cf_run_loop_default_mode,
                            );
                            let _ = ready_tx.send(Ok((rl as usize, source as usize)));

                            // Sleep at 0% CPU until CoreLocation callbacks or signaled commands arrive.
                            (api_bg.cf_run_loop_run)();

                            api_bg.msg0_void(manager, c"stopUpdatingLocation");
                            api_bg.msg1_ptr_void(manager, c"setDelegate:", ptr::null_mut());
                            if !delegate.is_null() {
                                (api_bg.objc_set_associated_object)(
                                    delegate,
                                    (&raw const DELEGATE_CTX_KEY).cast(),
                                    ptr::null_mut(),
                                    OBJC_ASSOCIATION_ASSIGN,
                                );
                                api_bg.msg0_void(delegate, c"release");
                            }
                            api_bg.msg0_void(manager, c"release");
                            (api_bg.cf_release)(source.cast());
                            drop(Box::from_raw(ctx_ptr));
                        }
                    });
                })
                .map_err(|e| {
                    LocationError::Backend(format!("failed to spawn CoreLocation thread: {e}"))
                })?;

            match ready_rx.recv() {
                Ok(Ok((rl, src))) => {
                    *guard = Some(WorkerHandle {
                        runloop: rl,
                        source: src,
                        thread: Some(join),
                        main_resources: None,
                    });
                    Ok((rl, src))
                }
                Ok(Err(msg)) => {
                    let _ = join.join();
                    Err(LocationError::Unsupported(msg))
                }
                Err(_) => {
                    let _ = join.join();
                    Err(LocationError::Backend(
                        "CoreLocation runloop thread exited prematurely".to_string(),
                    ))
                }
            }
        }

        fn send_cmd(&self, cmd: LocationCmd, spawn_if_needed: bool) -> Result<(), LocationError> {
            let Some(ref api) = self.api else {
                return Err(LocationError::Unsupported(
                    "CoreLocation.framework unavailable".to_string(),
                ));
            };
            let (rl, src) = if spawn_if_needed {
                self.ensure_worker_started()?
            } else {
                let guard = self.worker.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref handle) = *guard else {
                    return Ok(());
                };
                (handle.runloop, handle.source)
            };
            self.shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .commands
                .push_back(cmd);
            // SAFETY: CFRunLoopSourceSignal and CFRunLoopWakeUp are thread-safe while the worker is live.
            unsafe {
                (api.cf_run_loop_source_signal)(src as CFRunLoopSourceRef);
                (api.cf_run_loop_wake_up)(rl as CFRunLoopRef);
            }
            Ok(())
        }
    }

    impl Drop for MacOsLocationBackend {
        fn drop(&mut self) {
            let handle = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
            let Some(mut handle) = handle else {
                return;
            };
            if let Some(join) = handle.thread.take() {
                if let Some(ref api) = self.api {
                    self.shared
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .commands
                        .push_back(LocationCmd::Shutdown);
                    // SAFETY: Worker thread is still alive until `join` completes.
                    unsafe {
                        (api.cf_run_loop_source_signal)(handle.source as CFRunLoopSourceRef);
                        (api.cf_run_loop_wake_up)(handle.runloop as CFRunLoopRef);
                    }
                }
                let _ = join.join();
            } else if let Some(res) = handle.main_resources.take()
                && let Some(ref api) = self.api
            {
                objc2::rc::autoreleasepool(|_| {
                    // SAFETY: `main_resources` are released on teardown after `run_main_runloop()` stops.
                    unsafe {
                        let manager = res.manager as *mut c_void;
                        let delegate = res.delegate as *mut c_void;
                        let source = handle.source as CFRunLoopSourceRef;
                        let rl = handle.runloop as CFRunLoopRef;
                        if !source.is_null() && !rl.is_null() {
                            (api.cf_run_loop_remove_source)(
                                rl,
                                source,
                                api.k_cf_run_loop_common_modes,
                            );
                        }
                        if !manager.is_null() {
                            api.msg0_void(manager, c"stopUpdatingLocation");
                            api.msg1_ptr_void(manager, c"setDelegate:", ptr::null_mut());
                        }
                        if !delegate.is_null() {
                            (api.objc_set_associated_object)(
                                delegate,
                                (&raw const DELEGATE_CTX_KEY).cast(),
                                ptr::null_mut(),
                                OBJC_ASSOCIATION_ASSIGN,
                            );
                            api.msg0_void(delegate, c"release");
                        }
                        if !manager.is_null() {
                            api.msg0_void(manager, c"release");
                        }
                        if !source.is_null() {
                            (api.cf_release)(source.cast());
                        }
                        if res.ctx_ptr != 0 {
                            drop(Box::from_raw(res.ctx_ptr as *mut RunLoopCtx));
                        }
                    }
                });
            }
        }
    }

    impl LocationBackend for MacOsLocationBackend {
        fn is_available(&self) -> bool {
            self.api.is_some()
        }

        fn authorization_status_label(&self) -> String {
            if self.api.is_none() {
                return "unavailable".to_string();
            }
            let status = self
                .shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .auth_status;
            auth_status_to_label(status).to_string()
        }

        fn request_authorization(&self) -> Result<(), LocationError> {
            self.send_cmd(LocationCmd::RequestAuth, true)
        }

        fn start_updates(&self, tx: mpsc::Sender<LocationEvent>) -> Result<(), LocationError> {
            {
                let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                g.tx = Some(tx);
                g.updates_active = true;
            }
            self.send_cmd(LocationCmd::StartUpdates, true)
        }

        fn stop_updates(&self) {
            {
                let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                g.tx = None;
                g.updates_active = false;
            }
            let _ = self.send_cmd(LocationCmd::StopUpdates, false);
        }

        fn cached_fix(&self) -> Option<LocationFix> {
            self.shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cached_fix
                .clone()
        }
    }
}

// ----------------------------------------- GeoClue2 D-Bus object tree service ---

#[derive(Clone, Debug)]
struct GeoClueClient {
    owner: String,
    active: bool,
    location_path: String,
    distance_threshold: u32,
    time_threshold: u32,
    desktop_id: String,
    requested_accuracy_level: u32,
}

impl GeoClueClient {
    fn new(owner: String) -> Self {
        Self {
            owner,
            active: false,
            location_path: "/".to_string(),
            distance_threshold: 0,
            time_threshold: 0,
            desktop_id: String::new(),
            requested_accuracy_level: GCLUE_ACCURACY_LEVEL_NONE,
        }
    }
}

/// Pure-Rust `org.freedesktop.GeoClue2` D-Bus service backed by any [`LocationBackend`].
pub struct GeoClue2Service<B: LocationBackend> {
    backend: Arc<B>,
    event_tx: Option<mpsc::Sender<LocationEvent>>,
    next_serial: u32,
    next_client_id: u64,
    next_location_id: u64,
    clients: BTreeMap<String, GeoClueClient>,
    caller_clients: BTreeMap<String, String>,
    locations: BTreeMap<String, LocationFix>,
    latest_fix: Option<(String, LocationFix)>,
    updates_running: bool,
}

impl<B: LocationBackend> Drop for GeoClue2Service<B> {
    fn drop(&mut self) {
        if self.updates_running {
            self.backend.stop_updates();
            self.updates_running = false;
        }
    }
}

impl<B: LocationBackend> GeoClue2Service<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            event_tx: None,
            next_serial: 1,
            next_client_id: 1,
            next_location_id: 1,
            clients: BTreeMap::new(),
            caller_clients: BTreeMap::new(),
            locations: BTreeMap::new(),
            latest_fix: None,
            updates_running: false,
        }
    }

    pub fn with_event_sender(backend: Arc<B>, event_tx: mpsc::Sender<LocationEvent>) -> Self {
        let mut svc = Self::new(backend);
        svc.event_tx = Some(event_tx);
        svc
    }

    pub fn set_event_sender(&mut self, event_tx: mpsc::Sender<LocationEvent>) {
        self.event_tx = Some(event_tx);
    }

    pub fn active_client_count(&self) -> usize {
        self.clients.values().filter(|c| c.active).count()
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn available_accuracy_level(&self) -> u32 {
        if self.backend.is_available() {
            GCLUE_ACCURACY_LEVEL_EXACT
        } else {
            GCLUE_ACCURACY_LEVEL_NONE
        }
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

    fn make_signal(
        &mut self,
        path: &str,
        iface: &str,
        member: &str,
        sig: Option<&str>,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: self.alloc_serial(),
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: sig.map(str::to_string),
            body,
        }
    }

    fn sig_manager_in_use_changed(&mut self, in_use: bool) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(GEOCLUE_MANAGER_IFACE);
        w.put_array(8, |w| {
            w.put_dict_entry_sv("InUse", |w| w.put_variant_bool(in_use));
        });
        w.put_array(4, |_| {});
        self.make_signal(
            GEOCLUE_MANAGER_PATH,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            Some("sa{sv}as"),
            w.finish(),
        )
    }

    fn sig_client_prop_changed(
        &mut self,
        client_path: &str,
        write_entries: impl FnOnce(&mut DbusWriter),
    ) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(GEOCLUE_CLIENT_IFACE);
        w.put_array(8, write_entries);
        w.put_array(4, |_| {});
        self.make_signal(
            client_path,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            Some("sa{sv}as"),
            w.finish(),
        )
    }

    fn sig_location_updated(
        &mut self,
        client_path: &str,
        old_path: &str,
        new_path: &str,
    ) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_obj_path(old_path);
        w.put_obj_path(new_path);
        self.make_signal(
            client_path,
            GEOCLUE_CLIENT_IFACE,
            "LocationUpdated",
            Some("oo"),
            w.finish(),
        )
    }

    fn store_location(&mut self, fix: LocationFix) -> String {
        let id = self.next_location_id;
        self.next_location_id += 1;
        let path = format!("{GEOCLUE_LOCATION_PREFIX}{id}");
        self.locations.insert(path.clone(), fix.clone());
        self.latest_fix = Some((path.clone(), fix));
        self.prune_old_locations();
        path
    }

    fn prune_old_locations(&mut self) {
        if self.locations.len() <= MAX_RETAINED_LOCATIONS {
            return;
        }
        let latest = self.latest_fix.as_ref().map(|(p, _)| p.as_str());
        let referenced: Vec<String> = self
            .clients
            .values()
            .map(|c| c.location_path.clone())
            .collect();
        let excess = self.locations.len() - MAX_RETAINED_LOCATIONS;
        let to_remove: Vec<String> = self
            .locations
            .keys()
            .filter(|k| {
                Some(k.as_str()) != latest && !referenced.iter().any(|r| r == *k)
            })
            .take(excess)
            .cloned()
            .collect();
        for key in to_remove {
            self.locations.remove(&key);
        }
    }

    fn ensure_latest_location_path(&mut self) -> Option<String> {
        if let Some((ref path, _)) = self.latest_fix {
            return Some(path.clone());
        }
        let cached = self.backend.cached_fix()?;
        Some(self.store_location(cached))
    }

    fn alloc_client(&mut self, owner: String) -> String {
        let id = self.next_client_id;
        self.next_client_id += 1;
        let path = format!("{GEOCLUE_CLIENT_PREFIX}{id}");
        self.clients.insert(path.clone(), GeoClueClient::new(owner));
        path
    }

    /// Decode a raw D-Bus message frame and return encoded reply/signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        let out = self.handle_message(&msg);
        Ok(out.into_iter().map(|m| m.encode()).collect())
    }

    /// Process an asynchronous backend location fix and emit `LocationUpdated` to active clients.
    pub fn handle_backend_event(&mut self, evt: LocationEvent) -> Vec<DbusMessage> {
        match evt {
            LocationEvent::FixUpdated(fix) => {
                let new_path = self.store_location(fix);
                let active_paths: Vec<(String, String)> = self
                    .clients
                    .iter_mut()
                    .filter(|(_, c)| c.active)
                    .map(|(path, c)| {
                        let old = std::mem::replace(&mut c.location_path, new_path.clone());
                        (path.clone(), old)
                    })
                    .collect();

                let mut sigs = Vec::with_capacity(active_paths.len() * 2);
                for (client_path, old_path) in active_paths {
                    let loc = new_path.clone();
                    sigs.push(self.sig_client_prop_changed(&client_path, |w| {
                        w.put_dict_entry_sv("Location", |w| w.put_variant_obj_path(&loc));
                    }));
                    sigs.push(self.sig_location_updated(&client_path, &old_path, &new_path));
                }
                sigs
            }
        }
    }

    /// Dispatch a decoded D-Bus message (`MethodCall` or `NameOwnerChanged` `Signal`).
    pub fn handle_message(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        if msg.msg_type == MSG_TYPE_SIGNAL {
            return self.handle_signal(msg);
        }
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Vec::new();
        }

        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        if iface == DBUS_PEER_IFACE || (iface.is_empty() && matches!(member, "Ping" | "GetMachineId"))
        {
            return self.dispatch_peer(msg, member);
        }

        if iface == DBUS_INTROSPECT_IFACE || (iface.is_empty() && member == "Introspect") {
            return self.dispatch_introspect(msg, path, member);
        }

        if iface == DBUS_PROPS_IFACE
            || (iface.is_empty() && matches!(member, "Get" | "GetAll" | "Set"))
        {
            return self.dispatch_properties(msg, path, member);
        }

        if path == GEOCLUE_MANAGER_PATH {
            if !iface.is_empty() && iface != GEOCLUE_MANAGER_IFACE {
                return self
                    .make_error(
                        msg,
                        ERR_UNKNOWN_INTERFACE,
                        &format!("Unknown interface '{iface}' on {path}"),
                    )
                    .into_iter()
                    .collect();
            }
            return self.dispatch_manager(msg, member);
        }

        if path.starts_with(GEOCLUE_CLIENT_PREFIX) && self.clients.contains_key(path) {
            if !iface.is_empty() && iface != GEOCLUE_CLIENT_IFACE {
                return self
                    .make_error(
                        msg,
                        ERR_UNKNOWN_INTERFACE,
                        &format!("Unknown interface '{iface}' on {path}"),
                    )
                    .into_iter()
                    .collect();
            }
            return self.dispatch_client(msg, path, member);
        }

        if path.starts_with(GEOCLUE_LOCATION_PREFIX) && self.locations.contains_key(path) {
            return self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method '{iface}.{member}' on {path}"),
                )
                .into_iter()
                .collect();
        }

        if matches!(
            path,
            GEOCLUE_ROOT_PATH
                | GEOCLUE_ORG_PATH
                | GEOCLUE_FREEDESKTOP_PATH
                | GEOCLUE_BASE_PATH
                | GEOCLUE_CLIENT_PARENT_PATH
                | GEOCLUE_LOCATION_PARENT_PATH
        ) {
            return self
                .make_error(
                    msg,
                    ERR_UNKNOWN_INTERFACE,
                    &format!("Unknown interface '{iface}' on {path}"),
                )
                .into_iter()
                .collect();
        }

        self.make_error(msg, ERR_UNKNOWN_OBJECT, &format!("Unknown object '{path}'"))
            .into_iter()
            .collect()
    }

    fn handle_signal(&mut self, msg: &DbusMessage) -> Vec<DbusMessage> {
        if msg.interface.as_deref() != Some(DBUS_IFACE)
            || msg.member.as_deref() != Some("NameOwnerChanged")
        {
            return Vec::new();
        }
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(name), Ok(old_owner), Ok(new_owner)) = (r.get_str(), r.get_str(), r.get_str())
        else {
            return Vec::new();
        };
        if !new_owner.is_empty() {
            return Vec::new();
        }

        let dead_paths: Vec<String> = self
            .clients
            .iter()
            .filter(|(_, c)| {
                !c.owner.is_empty() && (c.owner == old_owner || c.owner == name)
            })
            .map(|(p, _)| p.clone())
            .collect();
        if dead_paths.is_empty() {
            return Vec::new();
        }

        let prev_active = self.active_client_count();
        for path in &dead_paths {
            self.clients.remove(path);
        }
        self.caller_clients
            .retain(|owner, path| {
                owner != &old_owner && owner != &name && !dead_paths.contains(path)
            });

        let now_active = self.active_client_count();
        if prev_active > 0 && now_active == 0 {
            if self.updates_running {
                self.backend.stop_updates();
                self.updates_running = false;
            }
            vec![self.sig_manager_in_use_changed(false)]
        } else {
            Vec::new()
        }
    }

    fn dispatch_peer(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        match member {
            "Ping" => self.make_reply(msg, None, Vec::new()).into_iter().collect(),
            "GetMachineId" => {
                let mut w = DbusWriter::new_le();
                w.put_str(MACHINE_ID);
                self.make_reply(msg, Some("s"), w.finish())
                    .into_iter()
                    .collect()
            }
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {DBUS_PEER_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }

    fn dispatch_introspect(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
    ) -> Vec<DbusMessage> {
        if member != "Introspect" {
            return self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {DBUS_INTROSPECT_IFACE}.{member}"),
                )
                .into_iter()
                .collect();
        }
        let Some(xml) = self.introspect_xml(path) else {
            return self
                .make_error(msg, ERR_UNKNOWN_OBJECT, &format!("Unknown object '{path}'"))
                .into_iter()
                .collect();
        };
        let mut w = DbusWriter::new_le();
        w.put_str(&xml);
        self.make_reply(msg, Some("s"), w.finish())
            .into_iter()
            .collect()
    }

    fn dispatch_manager(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        let sender = msg.sender.as_deref().unwrap_or("").to_string();
        match member {
            "GetClient" => {
                let path = if !sender.is_empty()
                    && let Some(existing) = self.caller_clients.get(&sender)
                    && self.clients.contains_key(existing)
                {
                    existing.clone()
                } else {
                    let created = self.alloc_client(sender.clone());
                    if !sender.is_empty() {
                        self.caller_clients.insert(sender, created.clone());
                    }
                    created
                };
                let mut w = DbusWriter::new_le();
                w.put_obj_path(&path);
                self.make_reply(msg, Some("o"), w.finish())
                    .into_iter()
                    .collect()
            }
            "CreateClient" => {
                let path = self.alloc_client(sender);
                let mut w = DbusWriter::new_le();
                w.put_obj_path(&path);
                self.make_reply(msg, Some("o"), w.finish())
                    .into_iter()
                    .collect()
            }
            "DeleteClient" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(client_path) = r.get_str() else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected client object path (o)")
                        .into_iter()
                        .collect();
                };
                let prev_active = self.active_client_count();
                let removed = self.clients.remove(&client_path);
                if removed.is_none() {
                    return self
                        .make_error(
                            msg,
                            ERR_UNKNOWN_OBJECT,
                            &format!("Unknown client '{client_path}'"),
                        )
                        .into_iter()
                        .collect();
                }
                self.caller_clients.retain(|_, p| p != &client_path);
                let mut out: Vec<DbusMessage> =
                    self.make_reply(msg, None, Vec::new()).into_iter().collect();
                if prev_active > 0 && self.active_client_count() == 0 {
                    if self.updates_running {
                        self.backend.stop_updates();
                        self.updates_running = false;
                    }
                    out.push(self.sig_manager_in_use_changed(false));
                }
                out
            }
            "AddAgent" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                if r.get_str().is_err() {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected agent id (s)")
                        .into_iter()
                        .collect();
                }
                self.make_reply(msg, None, Vec::new()).into_iter().collect()
            }
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {GEOCLUE_MANAGER_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }

    fn dispatch_client(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
    ) -> Vec<DbusMessage> {
        match member {
            "Start" => {
                let prev_active = self.active_client_count();
                let was_active = self.clients.get(path).is_some_and(|c| c.active);
                if !was_active && !self.updates_running {
                    let tx = self.event_tx.clone().unwrap_or_else(|| {
                        let (tx, _rx) = mpsc::channel();
                        tx
                    });
                    if let Err(err) = self.backend.start_updates(tx) {
                        return self
                            .make_error(msg, err.dbus_error_name(), &err.to_string())
                            .into_iter()
                            .collect();
                    }
                    self.updates_running = true;
                }

                let cached_loc = self.ensure_latest_location_path();
                let mut emitted_loc: Option<(String, String)> = None;
                if let Some(client) = self.clients.get_mut(path) {
                    client.active = true;
                    if let Some(loc_path) = cached_loc {
                        let old = std::mem::replace(&mut client.location_path, loc_path.clone());
                        if old != loc_path {
                            emitted_loc = Some((old, loc_path));
                        }
                    }
                }

                let mut out: Vec<DbusMessage> =
                    self.make_reply(msg, None, Vec::new()).into_iter().collect();
                if !was_active {
                    out.push(self.sig_client_prop_changed(path, |w| {
                        w.put_dict_entry_sv("Active", |w| w.put_variant_bool(true));
                    }));
                }
                if prev_active == 0 && self.active_client_count() > 0 {
                    out.push(self.sig_manager_in_use_changed(true));
                }
                if let Some((old_path, new_path)) = emitted_loc {
                    let loc = new_path.clone();
                    out.push(self.sig_client_prop_changed(path, |w| {
                        w.put_dict_entry_sv("Location", |w| w.put_variant_obj_path(&loc));
                    }));
                    out.push(self.sig_location_updated(path, &old_path, &new_path));
                }
                out
            }
            "Stop" => {
                let prev_active = self.active_client_count();
                let was_active = if let Some(client) = self.clients.get_mut(path) {
                    let was = client.active;
                    client.active = false;
                    was
                } else {
                    false
                };

                let mut out: Vec<DbusMessage> =
                    self.make_reply(msg, None, Vec::new()).into_iter().collect();
                if was_active {
                    out.push(self.sig_client_prop_changed(path, |w| {
                        w.put_dict_entry_sv("Active", |w| w.put_variant_bool(false));
                    }));
                }
                if prev_active > 0 && self.active_client_count() == 0 {
                    if self.updates_running {
                        self.backend.stop_updates();
                        self.updates_running = false;
                    }
                    out.push(self.sig_manager_in_use_changed(false));
                }
                out
            }
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {GEOCLUE_CLIENT_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }

    fn dispatch_properties(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
    ) -> Vec<DbusMessage> {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        match member {
            "Get" => {
                let (Ok(iface), Ok(prop)) = (r.get_str(), r.get_str()) else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected (ss)")
                        .into_iter()
                        .collect();
                };
                self.handle_prop_get(msg, path, &iface, &prop)
            }
            "GetAll" => {
                let Ok(iface) = r.get_str() else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected (s)")
                        .into_iter()
                        .collect();
                };
                self.handle_prop_get_all(msg, path, &iface)
            }
            "Set" => {
                let (Ok(iface), Ok(prop), Ok(val)) = (r.get_str(), r.get_str(), r.get_variant())
                else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected (ssv)")
                        .into_iter()
                        .collect();
                };
                self.handle_prop_set(msg, path, &iface, &prop, val)
            }
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {DBUS_PROPS_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }

    fn handle_prop_get(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        iface: &str,
        prop: &str,
    ) -> Vec<DbusMessage> {
        let mut w = DbusWriter::new_le();
        if path == GEOCLUE_MANAGER_PATH {
            if !iface.is_empty() && iface != GEOCLUE_MANAGER_IFACE {
                return self
                    .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                    .into_iter()
                    .collect();
            }
            match prop {
                "InUse" => w.put_variant_bool(self.active_client_count() > 0),
                "AvailableAccuracyLevel" => w.put_variant_u32(self.available_accuracy_level()),
                _ => {
                    return self
                        .make_error(msg, ERR_UNKNOWN_PROPERTY, prop)
                        .into_iter()
                        .collect();
                }
            }
            return self
                .make_reply(msg, Some("v"), w.finish())
                .into_iter()
                .collect();
        }

        if let Some(client) = self.clients.get(path) {
            if !iface.is_empty() && iface != GEOCLUE_CLIENT_IFACE {
                return self
                    .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                    .into_iter()
                    .collect();
            }
            match prop {
                "Location" => w.put_variant_obj_path(&client.location_path),
                "DistanceThreshold" => w.put_variant_u32(client.distance_threshold),
                "TimeThreshold" => w.put_variant_u32(client.time_threshold),
                "DesktopId" => w.put_variant_str(&client.desktop_id),
                "RequestedAccuracyLevel" => w.put_variant_u32(client.requested_accuracy_level),
                "Active" => w.put_variant_bool(client.active),
                _ => {
                    return self
                        .make_error(msg, ERR_UNKNOWN_PROPERTY, prop)
                        .into_iter()
                        .collect();
                }
            }
            return self
                .make_reply(msg, Some("v"), w.finish())
                .into_iter()
                .collect();
        }

        if let Some(loc) = self.locations.get(path) {
            if !iface.is_empty() && iface != GEOCLUE_LOCATION_IFACE {
                return self
                    .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                    .into_iter()
                    .collect();
            }
            match prop {
                "Latitude" => w.put_variant_f64(loc.latitude),
                "Longitude" => w.put_variant_f64(loc.longitude),
                "Accuracy" => w.put_variant_f64(loc.accuracy_m),
                "Altitude" => w.put_variant_f64(loc.altitude_m),
                "Speed" => w.put_variant_f64(loc.speed_mps),
                "Heading" => w.put_variant_f64(loc.heading_deg),
                "Description" => w.put_variant_str(&loc.description),
                "Timestamp" => w.put_variant_u64_pair(loc.timestamp_sec, loc.timestamp_usec),
                _ => {
                    return self
                        .make_error(msg, ERR_UNKNOWN_PROPERTY, prop)
                        .into_iter()
                        .collect();
                }
            }
            return self
                .make_reply(msg, Some("v"), w.finish())
                .into_iter()
                .collect();
        }

        self.make_error(msg, ERR_UNKNOWN_OBJECT, path)
            .into_iter()
            .collect()
    }

    fn handle_prop_get_all(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        iface: &str,
    ) -> Vec<DbusMessage> {
        let mut w = DbusWriter::new_le();
        if path == GEOCLUE_MANAGER_PATH {
            if !iface.is_empty() && iface != GEOCLUE_MANAGER_IFACE {
                return self
                    .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                    .into_iter()
                    .collect();
            }
            let in_use = self.active_client_count() > 0;
            let level = self.available_accuracy_level();
            w.put_array(8, |w| {
                w.put_dict_entry_sv("InUse", |w| w.put_variant_bool(in_use));
                w.put_dict_entry_sv("AvailableAccuracyLevel", |w| w.put_variant_u32(level));
            });
            return self
                .make_reply(msg, Some("a{sv}"), w.finish())
                .into_iter()
                .collect();
        }

        if let Some(client) = self.clients.get(path) {
            if !iface.is_empty() && iface != GEOCLUE_CLIENT_IFACE {
                return self
                    .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                    .into_iter()
                    .collect();
            }
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Location", |w| w.put_variant_obj_path(&client.location_path));
                w.put_dict_entry_sv("DistanceThreshold", |w| {
                    w.put_variant_u32(client.distance_threshold)
                });
                w.put_dict_entry_sv("TimeThreshold", |w| w.put_variant_u32(client.time_threshold));
                w.put_dict_entry_sv("DesktopId", |w| w.put_variant_str(&client.desktop_id));
                w.put_dict_entry_sv("RequestedAccuracyLevel", |w| {
                    w.put_variant_u32(client.requested_accuracy_level)
                });
                w.put_dict_entry_sv("Active", |w| w.put_variant_bool(client.active));
            });
            return self
                .make_reply(msg, Some("a{sv}"), w.finish())
                .into_iter()
                .collect();
        }

        if let Some(loc) = self.locations.get(path) {
            if !iface.is_empty() && iface != GEOCLUE_LOCATION_IFACE {
                return self
                    .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                    .into_iter()
                    .collect();
            }
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Latitude", |w| w.put_variant_f64(loc.latitude));
                w.put_dict_entry_sv("Longitude", |w| w.put_variant_f64(loc.longitude));
                w.put_dict_entry_sv("Accuracy", |w| w.put_variant_f64(loc.accuracy_m));
                w.put_dict_entry_sv("Altitude", |w| w.put_variant_f64(loc.altitude_m));
                w.put_dict_entry_sv("Speed", |w| w.put_variant_f64(loc.speed_mps));
                w.put_dict_entry_sv("Heading", |w| w.put_variant_f64(loc.heading_deg));
                w.put_dict_entry_sv("Description", |w| w.put_variant_str(&loc.description));
                w.put_dict_entry_sv("Timestamp", |w| {
                    w.put_variant_u64_pair(loc.timestamp_sec, loc.timestamp_usec)
                });
            });
            return self
                .make_reply(msg, Some("a{sv}"), w.finish())
                .into_iter()
                .collect();
        }

        self.make_error(msg, ERR_UNKNOWN_OBJECT, path)
            .into_iter()
            .collect()
    }

    fn handle_prop_set(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        iface: &str,
        prop: &str,
        val: DbusVal,
    ) -> Vec<DbusMessage> {
        if !self.clients.contains_key(path) {
            if path == GEOCLUE_MANAGER_PATH || self.locations.contains_key(path) {
                return self
                    .make_error(
                        msg,
                        ERR_PROPERTY_READ_ONLY,
                        &format!("Property {iface}.{prop} is read-only"),
                    )
                    .into_iter()
                    .collect();
            }
            return self
                .make_error(msg, ERR_UNKNOWN_OBJECT, path)
                .into_iter()
                .collect();
        }

        if !iface.is_empty() && iface != GEOCLUE_CLIENT_IFACE {
            return self
                .make_error(msg, ERR_UNKNOWN_INTERFACE, iface)
                .into_iter()
                .collect();
        }

        let Some(client) = self.clients.get_mut(path) else {
            return self
                .make_error(msg, ERR_UNKNOWN_OBJECT, path)
                .into_iter()
                .collect();
        };

        let mut out: Vec<DbusMessage> = Vec::new();
        match (prop, val) {
            ("DistanceThreshold", DbusVal::U32(v)) => {
                client.distance_threshold = v;
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                out.push(self.sig_client_prop_changed(path, |w| {
                    w.put_dict_entry_sv("DistanceThreshold", |w| w.put_variant_u32(v));
                }));
            }
            ("TimeThreshold", DbusVal::U32(v)) => {
                client.time_threshold = v;
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                out.push(self.sig_client_prop_changed(path, |w| {
                    w.put_dict_entry_sv("TimeThreshold", |w| w.put_variant_u32(v));
                }));
            }
            ("DesktopId", DbusVal::Str(v)) => {
                client.desktop_id = v.clone();
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                out.push(self.sig_client_prop_changed(path, |w| {
                    w.put_dict_entry_sv("DesktopId", |w| w.put_variant_str(&v));
                }));
            }
            ("RequestedAccuracyLevel", DbusVal::U32(v)) => {
                client.requested_accuracy_level = v;
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                out.push(self.sig_client_prop_changed(path, |w| {
                    w.put_dict_entry_sv("RequestedAccuracyLevel", |w| w.put_variant_u32(v));
                }));
            }
            ("Active" | "Location", _) => {
                return self
                    .make_error(
                        msg,
                        ERR_PROPERTY_READ_ONLY,
                        &format!("Property {GEOCLUE_CLIENT_IFACE}.{prop} is read-only"),
                    )
                    .into_iter()
                    .collect();
            }
            (
                "DistanceThreshold" | "TimeThreshold" | "DesktopId" | "RequestedAccuracyLevel",
                _,
            ) => {
                return self
                    .make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        &format!("Invalid value type for {GEOCLUE_CLIENT_IFACE}.{prop}"),
                    )
                    .into_iter()
                    .collect();
            }
            _ => {
                return self
                    .make_error(msg, ERR_UNKNOWN_PROPERTY, prop)
                    .into_iter()
                    .collect();
            }
        }
        out
    }

    fn introspect_xml(&self, path: &str) -> Option<String> {
        let header = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">"#;
        match path {
            GEOCLUE_ROOT_PATH => Some(format!("{header}\n<node>\n  <node name=\"org\"/>\n</node>")),
            GEOCLUE_ORG_PATH => {
                Some(format!("{header}\n<node>\n  <node name=\"freedesktop\"/>\n</node>"))
            }
            GEOCLUE_FREEDESKTOP_PATH => {
                Some(format!("{header}\n<node>\n  <node name=\"GeoClue2\"/>\n</node>"))
            }
            GEOCLUE_BASE_PATH => Some(format!(
                "{header}\n<node>\n  <node name=\"Manager\"/>\n  <node name=\"Client\"/>\n  <node name=\"Location\"/>\n</node>"
            )),
            GEOCLUE_MANAGER_PATH => Some(format!(
                r#"{header}
<node>
  <interface name="{DBUS_PEER_IFACE}">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="{DBUS_INTROSPECT_IFACE}">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="{DBUS_PROPS_IFACE}">
    <method name="Get"><arg name="interface" type="s" direction="in"/><arg name="property" type="s" direction="in"/><arg name="value" type="v" direction="out"/></method>
    <method name="GetAll"><arg name="interface" type="s" direction="in"/><arg name="properties" type="a{{sv}}" direction="out"/></method>
    <method name="Set"><arg name="interface" type="s" direction="in"/><arg name="property" type="s" direction="in"/><arg name="value" type="v" direction="in"/></method>
    <signal name="PropertiesChanged"><arg name="interface" type="s"/><arg name="changed" type="a{{sv}}"/><arg name="invalidated" type="as"/></signal>
  </interface>
  <interface name="{GEOCLUE_MANAGER_IFACE}">
    <method name="GetClient"><arg name="client" type="o" direction="out"/></method>
    <method name="CreateClient"><arg name="client" type="o" direction="out"/></method>
    <method name="DeleteClient"><arg name="client" type="o" direction="in"/></method>
    <method name="AddAgent"><arg name="id" type="s" direction="in"/></method>
    <property name="InUse" type="b" access="read"/>
    <property name="AvailableAccuracyLevel" type="u" access="read"/>
  </interface>
</node>"#
            )),
            GEOCLUE_CLIENT_PARENT_PATH => {
                let mut xml = format!("{header}\n<node>\n");
                for client_path in self.clients.keys() {
                    if let Some(id) = client_path.strip_prefix(GEOCLUE_CLIENT_PREFIX) {
                        xml.push_str(&format!("  <node name=\"{id}\"/>\n"));
                    }
                }
                xml.push_str("</node>");
                Some(xml)
            }
            GEOCLUE_LOCATION_PARENT_PATH => {
                let mut xml = format!("{header}\n<node>\n");
                for loc_path in self.locations.keys() {
                    if let Some(id) = loc_path.strip_prefix(GEOCLUE_LOCATION_PREFIX) {
                        xml.push_str(&format!("  <node name=\"{id}\"/>\n"));
                    }
                }
                xml.push_str("</node>");
                Some(xml)
            }
            p if self.clients.contains_key(p) => Some(format!(
                r#"{header}
<node>
  <interface name="{DBUS_PEER_IFACE}">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="{DBUS_INTROSPECT_IFACE}">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="{DBUS_PROPS_IFACE}">
    <method name="Get"><arg name="interface" type="s" direction="in"/><arg name="property" type="s" direction="in"/><arg name="value" type="v" direction="out"/></method>
    <method name="GetAll"><arg name="interface" type="s" direction="in"/><arg name="properties" type="a{{sv}}" direction="out"/></method>
    <method name="Set"><arg name="interface" type="s" direction="in"/><arg name="property" type="s" direction="in"/><arg name="value" type="v" direction="in"/></method>
    <signal name="PropertiesChanged"><arg name="interface" type="s"/><arg name="changed" type="a{{sv}}"/><arg name="invalidated" type="as"/></signal>
  </interface>
  <interface name="{GEOCLUE_CLIENT_IFACE}">
    <method name="Start"/>
    <method name="Stop"/>
    <signal name="LocationUpdated"><arg name="old" type="o"/><arg name="new" type="o"/></signal>
    <property name="Location" type="o" access="read"/>
    <property name="DistanceThreshold" type="u" access="readwrite"/>
    <property name="TimeThreshold" type="u" access="readwrite"/>
    <property name="DesktopId" type="s" access="readwrite"/>
    <property name="RequestedAccuracyLevel" type="u" access="readwrite"/>
    <property name="Active" type="b" access="read"/>
  </interface>
</node>"#
            )),
            p if self.locations.contains_key(p) => Some(format!(
                r#"{header}
<node>
  <interface name="{DBUS_PEER_IFACE}">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="{DBUS_INTROSPECT_IFACE}">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="{DBUS_PROPS_IFACE}">
    <method name="Get"><arg name="interface" type="s" direction="in"/><arg name="property" type="s" direction="in"/><arg name="value" type="v" direction="out"/></method>
    <method name="GetAll"><arg name="interface" type="s" direction="in"/><arg name="properties" type="a{{sv}}" direction="out"/></method>
  </interface>
  <interface name="{GEOCLUE_LOCATION_IFACE}">
    <property name="Latitude" type="d" access="read"/>
    <property name="Longitude" type="d" access="read"/>
    <property name="Accuracy" type="d" access="read"/>
    <property name="Altitude" type="d" access="read"/>
    <property name="Speed" type="d" access="read"/>
    <property name="Heading" type="d" access="read"/>
    <property name="Description" type="s" access="read"/>
    <property name="Timestamp" type="(tt)" access="read"/>
  </interface>
</node>"#
            )),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(
        serial: u32,
        sender: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: Option<&str>,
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
            destination: Some(GEOCLUE_SERVICE.to_string()),
            sender: Some(sender.to_string()),
            signature: sig.map(str::to_string),
            body,
        }
    }

    fn prop_get(
        svc: &mut GeoClue2Service<MockLocationBackend>,
        serial: u32,
        path: &str,
        iface: &str,
        prop: &str,
    ) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(iface);
        w.put_str(prop);
        let req = call(
            serial,
            ":1.10",
            path,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            w.finish(),
        );
        svc.handle_message(&req).into_iter().next().unwrap()
    }

    #[test]
    fn manager_get_create_delete_client_and_properties() {
        let backend = Arc::new(MockLocationBackend::new());
        let mut svc = GeoClue2Service::new(Arc::clone(&backend));

        // AvailableAccuracyLevel = 8 when available, InUse = false initially.
        let acc = prop_get(
            &mut svc,
            1,
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "AvailableAccuracyLevel",
        );
        assert_eq!(
            DbusReader::new(&acc.body, acc.endian).get_variant().unwrap(),
            DbusVal::U32(GCLUE_ACCURACY_LEVEL_EXACT)
        );
        let in_use = prop_get(&mut svc, 2, GEOCLUE_MANAGER_PATH, GEOCLUE_MANAGER_IFACE, "InUse");
        assert_eq!(
            DbusReader::new(&in_use.body, in_use.endian)
                .get_variant()
                .unwrap(),
            DbusVal::Bool(false)
        );

        // GetClient reuses per-caller client path.
        let r1 = &svc.handle_message(&call(
            3,
            ":1.20",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "GetClient",
            None,
            vec![],
        ))[0];
        let c1 = DbusReader::new(&r1.body, r1.endian).get_str().unwrap();
        assert_eq!(c1, "/org/freedesktop/GeoClue2/Client/1");

        let r2 = &svc.handle_message(&call(
            4,
            ":1.20",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "GetClient",
            None,
            vec![],
        ))[0];
        let c1_again = DbusReader::new(&r2.body, r2.endian).get_str().unwrap();
        assert_eq!(c1_again, c1);

        // CreateClient always creates a fresh client path.
        let r3 = &svc.handle_message(&call(
            5,
            ":1.20",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "CreateClient",
            None,
            vec![],
        ))[0];
        let c2 = DbusReader::new(&r3.body, r3.endian).get_str().unwrap();
        assert_eq!(c2, "/org/freedesktop/GeoClue2/Client/2");

        // AddAgent succeeds as no-op.
        let mut agent_w = DbusWriter::new_le();
        agent_w.put_str("gnome-shell");
        let agent_rep = &svc.handle_message(&call(
            6,
            ":1.20",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "AddAgent",
            Some("s"),
            agent_w.finish(),
        ))[0];
        assert_eq!(agent_rep.msg_type, MSG_TYPE_METHOD_RETURN);

        // DeleteClient removes c2.
        let mut del_w = DbusWriter::new_le();
        del_w.put_obj_path(&c2);
        let del_rep = &svc.handle_message(&call(
            7,
            ":1.20",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "DeleteClient",
            Some("o"),
            del_w.finish(),
        ))[0];
        assert_eq!(del_rep.msg_type, MSG_TYPE_METHOD_RETURN);

        // Unavailable backend reports AvailableAccuracyLevel = 0.
        backend.set_available(false);
        let acc0 = prop_get(
            &mut svc,
            8,
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "AvailableAccuracyLevel",
        );
        assert_eq!(
            DbusReader::new(&acc0.body, acc0.endian)
                .get_variant()
                .unwrap(),
            DbusVal::U32(GCLUE_ACCURACY_LEVEL_NONE)
        );
    }

    #[test]
    fn start_emits_cached_fix_immediately_and_exposes_location_properties() {
        let backend = Arc::new(MockLocationBackend::with_sample_fix());
        let (tx, _rx) = mpsc::channel();
        let mut svc = GeoClue2Service::with_event_sender(Arc::clone(&backend), tx);

        let c_rep = &svc.handle_message(&call(
            1,
            ":1.30",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "GetClient",
            None,
            vec![],
        ))[0];
        let client_path = DbusReader::new(&c_rep.body, c_rep.endian).get_str().unwrap();

        // Set DesktopId and RequestedAccuracyLevel before Start.
        let mut set_w = DbusWriter::new_le();
        set_w.put_str(GEOCLUE_CLIENT_IFACE);
        set_w.put_str("DesktopId");
        set_w.put_variant_str("org.gnome.Weather");
        let set_out = svc.handle_message(&call(
            2,
            ":1.30",
            &client_path,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_w.finish(),
        ));
        assert_eq!(set_out[0].msg_type, MSG_TYPE_METHOD_RETURN);

        // Start() transitions 0 -> 1, starts backend updates, and immediately emits LocationUpdated("/", loc).
        let start_out = svc.handle_message(&call(
            3,
            ":1.30",
            &client_path,
            GEOCLUE_CLIENT_IFACE,
            "Start",
            None,
            vec![],
        ));
        assert_eq!(start_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(backend.is_updating());
        assert_eq!(backend.start_count(), 1);
        assert!(start_out.iter().any(|m| {
            m.path.as_deref() == Some(GEOCLUE_MANAGER_PATH)
                && m.member.as_deref() == Some("PropertiesChanged")
        }));
        let loc_sig = start_out
            .iter()
            .find(|m| m.member.as_deref() == Some("LocationUpdated"))
            .expect("expected immediate LocationUpdated signal for cached fix");
        let mut lr = DbusReader::new(&loc_sig.body, loc_sig.endian);
        assert_eq!(lr.get_str().unwrap(), "/");
        let loc_path = lr.get_str().unwrap();
        assert_eq!(loc_path, "/org/freedesktop/GeoClue2/Location/1");

        // Verify Location properties (double + string + (tt) tuple).
        let lat_msg = prop_get(&mut svc, 4, &loc_path, GEOCLUE_LOCATION_IFACE, "Latitude");
        let mut lat_r = DbusReader::new(&lat_msg.body, lat_msg.endian);
        assert_eq!(lat_r.get_sig().unwrap(), "d");
        assert!((lat_r.get_f64().unwrap() - 37.3346).abs() < 1e-6);

        let lon_msg = prop_get(&mut svc, 5, &loc_path, GEOCLUE_LOCATION_IFACE, "Longitude");
        let mut lon_r = DbusReader::new(&lon_msg.body, lon_msg.endian);
        assert_eq!(lon_r.get_sig().unwrap(), "d");
        assert!((lon_r.get_f64().unwrap() - (-122.0090)).abs() < 1e-6);

        let ts_msg = prop_get(&mut svc, 6, &loc_path, GEOCLUE_LOCATION_IFACE, "Timestamp");
        let mut ts_r = DbusReader::new(&ts_msg.body, ts_msg.endian);
        assert_eq!(ts_r.get_sig().unwrap(), "(tt)");
        ts_r.align_to(8).unwrap();
        assert_eq!(ts_r.get_u64().unwrap(), 1_700_000_000);
        assert_eq!(ts_r.get_u64().unwrap(), 123_456);

        // Stop() transitions 1 -> 0 and stops backend updates for 0% idle CPU.
        let stop_out = svc.handle_message(&call(
            7,
            ":1.30",
            &client_path,
            GEOCLUE_CLIENT_IFACE,
            "Stop",
            None,
            vec![],
        ));
        assert_eq!(stop_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert!(!backend.is_updating());
        assert_eq!(backend.stop_count(), 1);
    }

    #[test]
    fn name_owner_changed_stops_updates_and_deletes_dead_client() {
        let backend = Arc::new(MockLocationBackend::new());
        let (tx, rx) = mpsc::channel();
        let mut svc = GeoClue2Service::with_event_sender(Arc::clone(&backend), tx);

        let c_rep = &svc.handle_message(&call(
            1,
            ":1.55",
            GEOCLUE_MANAGER_PATH,
            GEOCLUE_MANAGER_IFACE,
            "GetClient",
            None,
            vec![],
        ))[0];
        let client_path = DbusReader::new(&c_rep.body, c_rep.endian).get_str().unwrap();

        let _ = svc.handle_message(&call(
            2,
            ":1.55",
            &client_path,
            GEOCLUE_CLIENT_IFACE,
            "Start",
            None,
            vec![],
        ));
        assert!(backend.is_updating());

        // Inject a live fix and verify LocationUpdated is emitted.
        backend.inject_fix(LocationFix {
            latitude: 47.3769,
            longitude: 8.5417,
            accuracy_m: 10.0,
            altitude_m: 408.0,
            speed_mps: 1.5,
            heading_deg: 90.0,
            description: "Zurich".to_string(),
            timestamp_sec: 1_700_001_000,
            timestamp_usec: 500_000,
        });
        let evt = rx.try_recv().unwrap();
        let ev_sigs = svc.handle_backend_event(evt);
        assert!(
            ev_sigs
                .iter()
                .any(|m| m.member.as_deref() == Some("LocationUpdated"))
        );

        // Simulate client disconnect via NameOwnerChanged(":1.55", ":1.55", "").
        let mut noc_w = DbusWriter::new_le();
        noc_w.put_str(":1.55");
        noc_w.put_str(":1.55");
        noc_w.put_str("");
        let noc_sig = DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 99,
            path: Some("/org/freedesktop/DBus".to_string()),
            interface: Some(DBUS_IFACE.to_string()),
            member: Some("NameOwnerChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(DBUS_IFACE.to_string()),
            signature: Some("sss".to_string()),
            body: noc_w.finish(),
        };
        let cleanup_sigs = svc.handle_message(&noc_sig);
        assert!(!backend.is_updating());
        assert_eq!(backend.stop_count(), 1);
        assert_eq!(svc.active_client_count(), 0);
        assert!(cleanup_sigs.iter().any(|m| {
            m.path.as_deref() == Some(GEOCLUE_MANAGER_PATH)
                && m.member.as_deref() == Some("PropertiesChanged")
        }));

        // Client object is gone after disconnect.
        let dead_err = prop_get(&mut svc, 3, &client_path, GEOCLUE_CLIENT_IFACE, "Active");
        assert_eq!(dead_err.msg_type, MSG_TYPE_ERROR);
    }

    #[test]
    fn peer_and_introspectable_work_across_object_tree() {
        let backend = Arc::new(MockLocationBackend::new());
        let mut svc = GeoClue2Service::new(backend);

        let ping = &svc.handle_message(&call(
            1,
            ":1.60",
            GEOCLUE_MANAGER_PATH,
            DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        ))[0];
        assert_eq!(ping.msg_type, MSG_TYPE_METHOD_RETURN);

        let intro = &svc.handle_message(&call(
            2,
            ":1.60",
            GEOCLUE_MANAGER_PATH,
            DBUS_INTROSPECT_IFACE,
            "Introspect",
            None,
            vec![],
        ))[0];
        let xml = DbusReader::new(&intro.body, intro.endian).get_str().unwrap();
        assert!(xml.contains(GEOCLUE_MANAGER_IFACE));
        assert!(xml.contains("GetClient"));
        assert!(xml.contains("AvailableAccuracyLevel"));
    }
}
