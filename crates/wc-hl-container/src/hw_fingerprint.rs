//! Native macOS Touch ID -> Linux `fprintd` (`net.reactivated.Fprint`) D-Bus bridge.
//!
//! Architecture:
//! - Platform-neutral types ([`BiometryProbe`], [`VerifyOutcome`], [`VerifyHandle`],
//!   [`FingerprintEvent`], [`FingerprintBackend`]) plus [`MockFingerprintBackend`]
//!   for deterministic unit tests on Linux and headless hosts.
//! - macOS backend (`#[cfg(target_os = "macos")]` [`macos::MacOsFingerprintBackend`])
//!   dynamically loading `/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication`
//!   via `dlopen` + Objective-C runtime (`objc2` / `block2`) with 0 Hz idle polling:
//!   - `probe()` runs headless `canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics`
//!     (never shows UI or prompts the user).
//!   - `start_verify()` spawns a one-shot thread `"wc-touchid-verify"` invoking
//!     `evaluatePolicy:localizedReason:reply:` on a fresh `LAContext` retained in
//!     [`VerifyHandle`] so `cancel_verify()` can immediately call `[ctx invalidate]`.
//! - Pure-Rust `net.reactivated.Fprint` D-Bus v1 binary protocol service
//!   ([`FprintdService`]) implementing `net.reactivated.Fprint.Manager`,
//!   `net.reactivated.Fprint.Device`, `org.freedesktop.DBus.Properties`,
//!   `org.freedesktop.DBus.Introspectable`, `org.freedesktop.DBus.Peer`, and
//!   `org.freedesktop.DBus.NameOwnerChanged` claim auto-release.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

pub use crate::hw_wifi::{
    DbusEndian, DbusMessage, DbusReader, DbusWriter, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL,
    MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL, error_reply_for_raw_call,
};

pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

// ------------------------------------------------------ fprintd constants ---

pub const FPRINT_SERVICE: &str = "net.reactivated.Fprint";
pub const FPRINT_ROOT_PATH: &str = "/";
pub const FPRINT_NET_PATH: &str = "/net";
pub const FPRINT_REACTIVATED_PATH: &str = "/net/reactivated";
pub const FPRINT_BASE_PATH: &str = "/net/reactivated/Fprint";
pub const FPRINT_MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
pub const FPRINT_DEVICE_PARENT_PATH: &str = "/net/reactivated/Fprint/Device";
pub const FPRINT_DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";

pub const FPRINT_MANAGER_IFACE: &str = "net.reactivated.Fprint.Manager";
pub const FPRINT_DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
pub const FPRINT_DEFAULT_FINGER: &str = "right-index-finger";

pub const DBUS_IFACE: &str = "org.freedesktop.DBus";
pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

/// Match rule for receiving client disconnect notifications so orphaned device
/// claims and active Touch ID sheets are automatically cleaned up.
pub const DBUS_NAME_OWNER_CHANGED_MATCH: &str =
    "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged'";

// Standard D-Bus error names
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";

// fprintd domain error names
pub const FPRINT_ERR_CLAIM_DEVICE: &str = "net.reactivated.Fprint.Error.ClaimDevice";
pub const FPRINT_ERR_ALREADY_IN_USE: &str = "net.reactivated.Fprint.Error.AlreadyInUse";
pub const FPRINT_ERR_INTERNAL: &str = "net.reactivated.Fprint.Error.Internal";
pub const FPRINT_ERR_PERMISSION_DENIED: &str = "net.reactivated.Fprint.Error.PermissionDenied";
pub const FPRINT_ERR_NO_ENROLLED_PRINTS: &str = "net.reactivated.Fprint.Error.NoEnrolledPrints";
pub const FPRINT_ERR_NO_SUCH_DEVICE: &str = "net.reactivated.Fprint.Error.NoSuchDevice";
pub const FPRINT_ERR_INVALID_FINGERNAME: &str = "net.reactivated.Fprint.Error.InvalidFingername";

const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";
const ENROLL_MANAGED_ON_MACOS_MSG: &str =
    "Fingerprint enrollment is managed in macOS System Settings -> Touch ID & Password";

// -------------------------------------------------- Platform-neutral types ---

/// Headless biometric hardware probe result (`canEvaluatePolicy` on macOS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BiometryProbe {
    pub available: bool,
    pub enrolled: bool,
    pub device_name: String,
    pub scan_type: &'static str,
}

impl Default for BiometryProbe {
    fn default() -> Self {
        Self {
            available: false,
            enrolled: false,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        }
    }
}

/// Terminal outcome of a host biometric verification attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    Match,
    NoMatch,
    Disconnected,
    UnknownError,
}

impl VerifyOutcome {
    /// Map to the `net.reactivated.Fprint.Device::VerifyStatus` result string.
    pub const fn as_fprint_status(self) -> &'static str {
        match self {
            Self::Match => "verify-match",
            Self::NoMatch => "verify-no-match",
            Self::Disconnected => "verify-disconnected",
            Self::UnknownError => "verify-unknown-error",
        }
    }
}

/// Handle representing an in-flight biometric verification that can be cancelled.
///
/// On macOS this retains the active `LAContext` so [`FingerprintBackend::cancel_verify`]
/// can immediately invoke `[ctx invalidate]` to dismiss the Touch ID sheet.
pub struct VerifyHandle {
    pub id: u64,
    cancel_fn: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl VerifyHandle {
    pub fn new(id: u64, cancel_fn: Box<dyn FnOnce() + Send>) -> Self {
        Self {
            id,
            cancel_fn: Mutex::new(Some(cancel_fn)),
        }
    }

    pub fn cancel(&self) {
        if let Some(f) = self
            .cancel_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            f();
        }
    }
}

impl std::fmt::Debug for VerifyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyHandle").field("id", &self.id).finish()
    }
}

/// Asynchronous fingerprint completion event delivered into the D-Bus loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintEvent {
    VerifyDone {
        verify_id: u64,
        outcome: VerifyOutcome,
    },
}

/// Platform-neutral host biometric backend trait.
pub trait FingerprintBackend: Send + Sync + 'static {
    /// Query biometric hardware availability and enrollment state without displaying UI.
    fn probe(&self) -> BiometryProbe;

    /// Start an asynchronous biometric verification (non-blocking; runs on a
    /// one-shot background thread and invokes `on_done` once upon completion).
    fn start_verify(
        &self,
        reason: String,
        on_done: Box<dyn FnOnce(VerifyOutcome) + Send>,
    ) -> Result<VerifyHandle, String>;

    /// Immediately cancel an in-flight verification (e.g., `LAContext.invalidate()`).
    fn cancel_verify(&self, handle: &VerifyHandle);
}

// -------------------------------------------------- Linux / test mock backend ---

type PendingCallback = (u64, Box<dyn FnOnce(VerifyOutcome) + Send>);

struct MockFingerprintState {
    probe: BiometryProbe,
    auto_outcome: Option<VerifyOutcome>,
    start_error: Option<String>,
    last_reason: Option<String>,
    pending: VecDeque<PendingCallback>,
}

/// Deterministic in-memory fingerprint backend for Linux and unit tests.
pub struct MockFingerprintBackend {
    state: Arc<Mutex<MockFingerprintState>>,
    next_id: AtomicU64,
    cancel_count: Arc<AtomicUsize>,
}

impl Default for MockFingerprintBackend {
    fn default() -> Self {
        Self::new_touch_id()
    }
}

impl MockFingerprintBackend {
    pub fn with_probe(probe: BiometryProbe) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockFingerprintState {
                probe,
                auto_outcome: None,
                start_error: None,
                last_reason: None,
                pending: VecDeque::new(),
            })),
            next_id: AtomicU64::new(1),
            cancel_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn new_touch_id() -> Self {
        Self::with_probe(BiometryProbe {
            available: true,
            enrolled: true,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        })
    }

    pub fn unavailable() -> Self {
        Self::with_probe(BiometryProbe {
            available: false,
            enrolled: false,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        })
    }

    pub fn not_enrolled() -> Self {
        Self::with_probe(BiometryProbe {
            available: true,
            enrolled: false,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        })
    }

    pub fn set_probe(&self, probe: BiometryProbe) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).probe = probe;
    }

    /// Configure `start_verify` to resolve asynchronously on a one-shot thread
    /// with `outcome`, or `None` to hold pending until [`Self::complete_next`].
    pub fn set_auto_outcome(&self, outcome: Option<VerifyOutcome>) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .auto_outcome = outcome;
    }

    pub fn set_start_error(&self, err: Option<String>) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .start_error = err;
    }

    pub fn last_reason(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_reason
            .clone()
    }

    pub fn pending_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .len()
    }

    pub fn cancel_count(&self) -> usize {
        self.cancel_count.load(Ordering::SeqCst)
    }

    /// Complete the oldest pending verification with `outcome`.
    pub fn complete_next(&self, outcome: VerifyOutcome) -> bool {
        let next = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .pop_front();
        if let Some((_, cb)) = next {
            cb(outcome);
            true
        } else {
            false
        }
    }
}

impl FingerprintBackend for MockFingerprintBackend {
    fn probe(&self) -> BiometryProbe {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .probe
            .clone()
    }

    fn start_verify(
        &self,
        reason: String,
        on_done: Box<dyn FnOnce(VerifyOutcome) + Send>,
    ) -> Result<VerifyHandle, String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref err) = guard.start_error {
            return Err(err.clone());
        }
        guard.last_reason = Some(reason);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let auto = guard.auto_outcome;
        if let Some(outcome) = auto {
            drop(guard);
            let _ = thread::Builder::new()
                .name("wc-touchid-mock".to_string())
                .spawn(move || {
                    on_done(outcome);
                });
        } else {
            guard.pending.push_back((id, on_done));
            drop(guard);
        }

        let state = Arc::clone(&self.state);
        let cancels = Arc::clone(&self.cancel_count);
        let handle = VerifyHandle::new(
            id,
            Box::new(move || {
                cancels.fetch_add(1, Ordering::SeqCst);
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                g.pending.retain(|(pending_id, _)| *pending_id != id);
            }),
        );
        Ok(handle)
    }

    fn cancel_verify(&self, handle: &VerifyHandle) {
        handle.cancel();
    }
}

// ----------------------------------------- macOS LocalAuthentication backend ---

#[cfg(target_os = "macos")]
pub mod macos {
    //! macOS Touch ID / Face ID / Optic ID backend using dynamically loaded
    //! `LocalAuthentication.framework` via `dlopen` + Objective-C runtime
    //! (`objc2` / `block2`). Zero linker flags, 0 Hz idle polling, and
    //! 100% headless `probe()`.

    use super::*;
    use block2::RcBlock;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2::msg_send;
    use objc2_foundation::{NSError, NSString};
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr;
    use std::sync::OnceLock;

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;

    // LAPolicy
    const LA_POLICY_BIOMETRICS: isize = 1; // LAPolicyDeviceOwnerAuthenticationWithBiometrics

    // LABiometryType
    const LA_BIOMETRY_TOUCH_ID: isize = 1;
    const LA_BIOMETRY_FACE_ID: isize = 2;
    const LA_BIOMETRY_OPTIC_ID: isize = 4;

    // LAError codes
    const LA_ERROR_AUTHENTICATION_FAILED: isize = -1;
    const LA_ERROR_USER_CANCEL: isize = -2;
    const LA_ERROR_SYSTEM_CANCEL: isize = -4;
    const LA_ERROR_PASSCODE_NOT_SET: isize = -5;
    const LA_ERROR_BIOMETRY_NOT_AVAILABLE: isize = -6;
    const LA_ERROR_BIOMETRY_NOT_ENROLLED: isize = -7;
    const LA_ERROR_BIOMETRY_LOCKOUT: isize = -8;
    const LA_ERROR_APP_CANCEL: isize = -9;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    }

    static LA_LOADED: OnceLock<bool> = OnceLock::new();

    fn ensure_local_auth_loaded() -> bool {
        *LA_LOADED.get_or_init(|| {
            // SAFETY: Static NUL-terminated framework path passed to dlopen with RTLD_LAZY | RTLD_LOCAL.
            // Handle is intentionally kept loaded for the process lifetime so Objective-C classes stay valid.
            let handle = unsafe {
                dlopen(
                    c"/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication"
                        .as_ptr(),
                    RTLD_LAZY | RTLD_LOCAL,
                )
            };
            !handle.is_null()
        })
    }

    fn biometry_type_name(bio_type: isize) -> String {
        match bio_type {
            LA_BIOMETRY_TOUCH_ID => "Apple Touch ID".to_string(),
            LA_BIOMETRY_FACE_ID => "Apple Face ID".to_string(),
            LA_BIOMETRY_OPTIC_ID => "Apple Optic ID".to_string(),
            _ => "Apple Touch ID".to_string(),
        }
    }

    struct ActiveLaContext(Retained<AnyObject>);

    // SAFETY: Only LAContext is stored. Its invalidate and release operations
    // are safe to invoke across threads (including the framework reply queue).
    unsafe impl Send for ActiveLaContext {}
    // SAFETY: LAContext permits -invalidate during an in-flight async evaluation.
    // No mutating Objective-C selectors other than -invalidate are exposed here.
    unsafe impl Sync for ActiveLaContext {}

    impl ActiveLaContext {
        fn invalidate(&self) {
            // SAFETY: The retained LAContext responds to -invalidate returning void.
            unsafe {
                let _: () = msg_send![&*self.0, invalidate];
            }
        }
    }

    /// Host macOS biometric backend backed by `LocalAuthentication.framework`.
    pub struct MacOsFingerprintBackend {
        next_id: AtomicU64,
    }

    impl Default for MacOsFingerprintBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsFingerprintBackend {
        pub fn new() -> Self {
            let _ = ensure_local_auth_loaded();
            Self {
                next_id: AtomicU64::new(1),
            }
        }
    }

    impl FingerprintBackend for MacOsFingerprintBackend {
        fn probe(&self) -> BiometryProbe {
            if !ensure_local_auth_loaded() {
                return BiometryProbe::default();
            }
            autoreleasepool(|_| {
                let Some(cls) = AnyClass::get(c"LAContext") else {
                    return BiometryProbe::default();
                };
                // SAFETY: [LAContext new] returns a retained LAContext instance or nil.
                let ctx: Option<Retained<AnyObject>> = unsafe { msg_send![cls, new] };
                let Some(ctx) = ctx else {
                    return BiometryProbe::default();
                };

                let mut err: *mut NSError = ptr::null_mut();
                // SAFETY: canEvaluatePolicy:error: takes LAPolicy (NSInteger) and an NSError** out-param
                // and returns BOOL. It is strictly headless and never presents UI.
                let can_eval: Bool = unsafe {
                    msg_send![&*ctx, canEvaluatePolicy: LA_POLICY_BIOMETRICS, error: &mut err]
                };
                // SAFETY: biometryType is valid after canEvaluatePolicy:error: and returns NSInteger.
                let bio_type: isize = unsafe { msg_send![&*ctx, biometryType] };
                let device_name = biometry_type_name(bio_type);

                let (available, enrolled) = if can_eval.as_bool() {
                    (true, true)
                } else {
                    // SAFETY: When canEvaluatePolicy:error: returns NO, err is either null or points
                    // to a valid autoreleased NSError for the duration of this autoreleasepool.
                    let code = unsafe { err.as_ref() }.map(NSError::code);
                    match code {
                        Some(LA_ERROR_BIOMETRY_NOT_ENROLLED) => (true, false),
                        Some(LA_ERROR_BIOMETRY_NOT_AVAILABLE | LA_ERROR_PASSCODE_NOT_SET) => {
                            (false, false)
                        }
                        Some(LA_ERROR_BIOMETRY_LOCKOUT) => (true, true),
                        _ => (bio_type != 0, false),
                    }
                };

                BiometryProbe {
                    available,
                    enrolled,
                    device_name,
                    scan_type: "press",
                }
            })
        }

        fn start_verify(
            &self,
            reason: String,
            on_done: Box<dyn FnOnce(VerifyOutcome) + Send>,
        ) -> Result<VerifyHandle, String> {
            if !ensure_local_auth_loaded() {
                return Err("LocalAuthentication.framework unavailable".to_string());
            }

            let active_ctx = autoreleasepool(|_| {
                let cls = AnyClass::get(c"LAContext")
                    .ok_or_else(|| "LAContext class missing".to_string())?;
                // SAFETY: [LAContext new] returns a retained LAContext or nil.
                let ctx: Option<Retained<AnyObject>> = unsafe { msg_send![cls, new] };
                ctx.map(|c| Arc::new(ActiveLaContext(c)))
                    .ok_or_else(|| "LAContext allocation failed".to_string())
            })?;

            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let cancel_ctx = Arc::clone(&active_ctx);
            let handle = VerifyHandle::new(
                id,
                Box::new(move || {
                    autoreleasepool(|_| {
                        cancel_ctx.invalidate();
                    });
                }),
            );

            let safe_reason = if reason.trim().is_empty() || reason.contains('\0') {
                "Authenticate with Touch ID".to_string()
            } else {
                reason
            };

            let spawn_res = thread::Builder::new()
                .name("wc-touchid-verify".to_string())
                .spawn(move || {
                    autoreleasepool(|_| {
                        let callback = Mutex::new(Some(on_done));
                        let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
                            let outcome = if success.as_bool() {
                                VerifyOutcome::Match
                            } else {
                                // SAFETY: LocalAuthentication passes a nullable NSError* valid for this callback.
                                match unsafe { error.as_ref() }.map(NSError::code) {
                                    Some(LA_ERROR_AUTHENTICATION_FAILED) => VerifyOutcome::NoMatch,
                                    Some(
                                        LA_ERROR_USER_CANCEL
                                        | LA_ERROR_SYSTEM_CANCEL
                                        | LA_ERROR_APP_CANCEL,
                                    ) => VerifyOutcome::Disconnected,
                                    _ => VerifyOutcome::UnknownError,
                                }
                            };
                            if let Some(cb) =
                                callback.lock().unwrap_or_else(|e| e.into_inner()).take()
                            {
                                cb(outcome);
                            }
                        });

                        let ns_reason = NSString::from_str(&safe_reason);
                        // SAFETY: LAPolicy is NSInteger, localizedReason is a non-empty NSString,
                        // and reply is a copied ObjC block matching ^(BOOL, NSError * _Nullable).
                        unsafe {
                            let _: () = msg_send![
                                &*active_ctx.0,
                                evaluatePolicy: LA_POLICY_BIOMETRICS,
                                localizedReason: &*ns_reason,
                                reply: &*reply
                            ];
                        }
                    });
                });

            if let Err(err) = spawn_res {
                handle.cancel();
                return Err(format!("failed to spawn wc-touchid-verify thread: {err}"));
            }

            Ok(handle)
        }

        fn cancel_verify(&self, handle: &VerifyHandle) {
            handle.cancel();
        }
    }
}

// ----------------------------------------- fprintd D-Bus object tree service ---

struct ActiveVerify {
    verify_id: u64,
    handle: VerifyHandle,
}

/// Pure-Rust `net.reactivated.Fprint` D-Bus service backed by any [`FingerprintBackend`].
pub struct FprintdService<B: FingerprintBackend> {
    backend: Arc<B>,
    event_tx: Option<mpsc::Sender<FingerprintEvent>>,
    next_serial: u32,
    next_verify_id: u64,
    claimed_by: Option<String>,
    claimed_user: String,
    active_verify: Option<ActiveVerify>,
    active_verify_id: Arc<AtomicU64>,
}

impl<B: FingerprintBackend> Drop for FprintdService<B> {
    fn drop(&mut self) {
        self.cancel_active_verify_silent();
    }
}

impl<B: FingerprintBackend> FprintdService<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            event_tx: None,
            next_serial: 1,
            next_verify_id: 1,
            claimed_by: None,
            claimed_user: String::new(),
            active_verify: None,
            active_verify_id: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_event_sender(backend: Arc<B>, event_tx: mpsc::Sender<FingerprintEvent>) -> Self {
        let mut svc = Self::new(backend);
        svc.event_tx = Some(event_tx);
        svc
    }

    pub fn set_event_sender(&mut self, event_tx: mpsc::Sender<FingerprintEvent>) {
        self.event_tx = Some(event_tx);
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

    fn sig_finger_needed_changed(&mut self, needed: bool) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(FPRINT_DEVICE_IFACE);
        w.put_array(8, |w| {
            w.put_dict_entry_sv("finger-needed", |w| w.put_variant_bool(needed));
        });
        w.put_array(4, |_| {});
        self.make_signal(
            FPRINT_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "PropertiesChanged",
            Some("sa{sv}as"),
            w.finish(),
        )
    }

    fn sig_verify_finger_selected(&mut self, finger: &str) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(finger);
        self.make_signal(
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyFingerSelected",
            Some("s"),
            w.finish(),
        )
    }

    fn sig_verify_status(&mut self, status: &str, done: bool) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(status);
        w.put_bool(done);
        self.make_signal(
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStatus",
            Some("sb"),
            w.finish(),
        )
    }

    fn cancel_active_verify_silent(&mut self) -> bool {
        if let Some(active) = self.active_verify.take() {
            self.active_verify_id.store(0, Ordering::SeqCst);
            self.backend.cancel_verify(&active.handle);
            true
        } else {
            false
        }
    }

    /// Decode a raw D-Bus message frame and return encoded reply/signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        let out = self.handle_message(&msg);
        Ok(out.into_iter().map(|m| m.encode()).collect())
    }

    /// Process an asynchronous backend completion event and emit `VerifyStatus`
    /// plus `PropertiesChanged` (`finger-needed = false`).
    pub fn handle_backend_event(&mut self, evt: FingerprintEvent) -> Vec<DbusMessage> {
        match evt {
            FingerprintEvent::VerifyDone { verify_id, outcome } => {
                let matches_active = self
                    .active_verify
                    .as_ref()
                    .is_some_and(|active| active.verify_id == verify_id);
                if !matches_active {
                    return Vec::new();
                }
                self.active_verify = None;
                self.active_verify_id.store(0, Ordering::SeqCst);
                vec![
                    self.sig_verify_status(outcome.as_fprint_status(), true),
                    self.sig_finger_needed_changed(false),
                ]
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

        // Standard org.freedesktop.DBus.Peer on any path.
        if iface == DBUS_PEER_IFACE || (iface.is_empty() && matches!(member, "Ping" | "GetMachineId"))
        {
            return self.dispatch_peer(msg, member);
        }

        // Standard org.freedesktop.DBus.Introspectable on known tree paths.
        if iface == DBUS_INTROSPECT_IFACE || (iface.is_empty() && member == "Introspect") {
            return self.dispatch_introspect(msg, path, member);
        }

        // Standard org.freedesktop.DBus.Properties.
        if iface == DBUS_PROPS_IFACE
            || (iface.is_empty() && matches!(member, "Get" | "GetAll" | "Set"))
        {
            return self.dispatch_properties(msg, path, member);
        }

        match path {
            FPRINT_MANAGER_PATH => {
                if !iface.is_empty() && iface != FPRINT_MANAGER_IFACE {
                    return self
                        .make_error(
                            msg,
                            ERR_UNKNOWN_INTERFACE,
                            &format!("Unknown interface '{iface}' on {path}"),
                        )
                        .into_iter()
                        .collect();
                }
                self.dispatch_manager(msg, member)
            }
            FPRINT_DEVICE_PATH => {
                if !iface.is_empty() && iface != FPRINT_DEVICE_IFACE {
                    return self
                        .make_error(
                            msg,
                            ERR_UNKNOWN_INTERFACE,
                            &format!("Unknown interface '{iface}' on {path}"),
                        )
                        .into_iter()
                        .collect();
                }
                self.dispatch_device(msg, member)
            }
            FPRINT_ROOT_PATH
            | FPRINT_NET_PATH
            | FPRINT_REACTIVATED_PATH
            | FPRINT_BASE_PATH
            | FPRINT_DEVICE_PARENT_PATH => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_INTERFACE,
                    &format!("Unknown interface '{iface}' on {path}"),
                )
                .into_iter()
                .collect(),
            _ => self
                .make_error(msg, ERR_UNKNOWN_OBJECT, &format!("Unknown object '{path}'"))
                .into_iter()
                .collect(),
        }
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
        let owner_disconnected = self
            .claimed_by
            .as_deref()
            .is_some_and(|claimed| claimed == old_owner || claimed == name);
        if !owner_disconnected {
            return Vec::new();
        }
        self.claimed_by = None;
        self.claimed_user.clear();
        if self.cancel_active_verify_silent() {
            vec![self.sig_finger_needed_changed(false)]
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
        let probe = self.backend.probe();
        let Some(xml) = introspect_xml(path, probe.available) else {
            return self
                .make_error(msg, ERR_UNKNOWN_OBJECT, &format!("Unknown object '{path}'"))
                .into_iter()
                .collect();
        };
        let mut w = DbusWriter::new_le();
        w.put_str(xml);
        self.make_reply(msg, Some("s"), w.finish())
            .into_iter()
            .collect()
    }

    fn dispatch_properties(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
    ) -> Vec<DbusMessage> {
        if path != FPRINT_DEVICE_PATH {
            return self
                .make_error(
                    msg,
                    ERR_UNKNOWN_OBJECT,
                    &format!("Object '{path}' does not expose properties"),
                )
                .into_iter()
                .collect();
        }
        let mut r = DbusReader::new(&msg.body, msg.endian);
        match member {
            "Get" => {
                let (Ok(iface), Ok(prop)) = (r.get_str(), r.get_str()) else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected (ss)")
                        .into_iter()
                        .collect();
                };
                if !iface.is_empty() && iface != FPRINT_DEVICE_IFACE {
                    return self
                        .make_error(
                            msg,
                            ERR_UNKNOWN_INTERFACE,
                            &format!("Unknown interface '{iface}' on {path}"),
                        )
                        .into_iter()
                        .collect();
                }
                let probe = self.backend.probe();
                let mut w = DbusWriter::new_le();
                if !self.write_device_prop(&mut w, &probe, &prop) {
                    return self
                        .make_error(
                            msg,
                            ERR_UNKNOWN_PROPERTY,
                            &format!("Unknown property '{prop}' on {FPRINT_DEVICE_IFACE}"),
                        )
                        .into_iter()
                        .collect();
                }
                self.make_reply(msg, Some("v"), w.finish())
                    .into_iter()
                    .collect()
            }
            "GetAll" => {
                let Ok(iface) = r.get_str() else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected (s)")
                        .into_iter()
                        .collect();
                };
                if !iface.is_empty() && iface != FPRINT_DEVICE_IFACE {
                    return self
                        .make_error(
                            msg,
                            ERR_UNKNOWN_INTERFACE,
                            &format!("Unknown interface '{iface}' on {path}"),
                        )
                        .into_iter()
                        .collect();
                }
                let probe = self.backend.probe();
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    w.put_dict_entry_sv("name", |w| w.put_variant_str(&probe.device_name));
                    w.put_dict_entry_sv("num-enroll-stages", |w| w.put_variant_i32(1));
                    w.put_dict_entry_sv("scan-type", |w| w.put_variant_str(probe.scan_type));
                    w.put_dict_entry_sv("finger-present", |w| w.put_variant_bool(false));
                    w.put_dict_entry_sv("finger-needed", |w| {
                        w.put_variant_bool(self.active_verify.is_some());
                    });
                });
                self.make_reply(msg, Some("a{sv}"), w.finish())
                    .into_iter()
                    .collect()
            }
            "Set" => {
                let (Ok(iface), Ok(prop)) = (r.get_str(), r.get_str()) else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected (ssv)")
                        .into_iter()
                        .collect();
                };
                self.make_error(
                    msg,
                    ERR_PROPERTY_READ_ONLY,
                    &format!("Property {iface}.{prop} is read-only"),
                )
                .into_iter()
                .collect()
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

    fn write_device_prop(&self, w: &mut DbusWriter, probe: &BiometryProbe, prop: &str) -> bool {
        match prop {
            "name" => w.put_variant_str(&probe.device_name),
            "num-enroll-stages" => w.put_variant_i32(1),
            "scan-type" => w.put_variant_str(probe.scan_type),
            "finger-present" => w.put_variant_bool(false),
            "finger-needed" => w.put_variant_bool(self.active_verify.is_some()),
            _ => return false,
        }
        true
    }

    fn dispatch_manager(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        let probe = self.backend.probe();
        match member {
            "GetDevices" => {
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    if probe.available {
                        w.put_obj_path(FPRINT_DEVICE_PATH);
                    }
                });
                self.make_reply(msg, Some("ao"), w.finish())
                    .into_iter()
                    .collect()
            }
            "GetDefaultDevice" => {
                if !probe.available {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_NO_SUCH_DEVICE,
                            "No biometric device available",
                        )
                        .into_iter()
                        .collect();
                }
                let mut w = DbusWriter::new_le();
                w.put_obj_path(FPRINT_DEVICE_PATH);
                self.make_reply(msg, Some("o"), w.finish())
                    .into_iter()
                    .collect()
            }
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {FPRINT_MANAGER_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }

    fn dispatch_device(&mut self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
        let sender = msg.sender.as_deref().unwrap_or("").to_string();
        match member {
            "ListEnrolledFingers" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                if r.get_str().is_err() {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected username (s)")
                        .into_iter()
                        .collect();
                }
                let probe = self.backend.probe();
                if !probe.available || !probe.enrolled {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_NO_ENROLLED_PRINTS,
                            "No fingerprints enrolled in macOS Touch ID",
                        )
                        .into_iter()
                        .collect();
                }
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    w.put_str(FPRINT_DEFAULT_FINGER);
                });
                self.make_reply(msg, Some("as"), w.finish())
                    .into_iter()
                    .collect()
            }
            "Claim" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(username) = r.get_str() else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected username (s)")
                        .into_iter()
                        .collect();
                };
                if let Some(ref owner) = self.claimed_by
                    && owner != &sender
                {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_ALREADY_IN_USE,
                            "Device is already claimed by another client",
                        )
                        .into_iter()
                        .collect();
                }
                self.claimed_by = Some(sender);
                self.claimed_user = username;
                self.make_reply(msg, None, Vec::new()).into_iter().collect()
            }
            "Release" => {
                if self.claimed_by.as_deref() != Some(sender.as_str()) {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_CLAIM_DEVICE,
                            "Device is not claimed by caller",
                        )
                        .into_iter()
                        .collect();
                }
                self.claimed_by = None;
                self.claimed_user.clear();
                let was_verifying = self.cancel_active_verify_silent();
                let mut out = Vec::new();
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                if was_verifying {
                    out.push(self.sig_finger_needed_changed(false));
                }
                out
            }
            "VerifyStart" => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let Ok(finger_name) = r.get_str() else {
                    return self
                        .make_error(msg, ERR_INVALID_ARGS, "Expected finger_name (s)")
                        .into_iter()
                        .collect();
                };
                if self.claimed_by.as_deref() != Some(sender.as_str()) {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_CLAIM_DEVICE,
                            "Must Claim device before VerifyStart",
                        )
                        .into_iter()
                        .collect();
                }
                if !matches!(finger_name.as_str(), "" | "any" | FPRINT_DEFAULT_FINGER) {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_INVALID_FINGERNAME,
                            &format!("Unsupported finger name '{finger_name}'"),
                        )
                        .into_iter()
                        .collect();
                }
                if self.active_verify.is_some() {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_ALREADY_IN_USE,
                            "Verification already in progress",
                        )
                        .into_iter()
                        .collect();
                }
                let probe = self.backend.probe();
                if !probe.available {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_INTERNAL,
                            "Host biometric hardware is not available",
                        )
                        .into_iter()
                        .collect();
                }
                if !probe.enrolled {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_NO_ENROLLED_PRINTS,
                            "No fingerprints enrolled in macOS Touch ID",
                        )
                        .into_iter()
                        .collect();
                }

                let reason = if self.claimed_user.is_empty() {
                    format!("authenticate Linux user via {}", probe.device_name)
                } else {
                    format!(
                        "authenticate Linux user '{}' via {}",
                        self.claimed_user, probe.device_name
                    )
                };

                let verify_id = self.next_verify_id;
                self.next_verify_id = self.next_verify_id.wrapping_add(1).max(1);
                self.active_verify_id.store(verify_id, Ordering::SeqCst);

                let active_id_ref = Arc::clone(&self.active_verify_id);
                let tx = self.event_tx.clone();
                let on_done: Box<dyn FnOnce(VerifyOutcome) + Send> = Box::new(move |outcome| {
                    if active_id_ref
                        .compare_exchange(verify_id, 0, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                        && let Some(tx) = tx
                    {
                        let _ = tx.send(FingerprintEvent::VerifyDone { verify_id, outcome });
                    }
                });

                let handle = match self.backend.start_verify(reason, on_done) {
                    Ok(h) => h,
                    Err(err) => {
                        self.active_verify_id.store(0, Ordering::SeqCst);
                        return self
                            .make_error(msg, FPRINT_ERR_INTERNAL, &err)
                            .into_iter()
                            .collect();
                    }
                };
                self.active_verify = Some(ActiveVerify { verify_id, handle });

                let mut out = Vec::new();
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                out.push(self.sig_verify_finger_selected(FPRINT_DEFAULT_FINGER));
                out.push(self.sig_finger_needed_changed(true));
                out
            }
            "VerifyStop" => {
                if self.claimed_by.as_deref() != Some(sender.as_str()) {
                    return self
                        .make_error(
                            msg,
                            FPRINT_ERR_CLAIM_DEVICE,
                            "Must Claim device before VerifyStop",
                        )
                        .into_iter()
                        .collect();
                }
                let was_verifying = self.cancel_active_verify_silent();
                let mut out = Vec::new();
                if let Some(reply) = self.make_reply(msg, None, Vec::new()) {
                    out.push(reply);
                }
                if was_verifying {
                    out.push(self.sig_finger_needed_changed(false));
                }
                out
            }
            "EnrollStart"
            | "EnrollStop"
            | "DeleteEnrolledFingers"
            | "DeleteEnrolledFingers2"
            | "DeleteEnrolledFinger" => self
                .make_error(
                    msg,
                    FPRINT_ERR_PERMISSION_DENIED,
                    ENROLL_MANAGED_ON_MACOS_MSG,
                )
                .into_iter()
                .collect(),
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {FPRINT_DEVICE_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }
}

fn introspect_xml(path: &str, device_available: bool) -> Option<&'static str> {
    match path {
        FPRINT_ROOT_PATH => Some(
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <node name="net"/>
</node>"#,
        ),
        FPRINT_NET_PATH => Some(
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <node name="reactivated"/>
</node>"#,
        ),
        FPRINT_REACTIVATED_PATH => Some(
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <node name="Fprint"/>
</node>"#,
        ),
        FPRINT_BASE_PATH => Some(
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <node name="Manager"/>
  <node name="Device"/>
</node>"#,
        ),
        FPRINT_MANAGER_PATH => Some(
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="net.reactivated.Fprint.Manager">
    <method name="GetDevices"><arg name="devices" type="ao" direction="out"/></method>
    <method name="GetDefaultDevice"><arg name="device" type="o" direction="out"/></method>
  </interface>
</node>"#,
        ),
        FPRINT_DEVICE_PARENT_PATH => {
            if device_available {
                Some(
                    r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <node name="0"/>
</node>"#,
                )
            } else {
                Some(
                    r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
</node>"#,
                )
            }
        }
        FPRINT_DEVICE_PATH => Some(
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg name="xml_data" type="s" direction="out"/></method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
    <method name="Set">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="in"/>
    </method>
    <signal name="PropertiesChanged">
      <arg name="interface_name" type="s"/>
      <arg name="changed_properties" type="a{sv}"/>
      <arg name="invalidated_properties" type="as"/>
    </signal>
  </interface>
  <interface name="net.reactivated.Fprint.Device">
    <method name="ListEnrolledFingers">
      <arg name="username" type="s" direction="in"/>
      <arg name="enrolled_fingers" type="as" direction="out"/>
    </method>
    <method name="DeleteEnrolledFingers">
      <arg name="username" type="s" direction="in"/>
    </method>
    <method name="DeleteEnrolledFingers2"/>
    <method name="DeleteEnrolledFinger">
      <arg name="finger_name" type="s" direction="in"/>
    </method>
    <method name="Claim">
      <arg name="username" type="s" direction="in"/>
    </method>
    <method name="Release"/>
    <method name="VerifyStart">
      <arg name="finger_name" type="s" direction="in"/>
    </method>
    <method name="VerifyStop"/>
    <method name="EnrollStart">
      <arg name="finger_name" type="s" direction="in"/>
    </method>
    <method name="EnrollStop"/>
    <signal name="VerifyFingerSelected">
      <arg name="finger_name" type="s"/>
    </signal>
    <signal name="VerifyStatus">
      <arg name="result" type="s"/>
      <arg name="done" type="b"/>
    </signal>
    <signal name="EnrollStatus">
      <arg name="result" type="s"/>
      <arg name="done" type="b"/>
    </signal>
    <property name="name" type="s" access="read"/>
    <property name="num-enroll-stages" type="i" access="read"/>
    <property name="scan-type" type="s" access="read"/>
    <property name="finger-present" type="b" access="read"/>
    <property name="finger-needed" type="b" access="read"/>
  </interface>
</node>"#,
        ),
        _ => None,
    }
}

// ------------------------------------------------------------------ Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw_wifi::DbusVal;

    fn call_msg(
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
            interface: if iface.is_empty() {
                None
            } else {
                Some(iface.to_string())
            },
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(FPRINT_SERVICE.to_string()),
            sender: Some(sender.to_string()),
            signature: sig.map(str::to_string),
            body,
        }
    }

    fn str_body(s: &str) -> Vec<u8> {
        let mut w = DbusWriter::new_le();
        w.put_str(s);
        w.finish()
    }

    fn str2_body(a: &str, b: &str) -> Vec<u8> {
        let mut w = DbusWriter::new_le();
        w.put_str(a);
        w.put_str(b);
        w.finish()
    }

    fn name_owner_changed(name: &str, old_owner: &str, new_owner: &str) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(name);
        w.put_str(old_owner);
        w.put_str(new_owner);
        DbusMessage {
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
            body: w.finish(),
        }
    }

    #[test]
    fn manager_reports_device_when_available_and_errors_when_unavailable() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let mut svc = FprintdService::new(Arc::clone(&backend));

        let resp = svc.handle_message(&call_msg(
            1,
            ":1.10",
            FPRINT_MANAGER_PATH,
            FPRINT_MANAGER_IFACE,
            "GetDevices",
            None,
            vec![],
        ));
        assert_eq!(resp.len(), 1);
        assert_eq!(resp[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(resp[0].signature.as_deref(), Some("ao"));
        let paths = DbusReader::new(&resp[0].body, resp[0].endian)
            .read_array(4, |r| r.get_str())
            .unwrap();
        assert_eq!(paths, vec![FPRINT_DEVICE_PATH.to_string()]);

        let def = svc.handle_message(&call_msg(
            2,
            ":1.10",
            FPRINT_MANAGER_PATH,
            FPRINT_MANAGER_IFACE,
            "GetDefaultDevice",
            None,
            vec![],
        ));
        assert_eq!(def[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(def[0].signature.as_deref(), Some("o"));
        let dev_path = DbusReader::new(&def[0].body, def[0].endian)
            .get_str()
            .unwrap();
        assert_eq!(dev_path, FPRINT_DEVICE_PATH);

        // Switch backend to unavailable.
        backend.set_probe(BiometryProbe {
            available: false,
            enrolled: false,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        });

        let empty = svc.handle_message(&call_msg(
            3,
            ":1.10",
            FPRINT_MANAGER_PATH,
            FPRINT_MANAGER_IFACE,
            "GetDevices",
            None,
            vec![],
        ));
        let paths = DbusReader::new(&empty[0].body, empty[0].endian)
            .read_array(4, |r| r.get_str())
            .unwrap();
        assert!(paths.is_empty());

        let no_dev = svc.handle_message(&call_msg(
            4,
            ":1.10",
            FPRINT_MANAGER_PATH,
            FPRINT_MANAGER_IFACE,
            "GetDefaultDevice",
            None,
            vec![],
        ));
        assert_eq!(no_dev[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            no_dev[0].error_name.as_deref(),
            Some(FPRINT_ERR_NO_SUCH_DEVICE)
        );
    }

    #[test]
    fn device_properties_get_getall_and_readonly_set() {
        let backend = Arc::new(MockFingerprintBackend::with_probe(BiometryProbe {
            available: true,
            enrolled: true,
            device_name: "Apple Face ID".to_string(),
            scan_type: "press",
        }));
        let mut svc = FprintdService::new(backend);

        // GetAll
        let all = svc.handle_message(&call_msg(
            1,
            ":1.11",
            FPRINT_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            str_body(FPRINT_DEVICE_IFACE),
        ));
        assert_eq!(all[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(all[0].signature.as_deref(), Some("a{sv}"));
        let mut wrapped = vec![5, b'a', b'{', b's', b'v', b'}', 0, 0];
        wrapped.extend_from_slice(&all[0].body);
        let map = match DbusReader::new(&wrapped, all[0].endian)
            .get_variant()
            .unwrap()
        {
            DbusVal::Dict(m) => m,
            other => panic!("expected Dict, got {other:?}"),
        };
        assert_eq!(map.get("name"), Some(&DbusVal::Str("Apple Face ID".into())));
        assert_eq!(map.get("num-enroll-stages"), Some(&DbusVal::I32(1)));
        assert_eq!(map.get("scan-type"), Some(&DbusVal::Str("press".into())));
        assert_eq!(map.get("finger-present"), Some(&DbusVal::Bool(false)));
        assert_eq!(map.get("finger-needed"), Some(&DbusVal::Bool(false)));

        // Individual Get
        let name_prop = svc.handle_message(&call_msg(
            2,
            ":1.11",
            FPRINT_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            str2_body(FPRINT_DEVICE_IFACE, "num-enroll-stages"),
        ));
        assert_eq!(name_prop[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            DbusReader::new(&name_prop[0].body, name_prop[0].endian)
                .get_variant()
                .unwrap(),
            DbusVal::I32(1)
        );

        // Set -> PropertyReadOnly
        let mut set_w = DbusWriter::new_le();
        set_w.put_str(FPRINT_DEVICE_IFACE);
        set_w.put_str("name");
        set_w.put_variant_str("Other");
        let set_resp = svc.handle_message(&call_msg(
            3,
            ":1.11",
            FPRINT_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_w.finish(),
        ));
        assert_eq!(set_resp[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(set_resp[0].error_name.as_deref(), Some(ERR_PROPERTY_READ_ONLY));
    }

    #[test]
    fn list_enrolled_fingers_respects_enrollment_state() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let mut svc = FprintdService::new(Arc::clone(&backend));

        let ok = svc.handle_message(&call_msg(
            1,
            ":1.12",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "ListEnrolledFingers",
            Some("s"),
            str_body("alice"),
        ));
        assert_eq!(ok[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let fingers = DbusReader::new(&ok[0].body, ok[0].endian)
            .read_array(4, |r| r.get_str())
            .unwrap();
        assert_eq!(fingers, vec![FPRINT_DEFAULT_FINGER.to_string()]);

        backend.set_probe(BiometryProbe {
            available: true,
            enrolled: false,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        });
        let err = svc.handle_message(&call_msg(
            2,
            ":1.12",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "ListEnrolledFingers",
            Some("s"),
            str_body("alice"),
        ));
        assert_eq!(err[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            err[0].error_name.as_deref(),
            Some(FPRINT_ERR_NO_ENROLLED_PRINTS)
        );
    }

    #[test]
    fn claim_conflict_release_and_verify_lifecycle() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let (tx, rx) = mpsc::channel();
        let mut svc = FprintdService::with_event_sender(Arc::clone(&backend), tx);

        // VerifyStart before Claim fails with ClaimDevice.
        let unclaimed = svc.handle_message(&call_msg(
            1,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body("any"),
        ));
        assert_eq!(
            unclaimed[0].error_name.as_deref(),
            Some(FPRINT_ERR_CLAIM_DEVICE)
        );

        // Claim by :1.20 succeeds.
        let claimed = svc.handle_message(&call_msg(
            2,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            Some("s"),
            str_body("sirati"),
        ));
        assert_eq!(claimed[0].msg_type, MSG_TYPE_METHOD_RETURN);

        // Second sender gets AlreadyInUse.
        let conflict = svc.handle_message(&call_msg(
            3,
            ":1.21",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            Some("s"),
            str_body("bob"),
        ));
        assert_eq!(
            conflict[0].error_name.as_deref(),
            Some(FPRINT_ERR_ALREADY_IN_USE)
        );

        // Release by non-owner fails with ClaimDevice.
        let bad_rel = svc.handle_message(&call_msg(
            4,
            ":1.21",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Release",
            None,
            vec![],
        ));
        assert_eq!(
            bad_rel[0].error_name.as_deref(),
            Some(FPRINT_ERR_CLAIM_DEVICE)
        );

        // Invalid finger name rejected.
        let bad_finger = svc.handle_message(&call_msg(
            5,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body("left-pinky"),
        ));
        assert_eq!(
            bad_finger[0].error_name.as_deref(),
            Some(FPRINT_ERR_INVALID_FINGERNAME)
        );

        // Valid VerifyStart emits MethodReturn + VerifyFingerSelected + PropertiesChanged(finger-needed=true).
        let started = svc.handle_message(&call_msg(
            6,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body("any"),
        ));
        assert_eq!(started.len(), 3);
        assert_eq!(started[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(started[1].msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(started[1].member.as_deref(), Some("VerifyFingerSelected"));
        assert_eq!(
            DbusReader::new(&started[1].body, started[1].endian)
                .get_str()
                .unwrap(),
            FPRINT_DEFAULT_FINGER
        );
        assert_eq!(started[2].msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(started[2].member.as_deref(), Some("PropertiesChanged"));
        assert_eq!(
            backend.last_reason().as_deref(),
            Some("authenticate Linux user 'sirati' via Apple Touch ID")
        );

        // finger-needed is true while verification is in flight.
        let needed = svc.handle_message(&call_msg(
            7,
            ":1.20",
            FPRINT_DEVICE_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            str2_body(FPRINT_DEVICE_IFACE, "finger-needed"),
        ));
        assert_eq!(
            DbusReader::new(&needed[0].body, needed[0].endian)
                .get_variant()
                .unwrap(),
            DbusVal::Bool(true)
        );

        // Concurrent VerifyStart returns AlreadyInUse.
        let dup = svc.handle_message(&call_msg(
            8,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body(""),
        ));
        assert_eq!(dup[0].error_name.as_deref(), Some(FPRINT_ERR_ALREADY_IN_USE));

        // Complete verification with Match -> VerifyStatus("verify-match", true) + finger-needed=false.
        assert!(backend.complete_next(VerifyOutcome::Match));
        let evt = rx.try_recv().unwrap();
        let sigs = svc.handle_backend_event(evt);
        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs[0].member.as_deref(), Some("VerifyStatus"));
        let mut sr = DbusReader::new(&sigs[0].body, sigs[0].endian);
        assert_eq!(sr.get_str().unwrap(), "verify-match");
        assert!(sr.get_bool().unwrap());
        assert_eq!(sigs[1].member.as_deref(), Some("PropertiesChanged"));

        // Post-completion VerifyStop succeeds cleanly (matching pam_fprintd).
        let stop = svc.handle_message(&call_msg(
            9,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStop",
            None,
            vec![],
        ));
        assert_eq!(stop.len(), 1);
        assert_eq!(stop[0].msg_type, MSG_TYPE_METHOD_RETURN);

        // Release clears claim so :1.21 can claim.
        let rel = svc.handle_message(&call_msg(
            10,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Release",
            None,
            vec![],
        ));
        assert_eq!(rel[0].msg_type, MSG_TYPE_METHOD_RETURN);

        let claim2 = svc.handle_message(&call_msg(
            11,
            ":1.21",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            Some("s"),
            str_body("bob"),
        ));
        assert_eq!(claim2[0].msg_type, MSG_TYPE_METHOD_RETURN);
    }

    #[test]
    fn verify_stop_and_name_owner_changed_cancel_active_verify() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let (tx, _rx) = mpsc::channel();
        let mut svc = FprintdService::with_event_sender(Arc::clone(&backend), tx);

        // Claim and VerifyStart, then VerifyStop mid-flight.
        svc.handle_message(&call_msg(
            1,
            ":1.30",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            Some("s"),
            str_body("alice"),
        ));
        svc.handle_message(&call_msg(
            2,
            ":1.30",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body("right-index-finger"),
        ));
        assert_eq!(backend.pending_count(), 1);
        let stopped = svc.handle_message(&call_msg(
            3,
            ":1.30",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStop",
            None,
            vec![],
        ));
        assert_eq!(stopped.len(), 2);
        assert_eq!(stopped[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(stopped[1].member.as_deref(), Some("PropertiesChanged"));
        assert_eq!(backend.cancel_count(), 1);
        assert_eq!(backend.pending_count(), 0);

        // Start another verify and simulate client crash via NameOwnerChanged.
        svc.handle_message(&call_msg(
            4,
            ":1.30",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body(""),
        ));
        assert_eq!(backend.pending_count(), 1);

        let disconnect_sigs = svc.handle_message(&name_owner_changed(":1.30", ":1.30", ""));
        assert_eq!(disconnect_sigs.len(), 1);
        assert_eq!(disconnect_sigs[0].member.as_deref(), Some("PropertiesChanged"));
        assert_eq!(backend.cancel_count(), 2);
        assert_eq!(backend.pending_count(), 0);

        // Another client can immediately Claim because :1.30 was auto-released.
        let claim2 = svc.handle_message(&call_msg(
            5,
            ":1.31",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            Some("s"),
            str_body("charlie"),
        ));
        assert_eq!(claim2[0].msg_type, MSG_TYPE_METHOD_RETURN);
    }

    #[test]
    fn enrollment_and_deletion_return_permission_denied() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let mut svc = FprintdService::new(backend);

        for (i, (member, sig, body)) in [
            ("EnrollStart", Some("s"), str_body("right-index-finger")),
            ("EnrollStop", None, vec![]),
            ("DeleteEnrolledFingers", Some("s"), str_body("alice")),
            ("DeleteEnrolledFingers2", None, vec![]),
            (
                "DeleteEnrolledFinger",
                Some("s"),
                str_body("right-index-finger"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = svc.handle_message(&call_msg(
                (i + 1) as u32,
                ":1.40",
                FPRINT_DEVICE_PATH,
                FPRINT_DEVICE_IFACE,
                member,
                sig,
                body,
            ));
            assert_eq!(resp[0].msg_type, MSG_TYPE_ERROR, "for {member}");
            assert_eq!(
                resp[0].error_name.as_deref(),
                Some(FPRINT_ERR_PERMISSION_DENIED),
                "for {member}"
            );
            let msg = DbusReader::new(&resp[0].body, resp[0].endian)
                .get_str()
                .unwrap();
            assert!(msg.contains("Touch ID & Password"), "for {member}: {msg}");
        }
    }

    #[test]
    fn introspect_and_peer_work_on_all_object_paths() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let mut svc = FprintdService::new(backend);

        for (path, expected_snippet) in [
            (FPRINT_ROOT_PATH, r#"<node name="net"/>"#),
            (FPRINT_NET_PATH, r#"<node name="reactivated"/>"#),
            (FPRINT_REACTIVATED_PATH, r#"<node name="Fprint"/>"#),
            (FPRINT_BASE_PATH, r#"<node name="Manager"/>"#),
            (
                FPRINT_MANAGER_PATH,
                r#"<interface name="net.reactivated.Fprint.Manager">"#,
            ),
            (FPRINT_DEVICE_PARENT_PATH, r#"<node name="0"/>"#),
            (
                FPRINT_DEVICE_PATH,
                r#"<interface name="net.reactivated.Fprint.Device">"#,
            ),
        ] {
            let resp = svc.handle_message(&call_msg(
                1,
                ":1.50",
                path,
                DBUS_INTROSPECT_IFACE,
                "Introspect",
                None,
                vec![],
            ));
            assert_eq!(resp[0].msg_type, MSG_TYPE_METHOD_RETURN, "path {path}");
            let xml = DbusReader::new(&resp[0].body, resp[0].endian)
                .get_str()
                .unwrap();
            assert!(
                xml.contains(expected_snippet),
                "path {path} XML missing {expected_snippet}: {xml}"
            );
        }

        let ping = svc.handle_message(&call_msg(
            2,
            ":1.50",
            FPRINT_DEVICE_PATH,
            DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        ));
        assert_eq!(ping[0].msg_type, MSG_TYPE_METHOD_RETURN);

        let mid = svc.handle_message(&call_msg(
            3,
            ":1.50",
            FPRINT_MANAGER_PATH,
            DBUS_PEER_IFACE,
            "GetMachineId",
            None,
            vec![],
        ));
        assert_eq!(mid[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            DbusReader::new(&mid[0].body, mid[0].endian)
                .get_str()
                .unwrap(),
            MACHINE_ID
        );
    }

    #[test]
    fn outcome_status_strings_match_fprintd_spec() {
        assert_eq!(VerifyOutcome::Match.as_fprint_status(), "verify-match");
        assert_eq!(VerifyOutcome::NoMatch.as_fprint_status(), "verify-no-match");
        assert_eq!(
            VerifyOutcome::Disconnected.as_fprint_status(),
            "verify-disconnected"
        );
        assert_eq!(
            VerifyOutcome::UnknownError.as_fprint_status(),
            "verify-unknown-error"
        );
    }

    #[test]
    fn unknown_and_malformed_calls_always_return_dbus_error() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let mut svc = FprintdService::new(backend);

        let cases = [
            ("/unknown/path", FPRINT_MANAGER_IFACE, "GetDevices", None, vec![]),
            (FPRINT_MANAGER_PATH, "com.example.Bogus", "GetDevices", None, vec![]),
            (FPRINT_MANAGER_PATH, FPRINT_MANAGER_IFACE, "BogusMethod", None, vec![]),
            (FPRINT_DEVICE_PATH, FPRINT_DEVICE_IFACE, "BogusMethod", None, vec![]),
            (FPRINT_DEVICE_PATH, FPRINT_DEVICE_IFACE, "Claim", Some("s"), vec![]),
            (FPRINT_DEVICE_PATH, FPRINT_DEVICE_IFACE, "VerifyStart", Some("s"), vec![]),
            (FPRINT_DEVICE_PATH, FPRINT_DEVICE_IFACE, "ListEnrolledFingers", Some("s"), vec![]),
            (FPRINT_DEVICE_PATH, DBUS_PROPS_IFACE, "Get", Some("ss"), vec![]),
            (FPRINT_DEVICE_PATH, DBUS_PROPS_IFACE, "GetAll", Some("s"), vec![]),
            (FPRINT_DEVICE_PATH, DBUS_PROPS_IFACE, "Set", Some("ssv"), vec![]),
            (FPRINT_DEVICE_PATH, DBUS_PROPS_IFACE, "Get", Some("ss"), str2_body(FPRINT_DEVICE_IFACE, "nonexistent")),
            (FPRINT_MANAGER_PATH, DBUS_PROPS_IFACE, "GetAll", Some("s"), str_body(FPRINT_MANAGER_IFACE)),
            ("/unknown/path", DBUS_INTROSPECT_IFACE, "Introspect", None, vec![]),
        ];

        for (i, (path, iface, member, sig, body)) in cases.into_iter().enumerate() {
            let serial = (100 + i) as u32;
            let resp = svc.handle_message(&call_msg(serial, ":1.60", path, iface, member, sig, body));
            assert_eq!(resp.len(), 1, "case {i} ({path} {iface}.{member})");
            assert_eq!(resp[0].msg_type, MSG_TYPE_ERROR, "case {i}");
            assert_eq!(resp[0].reply_serial, Some(serial), "case {i}");
        }
    }

    #[test]
    fn stale_verify_done_after_cancel_and_restart_is_ignored() {
        let backend = Arc::new(MockFingerprintBackend::new_touch_id());
        let (tx, rx) = mpsc::channel();
        let mut svc = FprintdService::with_event_sender(Arc::clone(&backend), tx);

        svc.handle_message(&call_msg(
            1,
            ":1.70",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            Some("s"),
            str_body("alice"),
        ));
        svc.handle_message(&call_msg(
            2,
            ":1.70",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body("any"),
        ));
        svc.handle_message(&call_msg(
            3,
            ":1.70",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStop",
            None,
            vec![],
        ));
        svc.handle_message(&call_msg(
            4,
            ":1.70",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            Some("s"),
            str_body("any"),
        ));

        // Stale event from verify_id 1 must not complete verify_id 2.
        let stale = svc.handle_backend_event(FingerprintEvent::VerifyDone {
            verify_id: 1,
            outcome: VerifyOutcome::Disconnected,
        });
        assert!(stale.is_empty());

        // Real completion of verify_id 2 succeeds.
        assert!(backend.complete_next(VerifyOutcome::NoMatch));
        let evt = rx.try_recv().unwrap();
        let sigs = svc.handle_backend_event(evt);
        assert_eq!(sigs.len(), 2);
        let mut r = DbusReader::new(&sigs[0].body, sigs[0].endian);
        assert_eq!(r.get_str().unwrap(), "verify-no-match");
        assert!(r.get_bool().unwrap());
    }
}
