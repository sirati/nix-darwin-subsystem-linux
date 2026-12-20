//! macOS Keychain + Touch ID unlock bridge for unmodified upstream `gnome-keyring-daemon`.
//!
//! Architecture:
//! - Platform-neutral [`KeychainBackend`] trait reusing [`crate::hw_fingerprint::FingerprintBackend`]
//!   so Touch ID probing and verification are shared cleanly with `fprintd`.
//! - macOS [`macos::MacOsKeychainBackend`] dynamically loads `Security.framework` and
//!   `CoreFoundation.framework` via `dlopen` + `dlsym` (zero extra crates in `Cargo.lock`,
//!   0.00% idle CPU, 100% headless `has_secret` metadata probe).
//! - Data Protection Keychain (`kSecAccessControlBiometryCurrentSet`) is tried first; on
//!   ad-hoc-signed Nix binaries where `SecItemAdd` returns `errSecMissingEntitlement` (`-34018`),
//!   storage falls back to the standard login Keychain and `load_secret` gates retrieval behind
//!   `LAContext` Touch ID verification (`MacOsFingerprintBackend`) before reading secret bytes.
//! - Secret byte buffers are zeroized via volatile writes + compiler fence before drop.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering, compiler_fence};
use std::sync::{Mutex, mpsc};

use crate::hw_fingerprint::{BiometryProbe, FingerprintBackend, VerifyOutcome};

/// Keychain generic-password service name for the GNOME Keyring Touch ID unlock bridge.
pub const KEYRING_SERVICE: &str = "org.waycompose.gnome-keyring";

/// Default localized Touch ID prompt shown when unlocking Linux GNOME Keyring.
pub const DEFAULT_UNLOCK_REASON: &str = "Unlock Linux GNOME Keyring";

/// Upper bound on stdin passphrase length (64 KiB) to prevent unbounded allocation.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

// ------------------------------------------------------------ Zeroization ---

/// Overwrite every byte in `buf` with `0` using volatile writes followed by a
/// `SeqCst` compiler fence so the compiler cannot elide clearing secret memory.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively-borrowed mutable reference.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroize all bytes in `buf` and clear its length.
pub fn zeroize_vec(buf: &mut Vec<u8>) {
    zeroize_bytes(buf.as_mut_slice());
    buf.clear();
}

/// Strip trailing `\r` and `\n` line endings from `buf`, zeroizing stripped bytes in place.
pub fn trim_trailing_crlf(buf: &mut Vec<u8>) {
    while let Some(&last) = buf.last() {
        if last == b'\n' || last == b'\r' {
            let idx = buf.len() - 1;
            // SAFETY: `idx` is strictly within `0..buf.len()`.
            unsafe {
                std::ptr::write_volatile(buf.as_mut_ptr().add(idx), 0);
            }
            buf.pop();
        } else {
            break;
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// RAII wrapper around a secret byte buffer that always zeroizes memory on drop.
pub struct SecretBytes {
    bytes: Vec<u8>,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize_vec(&mut self.bytes);
    }
}

// ---------------------------------------------------- Platform-neutral API ---

/// Platform-neutral host Keychain storage trait.
pub trait KeychainBackend: Send + Sync + 'static {
    /// Metadata-only check for whether a secret exists.
    ///
    /// MUST NEVER prompt Touch ID or present any UI.
    fn has_secret(&self, service: &str, account: &str) -> Result<bool, String>;

    /// Store or replace a secret for `(service, account)`.
    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), String>;

    /// Load a secret for `(service, account)`.
    fn load_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String>;

    /// Delete a stored secret for `(service, account)`.
    ///
    /// Returns `Ok(true)` if an item was removed, or `Ok(false)` if none existed.
    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, String>;

    /// Whether [`Self::load_secret`] already enforces Touch ID gating internally
    /// (both Secure Enclave native prompts and login-Keychain `LAContext` fallback).
    ///
    /// Returning `false` (the default, used by mocks) instructs
    /// [`TouchIdKeyringService::unlock`] to verify via [`FingerprintBackend`] before
    /// calling [`Self::load_secret`].
    fn load_secret_enforces_biometry(&self) -> bool {
        false
    }
}

/// Headless status snapshot emitted by `wc-touchid-keyring status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringStatus {
    pub biometry_available: bool,
    pub biometry_enrolled: bool,
    pub biometry_type: String,
    pub keyring_stored: bool,
}

impl KeyringStatus {
    pub fn from_probe(probe: &BiometryProbe, keyring_stored: bool) -> Self {
        let biometry_type = if probe.available {
            probe.device_name.clone()
        } else {
            "none".to_string()
        };
        Self {
            biometry_available: probe.available,
            biometry_enrolled: probe.enrolled,
            biometry_type,
            keyring_stored,
        }
    }

    /// Serialize to compact JSON with exact keys required by `wc-touchid-keyring status`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"biometry_available\":{},\"biometry_enrolled\":{},\"biometry_type\":\"{}\",\"keyring_stored\":{}}}",
            self.biometry_available,
            self.biometry_enrolled,
            escape_json_str(&self.biometry_type),
            self.keyring_stored
        )
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Resolve the default Keychain account name from the environment (`USER`, then `LOGNAME`).
pub fn default_account() -> String {
    for var in ["USER", "LOGNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.contains('\0') {
                return trimmed.to_string();
            }
        }
    }
    "user".to_string()
}

/// Synchronously run a single one-shot biometric verification via [`FingerprintBackend`].
///
/// Blocks with 0% CPU on an `mpsc` channel until the biometric reply fires.
/// Returns `Ok(())` strictly on [`VerifyOutcome::Match`].
pub fn verify_touch_id_sync<F: FingerprintBackend + ?Sized>(
    fingerprint: &F,
    reason: &str,
) -> Result<(), String> {
    let (tx, rx) = mpsc::sync_channel::<VerifyOutcome>(1);
    let handle = fingerprint.start_verify(
        reason.to_string(),
        Box::new(move |outcome| {
            let _ = tx.send(outcome);
        }),
    )?;
    let outcome = match rx.recv() {
        Ok(outcome) => outcome,
        Err(_) => {
            fingerprint.cancel_verify(&handle);
            return Err("Touch ID verification ended without an outcome".to_string());
        }
    };
    match outcome {
        VerifyOutcome::Match => Ok(()),
        VerifyOutcome::NoMatch => Err("Touch ID verification failed: no match".to_string()),
        VerifyOutcome::Disconnected => Err("Touch ID verification cancelled".to_string()),
        VerifyOutcome::UnknownError => {
            Err("Touch ID verification failed: unknown error".to_string())
        }
    }
}

/// High-level Touch ID + Keychain bridge service parameterized by backends for testing.
pub struct TouchIdKeyringService<K: KeychainBackend, F: FingerprintBackend> {
    keychain: K,
    fingerprint: F,
    service: String,
}

impl<K: KeychainBackend, F: FingerprintBackend> TouchIdKeyringService<K, F> {
    pub fn new(keychain: K, fingerprint: F) -> Self {
        Self::with_service(keychain, fingerprint, KEYRING_SERVICE.to_string())
    }

    pub fn with_service(keychain: K, fingerprint: F, service: String) -> Self {
        Self {
            keychain,
            fingerprint,
            service,
        }
    }

    pub fn keychain(&self) -> &K {
        &self.keychain
    }

    pub fn fingerprint(&self) -> &F {
        &self.fingerprint
    }

    /// 100% headless status check: never invokes `start_verify` or reads secret bytes.
    pub fn status(&self, account: &str) -> Result<KeyringStatus, String> {
        validate_account(account)?;
        let probe = self.fingerprint.probe();
        let stored = self.keychain.has_secret(&self.service, account)?;
        Ok(KeyringStatus::from_probe(&probe, stored))
    }

    /// Store a non-empty passphrase in the host Keychain.
    pub fn store(&self, account: &str, secret: &[u8]) -> Result<(), String> {
        validate_account(account)?;
        if secret.is_empty() {
            return Err("passphrase must not be empty".to_string());
        }
        self.keychain.store_secret(&self.service, account, secret)
    }

    /// Verify Touch ID and fetch the stored passphrase as a zeroizing [`SecretBytes`].
    pub fn unlock(&self, account: &str) -> Result<SecretBytes, String> {
        validate_account(account)?;
        if !self.keychain.has_secret(&self.service, account)? {
            return Err(format!(
                "no keyring passphrase stored for account '{account}'; run `wc-touchid-keyring store` first"
            ));
        }
        if !self.keychain.load_secret_enforces_biometry() {
            verify_touch_id_sync(&self.fingerprint, DEFAULT_UNLOCK_REASON)?;
        }
        let secret = self
            .keychain
            .load_secret(&self.service, account)?
            .ok_or_else(|| {
                format!(
                    "no keyring passphrase stored for account '{account}'; run `wc-touchid-keyring store` first"
                )
            })?;
        Ok(SecretBytes::new(secret))
    }

    /// Delete the stored passphrase from the host Keychain.
    pub fn delete(&self, account: &str) -> Result<bool, String> {
        validate_account(account)?;
        self.keychain.delete_secret(&self.service, account)
    }
}

fn validate_account(account: &str) -> Result<(), String> {
    if account.is_empty() || account.contains('\0') {
        return Err("account name must be non-empty and contain no NUL bytes".to_string());
    }
    Ok(())
}

// ------------------------------------------------------------- CLI support ---

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliCommand {
    Status,
    Store,
    Unlock,
    Delete,
    Help,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliArgs {
    pub command: CliCommand,
    pub account: Option<String>,
}

pub fn cli_usage() -> &'static str {
    "usage: wc-touchid-keyring <status|store|unlock|delete> [--account <user>]\n\
     \n\
     Commands:\n\
       status   Print headless biometry and Keychain state as JSON (never prompts)\n\
       store    Read GNOME Keyring passphrase from stdin and store in macOS Keychain\n\
       unlock   Verify Touch ID and write stored passphrase + newline to stdout\n\
       delete   Delete stored passphrase from macOS Keychain\n\
     \n\
     Note: Passphrases are only read from stdin, never accepted in argv."
}

/// Parse CLI arguments (excluding argv[0]), rejecting unknown options or extra
/// positional arguments so secrets are never accidentally passed via argv.
pub fn parse_cli_args<I>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut command: Option<CliCommand> = None;
    let mut account: Option<String> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CliArgs {
                    command: CliCommand::Help,
                    account: None,
                });
            }
            "--account" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --account".to_string())?;
                validate_account(&val)?;
                account = Some(val);
            }
            other if other.starts_with("--account=") => {
                let val = other.trim_start_matches("--account=");
                validate_account(val)?;
                account = Some(val.to_string());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'\n{}", cli_usage()));
            }
            "status" if command.is_none() => command = Some(CliCommand::Status),
            "store" if command.is_none() => command = Some(CliCommand::Store),
            "unlock" if command.is_none() => command = Some(CliCommand::Unlock),
            "delete" if command.is_none() => command = Some(CliCommand::Delete),
            other => {
                if command.is_some() {
                    return Err(format!(
                        "unexpected argument '{other}' (passphrases must be piped on stdin, never passed in argv)"
                    ));
                }
                return Err(format!("unknown command '{other}'\n{}", cli_usage()));
            }
        }
    }

    let command = command.ok_or_else(|| format!("missing command\n{}", cli_usage()))?;
    Ok(CliArgs { command, account })
}

/// Read a passphrase from `reader`, strip trailing `\r\n`, validate non-empty,
/// and wrap it in a zeroizing [`SecretBytes`].
pub fn read_passphrase_from_reader<R: Read>(reader: R) -> Result<SecretBytes, String> {
    let mut raw = Vec::new();
    let mut limited = reader.take((MAX_SECRET_BYTES as u64) + 1);
    if let Err(err) = limited.read_to_end(&mut raw) {
        zeroize_vec(&mut raw);
        return Err(format!("failed to read passphrase from stdin: {err}"));
    }
    if raw.len() > MAX_SECRET_BYTES {
        zeroize_vec(&mut raw);
        return Err(format!(
            "passphrase exceeds maximum size of {MAX_SECRET_BYTES} bytes"
        ));
    }
    trim_trailing_crlf(&mut raw);
    if raw.is_empty() {
        zeroize_vec(&mut raw);
        return Err("passphrase must not be empty".to_string());
    }
    Ok(SecretBytes::new(raw))
}

/// Execute a parsed CLI command against any [`TouchIdKeyringService`], reading
/// stdin from `stdin` and writing stdout to `stdout`.
pub fn run_cli_with_service<K, F, R, W>(
    service: &TouchIdKeyringService<K, F>,
    cli: &CliArgs,
    stdin: R,
    mut stdout: W,
) -> Result<(), String>
where
    K: KeychainBackend,
    F: FingerprintBackend,
    R: Read,
    W: Write,
{
    let account = cli.account.clone().unwrap_or_else(default_account);
    match cli.command {
        CliCommand::Help => {
            writeln!(stdout, "{}", cli_usage()).map_err(|e| format!("stdout write failed: {e}"))?;
            stdout
                .flush()
                .map_err(|e| format!("stdout flush failed: {e}"))?;
            Ok(())
        }
        CliCommand::Status => {
            let status = service.status(&account)?;
            writeln!(stdout, "{}", status.to_json())
                .map_err(|e| format!("stdout write failed: {e}"))?;
            stdout
                .flush()
                .map_err(|e| format!("stdout flush failed: {e}"))?;
            Ok(())
        }
        CliCommand::Store => {
            let secret = read_passphrase_from_reader(stdin)?;
            service.store(&account, secret.as_bytes())?;
            drop(secret);
            Ok(())
        }
        CliCommand::Unlock => {
            let secret = service.unlock(&account)?;
            let write_res = (|| -> io::Result<()> {
                stdout.write_all(secret.as_bytes())?;
                stdout.write_all(b"\n")?;
                stdout.flush()
            })();
            drop(secret);
            write_res.map_err(|e| format!("stdout write failed: {e}"))?;
            Ok(())
        }
        CliCommand::Delete => {
            let _ = service.delete(&account)?;
            Ok(())
        }
    }
}

// -------------------------------------------------------- Mock backend ---

/// Deterministic in-memory Keychain backend for Linux hosts and unit tests.
pub struct MockKeychainBackend {
    items: Mutex<HashMap<(String, String), Vec<u8>>>,
    has_calls: AtomicUsize,
    store_calls: AtomicUsize,
    load_calls: AtomicUsize,
    delete_calls: AtomicUsize,
}

impl Default for MockKeychainBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockKeychainBackend {
    pub fn new() -> Self {
        Self {
            items: Mutex::new(HashMap::new()),
            has_calls: AtomicUsize::new(0),
            store_calls: AtomicUsize::new(0),
            load_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
        }
    }

    pub fn has_calls(&self) -> usize {
        self.has_calls.load(Ordering::SeqCst)
    }

    pub fn store_calls(&self) -> usize {
        self.store_calls.load(Ordering::SeqCst)
    }

    pub fn load_calls(&self) -> usize {
        self.load_calls.load(Ordering::SeqCst)
    }

    pub fn delete_calls(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }
}

impl Drop for MockKeychainBackend {
    fn drop(&mut self) {
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        for (_, mut secret) in guard.drain() {
            zeroize_vec(&mut secret);
        }
    }
}

impl KeychainBackend for MockKeychainBackend {
    fn has_secret(&self, service: &str, account: &str) -> Result<bool, String> {
        self.has_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.contains_key(&(service.to_string(), account.to_string())))
    }

    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        self.store_calls.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = guard.insert(
            (service.to_string(), account.to_string()),
            secret.to_vec(),
        ) {
            zeroize_vec(&mut old);
        }
        Ok(())
    }

    fn load_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<bool, String> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = guard.remove(&(service.to_string(), account.to_string())) {
            zeroize_vec(&mut old);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

// -------------------------------------------------- macOS Keychain backend ---

#[cfg(target_os = "macos")]
pub mod macos {
    //! macOS Keychain backend dynamically loading `Security.framework` and
    //! `CoreFoundation.framework` via `dlopen` + `dlsym`. Zero extra crates
    //! and zero linker flags.

    use super::*;
    use crate::hw_fingerprint::macos::MacOsFingerprintBackend;
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::ptr;
    use std::sync::{Arc, OnceLock};

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    // SecAccessControlCreateFlags (Security/SecAccessControl.h)
    const K_SEC_ACCESS_CONTROL_BIOMETRY_CURRENT_SET: usize = 1usize << 3;

    // OSStatus codes (Security/SecBase.h)
    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_USER_CANCELED: i32 = -128;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
    const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFErrorRef = *mut c_void;
    type CFIndex = isize;
    type OSStatus = i32;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    unsafe fn open_lib(path: &CStr) -> *mut c_void {
        // SAFETY: Trusted system framework path passed as static NUL-terminated C string.
        unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) }
    }

    unsafe fn load_fn<T>(handle: *mut c_void, name: &CStr) -> Option<T> {
        // SAFETY: `handle` stays loaded for the process lifetime and `name` is NUL-terminated.
        let p = unsafe { dlsym(handle, name.as_ptr()) };
        if p.is_null() {
            None
        } else {
            // SAFETY: Caller specifies the exact C function pointer signature for `name`.
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }
    }

    unsafe fn load_cf_const(handle: *mut c_void, name: &CStr) -> Option<CFTypeRef> {
        // SAFETY: `extern const CFStringRef/CFBooleanRef` symbols store a pointer value.
        let sym: *const CFTypeRef = unsafe { dlsym(handle, name.as_ptr()) }.cast();
        if sym.is_null() {
            return None;
        }
        // SAFETY: Symbol points to a valid static CoreFoundation constant pointer.
        let val = unsafe { *sym };
        if val.is_null() { None } else { Some(val) }
    }

    struct SecurityApi {
        _cf: *mut c_void,
        _sec: *mut c_void,
        // CoreFoundation functions
        cf_release: unsafe extern "C" fn(CFTypeRef),
        cf_string_create_with_bytes:
            unsafe extern "C" fn(CFAllocatorRef, *const u8, CFIndex, u32, u8) -> CFStringRef,
        cf_data_create: unsafe extern "C" fn(CFAllocatorRef, *const u8, CFIndex) -> CFDataRef,
        cf_data_get_length: unsafe extern "C" fn(CFDataRef) -> CFIndex,
        cf_data_get_byte_ptr: unsafe extern "C" fn(CFDataRef) -> *const u8,
        cf_dictionary_create_mutable:
            unsafe extern "C" fn(CFAllocatorRef, CFIndex, *const c_void, *const c_void)
                -> CFMutableDictionaryRef,
        cf_dictionary_set_value:
            unsafe extern "C" fn(CFMutableDictionaryRef, *const c_void, *const c_void),
        cf_get_type_id: unsafe extern "C" fn(CFTypeRef) -> usize,
        cf_data_get_type_id: unsafe extern "C" fn() -> usize,
        // CoreFoundation constants
        k_cf_boolean_true: CFBooleanRef,
        k_cf_type_dict_key_callbacks: *const c_void,
        k_cf_type_dict_value_callbacks: *const c_void,
        // Security functions
        sec_item_copy_matching: unsafe extern "C" fn(CFDictionaryRef, *mut CFTypeRef) -> OSStatus,
        sec_item_add: unsafe extern "C" fn(CFDictionaryRef, *mut CFTypeRef) -> OSStatus,
        sec_item_delete: unsafe extern "C" fn(CFDictionaryRef) -> OSStatus,
        sec_access_control_create_with_flags: Option<
            unsafe extern "C" fn(CFAllocatorRef, CFTypeRef, usize, *mut CFErrorRef) -> CFTypeRef,
        >,
        // Security constants
        k_sec_class: CFStringRef,
        k_sec_class_generic_password: CFStringRef,
        k_sec_attr_service: CFStringRef,
        k_sec_attr_account: CFStringRef,
        k_sec_attr_accessible: CFStringRef,
        k_sec_attr_accessible_when_unlocked_this_device_only: CFStringRef,
        k_sec_attr_access_control: Option<CFStringRef>,
        k_sec_value_data: CFStringRef,
        k_sec_return_data: CFStringRef,
        k_sec_return_attributes: CFStringRef,
        k_sec_match_limit: CFStringRef,
        k_sec_match_limit_one: CFStringRef,
        k_sec_use_data_protection_keychain: Option<CFStringRef>,
        k_sec_use_operation_prompt: Option<CFStringRef>,
        k_sec_use_authentication_ui: Option<CFStringRef>,
        k_sec_use_authentication_ui_fail: Option<CFStringRef>,
    }

    // SAFETY: Loaded framework handles, function pointers, and CoreFoundation
    // immutable constant symbols are safe to share across threads for the process lifetime.
    unsafe impl Send for SecurityApi {}
    // SAFETY: All fields are immutable function pointers and static CF constants.
    unsafe impl Sync for SecurityApi {}

    impl SecurityApi {
        fn load() -> Option<Self> {
            // SAFETY: Only system frameworks are opened and kept loaded for the process lifetime.
            unsafe {
                let cf = open_lib(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                );
                let sec = open_lib(c"/System/Library/Frameworks/Security.framework/Security");
                if cf.is_null() || sec.is_null() {
                    return None;
                }
                let key_cb = dlsym(cf, c"kCFTypeDictionaryKeyCallBacks".as_ptr());
                let val_cb = dlsym(cf, c"kCFTypeDictionaryValueCallBacks".as_ptr());
                if key_cb.is_null() || val_cb.is_null() {
                    return None;
                }
                Some(Self {
                    _cf: cf,
                    _sec: sec,
                    cf_release: load_fn(cf, c"CFRelease")?,
                    cf_string_create_with_bytes: load_fn(cf, c"CFStringCreateWithBytes")?,
                    cf_data_create: load_fn(cf, c"CFDataCreate")?,
                    cf_data_get_length: load_fn(cf, c"CFDataGetLength")?,
                    cf_data_get_byte_ptr: load_fn(cf, c"CFDataGetBytePtr")?,
                    cf_dictionary_create_mutable: load_fn(cf, c"CFDictionaryCreateMutable")?,
                    cf_dictionary_set_value: load_fn(cf, c"CFDictionarySetValue")?,
                    cf_get_type_id: load_fn(cf, c"CFGetTypeID")?,
                    cf_data_get_type_id: load_fn(cf, c"CFDataGetTypeID")?,
                    k_cf_boolean_true: load_cf_const(cf, c"kCFBooleanTrue")?,
                    k_cf_type_dict_key_callbacks: key_cb,
                    k_cf_type_dict_value_callbacks: val_cb,
                    sec_item_copy_matching: load_fn(sec, c"SecItemCopyMatching")?,
                    sec_item_add: load_fn(sec, c"SecItemAdd")?,
                    sec_item_delete: load_fn(sec, c"SecItemDelete")?,
                    sec_access_control_create_with_flags: load_fn(
                        sec,
                        c"SecAccessControlCreateWithFlags",
                    ),
                    k_sec_class: load_cf_const(sec, c"kSecClass")?,
                    k_sec_class_generic_password: load_cf_const(sec, c"kSecClassGenericPassword")?,
                    k_sec_attr_service: load_cf_const(sec, c"kSecAttrService")?,
                    k_sec_attr_account: load_cf_const(sec, c"kSecAttrAccount")?,
                    k_sec_attr_accessible: load_cf_const(sec, c"kSecAttrAccessible")?,
                    k_sec_attr_accessible_when_unlocked_this_device_only: load_cf_const(
                        sec,
                        c"kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
                    )?,
                    k_sec_attr_access_control: load_cf_const(sec, c"kSecAttrAccessControl"),
                    k_sec_value_data: load_cf_const(sec, c"kSecValueData")?,
                    k_sec_return_data: load_cf_const(sec, c"kSecReturnData")?,
                    k_sec_return_attributes: load_cf_const(sec, c"kSecReturnAttributes")?,
                    k_sec_match_limit: load_cf_const(sec, c"kSecMatchLimit")?,
                    k_sec_match_limit_one: load_cf_const(sec, c"kSecMatchLimitOne")?,
                    k_sec_use_data_protection_keychain: load_cf_const(
                        sec,
                        c"kSecUseDataProtectionKeychain",
                    ),
                    k_sec_use_operation_prompt: load_cf_const(sec, c"kSecUseOperationPrompt"),
                    k_sec_use_authentication_ui: load_cf_const(sec, c"kSecUseAuthenticationUI"),
                    k_sec_use_authentication_ui_fail: load_cf_const(
                        sec,
                        c"kSecUseAuthenticationUIFail",
                    ),
                })
            }
        }

        fn global() -> Result<&'static Self, String> {
            static API: OnceLock<Option<SecurityApi>> = OnceLock::new();
            API.get_or_init(Self::load).as_ref().ok_or_else(|| {
                "failed to load macOS Security.framework / CoreFoundation.framework".to_string()
            })
        }

        fn make_cf_string(&self, s: &str) -> Result<OwnedCf<'_>, String> {
            let len = CFIndex::try_from(s.len())
                .map_err(|_| "string too large for CFString".to_string())?;
            // SAFETY: Valid UTF-8 byte slice and length passed to CFStringCreateWithBytes.
            let raw = unsafe {
                (self.cf_string_create_with_bytes)(
                    ptr::null(),
                    s.as_ptr(),
                    len,
                    K_CF_STRING_ENCODING_UTF8,
                    0,
                )
            };
            OwnedCf::new(self, raw).ok_or_else(|| "CFStringCreateWithBytes failed".to_string())
        }

        fn make_cf_data(&self, bytes: &[u8]) -> Result<OwnedCf<'_>, String> {
            let len = CFIndex::try_from(bytes.len())
                .map_err(|_| "secret too large for CFData".to_string())?;
            // SAFETY: Valid byte slice and length passed to CFDataCreate.
            let raw = unsafe { (self.cf_data_create)(ptr::null(), bytes.as_ptr(), len) };
            OwnedCf::new(self, raw).ok_or_else(|| "CFDataCreate failed".to_string())
        }

        fn make_base_dict(&self, service: &str, account: &str) -> Result<OwnedCfDict<'_>, String> {
            // SAFETY: Valid CoreFoundation dictionary callbacks and allocator (NULL = default).
            let raw = unsafe {
                (self.cf_dictionary_create_mutable)(
                    ptr::null(),
                    0,
                    self.k_cf_type_dict_key_callbacks,
                    self.k_cf_type_dict_value_callbacks,
                )
            };
            if raw.is_null() {
                return Err("CFDictionaryCreateMutable failed".to_string());
            }
            let dict = OwnedCfDict { api: self, raw };
            let cf_service = self.make_cf_string(service)?;
            let cf_account = self.make_cf_string(account)?;
            dict.set(self.k_sec_class, self.k_sec_class_generic_password);
            dict.set(self.k_sec_attr_service, cf_service.raw);
            dict.set(self.k_sec_attr_account, cf_account.raw);
            Ok(dict)
        }

        fn probe_item(
            &self,
            service: &str,
            account: &str,
            data_protection: bool,
        ) -> Result<bool, String> {
            if data_protection && self.k_sec_use_data_protection_keychain.is_none() {
                return Ok(false);
            }
            let dict = self.make_base_dict(service, account)?;
            dict.set(self.k_sec_return_attributes, self.k_cf_boolean_true);
            dict.set(self.k_sec_match_limit, self.k_sec_match_limit_one);
            if let (Some(ui_key), Some(ui_fail)) = (
                self.k_sec_use_authentication_ui,
                self.k_sec_use_authentication_ui_fail,
            ) {
                dict.set(ui_key, ui_fail);
            }
            if data_protection
                && let Some(dp_key) = self.k_sec_use_data_protection_keychain
            {
                dict.set(dp_key, self.k_cf_boolean_true);
            }

            let mut result: CFTypeRef = ptr::null();
            // SAFETY: Query dictionary is a valid CFDictionaryRef; result receives +1 CFTypeRef if non-null.
            let status = unsafe { (self.sec_item_copy_matching)(dict.as_ref(), &mut result) };
            let _owned_result = OwnedCf::new(self, result);
            match status {
                ERR_SEC_SUCCESS | ERR_SEC_INTERACTION_NOT_ALLOWED => Ok(true),
                ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                ERR_SEC_MISSING_ENTITLEMENT if data_protection => Ok(false),
                other => Err(format!("SecItemCopyMatching metadata probe failed: OSStatus {other}")),
            }
        }

        fn copy_secret_data(
            &self,
            service: &str,
            account: &str,
            data_protection: bool,
            prompt: Option<&str>,
        ) -> Result<Option<Vec<u8>>, String> {
            let dict = self.make_base_dict(service, account)?;
            dict.set(self.k_sec_return_data, self.k_cf_boolean_true);
            dict.set(self.k_sec_match_limit, self.k_sec_match_limit_one);
            if data_protection
                && let Some(dp_key) = self.k_sec_use_data_protection_keychain
            {
                dict.set(dp_key, self.k_cf_boolean_true);
            }
            let _prompt_guard = if let (Some(text), Some(prompt_key)) =
                (prompt, self.k_sec_use_operation_prompt)
            {
                let cf_prompt = self.make_cf_string(text)?;
                dict.set(prompt_key, cf_prompt.raw);
                Some(cf_prompt)
            } else {
                None
            };

            let mut result: CFTypeRef = ptr::null();
            // SAFETY: Query dictionary is valid; result receives +1 retained CFDataRef on success.
            let status = unsafe { (self.sec_item_copy_matching)(dict.as_ref(), &mut result) };
            let owned = OwnedCf::new(self, result);
            match status {
                ERR_SEC_SUCCESS => {
                    let Some(cf_data) = owned else {
                        return Err("SecItemCopyMatching returned success with null data".to_string());
                    };
                    // SAFETY: `cf_data.raw` is a valid non-null CFTypeRef owned by `cf_data`.
                    let type_id = unsafe { (self.cf_get_type_id)(cf_data.raw) };
                    // SAFETY: CFDataGetTypeID takes no arguments and returns CFTypeID.
                    let data_type_id = unsafe { (self.cf_data_get_type_id)() };
                    if type_id != data_type_id {
                        return Err("SecItemCopyMatching returned non-CFData payload".to_string());
                    }
                    // SAFETY: `cf_data.raw` was just verified to be a CFDataRef.
                    let len = unsafe { (self.cf_data_get_length)(cf_data.raw) };
                    if len <= 0 {
                        return Ok(Some(Vec::new()));
                    }
                    let ulen = usize::try_from(len)
                        .map_err(|_| "invalid negative CFData length".to_string())?;
                    // SAFETY: `cf_data.raw` is a valid non-empty CFDataRef.
                    let ptr = unsafe { (self.cf_data_get_byte_ptr)(cf_data.raw) };
                    if ptr.is_null() {
                        return Err("CFDataGetBytePtr returned null for non-empty data".to_string());
                    }
                    // SAFETY: `ptr` is valid for `ulen` readable bytes while `cf_data` is alive.
                    let bytes = unsafe { std::slice::from_raw_parts(ptr, ulen) }.to_vec();
                    Ok(Some(bytes))
                }
                ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                ERR_SEC_USER_CANCELED => Err("Touch ID authentication cancelled".to_string()),
                ERR_SEC_AUTH_FAILED => Err("Touch ID authentication failed".to_string()),
                other => Err(format!("SecItemCopyMatching failed: OSStatus {other}")),
            }
        }

        fn delete_in_store(
            &self,
            service: &str,
            account: &str,
            data_protection: bool,
        ) -> Result<bool, String> {
            if data_protection && self.k_sec_use_data_protection_keychain.is_none() {
                return Ok(false);
            }
            let dict = self.make_base_dict(service, account)?;
            if data_protection
                && let Some(dp_key) = self.k_sec_use_data_protection_keychain
            {
                dict.set(dp_key, self.k_cf_boolean_true);
            }
            // SAFETY: Valid CFDictionaryRef passed to SecItemDelete.
            let status = unsafe { (self.sec_item_delete)(dict.as_ref()) };
            match status {
                ERR_SEC_SUCCESS => Ok(true),
                ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                ERR_SEC_MISSING_ENTITLEMENT if data_protection => Ok(false),
                other => Err(format!("SecItemDelete failed: OSStatus {other}")),
            }
        }

        fn try_store_data_protection(
            &self,
            service: &str,
            account: &str,
            secret: &[u8],
        ) -> Result<bool, String> {
            let (Some(dp_key), Some(ac_key), Some(create_ac)) = (
                self.k_sec_use_data_protection_keychain,
                self.k_sec_attr_access_control,
                self.sec_access_control_create_with_flags,
            ) else {
                return Ok(false);
            };

            // Remove any prior Data Protection item before adding.
            let _ = self.delete_in_store(service, account, true);

            let mut cf_err: CFErrorRef = ptr::null_mut();
            // SAFETY: Protection constant is kSecAttrAccessibleWhenUnlockedThisDeviceOnly and
            // flag is kSecAccessControlBiometryCurrentSet. Error pointer receives +1 CFErrorRef if non-null.
            let ac_raw = unsafe {
                create_ac(
                    ptr::null(),
                    self.k_sec_attr_accessible_when_unlocked_this_device_only,
                    K_SEC_ACCESS_CONTROL_BIOMETRY_CURRENT_SET,
                    &mut cf_err,
                )
            };
            let _owned_err = OwnedCf::new(self, cf_err.cast_const());
            let Some(access_control) = OwnedCf::new(self, ac_raw) else {
                return Ok(false);
            };

            let dict = self.make_base_dict(service, account)?;
            let cf_data = self.make_cf_data(secret)?;
            dict.set(self.k_sec_value_data, cf_data.raw);
            dict.set(dp_key, self.k_cf_boolean_true);
            dict.set(ac_key, access_control.raw);

            // SAFETY: Valid CFDictionaryRef passed to SecItemAdd.
            let status = unsafe { (self.sec_item_add)(dict.as_ref(), ptr::null_mut()) };
            match status {
                ERR_SEC_SUCCESS => {
                    // Best-effort cleanup of any legacy login Keychain copy.
                    let _ = self.delete_in_store(service, account, false);
                    Ok(true)
                }
                ERR_SEC_MISSING_ENTITLEMENT => Ok(false),
                other => Err(format!(
                    "SecItemAdd (Data Protection Keychain) failed: OSStatus {other}"
                )),
            }
        }

        fn store_login_keychain(
            &self,
            service: &str,
            account: &str,
            secret: &[u8],
        ) -> Result<(), String> {
            let _ = self.delete_in_store(service, account, false)?;
            let dict = self.make_base_dict(service, account)?;
            let cf_data = self.make_cf_data(secret)?;
            dict.set(self.k_sec_value_data, cf_data.raw);
            dict.set(
                self.k_sec_attr_accessible,
                self.k_sec_attr_accessible_when_unlocked_this_device_only,
            );
            // SAFETY: Valid CFDictionaryRef passed to SecItemAdd.
            let status = unsafe { (self.sec_item_add)(dict.as_ref(), ptr::null_mut()) };
            if status == ERR_SEC_SUCCESS {
                Ok(())
            } else {
                Err(format!(
                    "SecItemAdd (login Keychain) failed: OSStatus {status}"
                ))
            }
        }
    }

    struct OwnedCf<'a> {
        api: &'a SecurityApi,
        raw: CFTypeRef,
    }

    impl<'a> OwnedCf<'a> {
        fn new(api: &'a SecurityApi, raw: CFTypeRef) -> Option<Self> {
            if raw.is_null() {
                None
            } else {
                Some(Self { api, raw })
            }
        }
    }

    impl Drop for OwnedCf<'_> {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: OwnedCf holds a +1 retained CoreFoundation reference.
                unsafe { (self.api.cf_release)(self.raw) };
            }
        }
    }

    struct OwnedCfDict<'a> {
        api: &'a SecurityApi,
        raw: CFMutableDictionaryRef,
    }

    impl<'a> OwnedCfDict<'a> {
        fn as_ref(&self) -> CFDictionaryRef {
            self.raw.cast_const()
        }

        fn set(&self, key: *const c_void, value: *const c_void) {
            // SAFETY: `self.raw` is a valid CFMutableDictionaryRef and `key`/`value` are valid CFTypeRefs.
            unsafe {
                (self.api.cf_dictionary_set_value)(self.raw, key, value);
            }
        }
    }

    impl Drop for OwnedCfDict<'_> {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: OwnedCfDict holds a +1 retained CFMutableDictionaryRef.
                unsafe { (self.api.cf_release)(self.raw.cast_const()) };
            }
        }
    }

    /// macOS Keychain backend backed by dynamically loaded `Security.framework`
    /// and Touch ID (`MacOsFingerprintBackend`).
    pub struct MacOsKeychainBackend {
        fingerprint: Arc<dyn FingerprintBackend>,
    }

    impl Default for MacOsKeychainBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsKeychainBackend {
        pub fn new() -> Self {
            Self::with_fingerprint(Arc::new(MacOsFingerprintBackend::new()))
        }

        pub fn with_fingerprint(fingerprint: Arc<dyn FingerprintBackend>) -> Self {
            Self { fingerprint }
        }
    }

    impl KeychainBackend for MacOsKeychainBackend {
        fn has_secret(&self, service: &str, account: &str) -> Result<bool, String> {
            let api = SecurityApi::global()?;
            if api.probe_item(service, account, true)? {
                return Ok(true);
            }
            api.probe_item(service, account, false)
        }

        fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
            let api = SecurityApi::global()?;
            if api.try_store_data_protection(service, account, secret)? {
                return Ok(());
            }
            api.store_login_keychain(service, account, secret)
        }

        fn load_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
            let api = SecurityApi::global()?;
            if api.probe_item(service, account, true)? {
                // Stored with kSecAccessControlBiometryCurrentSet: Secure Enclave
                // enforces Touch ID natively during SecItemCopyMatching.
                return api.copy_secret_data(service, account, true, Some(DEFAULT_UNLOCK_REASON));
            }
            if !api.probe_item(service, account, false)? {
                return Ok(None);
            }
            // Ad-hoc login Keychain fallback: ALWAYS gate retrieval behind Touch ID
            // BEFORE calling SecItemCopyMatching(kSecReturnData = true).
            verify_touch_id_sync(&*self.fingerprint, DEFAULT_UNLOCK_REASON)?;
            api.copy_secret_data(service, account, false, None)
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<bool, String> {
            let api = SecurityApi::global()?;
            let deleted_dp = api.delete_in_store(service, account, true)?;
            let deleted_login = api.delete_in_store(service, account, false)?;
            Ok(deleted_dp || deleted_login)
        }

        fn load_secret_enforces_biometry(&self) -> bool {
            true
        }
    }
}

// ------------------------------------------------------------------- Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw_fingerprint::MockFingerprintBackend;

    #[test]
    fn status_is_headless_and_never_calls_start_verify() {
        let kc = MockKeychainBackend::new();
        let fp = MockFingerprintBackend::new_touch_id();
        let svc = TouchIdKeyringService::new(kc, fp);

        let st = svc.status("alice").expect("status succeeds");
        assert!(st.biometry_available);
        assert!(st.biometry_enrolled);
        assert_eq!(st.biometry_type, "Apple Touch ID");
        assert!(!st.keyring_stored);
        assert_eq!(
            st.to_json(),
            r#"{"biometry_available":true,"biometry_enrolled":true,"biometry_type":"Apple Touch ID","keyring_stored":false}"#
        );
        assert_eq!(svc.keychain().has_calls(), 1);
        assert_eq!(svc.keychain().load_calls(), 0);
        assert_eq!(svc.fingerprint().pending_count(), 0);
        assert!(svc.fingerprint().last_reason().is_none());

        // Unavailable hardware reports biometry_type = "none".
        svc.fingerprint().set_probe(BiometryProbe {
            available: false,
            enrolled: false,
            device_name: "Apple Touch ID".to_string(),
            scan_type: "press",
        });
        let st2 = svc.status("alice").expect("status succeeds");
        assert!(!st2.biometry_available);
        assert_eq!(st2.biometry_type, "none");
        assert!(svc.fingerprint().last_reason().is_none());
    }

    #[test]
    fn store_and_unlock_succeeds_only_on_touch_id_match() {
        let kc = MockKeychainBackend::new();
        let fp = MockFingerprintBackend::new_touch_id();
        fp.set_auto_outcome(Some(VerifyOutcome::Match));
        let svc = TouchIdKeyringService::new(kc, fp);

        svc.store("alice", b"hunter2-keyring-pass")
            .expect("store succeeds");

        let status = svc.status("alice").expect("status succeeds");
        assert!(status.keyring_stored);

        let secret = svc.unlock("alice").expect("unlock succeeds on Match");
        assert_eq!(secret.as_bytes(), b"hunter2-keyring-pass");
        assert_eq!(
            svc.fingerprint().last_reason().as_deref(),
            Some(DEFAULT_UNLOCK_REASON)
        );
        assert_eq!(svc.keychain().load_calls(), 1);
    }

    #[test]
    fn unlock_rejects_and_never_outputs_secret_on_non_match_outcomes() {
        for outcome in [
            VerifyOutcome::NoMatch,
            VerifyOutcome::Disconnected,
            VerifyOutcome::UnknownError,
        ] {
            let kc = MockKeychainBackend::new();
            let fp = MockFingerprintBackend::new_touch_id();
            fp.set_auto_outcome(Some(outcome));
            let svc = TouchIdKeyringService::new(kc, fp);

            svc.store("alice", b"top-secret-passphrase")
                .expect("store succeeds");

            let cli = CliArgs {
                command: CliCommand::Unlock,
                account: Some("alice".to_string()),
            };
            let mut stdout = Vec::new();
            let err = run_cli_with_service(&svc, &cli, io::empty(), &mut stdout)
                .expect_err("unlock must fail when Touch ID does not match");
            assert!(
                !err.contains("top-secret-passphrase"),
                "error message must never contain secret"
            );
            assert!(
                stdout.is_empty(),
                "stdout must remain empty on failed Touch ID outcome {outcome:?}"
            );
            assert_eq!(
                svc.keychain().load_calls(),
                0,
                "load_secret must never be called on failed Touch ID outcome {outcome:?}"
            );
        }
    }

    #[test]
    fn delete_removes_secret_and_updates_status() {
        let kc = MockKeychainBackend::new();
        let fp = MockFingerprintBackend::new_touch_id();
        let svc = TouchIdKeyringService::new(kc, fp);

        svc.store("alice", b"secret-1").expect("store succeeds");
        assert!(svc.status("alice").expect("status").keyring_stored);

        assert!(svc.delete("alice").expect("delete returns true"));
        assert!(!svc.delete("alice").expect("second delete returns false"));

        let st = svc.status("alice").expect("status after delete");
        assert!(!st.keyring_stored);

        // Unlock after delete fails without invoking Touch ID.
        let err = svc.unlock("alice").expect_err("unlock must fail after delete");
        assert!(err.contains("no keyring passphrase stored"));
        assert!(svc.fingerprint().last_reason().is_none());
    }

    #[test]
    fn zeroize_bytes_clears_secret_memory() {
        let mut buf = b"super-secret-gnome-keyring-password".to_vec();
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));

        let mut crlf = b"passphrase\r\n".to_vec();
        trim_trailing_crlf(&mut crlf);
        assert_eq!(crlf, b"passphrase");
    }

    #[test]
    fn cli_end_to_end_status_store_unlock_delete_and_argv_rejection() {
        let kc = MockKeychainBackend::new();
        let fp = MockFingerprintBackend::new_touch_id();
        fp.set_auto_outcome(Some(VerifyOutcome::Match));
        let svc = TouchIdKeyringService::new(kc, fp);

        // Reject extra positional args (never accept passphrase in argv).
        let argv_err = parse_cli_args(["store".to_string(), "my-secret".to_string()])
            .expect_err("must reject passphrase in argv");
        assert!(argv_err.contains("stdin"));

        // Store reads stdin and strips trailing \r\n.
        let store_cli = parse_cli_args([
            "store".to_string(),
            "--account".to_string(),
            "bob".to_string(),
        ])
        .expect("parse store");
        let mut out = Vec::new();
        run_cli_with_service(&svc, &store_cli, &b"my-pass-123\r\n"[..], &mut out)
            .expect("store succeeds");
        assert!(out.is_empty());

        // Empty stdin is rejected.
        let empty_err = run_cli_with_service(&svc, &store_cli, &b"\r\n"[..], &mut out)
            .expect_err("empty passphrase rejected");
        assert!(empty_err.contains("empty"));

        // Status prints valid JSON.
        let status_cli = parse_cli_args(["status".to_string(), "--account=bob".to_string()])
            .expect("parse status");
        out.clear();
        run_cli_with_service(&svc, &status_cli, io::empty(), &mut out).expect("status succeeds");
        assert_eq!(
            String::from_utf8(out.clone()).expect("utf8"),
            "{\"biometry_available\":true,\"biometry_enrolled\":true,\"biometry_type\":\"Apple Touch ID\",\"keyring_stored\":true}\n"
        );

        // Unlock verifies Touch ID and writes "<passphrase>\n" to stdout.
        let unlock_cli = parse_cli_args(["unlock".to_string(), "--account=bob".to_string()])
            .expect("parse unlock");
        out.clear();
        run_cli_with_service(&svc, &unlock_cli, io::empty(), &mut out).expect("unlock succeeds");
        assert_eq!(out, b"my-pass-123\n");

        // Delete removes item.
        let delete_cli = parse_cli_args(["delete".to_string(), "--account=bob".to_string()])
            .expect("parse delete");
        out.clear();
        run_cli_with_service(&svc, &delete_cli, io::empty(), &mut out).expect("delete succeeds");
        assert!(!svc.status("bob").expect("status").keyring_stored);
    }
}
