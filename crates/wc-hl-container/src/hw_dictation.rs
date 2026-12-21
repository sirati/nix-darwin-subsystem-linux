//! Native `dictation-api` v1 passthrough bridge, KWin/GNOME window focus
//! dispatcher, and Linux session D-Bus front end (`org.dictationapi.Broker1`).
//!
//! Architecture:
//! - Discovers the host macOS `dictation-broker` `endpoint.json` dynamically on
//!   every upstream connection so host broker restarts (new ephemeral port and
//!   token) take effect automatically with zero Waycompose restart.
//! - Exposes a guest loopback TCP proxy server ([`DictationBridgeServer`]) that
//!   writes an atomic `0600` `endpoint.json` into the guest runtime directory,
//!   authenticates `Hello { version: 1, token }`, and relays `Command` /
//!   `Message::Response` / `Message::Event` 1:1 with transparent upstream
//!   command-ID multiplexing so the bridge can inject synthetic `Activate` and
//!   `Deactivate` requests without colliding with client IDs.
//! - Routes KWin/GNOME active-window focus and host macOS window focus events
//!   ([`DictationFocusRouter`] + peer-UID-authenticated `0600` Unix control
//!   socket [`DictationFocusServer`]) to activate the focused Linux
//!   `dictation-api` client, deactivate background clients when switching to
//!   plain Linux apps or `macos-*` proxy windows, and optionally dispatch to an
//!   in-guest [`TranscriptSink`] via the KWin fallback client strictly when a
//!   working delivery backend is ready.
//! - Serves `org.dictationapi.Broker1` at `/org/dictationapi/Broker1` on the
//!   Linux session D-Bus ([`DictationDbusService`]) using the crate's pure-Rust
//!   D-Bus v1 codec with `NameOwnerChanged` disconnect cleanup and non-blocking
//!   per-call worker dispatch for `Request` and `NextEvent`.
//! - Zero idle polling (`0.0%` idle CPU): all loops block in `poll(2)` or
//!   blocking socket reads.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use wc_unix_ipc::{PollEntry, poll_fds};

use crate::hw_bluetooth::mini_json::{self, JsonValue};
pub use crate::hw_wifi::{
    DbusEndian, DbusMessage, DbusReader, DbusWriter, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL,
    MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL, error_reply_for_raw_call,
};
use crate::protocol::peer_uid;

// ------------------------------------------------------------ Wire constants ---

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

pub const DICTATION_DBUS_SERVICE: &str = "org.dictationapi.Broker1";
pub const DICTATION_DBUS_PATH: &str = "/org/dictationapi/Broker1";
pub const DICTATION_DBUS_IFACE: &str = "org.dictationapi.Broker1";

pub const DBUS_IFACE: &str = "org.freedesktop.DBus";
pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_NAME_OWNER_CHANGED_MATCH: &str =
    "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged'";

pub const KWIN_FALLBACK_APP_ID: &str = "org.waycompose.kwin-dispatcher";
pub const KWIN_FALLBACK_DEFAULT_NAME: &str = "Waycompose KWin Dispatcher";

const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;
const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";

const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const ERR_LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";
const ERR_FAILED: &str = "org.freedesktop.DBus.Error.Failed";

const MAX_GUEST_CONNECTIONS: usize = 256;
const MAX_DBUS_CONNECTIONS: usize = 256;
const MAX_FOCUS_LINE_BYTES: usize = 64 * 1024;
const MAX_DBUS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const BRIDGE_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const DBUS_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const DBUS_MAX_NEXT_EVENT_MS: u32 = 30_000;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

// ------------------------------------------------------- Wire protocol types ---

/// Discovery file written by a `dictation-broker` or [`DictationBridgeServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub version: u32,
    pub address: SocketAddr,
    pub token: String,
}

/// Handshake line sent immediately after TCP connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub version: u32,
    pub token: String,
}

/// Application metadata sent in `Request::RegisterClient`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    pub id: String,
    pub name: String,
    pub icon: Option<String>,
    pub process_id: u32,
}

/// Negotiated audio visualization capabilities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioFeatures {
    pub level: bool,
    pub spectrum: bool,
}

/// Delivered dictation transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    pub text: String,
    pub submit: bool,
}

/// Focused guest desktop window reported by KWin or GNOME Shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusedWindow {
    pub pid: u32,
    pub app_id: String,
    pub caption: String,
    pub is_mac_proxy: bool,
}

impl FocusedWindow {
    pub fn has_identity(&self) -> bool {
        self.pid != 0 || !self.app_id.trim().is_empty() || !self.caption.trim().is_empty()
    }

    pub fn display_name(&self) -> String {
        let cap = self.caption.trim();
        if !cap.is_empty() {
            return cap.to_string();
        }
        let app = self.app_id.trim();
        if !app.is_empty() {
            return app.to_string();
        }
        KWIN_FALLBACK_DEFAULT_NAME.to_string()
    }
}

/// Snapshot of the guest window captured at `Event::Offer` time by the KWin
/// fallback dispatcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedWindow {
    pub pid: u32,
    pub app_id: String,
    pub caption: String,
}

// --------------------------------------------------- Minimal RFC 8259 helpers ---

pub(crate) fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn serialize_endpoint(ep: &Endpoint) -> String {
    format!(
        "{{\"version\":{},\"address\":{},\"token\":{}}}",
        ep.version,
        escape_json_str(&ep.address.to_string()),
        escape_json_str(&ep.token),
    )
}

pub fn parse_endpoint(bytes: &[u8]) -> io::Result<Endpoint> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("endpoint utf8: {e}")))?;
    let val = mini_json::parse(text.trim())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid endpoint JSON"))?;
    let version_i = val
        .get("version")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing endpoint version"))?;
    let version = u32::try_from(version_i)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid endpoint version"))?;
    if version != PROTOCOL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported dictation protocol version {version}"),
        ));
    }
    let addr_str = val
        .get("address")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing endpoint address"))?;
    let address: SocketAddr = addr_str.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid endpoint address: {e}"),
        )
    })?;
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing non-loopback dictation endpoint",
        ));
    }
    let token = val
        .get("token")
        .and_then(JsonValue::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing endpoint token"))?
        .to_string();
    Ok(Endpoint {
        version,
        address,
        token,
    })
}

pub fn serialize_hello(version: u32, token: &str) -> String {
    format!(
        "{{\"version\":{},\"token\":{}}}",
        version,
        escape_json_str(token),
    )
}

pub fn parse_hello(line: &str) -> io::Result<Hello> {
    let val = mini_json::parse(line.trim())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid hello JSON"))?;
    let version_i = val
        .get("version")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing hello version"))?;
    let version = u32::try_from(version_i)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hello version"))?;
    let token = val
        .get("token")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing hello token"))?
        .to_string();
    Ok(Hello { version, token })
}

fn serialize_register_client_request(app: &Application, processing: bool) -> String {
    let icon_json = match &app.icon {
        Some(icon) => escape_json_str(icon),
        None => "null".to_string(),
    };
    format!(
        "{{\"op\":\"register_client\",\"application\":{{\"id\":{},\"name\":{},\"icon\":{},\"process_id\":{}}},\"processing\":{}}}",
        escape_json_str(&app.id),
        escape_json_str(&app.name),
        icon_json,
        app.process_id,
        processing,
    )
}

fn serialize_activate_request() -> &'static str {
    "{\"op\":\"activate\"}"
}

fn serialize_deactivate_request(activation: u32) -> String {
    format!("{{\"op\":\"deactivate\",\"activation\":{activation}}}")
}

fn serialize_respond_request(session: &str, accept: bool, audio: AudioFeatures) -> String {
    format!(
        "{{\"op\":\"respond\",\"session\":{},\"accept\":{},\"audio\":{{\"level\":{},\"spectrum\":{}}}}}",
        escape_json_str(session),
        accept,
        audio.level,
        audio.spectrum,
    )
}

fn serialize_acknowledge_request(session: &str, applied: bool, error: Option<&str>) -> String {
    let err_json = match error {
        Some(e) => escape_json_str(e),
        None => "null".to_string(),
    };
    format!(
        "{{\"op\":\"acknowledge\",\"session\":{},\"applied\":{},\"error\":{}}}",
        escape_json_str(session),
        applied,
        err_json,
    )
}

fn serialize_command(id: u32, raw_request: &str) -> String {
    format!("{{\"id\":{id},\"request\":{raw_request}}}")
}

fn serialize_activated_response(id: u32, activation: u32) -> String {
    format!(
        "{{\"type\":\"response\",\"id\":{id},\"reply\":{{\"kind\":\"activated\",\"activation\":{activation}}},\"error\":null}}"
    )
}

fn serialize_error_response(id: u32, code: &str, message: &str) -> String {
    format!(
        "{{\"type\":\"response\",\"id\":{id},\"reply\":null,\"error\":{{\"code\":{},\"message\":{}}}}}",
        escape_json_str(code),
        escape_json_str(message),
    )
}

/// Locate the byte range `(start, end)` of a top-level object field's raw JSON
/// value without re-serializing or modifying any sibling fields.
fn find_top_level_field_span(json: &str, target_key: &str) -> Option<(usize, usize)> {
    let bytes = json.as_bytes();
    let len = bytes.len();
    let skip_ws = |mut i: usize| -> usize {
        while i < len && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        i
    };
    let scan_string_end = |mut i: usize| -> Option<usize> {
        if bytes.get(i).copied() != Some(b'"') {
            return None;
        }
        i += 1;
        while i < len {
            match bytes[i] {
                b'"' => return Some(i + 1),
                b'\\' => {
                    i += 2;
                    if i > len {
                        return None;
                    }
                }
                _ => i += 1,
            }
        }
        None
    };
    let scan_value_end = |start: usize| -> Option<usize> {
        let mut i = start;
        let first = bytes.get(i).copied()?;
        match first {
            b'"' => scan_string_end(i),
            b'{' | b'[' => {
                let mut depth: usize = 0;
                while i < len {
                    match bytes[i] {
                        b'"' => i = scan_string_end(i)?,
                        b'{' | b'[' => {
                            depth += 1;
                            i += 1;
                        }
                        b'}' | b']' => {
                            depth = depth.checked_sub(1)?;
                            i += 1;
                            if depth == 0 {
                                return Some(i);
                            }
                        }
                        _ => i += 1,
                    }
                }
                None
            }
            _ => {
                while i < len && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    i += 1;
                }
                (i > start).then_some(i)
            }
        }
    };

    let mut pos = skip_ws(0);
    if bytes.get(pos).copied() != Some(b'{') {
        return None;
    }
    pos = skip_ws(pos + 1);
    if bytes.get(pos).copied() == Some(b'}') {
        return None;
    }
    loop {
        pos = skip_ws(pos);
        let key_end = scan_string_end(pos)?;
        let key_raw = json.get(pos..key_end)?;
        let parsed_key = mini_json::parse(key_raw)?;
        let key_str = parsed_key.as_str()?;
        pos = skip_ws(key_end);
        if bytes.get(pos).copied() != Some(b':') {
            return None;
        }
        pos = skip_ws(pos + 1);
        let val_start = pos;
        let val_end = scan_value_end(val_start)?;
        if key_str == target_key {
            return Some((val_start, val_end));
        }
        pos = skip_ws(val_end);
        match bytes.get(pos).copied()? {
            b',' => pos += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn extract_top_level_field_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let (start, end) = find_top_level_field_span(json, key)?;
    json.get(start..end)
}

fn replace_top_level_id(json: &str, new_id: u32) -> Option<String> {
    let trimmed = json.trim_end_matches(['\r', '\n']);
    let (start, end) = find_top_level_field_span(trimmed, "id")?;
    let mut out = String::with_capacity(trimmed.len() + 16);
    out.push_str(trimmed.get(..start)?);
    out.push_str(&new_id.to_string());
    out.push_str(trimmed.get(end..)?);
    Some(out)
}

// -------------------------------------------------- Framing & token helpers ---

fn read_json_line<R: Read>(reader: &mut BufReader<R>, max_bytes: usize) -> io::Result<String> {
    let mut line = String::new();
    let count = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_line(&mut line)?;
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed",
        ));
    }
    if count > max_bytes || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or oversized JSON frame",
        ));
    }
    Ok(line)
}

fn write_json_line(stream: &mut TcpStream, line_without_nl: &str) -> io::Result<()> {
    let bytes = line_without_nl.as_bytes();
    if bytes.len() >= MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "outgoing JSON frame exceeds MAX_FRAME_BYTES",
        ));
    }
    stream.write_all(bytes)?;
    stream.write_all(b"\n")?;
    Ok(())
}

/// Generate a 64-character lowercase hex random token from `/dev/urandom`.
pub fn generate_hex_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

/// Atomically write `0600` `endpoint.json` inside `dir` (creating `dir` with `0700`).
pub fn write_endpoint_atomic(dir: &Path, endpoint: &Endpoint) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!("endpoint.tmp.{}.{seq}", std::process::id()));
    let final_path = dir.join("endpoint.json");
    let json = serialize_endpoint(endpoint);
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(final_path)
}

fn drain_wake_pipe(mut wake_rx: &UnixStream) {
    let mut buf = [0u8; 64];
    loop {
        match wake_rx.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

fn signal_wake(mut wake_tx: &UnixStream) {
    let _ = wake_tx.write(&[1u8]);
}

// -------------------------------------------------- Host endpoint discovery ---

/// Resolve the host `dictation-broker` `endpoint.json` path from explicit
/// override and environment variables.
pub fn resolve_host_endpoint_path(
    explicit: Option<&Path>,
    dictation_api_home: Option<&OsStr>,
    home: Option<&OsStr>,
    xdg_runtime_dir: Option<&OsStr>,
    is_macos: bool,
) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Some(dir) = dictation_api_home.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("endpoint.json");
    }
    let home_dir = home
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    if is_macos {
        return home_dir
            .join("Library")
            .join("Application Support")
            .join("org.dictationapi.dictation-api")
            .join("endpoint.json");
    }
    if let Some(runtime) = xdg_runtime_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(runtime)
            .join("dictation-api")
            .join("endpoint.json");
    }
    home_dir
        .join(".local")
        .join("share")
        .join("dictation-api")
        .join("endpoint.json")
}

/// Default host `dictation-broker` `endpoint.json` path for the current platform.
pub fn default_host_endpoint_path() -> PathBuf {
    resolve_host_endpoint_path(
        None,
        std::env::var_os("DICTATION_API_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        cfg!(target_os = "macos"),
    )
}

/// Read and validate an `endpoint.json` file from disk.
pub fn read_endpoint_file(path: &Path) -> io::Result<Endpoint> {
    let bytes = fs::read(path)?;
    parse_endpoint(&bytes)
}

/// Open a fresh TCP connection to the endpoint specified by `endpoint_path` and
/// complete the v1 `Hello` handshake.
fn connect_to_endpoint(endpoint_path: &Path) -> io::Result<TcpStream> {
    let endpoint = read_endpoint_file(endpoint_path)?;
    let mut stream = TcpStream::connect_timeout(&endpoint.address, UPSTREAM_CONNECT_TIMEOUT)?;
    let _ = stream.set_nodelay(true);
    let hello = serialize_hello(PROTOCOL_VERSION, &endpoint.token);
    write_json_line(&mut stream, &hello)?;
    Ok(stream)
}

// --------------------------------------------------- App ID normalization ---

/// Normalize an application ID for fallback matching when a focused window's
/// PID belongs to a helper/renderer child process rather than the registered
/// main client PID.
pub fn normalize_app_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_desktop = trimmed
        .strip_suffix(".desktop")
        .or_else(|| trimmed.strip_suffix(".DESKTOP"))
        .unwrap_or(trimmed);
    without_desktop.to_ascii_lowercase()
}

// --------------------------------------------------------- Transcript sinks ---

/// Delivery backend for the KWin fallback dispatcher when a plain Linux window
/// without native `dictation-api` support is focused.
pub trait TranscriptSink: Send + Sync + 'static {
    /// Returns true only when the underlying delivery backend is configured and
    /// ready to inject text. When false, the fallback dispatcher must never
    /// accept `Offer`s.
    fn is_ready(&self) -> bool {
        true
    }

    /// Deliver a completed dictation transcript to the window captured at
    /// `Event::Offer` time.
    fn deliver(&self, window: &CapturedWindow, transcript: &Transcript) -> Result<(), String>;
}

/// Deterministic in-memory transcript sink for unit and integration tests.
#[derive(Default)]
pub struct MockTranscriptSink {
    ready: AtomicBool,
    fail_error: Mutex<Option<String>>,
    delivered: Mutex<Vec<(CapturedWindow, Transcript)>>,
}

impl MockTranscriptSink {
    pub fn new() -> Self {
        Self {
            ready: AtomicBool::new(true),
            fail_error: Mutex::new(None),
            delivered: Mutex::new(Vec::new()),
        }
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    pub fn set_error(&self, err: Option<String>) {
        *self.fail_error.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }

    pub fn delivered(&self) -> Vec<(CapturedWindow, Transcript)> {
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl TranscriptSink for MockTranscriptSink {
    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn deliver(&self, window: &CapturedWindow, transcript: &Transcript) -> Result<(), String> {
        if let Some(err) = self
            .fail_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Err(err);
        }
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((window.clone(), transcript.clone()));
        Ok(())
    }
}

/// Production KWin fallback transcript sink.
///
/// Delivers transcripts either over a peer-UID-authenticated Unix JSON-lines
/// injector socket or by piping UTF-8 text over stdin to a configured helper
/// executable (never invoking a shell with untrusted text). `is_ready()` returns
/// `false` until the configured socket or executable exists on disk so the
/// fallback dispatcher never swallows transcripts when no guest injector is
/// configured.
pub enum KwinTranscriptSink {
    /// Direct Unix socket IPC to a guest Wayland text injector receiving one
    /// JSON line `{"pid":...,"app_id":...,"caption":...,"text":...,"submit":...}\n`
    /// and replying `{"ok":true}\n` or `{"ok":false,"error":"..."}\n`.
    UnixSocket { path: PathBuf },
    /// Direct executable (e.g. `wl-copy` wrapper) invoked via `Command::new`
    /// with untrusted transcript text written exclusively to stdin (never as
    /// shell arguments).
    StdinCommand {
        program: PathBuf,
        args: Vec<String>,
    },
}

impl KwinTranscriptSink {
    pub fn unix_socket(path: PathBuf) -> Self {
        Self::UnixSocket { path }
    }

    pub fn stdin_command(program: PathBuf, args: Vec<String>) -> Self {
        Self::StdinCommand { program, args }
    }
}

impl TranscriptSink for KwinTranscriptSink {
    fn is_ready(&self) -> bool {
        match self {
            Self::UnixSocket { path } => path.exists(),
            Self::StdinCommand { program, .. } => program.is_file(),
        }
    }

    fn deliver(&self, window: &CapturedWindow, transcript: &Transcript) -> Result<(), String> {
        match self {
            Self::UnixSocket { path } => {
                let mut stream = UnixStream::connect(path)
                    .map_err(|e| format!("connect transcript sink {}: {e}", path.display()))?;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let payload = format!(
                    "{{\"pid\":{},\"app_id\":{},\"caption\":{},\"text\":{},\"submit\":{}}}\n",
                    window.pid,
                    escape_json_str(&window.app_id),
                    escape_json_str(&window.caption),
                    escape_json_str(&transcript.text),
                    transcript.submit,
                );
                stream
                    .write_all(payload.as_bytes())
                    .map_err(|e| format!("write transcript sink: {e}"))?;
                let mut reader = BufReader::new(stream);
                let reply = read_json_line(&mut reader, MAX_FOCUS_LINE_BYTES)
                    .map_err(|e| format!("read transcript sink ack: {e}"))?;
                let parsed = mini_json::parse(reply.trim())
                    .ok_or_else(|| "invalid transcript sink ack JSON".to_string())?;
                if parsed.get("ok").and_then(JsonValue::as_bool) == Some(true) {
                    Ok(())
                } else {
                    let msg = parsed
                        .get("error")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("transcript sink rejected delivery");
                    Err(msg.to_string())
                }
            }
            Self::StdinCommand { program, args } => {
                let mut child = Command::new(program)
                    .args(args)
                    .env("WC_DICTATION_PID", window.pid.to_string())
                    .env("WC_DICTATION_APP_ID", &window.app_id)
                    .env("WC_DICTATION_CAPTION", &window.caption)
                    .env(
                        "WC_DICTATION_SUBMIT",
                        if transcript.submit { "1" } else { "0" },
                    )
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("spawn {}: {e}", program.display()))?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin
                        .write_all(transcript.text.as_bytes())
                        .map_err(|e| format!("write transcript stdin: {e}"))?;
                }
                let output = child
                    .wait_with_output()
                    .map_err(|e| format!("wait {}: {e}", program.display()))?;
                if output.status.success() {
                    Ok(())
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    Err(format!(
                        "transcript sink exited with {}: {}",
                        output.status,
                        stderr.trim()
                    ))
                }
            }
        }
    }
}

// ----------------------------------------- Multiplexed upstream connection ---

#[derive(Debug)]
struct BridgeReply {
    reply_kind: Option<String>,
    activation: Option<u32>,
    error: Option<String>,
}

enum PendingUpstreamTarget {
    Guest {
        guest_cmd_id: u32,
        register_client: Option<Application>,
        is_activate: bool,
        deactivate_lease: Option<u32>,
    },
    Bridge(mpsc::Sender<Result<BridgeReply, String>>),
}

struct UpstreamHandle {
    writer: Mutex<TcpStream>,
    pending: Mutex<HashMap<u32, PendingUpstreamTarget>>,
    next_id: AtomicU32,
    closed: AtomicBool,
}

impl UpstreamHandle {
    fn new(stream: TcpStream) -> Self {
        Self {
            writer: Mutex::new(stream),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(stream) = self.writer.lock() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.clear();
    }

    fn forward_guest_command(
        &self,
        raw_line: &str,
        guest_cmd_id: u32,
        register_client: Option<Application>,
        is_activate: bool,
        deactivate_lease: Option<u32>,
    ) -> io::Result<()> {
        let upstream_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rewritten = replace_top_level_id(raw_line, upstream_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to rewrite guest command id",
            )
        })?;
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                upstream_id,
                PendingUpstreamTarget::Guest {
                    guest_cmd_id,
                    register_client,
                    is_activate,
                    deactivate_lease,
                },
            );
        let write_res = {
            let mut stream = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            write_json_line(&mut stream, &rewritten)
        };
        if let Err(err) = write_res {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&upstream_id);
            return Err(err);
        }
        Ok(())
    }

    fn send_bridge_request(&self, raw_request: &str) -> Result<BridgeReply, String> {
        if self.is_closed() {
            return Err("upstream connection closed".to_string());
        }
        let upstream_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(upstream_id, PendingUpstreamTarget::Bridge(tx));
        let cmd = serialize_command(upstream_id, raw_request);
        let write_res = {
            let mut stream = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            write_json_line(&mut stream, &cmd)
        };
        if let Err(err) = write_res {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&upstream_id);
            return Err(format!("upstream write failed: {err}"));
        }
        match rx.recv_timeout(BRIDGE_RPC_TIMEOUT) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&upstream_id);
                Err("upstream bridge request timed out".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("upstream connection closed".to_string())
            }
        }
    }

    fn send_bridge_activate(&self) -> Result<u32, String> {
        let reply = self.send_bridge_request(serialize_activate_request())?;
        if let Some(err) = reply.error {
            return Err(err);
        }
        reply
            .activation
            .ok_or_else(|| format!("unexpected reply kind {:?} for activate", reply.reply_kind))
    }

    fn send_bridge_deactivate(&self, activation: u32) -> Result<(), String> {
        let req = serialize_deactivate_request(activation);
        let reply = self.send_bridge_request(&req)?;
        if let Some(err) = reply.error {
            return Err(err);
        }
        Ok(())
    }
}

// ------------------------------------------------ KWin fallback client conn ---

struct FallbackConnection {
    upstream: Arc<UpstreamHandle>,
    registered_name: String,
    current_activation: Option<u32>,
    captured_sessions: Arc<Mutex<HashMap<String, CapturedWindow>>>,
}

impl FallbackConnection {
    fn has_active_sessions(&self) -> bool {
        !self
            .captured_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    fn close(&self) {
        self.upstream.close();
    }
}

fn spawn_fallback_connection(
    host_endpoint_path: &Path,
    app_name: String,
    router: Arc<DictationFocusRouter>,
    sink: Arc<dyn TranscriptSink>,
) -> Result<FallbackConnection, String> {
    let stream = connect_to_endpoint(host_endpoint_path)
        .map_err(|e| format!("connect fallback upstream: {e}"))?;
    let read_stream = stream
        .try_clone()
        .map_err(|e| format!("clone fallback upstream: {e}"))?;
    let upstream = Arc::new(UpstreamHandle::new(stream));
    let captured_sessions: Arc<Mutex<HashMap<String, CapturedWindow>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let reader_upstream = Arc::clone(&upstream);
    let reader_sessions = Arc::clone(&captured_sessions);
    let _ = thread::Builder::new()
        .name("wc-dictation-kwin-fb".to_string())
        .spawn(move || {
            let mut reader = BufReader::new(read_stream);
            while let Ok(line) = read_json_line(&mut reader, MAX_FRAME_BYTES) {
                let Some(val) = mini_json::parse(line.trim()) else {
                    break;
                };
                match val.get("type").and_then(JsonValue::as_str) {
                    Some("response") => {
                        let Some(id_i) = val.get("id").and_then(JsonValue::as_i64) else {
                            continue;
                        };
                        let Ok(id) = u32::try_from(id_i) else {
                            continue;
                        };
                        let target = reader_upstream
                            .pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        if let Some(PendingUpstreamTarget::Bridge(tx)) = target {
                            let _ = tx.send(Ok(parse_bridge_reply(&val)));
                        }
                    }
                    Some("event") => {
                        let Some(event) = val.get("event") else {
                            continue;
                        };
                        handle_fallback_event(
                            event,
                            &reader_upstream,
                            &reader_sessions,
                            &router,
                            &sink,
                        );
                    }
                    _ => {}
                }
            }
            reader_upstream.close();
            reader_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        });

    let app = Application {
        id: KWIN_FALLBACK_APP_ID.to_string(),
        name: app_name.clone(),
        icon: None,
        process_id: std::process::id(),
    };
    let reg_reply = upstream.send_bridge_request(&serialize_register_client_request(&app, false))?;
    if let Some(err) = reg_reply.error {
        upstream.close();
        return Err(err);
    }
    Ok(FallbackConnection {
        upstream,
        registered_name: app_name,
        current_activation: None,
        captured_sessions,
    })
}

fn handle_fallback_event(
    event: &JsonValue,
    upstream: &Arc<UpstreamHandle>,
    captured_sessions: &Arc<Mutex<HashMap<String, CapturedWindow>>>,
    router: &Arc<DictationFocusRouter>,
    sink: &Arc<dyn TranscriptSink>,
) {
    match event.get("kind").and_then(JsonValue::as_str) {
        Some("offer") => {
            let Some(session) = event.get("session").and_then(JsonValue::as_str) else {
                return;
            };
            let captured = if sink.is_ready() {
                router.capture_fallback_window()
            } else {
                None
            };
            let accept = if let Some(win) = captured {
                captured_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(session.to_string(), win);
                true
            } else {
                false
            };
            let req = serialize_respond_request(session, accept, AudioFeatures::default());
            let up = Arc::clone(upstream);
            let _ = thread::Builder::new()
                .name("wc-dictation-fb-resp".to_string())
                .spawn(move || {
                    let _ = up.send_bridge_request(&req);
                });
        }
        Some("transcript") => {
            let Some(session) = event.get("session").and_then(JsonValue::as_str) else {
                return;
            };
            let session = session.to_string();
            let text = event
                .get("transcript")
                .and_then(|t| t.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let submit = event
                .get("transcript")
                .and_then(|t| t.get("submit"))
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let captured = captured_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&session);
            let up = Arc::clone(upstream);
            let sink = Arc::clone(sink);
            let _ = thread::Builder::new()
                .name("wc-dictation-fb-ack".to_string())
                .spawn(move || {
                    let (applied, err) = match captured {
                        Some(win) => {
                            let transcript = Transcript { text, submit };
                            match sink.deliver(&win, &transcript) {
                                Ok(()) => (true, None),
                                Err(e) => (false, Some(e)),
                            }
                        }
                        None => (false, Some("no captured KWin window".to_string())),
                    };
                    let req = serialize_acknowledge_request(&session, applied, err.as_deref());
                    let _ = up.send_bridge_request(&req);
                });
        }
        Some("cancelled") => {
            if let Some(session) = event.get("session").and_then(JsonValue::as_str) {
                captured_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(session);
            }
        }
        _ => {}
    }
}

fn parse_bridge_reply(val: &JsonValue) -> BridgeReply {
    let error = val.get("error").and_then(|e| {
        if matches!(e, JsonValue::Null) {
            return None;
        }
        let code = e.get("code").and_then(JsonValue::as_str).unwrap_or("error");
        let msg = e.get("message").and_then(JsonValue::as_str).unwrap_or("");
        Some(format!("{code}: {msg}"))
    });
    let reply = val.get("reply");
    let reply_kind = reply
        .and_then(|r| r.get("kind"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let activation = reply
        .and_then(|r| r.get("activation"))
        .and_then(JsonValue::as_i64)
        .and_then(|n| u32::try_from(n).ok());
    BridgeReply {
        reply_kind,
        activation,
        error,
    }
}

// --------------------------------------------------- DictationFocusRouter ---

struct RegisteredClient {
    conn_id: u64,
    guest_pid: u32,
    app_id: String,
    name: String,
    upstream: Arc<UpstreamHandle>,
    current_activation: Option<u32>,
}

struct RouterState {
    clients: Vec<RegisteredClient>,
    host_active: bool,
    focused_window: Option<FocusedWindow>,
    fallback: Option<FallbackConnection>,
}

/// Shared focus router coordinating Linux `dictation-api` guest clients,
/// KWin/GNOME window focus changes, macOS host window activation, and the
/// optional KWin fallback dispatcher.
///
/// Lock ordering invariant (provably deadlock-free):
/// - Upstream reader threads ONLY ever acquire `state` (briefly, never doing
///   blocking I/O while holding it).
/// - Focus dispatch paths acquire `dispatch_lock` to serialize focus
///   transitions, inspect `state`, release `state` BEFORE any upstream RPC,
///   then briefly re-acquire `state` to store the resulting activation lease.
pub struct DictationFocusRouter {
    host_endpoint_path: PathBuf,
    transcript_sink: Option<Arc<dyn TranscriptSink>>,
    dispatch_lock: Mutex<()>,
    state: Mutex<RouterState>,
}

impl DictationFocusRouter {
    pub fn new(
        host_endpoint_path: PathBuf,
        transcript_sink: Option<Arc<dyn TranscriptSink>>,
    ) -> Self {
        Self {
            host_endpoint_path,
            transcript_sink,
            dispatch_lock: Mutex::new(()),
            state: Mutex::new(RouterState {
                clients: Vec::new(),
                host_active: true,
                focused_window: None,
                fallback: None,
            }),
        }
    }

    pub fn host_endpoint_path(&self) -> &Path {
        &self.host_endpoint_path
    }

    pub fn is_host_active(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .host_active
    }

    pub fn focused_window(&self) -> Option<FocusedWindow> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .focused_window
            .clone()
    }

    pub fn registered_client_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clients
            .len()
    }

    fn capture_fallback_window(&self) -> Option<CapturedWindow> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.host_active {
            return None;
        }
        let win = guard.focused_window.as_ref()?;
        if win.is_mac_proxy || !win.has_identity() {
            return None;
        }
        // Only capture for fallback if no native guest client matches this window.
        if Self::find_matching_client_index(&guard.clients, win).is_some() {
            return None;
        }
        Some(CapturedWindow {
            pid: win.pid,
            app_id: win.app_id.clone(),
            caption: win.caption.clone(),
        })
    }

    /// Register a guest `dictation-api` client after its `RegisterClient`
    /// succeeded upstream. Returns `true` if the currently focused KWin window
    /// already matches this newly registered client (so the caller should
    /// trigger an async focus re-dispatch).
    fn register_client(
        &self,
        conn_id: u64,
        app: &Application,
        upstream: Arc<UpstreamHandle>,
    ) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.clients.retain(|c| c.conn_id != conn_id);
        guard.clients.push(RegisteredClient {
            conn_id,
            guest_pid: app.process_id,
            app_id: app.id.clone(),
            name: app.name.clone(),
            upstream,
            current_activation: None,
        });
        if !guard.host_active {
            return false;
        }
        let Some(ref win) = guard.focused_window else {
            return false;
        };
        if win.is_mac_proxy {
            return false;
        }
        Self::find_matching_client_index(&guard.clients, win)
            .and_then(|idx| guard.clients.get(idx))
            .is_some_and(|c| c.conn_id == conn_id)
    }

    fn unregister_client(&self, conn_id: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.clients.retain(|c| c.conn_id != conn_id);
    }

    fn record_guest_activation(&self, conn_id: u64, activation: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = guard.clients.iter_mut().find(|c| c.conn_id == conn_id) {
            client.current_activation = Some(activation);
        }
    }

    fn clear_guest_activation_if_matching(&self, conn_id: u64, activation: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = guard.clients.iter_mut().find(|c| c.conn_id == conn_id)
            && client.current_activation == Some(activation)
        {
            client.current_activation = None;
        }
    }

    fn find_matching_client_index(
        clients: &[RegisteredClient],
        win: &FocusedWindow,
    ) -> Option<usize> {
        if win.pid != 0
            && let Some((idx, _)) = clients
                .iter()
                .enumerate()
                .rev()
                .find(|(_, c)| c.guest_pid == win.pid)
        {
            return Some(idx);
        }
        let norm_win = normalize_app_id(&win.app_id);
        if norm_win.is_empty() {
            return None;
        }
        let mut matched_idx: Option<usize> = None;
        let mut match_count: usize = 0;
        for (idx, c) in clients.iter().enumerate() {
            if normalize_app_id(&c.app_id) == norm_win {
                matched_idx = Some(idx);
                match_count += 1;
            }
        }
        if match_count == 1 {
            return matched_idx;
        }
        // Secondary unique match against normalized client name if app_id had no match.
        if match_count == 0 {
            let mut name_idx: Option<usize> = None;
            let mut name_count: usize = 0;
            for (idx, c) in clients.iter().enumerate() {
                if normalize_app_id(&c.name) == norm_win {
                    name_idx = Some(idx);
                    name_count += 1;
                }
            }
            if name_count == 1 {
                return name_idx;
            }
        }
        None
    }

    /// Process a KWin/GNOME active-window focus change.
    pub fn handle_window_focus(self: &Arc<Self>, window: FocusedWindow) {
        let _dispatch_guard = self.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        let host_active = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.focused_window = Some(window.clone());
            guard.host_active
        };
        if !host_active {
            return;
        }
        self.dispatch_window_locked(&window);
    }

    /// Process a macOS host KWin/GNOME window focus gain or loss.
    pub fn handle_host_focus(self: &Arc<Self>, active: bool) {
        let _dispatch_guard = self.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        let replay_window = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let was_active = guard.host_active;
            guard.host_active = active;
            if !was_active && active {
                guard.focused_window.clone()
            } else {
                None
            }
        };
        if let Some(window) = replay_window {
            self.dispatch_window_locked(&window);
        }
    }

    /// Re-apply focus dispatch for the last-known active guest window if the
    /// host window is currently active.
    pub fn reapply_focus(self: &Arc<Self>) {
        let _dispatch_guard = self.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        let window = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.host_active {
                return;
            }
            guard.focused_window.clone()
        };
        if let Some(win) = window {
            self.dispatch_window_locked(&win);
        }
    }

    fn dispatch_window_locked(self: &Arc<Self>, window: &FocusedWindow) {
        if window.is_mac_proxy {
            self.deactivate_all_clients_and_fallback(None);
            return;
        }

        let target: Option<(u64, Arc<UpstreamHandle>)> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            Self::find_matching_client_index(&guard.clients, window)
                .and_then(|idx| guard.clients.get(idx))
                .map(|c| (c.conn_id, Arc::clone(&c.upstream)))
        };

        if let Some((target_id, target_upstream)) = target {
            self.deactivate_all_clients_and_fallback(Some(target_id));
            if let Ok(activation) = target_upstream.send_bridge_activate() {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(client) = guard.clients.iter_mut().find(|c| c.conn_id == target_id) {
                    client.current_activation = Some(activation);
                }
            }
            return;
        }

        // Plain Linux application (no native dictation-api client registered).
        self.deactivate_all_clients_except_fallback();

        let Some(ref sink) = self.transcript_sink else {
            return;
        };
        if !sink.is_ready() || !window.has_identity() {
            self.deactivate_fallback_only();
            return;
        }

        let desired_name = window.display_name();
        let existing_upstream: Option<Arc<UpstreamHandle>> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let keep = guard.fallback.as_ref().is_some_and(|fb| {
                !fb.upstream.is_closed()
                    && (fb.registered_name == desired_name || fb.has_active_sessions())
            });
            if keep {
                guard.fallback.as_ref().map(|fb| Arc::clone(&fb.upstream))
            } else {
                if let Some(old_fb) = guard.fallback.take() {
                    old_fb.close();
                }
                None
            }
        };

        let fb_upstream = match existing_upstream {
            Some(up) => up,
            None => {
                match spawn_fallback_connection(
                    &self.host_endpoint_path,
                    desired_name,
                    Arc::clone(self),
                    Arc::clone(sink),
                ) {
                    Ok(fb) => {
                        let up = Arc::clone(&fb.upstream);
                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        guard.fallback = Some(fb);
                        up
                    }
                    Err(_) => return,
                }
            }
        };

        if let Ok(activation) = fb_upstream.send_bridge_activate() {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut fb) = guard.fallback
                && Arc::ptr_eq(&fb.upstream, &fb_upstream)
            {
                fb.current_activation = Some(activation);
            }
        }
    }

    fn deactivate_all_clients_except_fallback(&self) {
        let to_deactivate: Vec<(u64, Arc<UpstreamHandle>, u32)> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for c in &mut guard.clients {
                if let Some(lease) = c.current_activation.take() {
                    out.push((c.conn_id, Arc::clone(&c.upstream), lease));
                }
            }
            out
        };
        for (_, upstream, lease) in to_deactivate {
            let _ = upstream.send_bridge_deactivate(lease);
        }
    }

    fn deactivate_fallback_only(&self) {
        let fb_deactivate: Option<(Arc<UpstreamHandle>, u32)> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.fallback.as_mut().and_then(|fb| {
                fb.current_activation
                    .take()
                    .map(|lease| (Arc::clone(&fb.upstream), lease))
            })
        };
        if let Some((upstream, lease)) = fb_deactivate {
            let _ = upstream.send_bridge_deactivate(lease);
        }
    }

    fn deactivate_all_clients_and_fallback(&self, keep_conn_id: Option<u64>) {
        let (to_deactivate, fb_deactivate) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for c in &mut guard.clients {
                if Some(c.conn_id) == keep_conn_id {
                    continue;
                }
                if let Some(lease) = c.current_activation.take() {
                    out.push((c.conn_id, Arc::clone(&c.upstream), lease));
                }
            }
            let fb = guard.fallback.as_mut().and_then(|fb| {
                fb.current_activation
                    .take()
                    .map(|lease| (Arc::clone(&fb.upstream), lease))
            });
            (out, fb)
        };
        for (_, upstream, lease) in to_deactivate {
            let _ = upstream.send_bridge_deactivate(lease);
        }
        if let Some((upstream, lease)) = fb_deactivate {
            let _ = upstream.send_bridge_deactivate(lease);
        }
    }

    fn shutdown(&self) {
        let fb = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for c in &guard.clients {
                c.upstream.close();
            }
            guard.clients.clear();
            guard.fallback.take()
        };
        if let Some(fb) = fb {
            fb.close();
        }
    }
}

// ------------------------------------------------ Guest loopback TCP proxy ---

/// Guest loopback TCP proxy server implementing `dictation-protocol` v1.
///
/// Writes `endpoint.json` (`0600`) into `guest_dir` and proxies each guest
/// client 1:1 to the host `dictation-broker`, re-reading the host endpoint
/// dynamically on every connection.
pub struct DictationBridgeServer {
    endpoint_path: PathBuf,
    endpoint: Endpoint,
    router: Arc<DictationFocusRouter>,
    stop: Arc<AtomicBool>,
    wake_tx: UnixStream,
    accept_thread: Option<JoinHandle<()>>,
}

impl DictationBridgeServer {
    /// Start the guest proxy server binding `127.0.0.1:0` and writing
    /// `<guest_dir>/endpoint.json`.
    pub fn start(
        guest_dir: PathBuf,
        host_endpoint_path: PathBuf,
        transcript_sink: Option<Arc<dyn TranscriptSink>>,
    ) -> io::Result<Self> {
        let router = Arc::new(DictationFocusRouter::new(
            host_endpoint_path,
            transcript_sink,
        ));
        Self::start_with_router(guest_dir, router)
    }

    pub fn start_with_router(
        guest_dir: PathBuf,
        router: Arc<DictationFocusRouter>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let token = generate_hex_token()?;
        let endpoint = Endpoint {
            version: PROTOCOL_VERSION,
            address,
            token: token.clone(),
        };
        let endpoint_path = write_endpoint_atomic(&guest_dir, &endpoint)?;

        let (wake_rx, wake_tx) = UnixStream::pair()?;
        wake_rx.set_nonblocking(true)?;
        wake_tx.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let router_bg = Arc::clone(&router);
        let active_conns = Arc::new(AtomicU32::new(0));
        let next_conn_id = Arc::new(AtomicU64::new(1));

        let accept_thread = thread::Builder::new()
            .name("wc-dictation-proxy".to_string())
            .spawn(move || {
                loop {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let mut entries = [
                        PollEntry::new(listener.as_fd(), libc::POLLIN),
                        PollEntry::new(wake_rx.as_fd(), libc::POLLIN),
                    ];
                    if poll_fds(&mut entries, -1).is_err() {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                    if entries[1].revents & libc::POLLIN != 0 {
                        drain_wake_pipe(&wake_rx);
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    if entries[0].revents & libc::POLLIN != 0 {
                        loop {
                            match listener.accept() {
                                Ok((stream, _addr)) => {
                                    let _ = stream.set_nonblocking(false);
                                    let _ = stream.set_nodelay(true);
                                    let count = active_conns.fetch_add(1, Ordering::AcqRel);
                                    if (count as usize) >= MAX_GUEST_CONNECTIONS {
                                        active_conns.fetch_sub(1, Ordering::AcqRel);
                                        let _ = stream.shutdown(Shutdown::Both);
                                        continue;
                                    }
                                    let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                                    let token_c = token.clone();
                                    let router_c = Arc::clone(&router_bg);
                                    let active_c = Arc::clone(&active_conns);
                                    let _ = thread::Builder::new()
                                        .name(format!("wc-dictation-c{conn_id}"))
                                        .spawn(move || {
                                            handle_guest_connection(
                                                conn_id, stream, &token_c, router_c,
                                            );
                                            active_c.fetch_sub(1, Ordering::AcqRel);
                                        });
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }
                }
            })?;

        Ok(Self {
            endpoint_path,
            endpoint,
            router,
            stop,
            wake_tx,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn endpoint_path(&self) -> &Path {
        &self.endpoint_path
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn router(&self) -> Arc<DictationFocusRouter> {
        Arc::clone(&self.router)
    }
}

impl Drop for DictationBridgeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        signal_wake(&self.wake_tx);
        self.router.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.endpoint_path);
    }
}

fn parse_register_client_app(req: &JsonValue) -> Option<Application> {
    if req.get("op").and_then(JsonValue::as_str) != Some("register_client") {
        return None;
    }
    let app = req.get("application")?;
    let id = app.get("id").and_then(JsonValue::as_str)?.to_string();
    let name = app.get("name").and_then(JsonValue::as_str)?.to_string();
    let icon = app
        .get("icon")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let pid_i = app.get("process_id").and_then(JsonValue::as_i64)?;
    let process_id = u32::try_from(pid_i).ok()?;
    Some(Application {
        id,
        name,
        icon,
        process_id,
    })
}

fn handle_guest_connection(
    conn_id: u64,
    guest_stream: TcpStream,
    expected_token: &str,
    router: Arc<DictationFocusRouter>,
) {
    let _ = guest_stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = guest_stream.set_write_timeout(Some(Duration::from_secs(5)));

    let Ok(guest_read_clone) = guest_stream.try_clone() else {
        return;
    };
    let mut guest_reader = BufReader::new(guest_read_clone);
    let Ok(hello_line) = read_json_line(&mut guest_reader, MAX_FRAME_BYTES) else {
        return;
    };
    let Ok(hello) = parse_hello(&hello_line) else {
        return;
    };
    if hello.version != PROTOCOL_VERSION || hello.token != expected_token {
        return;
    }
    let _ = guest_stream.set_read_timeout(None);

    // Dynamically re-read host endpoint.json on every new guest connection so
    // host broker restarts work with zero restart of Waycompose.
    let Ok(upstream_stream) = connect_to_endpoint(router.host_endpoint_path()) else {
        let _ = guest_stream.shutdown(Shutdown::Both);
        return;
    };
    let Ok(upstream_read_clone) = upstream_stream.try_clone() else {
        let _ = guest_stream.shutdown(Shutdown::Both);
        return;
    };

    let upstream = Arc::new(UpstreamHandle::new(upstream_stream));
    let guest_writer = Arc::new(Mutex::new(guest_stream));

    // Upstream -> Guest reader thread.
    let up_reader_handle = Arc::clone(&upstream);
    let gw_for_up = Arc::clone(&guest_writer);
    let router_for_up = Arc::clone(&router);
    let up_thread = thread::Builder::new()
        .name(format!("wc-dictation-u{conn_id}"))
        .spawn(move || {
            let mut reader = BufReader::new(upstream_read_clone);
            while let Ok(line) = read_json_line(&mut reader, MAX_FRAME_BYTES) {
                let trimmed = line.trim();
                let Some(val) = mini_json::parse(trimmed) else {
                    break;
                };
                match val.get("type").and_then(JsonValue::as_str) {
                    Some("response") => {
                        let Some(up_id) = val
                            .get("id")
                            .and_then(JsonValue::as_i64)
                            .and_then(|n| u32::try_from(n).ok())
                        else {
                            break;
                        };
                        let target = up_reader_handle
                            .pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&up_id);
                        match target {
                            Some(PendingUpstreamTarget::Bridge(tx)) => {
                                let _ = tx.send(Ok(parse_bridge_reply(&val)));
                            }
                            Some(PendingUpstreamTarget::Guest {
                                guest_cmd_id,
                                register_client,
                                is_activate,
                                deactivate_lease,
                            }) => {
                                let parsed_reply = parse_bridge_reply(&val);
                                let mut should_auto_activate = false;
                                if parsed_reply.error.is_none() {
                                    if let Some(app) = register_client {
                                        should_auto_activate = router_for_up.register_client(
                                            conn_id,
                                            &app,
                                            Arc::clone(&up_reader_handle),
                                        );
                                    }
                                    if is_activate
                                        && let Some(act) = parsed_reply.activation
                                    {
                                        router_for_up.record_guest_activation(conn_id, act);
                                    }
                                    if let Some(lease) = deactivate_lease {
                                        router_for_up
                                            .clear_guest_activation_if_matching(conn_id, lease);
                                    }
                                }
                                let Some(rewritten) = replace_top_level_id(trimmed, guest_cmd_id)
                                else {
                                    break;
                                };
                                let write_ok = {
                                    let mut gw = gw_for_up
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    write_json_line(&mut gw, &rewritten).is_ok()
                                };
                                if !write_ok {
                                    break;
                                }
                                if should_auto_activate {
                                    let r = Arc::clone(&router_for_up);
                                    let _ = thread::Builder::new()
                                        .name("wc-dictation-auto-act".to_string())
                                        .spawn(move || {
                                            r.reapply_focus();
                                        });
                                }
                            }
                            None => {}
                        }
                    }
                    Some("event") => {
                        let write_ok = {
                            let mut gw = gw_for_up.lock().unwrap_or_else(|e| e.into_inner());
                            write_json_line(&mut gw, trimmed).is_ok()
                        };
                        if !write_ok {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            up_reader_handle.close();
            if let Ok(gw) = gw_for_up.lock() {
                let _ = gw.shutdown(Shutdown::Both);
            }
        });

    // Guest -> Upstream reader loop (on this connection's thread).
    while let Ok(line) = read_json_line(&mut guest_reader, MAX_FRAME_BYTES) {
        let trimmed = line.trim();
        let Some(val) = mini_json::parse(trimmed) else {
            break;
        };
        let Some(guest_cmd_id) = val
            .get("id")
            .and_then(JsonValue::as_i64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            break;
        };
        let Some(req) = val.get("request") else {
            break;
        };
        let op = req.get("op").and_then(JsonValue::as_str);

        let register_client = parse_register_client_app(req);
        let is_activate = op == Some("activate");
        let deactivate_lease = if op == Some("deactivate") {
            req.get("activation")
                .and_then(JsonValue::as_i64)
                .and_then(|n| u32::try_from(n).ok())
        } else {
            None
        };

        // Never let a background guest client steal focus on the host broker
        // while the host KWin/GNOME window is unfocused (user is in another
        // native macOS app).
        if is_activate && !router.is_host_active() {
            let reply = serialize_activated_response(guest_cmd_id, 0);
            let write_ok = {
                let mut gw = guest_writer.lock().unwrap_or_else(|e| e.into_inner());
                write_json_line(&mut gw, &reply).is_ok()
            };
            if !write_ok {
                break;
            }
            continue;
        }

        if upstream
            .forward_guest_command(
                trimmed,
                guest_cmd_id,
                register_client,
                is_activate,
                deactivate_lease,
            )
            .is_err()
        {
            let err_msg = serialize_error_response(
                guest_cmd_id,
                "upstream_error",
                "host dictation broker unavailable",
            );
            let mut gw = guest_writer.lock().unwrap_or_else(|e| e.into_inner());
            let _ = write_json_line(&mut gw, &err_msg);
            break;
        }
    }

    router.unregister_client(conn_id);
    upstream.close();
    if let Ok(gw) = guest_writer.lock() {
        let _ = gw.shutdown(Shutdown::Both);
    }
    if let Ok(handle) = up_thread {
        let _ = handle.join();
    }
}

// ----------------------------------------- Focus dispatch Unix control sock ---

/// Peer-UID-authenticated (`0600`) JSON-lines Unix socket server feeding KWin /
/// GNOME active-window and host-focus events into [`DictationFocusRouter`].
pub struct DictationFocusServer {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    wake_tx: UnixStream,
    accept_thread: Option<JoinHandle<()>>,
}

impl DictationFocusServer {
    pub fn start(socket_path: PathBuf, router: Arc<DictationFocusRouter>) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let (wake_rx, wake_tx) = UnixStream::pair()?;
        wake_rx.set_nonblocking(true)?;
        wake_tx.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        // SAFETY: geteuid() is always safe to call on Unix.
        let expected_uid = unsafe { libc::geteuid() };

        let accept_thread = thread::Builder::new()
            .name("wc-dictation-focus".to_string())
            .spawn(move || {
                loop {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let mut entries = [
                        PollEntry::new(listener.as_fd(), libc::POLLIN),
                        PollEntry::new(wake_rx.as_fd(), libc::POLLIN),
                    ];
                    if poll_fds(&mut entries, -1).is_err() {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                    if entries[1].revents & libc::POLLIN != 0 {
                        drain_wake_pipe(&wake_rx);
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    if entries[0].revents & libc::POLLIN != 0 {
                        loop {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    let _ = stream.set_nonblocking(false);
                                    if peer_uid(stream.as_raw_fd()).ok() != Some(expected_uid) {
                                        let _ = stream.shutdown(Shutdown::Both);
                                        continue;
                                    }
                                    let r = Arc::clone(&router);
                                    let _ = thread::Builder::new()
                                        .name("wc-dictation-focus-c".to_string())
                                        .spawn(move || {
                                            handle_focus_client(stream, &r);
                                        });
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            stop,
            wake_tx,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for DictationFocusServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        signal_wake(&self.wake_tx);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn handle_focus_client(mut stream: UnixStream, router: &Arc<DictationFocusRouter>) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_clone);
    while let Ok(line) = read_json_line(&mut reader, MAX_FOCUS_LINE_BYTES) {
        let ack = match process_focus_json(line.trim(), router) {
            Ok(()) => "{\"ok\":true}\n".to_string(),
            Err(err) => format!("{{\"ok\":false,\"error\":{}}}\n", escape_json_str(&err)),
        };
        // Best-effort ack: synchronous callers read this line to synchronize
        // after dispatch completes; fire-and-forget callers that close or never
        // read will not stall the server.
        let _ = stream.write_all(ack.as_bytes());
    }
}

/// Parse and apply a single focus-control JSON message.
pub fn process_focus_json(json: &str, router: &Arc<DictationFocusRouter>) -> Result<(), String> {
    let val = mini_json::parse(json).ok_or_else(|| "invalid focus control JSON".to_string())?;
    match val.get("op").and_then(JsonValue::as_str) {
        Some("window_focus") => {
            let pid = val
                .get("pid")
                .and_then(JsonValue::as_i64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let app_id = val
                .get("app_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let caption = val
                .get("caption")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let is_mac_proxy = val
                .get("is_mac_proxy")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            router.handle_window_focus(FocusedWindow {
                pid,
                app_id,
                caption,
                is_mac_proxy,
            });
            Ok(())
        }
        Some("host_focus") => {
            let active = val
                .get("active")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| "host_focus requires boolean 'active'".to_string())?;
            router.handle_host_focus(active);
            Ok(())
        }
        Some(other) => Err(format!("unknown focus op '{other}'")),
        None => Err("missing 'op' field".to_string()),
    }
}

// ----------------------------------------- Session D-Bus Broker1 front end ---

type PendingDbusReplies = Arc<Mutex<HashMap<u32, mpsc::Sender<Result<String, String>>>>>;

struct DbusClientConn {
    writer: Mutex<TcpStream>,
    pending: PendingDbusReplies,
    events: Mutex<mpsc::Receiver<String>>,
    next_id: AtomicU32,
}

impl DbusClientConn {
    fn connect(endpoint_path: &Path) -> Result<Arc<Self>, String> {
        let stream = connect_to_endpoint(endpoint_path)
            .map_err(|e| format!("connect dictation bridge: {e}"))?;
        let read_stream = stream
            .try_clone()
            .map_err(|e| format!("clone dictation bridge stream: {e}"))?;
        let pending: PendingDbusReplies = Arc::new(Mutex::new(HashMap::new()));
        let pending_reader = Arc::clone(&pending);
        let (events_tx, events_rx) = mpsc::sync_channel::<String>(256);

        let _ = thread::Builder::new()
            .name("wc-dictation-dbus-rd".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(read_stream);
                while let Ok(line) = read_json_line(&mut reader, MAX_FRAME_BYTES) {
                    let trimmed = line.trim();
                    let Some(val) = mini_json::parse(trimmed) else {
                        break;
                    };
                    match val.get("type").and_then(JsonValue::as_str) {
                        Some("response") => {
                            let Some(id) = val
                                .get("id")
                                .and_then(JsonValue::as_i64)
                                .and_then(|n| u32::try_from(n).ok())
                            else {
                                break;
                            };
                            if let Some(tx) = pending_reader
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&id)
                            {
                                let result = if let Some(err) = val.get("error")
                                    && !matches!(err, JsonValue::Null)
                                {
                                    let code = err
                                        .get("code")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("error");
                                    let msg = err
                                        .get("message")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("");
                                    Err(format!("{code}: {msg}"))
                                } else if let Some(raw_reply) =
                                    extract_top_level_field_raw(trimmed, "reply")
                                    && raw_reply != "null"
                                {
                                    Ok(raw_reply.to_string())
                                } else {
                                    Err("protocol: missing reply".to_string())
                                };
                                let _ = tx.send(result);
                            }
                        }
                        Some("event") => {
                            if let Some(raw_event) = extract_top_level_field_raw(trimmed, "event")
                                && events_tx.try_send(raw_event.to_string()).is_err()
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                pending_reader
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                let _ = reader.get_ref().shutdown(Shutdown::Both);
                let _ = events_tx.try_send(
                    "{\"kind\":\"disconnected\",\"reason\":\"broker connection closed\"}"
                        .to_string(),
                );
            });

        Ok(Arc::new(Self {
            writer: Mutex::new(stream),
            pending,
            events: Mutex::new(events_rx),
            next_id: AtomicU32::new(1),
        }))
    }

    fn request_json(&self, request_json: &str) -> Result<String, String> {
        // Validate JSON syntax before wrapping in Command.
        let parsed = mini_json::parse(request_json.trim())
            .ok_or_else(|| "invalid request JSON".to_string())?;
        if !matches!(parsed, JsonValue::Object(_)) {
            return Err("request must be a JSON object".to_string());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        let cmd = serialize_command(id, request_json.trim());
        let write_res = {
            let mut stream = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            write_json_line(&mut stream, &cmd)
        };
        if let Err(err) = write_res {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            return Err(format!("broker write failed: {err}"));
        }
        match rx.recv_timeout(DBUS_RPC_TIMEOUT) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                Err("broker request timed out".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("broker disconnected".to_string()),
        }
    }

    fn next_event_json(&self, timeout_ms: u32) -> Result<String, String> {
        let clamped = timeout_ms.min(DBUS_MAX_NEXT_EVENT_MS);
        let rx = self.events.lock().unwrap_or_else(|e| e.into_inner());
        match rx.recv_timeout(Duration::from_millis(u64::from(clamped))) {
            Ok(ev) => Ok(ev),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok("null".to_string()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("broker disconnected".to_string()),
        }
    }

    fn close(&self) {
        if let Ok(stream) = self.writer.lock() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for DbusClientConn {
    fn drop(&mut self) {
        self.close();
    }
}

/// Pure-Rust `org.dictationapi.Broker1` session D-Bus service.
///
/// Each unique D-Bus sender gets its own TCP connection to the local
/// [`DictationBridgeServer`], cleaned up on `Close()` or `NameOwnerChanged`.
pub struct DictationDbusService {
    endpoint_path: PathBuf,
    connections: Mutex<HashMap<String, Arc<DbusClientConn>>>,
    next_serial: AtomicU32,
}

impl DictationDbusService {
    pub fn new(endpoint_path: PathBuf) -> Self {
        Self {
            endpoint_path,
            connections: Mutex::new(HashMap::new()),
            next_serial: AtomicU32::new(1),
        }
    }

    pub fn active_sender_count(&self) -> usize {
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn next_serial(&self) -> u32 {
        let s = self.next_serial.fetch_add(1, Ordering::Relaxed);
        if s == 0 {
            self.next_serial.fetch_add(1, Ordering::Relaxed)
        } else {
            s
        }
    }

    fn make_reply(
        &self,
        req: &DbusMessage,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> Option<DbusMessage> {
        if req.flags & FLAG_NO_REPLY_EXPECTED != 0 {
            return None;
        }
        Some(DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_METHOD_RETURN,
            flags: 0,
            serial: self.next_serial(),
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(req.serial),
            destination: req.sender.clone(),
            sender: None,
            signature: signature.map(str::to_string),
            body,
        })
    }

    fn make_error(&self, req: &DbusMessage, error_name: &str, message: &str) -> Option<DbusMessage> {
        if req.flags & FLAG_NO_REPLY_EXPECTED != 0 {
            return None;
        }
        let mut w = DbusWriter::new_le();
        w.put_str(message);
        Some(DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_ERROR,
            flags: 0,
            serial: self.next_serial(),
            path: None,
            interface: None,
            member: None,
            error_name: Some(error_name.to_string()),
            reply_serial: Some(req.serial),
            destination: req.sender.clone(),
            sender: None,
            signature: Some("s".to_string()),
            body: w.finish(),
        })
    }

    fn get_or_connect_sender(&self, sender: &str) -> Result<Arc<DbusClientConn>, (&'static str, String)> {
        let mut map = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = map.get(sender) {
            return Ok(Arc::clone(conn));
        }
        if map.len() >= MAX_DBUS_CONNECTIONS {
            return Err((ERR_LIMITS_EXCEEDED, "connection limit".to_string()));
        }
        let conn = DbusClientConn::connect(&self.endpoint_path)
            .map_err(|e| (ERR_FAILED, e))?;
        map.insert(sender.to_string(), Arc::clone(&conn));
        Ok(conn)
    }

    fn remove_sender(&self, sender: &str) {
        let removed = self
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sender);
        if let Some(conn) = removed {
            conn.close();
        }
    }

    /// Returns true if handling `msg` may block on network I/O or a timeout
    /// (`Request` or `NextEvent`) and should run on a worker thread in an
    /// asynchronous bus loop.
    pub fn is_blocking_call(msg: &DbusMessage) -> bool {
        msg.msg_type == MSG_TYPE_METHOD_CALL
            && msg.path.as_deref() == Some(DICTATION_DBUS_PATH)
            && matches!(
                msg.interface.as_deref(),
                None | Some("") | Some(DICTATION_DBUS_IFACE)
            )
            && matches!(msg.member.as_deref(), Some("Request" | "NextEvent"))
    }

    /// Handle one decoded D-Bus message (`MethodCall` or `NameOwnerChanged` `Signal`).
    pub fn handle_message(&self, msg: &DbusMessage) -> Vec<DbusMessage> {
        if msg.msg_type == MSG_TYPE_SIGNAL {
            self.handle_signal(msg);
            return Vec::new();
        }
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Vec::new();
        }

        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        if iface == DBUS_PEER_IFACE
            || (iface.is_empty() && matches!(member, "Ping" | "GetMachineId"))
        {
            return self.dispatch_peer(msg, member);
        }

        if iface == DBUS_INTROSPECT_IFACE || (iface.is_empty() && member == "Introspect") {
            return self.dispatch_introspect(msg, path, member);
        }

        if path != DICTATION_DBUS_PATH {
            if matches!(path, "/" | "/org" | "/org/dictationapi") {
                return self
                    .make_error(
                        msg,
                        ERR_UNKNOWN_INTERFACE,
                        &format!("Unknown interface '{iface}' on {path}"),
                    )
                    .into_iter()
                    .collect();
            }
            return self
                .make_error(msg, ERR_UNKNOWN_OBJECT, &format!("Unknown object '{path}'"))
                .into_iter()
                .collect();
        }

        if !iface.is_empty() && iface != DICTATION_DBUS_IFACE {
            return self
                .make_error(
                    msg,
                    ERR_UNKNOWN_INTERFACE,
                    &format!("Unknown interface '{iface}' on {path}"),
                )
                .into_iter()
                .collect();
        }

        match member {
            "Request" => self.dispatch_request(msg),
            "NextEvent" => self.dispatch_next_event(msg),
            "Close" => self.dispatch_close(msg),
            _ => self
                .make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {DICTATION_DBUS_IFACE}.{member}"),
                )
                .into_iter()
                .collect(),
        }
    }

    pub fn handle_raw(&self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        Ok(self
            .handle_message(&msg)
            .into_iter()
            .map(|m| m.encode())
            .collect())
    }

    fn handle_signal(&self, msg: &DbusMessage) {
        if msg.interface.as_deref() != Some(DBUS_IFACE)
            || msg.member.as_deref() != Some("NameOwnerChanged")
        {
            return;
        }
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let (Ok(name), Ok(old_owner), Ok(new_owner)) = (r.get_str(), r.get_str(), r.get_str())
        else {
            return;
        };
        if !new_owner.is_empty() {
            return;
        }
        if !old_owner.is_empty() {
            self.remove_sender(&old_owner);
        }
        if !name.is_empty() && name != old_owner {
            self.remove_sender(&name);
        }
    }

    fn dispatch_peer(&self, msg: &DbusMessage, member: &str) -> Vec<DbusMessage> {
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

    fn dispatch_introspect(&self, msg: &DbusMessage, path: &str, member: &str) -> Vec<DbusMessage> {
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
        let Some(xml) = dictation_introspect_xml(path) else {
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

    fn dispatch_request(&self, msg: &DbusMessage) -> Vec<DbusMessage> {
        let Some(sender) = msg.sender.as_deref() else {
            return self
                .make_error(msg, ERR_ACCESS_DENIED, "missing sender")
                .into_iter()
                .collect();
        };
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(json) = r.get_str() else {
            return self
                .make_error(msg, ERR_INVALID_ARGS, "Expected (s)")
                .into_iter()
                .collect();
        };
        let conn = match self.get_or_connect_sender(sender) {
            Ok(c) => c,
            Err((code, err)) => {
                return self.make_error(msg, code, &err).into_iter().collect();
            }
        };
        match conn.request_json(&json) {
            Ok(reply_json) => {
                let mut w = DbusWriter::new_le();
                w.put_str(&reply_json);
                self.make_reply(msg, Some("s"), w.finish())
                    .into_iter()
                    .collect()
            }
            Err(err) => {
                if err.contains("disconnected") || err.contains("write failed") {
                    self.remove_sender(sender);
                }
                self.make_error(msg, ERR_FAILED, &err).into_iter().collect()
            }
        }
    }

    fn dispatch_next_event(&self, msg: &DbusMessage) -> Vec<DbusMessage> {
        let Some(sender) = msg.sender.as_deref() else {
            return self
                .make_error(msg, ERR_ACCESS_DENIED, "missing sender")
                .into_iter()
                .collect();
        };
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let Ok(timeout_ms) = r.get_u32() else {
            return self
                .make_error(msg, ERR_INVALID_ARGS, "Expected (u)")
                .into_iter()
                .collect();
        };
        let conn = match self.get_or_connect_sender(sender) {
            Ok(c) => c,
            Err((code, err)) => {
                return self.make_error(msg, code, &err).into_iter().collect();
            }
        };
        match conn.next_event_json(timeout_ms) {
            Ok(event_json) => {
                let mut w = DbusWriter::new_le();
                w.put_str(&event_json);
                self.make_reply(msg, Some("s"), w.finish())
                    .into_iter()
                    .collect()
            }
            Err(err) => {
                self.remove_sender(sender);
                self.make_error(msg, ERR_FAILED, &err).into_iter().collect()
            }
        }
    }

    fn dispatch_close(&self, msg: &DbusMessage) -> Vec<DbusMessage> {
        if let Some(sender) = msg.sender.as_deref() {
            self.remove_sender(sender);
        }
        self.make_reply(msg, None, Vec::new()).into_iter().collect()
    }
}

fn dictation_introspect_xml(path: &str) -> Option<&'static str> {
    match path {
        "/" => Some(
            "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n\
             \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n\
             <node><node name=\"org\"/></node>\n",
        ),
        "/org" => Some(
            "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n\
             \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n\
             <node><node name=\"dictationapi\"/></node>\n",
        ),
        "/org/dictationapi" => Some(
            "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n\
             \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n\
             <node><node name=\"Broker1\"/></node>\n",
        ),
        DICTATION_DBUS_PATH => Some(
            "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n\
             \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n\
             <node>\n\
               <interface name=\"org.freedesktop.DBus.Peer\">\n\
                 <method name=\"Ping\"/>\n\
                 <method name=\"GetMachineId\"><arg type=\"s\" direction=\"out\"/></method>\n\
               </interface>\n\
               <interface name=\"org.freedesktop.DBus.Introspectable\">\n\
                 <method name=\"Introspect\"><arg type=\"s\" direction=\"out\"/></method>\n\
               </interface>\n\
               <interface name=\"org.dictationapi.Broker1\">\n\
                 <method name=\"Request\">\n\
                   <arg name=\"json\" type=\"s\" direction=\"in\"/>\n\
                   <arg name=\"reply\" type=\"s\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"NextEvent\">\n\
                   <arg name=\"timeout_ms\" type=\"u\" direction=\"in\"/>\n\
                   <arg name=\"event\" type=\"s\" direction=\"out\"/>\n\
                 </method>\n\
                 <method name=\"Close\"/>\n\
               </interface>\n\
             </node>\n",
        ),
        _ => None,
    }
}

/// Read one framed D-Bus v1 binary message from a Unix stream.
pub fn read_dbus_frame(mut socket: &UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 16];
    socket.read_exact(&mut header)?;
    let word = match header[0] {
        b'l' => u32::from_le_bytes,
        b'B' => u32::from_be_bytes,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let body = word(
        header[4..8]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    let fields = word(
        header[12..16]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    let len = 16usize
        .saturating_add(fields.next_multiple_of(8))
        .saturating_add(body);
    if len > MAX_DBUS_FRAME_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = header.to_vec();
    raw.resize(len, 0);
    socket.read_exact(&mut raw[16..])?;
    Ok(raw)
}

/// Serve [`DictationDbusService`] over an already-authenticated D-Bus session
/// bus socket until EOF.
///
/// Blocking calls (`Request` and `NextEvent`) are dispatched onto per-call
/// worker threads so a long `NextEvent(30000)` never starves `Request`,
/// `Close`, or `NameOwnerChanged` handling.
pub fn run_dbus_session_loop(
    socket: UnixStream,
    service: Arc<DictationDbusService>,
) -> io::Result<()> {
    let writer = Arc::new(Mutex::new(socket.try_clone()?));
    loop {
        let raw = match read_dbus_frame(&socket) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(());
            }
            res => res?,
        };
        let is_signal = raw[1] == MSG_TYPE_SIGNAL;
        if raw[1] != MSG_TYPE_METHOD_CALL && !is_signal {
            continue;
        }
        let msg = match DbusMessage::decode(&raw) {
            Ok(m) => m,
            Err(err) => {
                if !is_signal
                    && let Some(err_raw) = error_reply_for_raw_call(
                        &raw,
                        ERR_INVALID_ARGS,
                        &err.to_string(),
                    )
                {
                    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = w.write_all(&err_raw);
                }
                continue;
            }
        };

        if DictationDbusService::is_blocking_call(&msg) {
            let svc = Arc::clone(&service);
            let w_arc = Arc::clone(&writer);
            let _ = thread::Builder::new()
                .name("wc-dictation-dbus-call".to_string())
                .spawn(move || {
                    let replies = svc.handle_message(&msg);
                    if !replies.is_empty() {
                        let mut w = w_arc.lock().unwrap_or_else(|e| e.into_inner());
                        for reply in replies {
                            let _ = w.write_all(&reply.encode());
                        }
                    }
                });
        } else {
            let replies = service.handle_message(&msg);
            if !replies.is_empty() {
                let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                for reply in replies {
                    w.write_all(&reply.encode())?;
                }
            }
        }
    }
}

// ------------------------------------------------------------------ Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> io::Result<Self> {
            let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "wc-dictation-test-{prefix}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // ---- In-process mock host `dictation-broker` speaking protocol v1 ----

    #[derive(Clone)]
    enum MockRole {
        Client(Application, bool),
        Provider(String),
    }

    struct MockSession {
        provider: String,
        target: Option<String>,
        audio: AudioFeatures,
        phase: MockPhase,
    }

    #[derive(PartialEq, Eq)]
    enum MockPhase {
        Offered,
        Recording,
        Processing,
        Delivering,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum BrokerAction {
        RegisteredClient { conn: String, pid: u32, app_id: String },
        Activated { conn: String, pid: u32, activation: u32 },
        Deactivated { conn: String, activation: u32 },
        Disconnected { conn: String },
    }

    struct MockBrokerState {
        peers: HashMap<String, MockRole>,
        writers: HashMap<String, mpsc::SyncSender<String>>,
        streams: HashMap<String, TcpStream>,
        focus: Option<(String, u32)>,
        epoch: u32,
        next_peer: u32,
        next_session: u32,
        sessions: HashMap<String, MockSession>,
        log: Vec<BrokerAction>,
    }

    impl MockBrokerState {
        fn new() -> Self {
            Self {
                peers: HashMap::new(),
                writers: HashMap::new(),
                streams: HashMap::new(),
                focus: None,
                epoch: 0,
                next_peer: 1,
                next_session: 1,
                sessions: HashMap::new(),
                log: Vec::new(),
            }
        }

        fn send_event(&self, peer: &str, event_json: String) {
            if let Some(tx) = self.writers.get(peer) {
                let _ = tx.try_send(format!("{{\"type\":\"event\",\"event\":{event_json}}}"));
            }
        }

        fn handle_request(&mut self, peer: &str, req: &JsonValue) -> Result<String, (String, String)> {
            let op = req
                .get("op")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ("invalid_state".into(), "missing op".into()))?;
            match op {
                "register_client" => {
                    let app = parse_register_client_app(req)
                        .ok_or_else(|| ("invalid_state".into(), "invalid app".into()))?;
                    let processing = req
                        .get("processing")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let pid = app.process_id;
                    let app_id = app.id.clone();
                    self.peers
                        .insert(peer.to_string(), MockRole::Client(app, processing));
                    self.log.push(BrokerAction::RegisteredClient {
                        conn: peer.to_string(),
                        pid,
                        app_id,
                    });
                    Ok(format!(
                        "{{\"kind\":\"registered\",\"connection\":{}}}",
                        escape_json_str(peer)
                    ))
                }
                "register_provider" => {
                    let name = req
                        .get("name")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| ("invalid_state".into(), "missing provider name".into()))?
                        .to_string();
                    self.peers
                        .insert(peer.to_string(), MockRole::Provider(name));
                    Ok(format!(
                        "{{\"kind\":\"registered\",\"connection\":{}}}",
                        escape_json_str(peer)
                    ))
                }
                "activate" => {
                    let pid = match self.peers.get(peer) {
                        Some(MockRole::Client(app, _)) => app.process_id,
                        _ => return Err(("invalid_state".into(), "client required".into())),
                    };
                    self.epoch += 1;
                    self.focus = Some((peer.to_string(), self.epoch));
                    self.log.push(BrokerAction::Activated {
                        conn: peer.to_string(),
                        pid,
                        activation: self.epoch,
                    });
                    Ok(format!(
                        "{{\"kind\":\"activated\",\"activation\":{}}}",
                        self.epoch
                    ))
                }
                "deactivate" => {
                    let activation = req
                        .get("activation")
                        .and_then(JsonValue::as_i64)
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| ("invalid_state".into(), "missing activation".into()))?;
                    if self
                        .focus
                        .as_ref()
                        .is_some_and(|(id, ep)| id == peer && *ep == activation)
                    {
                        self.focus = None;
                    }
                    self.log.push(BrokerAction::Deactivated {
                        conn: peer.to_string(),
                        activation,
                    });
                    Ok("{\"kind\":\"ok\"}".to_string())
                }
                "begin" => {
                    let provider_name = match self.peers.get(peer) {
                        Some(MockRole::Provider(n)) => n.clone(),
                        _ => return Err(("invalid_state".into(), "provider required".into())),
                    };
                    let level = req
                        .get("audio")
                        .and_then(|a| a.get("level"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let spectrum = req
                        .get("audio")
                        .and_then(|a| a.get("spectrum"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let audio = AudioFeatures { level, spectrum };
                    let sid = format!("sess-{}", self.next_session);
                    self.next_session += 1;
                    let target = self.focus.as_ref().map(|(id, _)| id.clone());
                    let offered = target.is_some();
                    self.sessions.insert(
                        sid.clone(),
                        MockSession {
                            provider: peer.to_string(),
                            target: target.clone(),
                            audio: if offered {
                                audio
                            } else {
                                AudioFeatures::default()
                            },
                            phase: if offered {
                                MockPhase::Offered
                            } else {
                                MockPhase::Recording
                            },
                        },
                    );
                    if let Some(target_id) = target {
                        self.send_event(
                            &target_id,
                            format!(
                                "{{\"kind\":\"offer\",\"session\":{},\"provider\":{},\"audio\":{{\"level\":{},\"spectrum\":{}}}}}",
                                escape_json_str(&sid),
                                escape_json_str(&provider_name),
                                audio.level,
                                audio.spectrum,
                            ),
                        );
                    } else {
                        self.send_event(
                            peer,
                            format!(
                                "{{\"kind\":\"ready\",\"session\":{},\"application\":null,\"audio\":{{\"level\":false,\"spectrum\":false}}}}",
                                escape_json_str(&sid),
                            ),
                        );
                    }
                    Ok(format!(
                        "{{\"kind\":\"started\",\"session\":{}}}",
                        escape_json_str(&sid)
                    ))
                }
                "respond" => {
                    let sid = req
                        .get("session")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| ("invalid_state".into(), "missing session".into()))?
                        .to_string();
                    let accept = req
                        .get("accept")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let req_level = req
                        .get("audio")
                        .and_then(|a| a.get("level"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let req_spec = req
                        .get("audio")
                        .and_then(|a| a.get("spectrum"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let app_json = if accept {
                        match self.peers.get(peer) {
                            Some(MockRole::Client(app, _)) => format!(
                                "{{\"id\":{},\"name\":{},\"icon\":null,\"process_id\":{}}}",
                                escape_json_str(&app.id),
                                escape_json_str(&app.name),
                                app.process_id
                            ),
                            _ => "null".to_string(),
                        }
                    } else {
                        "null".to_string()
                    };
                    let (provider, negotiated) = {
                        let s = self
                            .sessions
                            .get_mut(&sid)
                            .ok_or_else(|| ("invalid_state".into(), "unknown session".into()))?;
                        if s.target.as_deref() != Some(peer) || s.phase != MockPhase::Offered {
                            return Err(("invalid_state".into(), "not offered client".into()));
                        }
                        s.audio = if accept {
                            AudioFeatures {
                                level: s.audio.level && req_level,
                                spectrum: s.audio.spectrum && req_spec,
                            }
                        } else {
                            s.target = None;
                            AudioFeatures::default()
                        };
                        s.phase = MockPhase::Recording;
                        (s.provider.clone(), s.audio)
                    };
                    self.send_event(
                        &provider,
                        format!(
                            "{{\"kind\":\"ready\",\"session\":{},\"application\":{},\"audio\":{{\"level\":{},\"spectrum\":{}}}}}",
                            escape_json_str(&sid),
                            app_json,
                            negotiated.level,
                            negotiated.spectrum,
                        ),
                    );
                    Ok("{\"kind\":\"ok\"}".to_string())
                }
                "audio" => {
                    let sid = req
                        .get("session")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| ("invalid_state".into(), "missing session".into()))?
                        .to_string();
                    let level = req
                        .get("frame")
                        .and_then(|f| f.get("level"))
                        .and_then(JsonValue::as_f64);
                    let target = {
                        let s = self
                            .sessions
                            .get(&sid)
                            .ok_or_else(|| ("invalid_state".into(), "unknown session".into()))?;
                        if s.provider != peer || s.phase != MockPhase::Recording {
                            return Err(("invalid_state".into(), "not recording".into()));
                        }
                        s.target.clone()
                    };
                    if let Some(target_id) = target {
                        let level_str = match level {
                            Some(v) => format!("{v}"),
                            None => "null".to_string(),
                        };
                        self.send_event(
                            &target_id,
                            format!(
                                "{{\"kind\":\"audio\",\"session\":{},\"frame\":{{\"level\":{},\"spectrum\":null}}}}",
                                escape_json_str(&sid),
                                level_str,
                            ),
                        );
                    }
                    Ok("{\"kind\":\"ok\"}".to_string())
                }
                "processing" => {
                    let sid = req
                        .get("session")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| ("invalid_state".into(), "missing session".into()))?
                        .to_string();
                    let (target, first) = {
                        let s = self
                            .sessions
                            .get_mut(&sid)
                            .ok_or_else(|| ("invalid_state".into(), "unknown session".into()))?;
                        let first = s.phase == MockPhase::Recording;
                        s.phase = MockPhase::Processing;
                        (s.target.clone(), first)
                    };
                    if first
                        && let Some(target_id) = target
                        && matches!(self.peers.get(&target_id), Some(MockRole::Client(_, true)))
                    {
                        self.send_event(
                            &target_id,
                            format!(
                                "{{\"kind\":\"processing\",\"session\":{}}}",
                                escape_json_str(&sid)
                            ),
                        );
                    }
                    Ok("{\"kind\":\"ok\"}".to_string())
                }
                "complete" => {
                    let sid = req
                        .get("session")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| ("invalid_state".into(), "missing session".into()))?
                        .to_string();
                    let text = req
                        .get("transcript")
                        .and_then(|t| t.get("text"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let submit = req
                        .get("transcript")
                        .and_then(|t| t.get("submit"))
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let target = {
                        let s = self
                            .sessions
                            .get_mut(&sid)
                            .ok_or_else(|| ("invalid_state".into(), "unknown session".into()))?;
                        if s.target.is_some() {
                            s.phase = MockPhase::Delivering;
                        }
                        s.target.clone()
                    };
                    if let Some(target_id) = target {
                        self.send_event(
                            &target_id,
                            format!(
                                "{{\"kind\":\"transcript\",\"session\":{},\"transcript\":{{\"text\":{},\"submit\":{}}}}}",
                                escape_json_str(&sid),
                                escape_json_str(&text),
                                submit,
                            ),
                        );
                    } else {
                        self.sessions.remove(&sid);
                        self.send_event(
                            peer,
                            format!(
                                "{{\"kind\":\"finished\",\"session\":{},\"applied\":false,\"error\":\"no receiving application\"}}",
                                escape_json_str(&sid)
                            ),
                        );
                    }
                    Ok("{\"kind\":\"ok\"}".to_string())
                }
                "acknowledge" => {
                    let sid = req
                        .get("session")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| ("invalid_state".into(), "missing session".into()))?
                        .to_string();
                    let applied = req
                        .get("applied")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let err_json = match req.get("error").and_then(JsonValue::as_str) {
                        Some(e) => escape_json_str(e),
                        None => "null".to_string(),
                    };
                    let s = self
                        .sessions
                        .remove(&sid)
                        .ok_or_else(|| ("invalid_state".into(), "unknown session".into()))?;
                    self.send_event(
                        &s.provider,
                        format!(
                            "{{\"kind\":\"finished\",\"session\":{},\"applied\":{},\"error\":{}}}",
                            escape_json_str(&sid),
                            applied,
                            err_json,
                        ),
                    );
                    Ok("{\"kind\":\"ok\"}".to_string())
                }
                "ping" => Ok("{\"kind\":\"ok\"}".to_string()),
                _ => Err(("invalid_state".into(), format!("unknown op {op}"))),
            }
        }
    }

    struct MockHostBroker {
        endpoint_path: PathBuf,
        endpoint: Endpoint,
        state: Arc<Mutex<MockBrokerState>>,
        stop: Arc<AtomicBool>,
        wake_tx: UnixStream,
        accept_thread: Option<JoinHandle<()>>,
    }

    impl MockHostBroker {
        fn start(dir: &Path) -> io::Result<Self> {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            listener.set_nonblocking(true)?;
            let address = listener.local_addr()?;
            let token = generate_hex_token()?;
            let endpoint = Endpoint {
                version: PROTOCOL_VERSION,
                address,
                token: token.clone(),
            };
            let endpoint_path = write_endpoint_atomic(dir, &endpoint)?;
            let state = Arc::new(Mutex::new(MockBrokerState::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (wake_rx, wake_tx) = UnixStream::pair()?;
            wake_rx.set_nonblocking(true)?;
            wake_tx.set_nonblocking(true)?;

            let stop_bg = Arc::clone(&stop);
            let state_bg = Arc::clone(&state);
            let accept_thread = thread::spawn(move || {
                loop {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let mut entries = [
                        PollEntry::new(listener.as_fd(), libc::POLLIN),
                        PollEntry::new(wake_rx.as_fd(), libc::POLLIN),
                    ];
                    if poll_fds(&mut entries, -1).is_err() {
                        break;
                    }
                    if entries[1].revents & libc::POLLIN != 0 {
                        drain_wake_pipe(&wake_rx);
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    if entries[0].revents & libc::POLLIN != 0 {
                        loop {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    let _ = stream.set_nonblocking(false);
                                    let _ = stream.set_nodelay(true);
                                    let st = Arc::clone(&state_bg);
                                    let tok = token.clone();
                                    thread::spawn(move || mock_broker_peer(stream, tok, st));
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }
                }
            });

            Ok(Self {
                endpoint_path,
                endpoint,
                state,
                stop,
                wake_tx,
                accept_thread: Some(accept_thread),
            })
        }

        fn focus(&self) -> Option<(String, u32)> {
            self.state.lock().unwrap().focus.clone()
        }

        fn clear_focus_simulating_native_macos_app(&self) {
            self.state.lock().unwrap().focus = None;
        }

        fn log(&self) -> Vec<BrokerAction> {
            self.state.lock().unwrap().log.clone()
        }
    }

    impl Drop for MockHostBroker {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            signal_wake(&self.wake_tx);
            let streams: Vec<TcpStream> = {
                let mut g = self.state.lock().unwrap();
                g.writers.clear();
                g.streams.drain().map(|(_, s)| s).collect()
            };
            for s in streams {
                let _ = s.shutdown(Shutdown::Both);
            }
            if let Some(h) = self.accept_thread.take() {
                let _ = h.join();
            }
        }
    }

    fn mock_broker_peer(mut stream: TcpStream, token: String, state: Arc<Mutex<MockBrokerState>>) {
        let Ok(read_clone) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(read_clone);
        let Ok(hello_line) = read_json_line(&mut reader, MAX_FRAME_BYTES) else {
            return;
        };
        let Ok(hello) = parse_hello(&hello_line) else {
            return;
        };
        if hello.version != PROTOCOL_VERSION || hello.token != token {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<String>(256);
        let peer_id = {
            let mut g = state.lock().unwrap();
            let id = format!("peer-{}", g.next_peer);
            g.next_peer += 1;
            g.writers.insert(id.clone(), tx.clone());
            if let Ok(sc) = stream.try_clone() {
                g.streams.insert(id.clone(), sc);
            }
            id
        };
        thread::spawn(move || {
            for msg in rx {
                if write_json_line(&mut stream, &msg).is_err() {
                    break;
                }
            }
            let _ = stream.shutdown(Shutdown::Both);
        });
        while let Ok(line) = read_json_line(&mut reader, MAX_FRAME_BYTES) {
            let Some(val) = mini_json::parse(line.trim()) else {
                break;
            };
            let Some(id) = val
                .get("id")
                .and_then(JsonValue::as_i64)
                .and_then(|n| u32::try_from(n).ok())
            else {
                break;
            };
            let Some(req) = val.get("request") else {
                break;
            };
            let res = state.lock().unwrap().handle_request(&peer_id, req);
            let resp = match res {
                Ok(reply_json) => format!(
                    "{{\"type\":\"response\",\"id\":{id},\"reply\":{reply_json},\"error\":null}}"
                ),
                Err((code, msg)) => serialize_error_response(id, &code, &msg),
            };
            if tx.try_send(resp).is_err() {
                break;
            }
        }
        let mut g = state.lock().unwrap();
        g.writers.remove(&peer_id);
        g.streams.remove(&peer_id);
        g.peers.remove(&peer_id);
        if g.focus.as_ref().is_some_and(|(id, _)| id == &peer_id) {
            g.focus = None;
        }
        g.log.push(BrokerAction::Disconnected { conn: peer_id });
    }

    // ---- Test wire client talking directly to an endpoint.json ----

    struct TestWireClient {
        writer: TcpStream,
        reader: BufReader<TcpStream>,
        buffered_events: VecDeque<JsonValue>,
        next_id: u32,
    }

    impl TestWireClient {
        fn connect(endpoint_path: &Path) -> io::Result<Self> {
            let stream = connect_to_endpoint(endpoint_path)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let read_clone = stream.try_clone()?;
            Ok(Self {
                writer: stream,
                reader: BufReader::new(read_clone),
                buffered_events: VecDeque::new(),
                next_id: 1,
            })
        }

        fn request(&mut self, raw_request: &str) -> io::Result<JsonValue> {
            let id = self.next_id;
            self.next_id += 1;
            write_json_line(&mut self.writer, &serialize_command(id, raw_request))?;
            loop {
                let line = read_json_line(&mut self.reader, MAX_FRAME_BYTES)?;
                let val = mini_json::parse(line.trim()).unwrap();
                match val.get("type").and_then(JsonValue::as_str) {
                    Some("event") => {
                        self.buffered_events
                            .push_back(val.get("event").unwrap().clone());
                    }
                    Some("response") => {
                        assert_eq!(val.get("id").and_then(JsonValue::as_i64), Some(i64::from(id)));
                        return Ok(val);
                    }
                    other => panic!("unexpected message type {other:?}"),
                }
            }
        }

        fn next_event(&mut self) -> io::Result<JsonValue> {
            if let Some(ev) = self.buffered_events.pop_front() {
                return Ok(ev);
            }
            let line = read_json_line(&mut self.reader, MAX_FRAME_BYTES)?;
            let val = mini_json::parse(line.trim()).unwrap();
            assert_eq!(val.get("type").and_then(JsonValue::as_str), Some("event"));
            Ok(val.get("event").unwrap().clone())
        }
    }

    fn send_focus_socket_cmd(socket_path: &Path, json: &str) -> io::Result<JsonValue> {
        let mut sock = UnixStream::connect(socket_path)?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        sock.write_all(json.as_bytes())?;
        sock.write_all(b"\n")?;
        let mut reader = BufReader::new(sock);
        let line = read_json_line(&mut reader, MAX_FOCUS_LINE_BYTES)?;
        Ok(mini_json::parse(line.trim()).unwrap())
    }

    #[test]
    fn test1_end_to_end_dictation_session_through_bridge() -> io::Result<()> {
        let host_dir = TempDirGuard::new("t1-host")?;
        let guest_dir = TempDirGuard::new("t1-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let bridge =
            DictationBridgeServer::start(guest_dir.path().to_path_buf(), broker.endpoint_path.clone(), None)?;
        let focus_sock = guest_dir.path().join("dictation-focus.sock");
        let _focus_srv = DictationFocusServer::start(focus_sock.clone(), bridge.router())?;

        // 1. Host provider connects directly to host broker (simulating Wispr Flow on macOS).
        let mut provider = TestWireClient::connect(&broker.endpoint_path)?;
        let prov_reg = provider.request("{\"op\":\"register_provider\",\"name\":\"Wispr Flow\"}")?;
        assert_eq!(
            prov_reg.get("reply").and_then(|r| r.get("kind")).and_then(JsonValue::as_str),
            Some("registered")
        );

        // 2. Linux guest client connects via guest endpoint.json and registers.
        let mut guest = TestWireClient::connect(bridge.endpoint_path())?;
        let app = Application {
            id: "org.t3code.T3".to_string(),
            name: "T3 Code".to_string(),
            icon: None,
            process_id: 4242,
        };
        let reg = guest.request(&serialize_register_client_request(&app, true))?;
        assert_eq!(
            reg.get("reply").and_then(|r| r.get("kind")).and_then(JsonValue::as_str),
            Some("registered")
        );
        assert_eq!(bridge.router().registered_client_count(), 1);

        // 3. KWin focus event arrives over the peer-UID-authenticated Unix control socket.
        let ack = send_focus_socket_cmd(
            &focus_sock,
            "{\"op\":\"window_focus\",\"pid\":4242,\"app_id\":\"org.t3code.T3\",\"caption\":\"T3 Code\",\"is_mac_proxy\":false}",
        )?;
        assert_eq!(ack.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert!(broker.focus().is_some());

        // 4. Host provider begins a dictation session -> Offer reaches Linux guest client.
        let begin = provider.request("{\"op\":\"begin\",\"audio\":{\"level\":true,\"spectrum\":false}}")?;
        let session = begin
            .get("reply")
            .and_then(|r| r.get("session"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();

        let offer = guest.next_event()?;
        assert_eq!(offer.get("kind").and_then(JsonValue::as_str), Some("offer"));
        assert_eq!(offer.get("session").and_then(JsonValue::as_str), Some(session.as_str()));
        assert_eq!(offer.get("provider").and_then(JsonValue::as_str), Some("Wispr Flow"));

        // 5. Guest client accepts -> provider receives Ready with Linux Application metadata.
        let resp = guest.request(&serialize_respond_request(
            &session,
            true,
            AudioFeatures {
                level: true,
                spectrum: false,
            },
        ))?;
        assert_eq!(
            resp.get("reply").and_then(|r| r.get("kind")).and_then(JsonValue::as_str),
            Some("ok")
        );
        let ready = provider.next_event()?;
        assert_eq!(ready.get("kind").and_then(JsonValue::as_str), Some("ready"));
        assert_eq!(
            ready.get("application").and_then(|a| a.get("id")).and_then(JsonValue::as_str),
            Some("org.t3code.T3")
        );

        // 6. Provider streams Audio -> Processing -> Complete(Transcript).
        provider.request(&format!(
            "{{\"op\":\"audio\",\"session\":{},\"frame\":{{\"level\":0.75,\"spectrum\":null}}}}",
            escape_json_str(&session)
        ))?;
        let audio_ev = guest.next_event()?;
        assert_eq!(audio_ev.get("kind").and_then(JsonValue::as_str), Some("audio"));

        provider.request(&format!(
            "{{\"op\":\"processing\",\"session\":{}}}",
            escape_json_str(&session)
        ))?;
        let proc_ev = guest.next_event()?;
        assert_eq!(proc_ev.get("kind").and_then(JsonValue::as_str), Some("processing"));

        provider.request(&format!(
            "{{\"op\":\"complete\",\"session\":{},\"transcript\":{{\"text\":\"Hello from macOS!\",\"submit\":true}}}}",
            escape_json_str(&session)
        ))?;
        let tx_ev = guest.next_event()?;
        assert_eq!(tx_ev.get("kind").and_then(JsonValue::as_str), Some("transcript"));
        assert_eq!(
            tx_ev.get("transcript").and_then(|t| t.get("text")).and_then(JsonValue::as_str),
            Some("Hello from macOS!")
        );
        assert_eq!(
            tx_ev.get("transcript").and_then(|t| t.get("submit")).and_then(JsonValue::as_bool),
            Some(true)
        );

        // 7. Guest client acknowledges -> host provider receives Finished { applied: true }.
        guest.request(&serialize_acknowledge_request(&session, true, None))?;
        let fin = provider.next_event()?;
        assert_eq!(fin.get("kind").and_then(JsonValue::as_str), Some("finished"));
        assert_eq!(fin.get("applied").and_then(JsonValue::as_bool), Some(true));
        assert!(matches!(fin.get("error"), Some(JsonValue::Null)));

        Ok(())
    }

    #[test]
    fn test2_switching_focus_to_plain_linux_app_deactivates_previous_client() -> io::Result<()> {
        let host_dir = TempDirGuard::new("t2-host")?;
        let guest_dir = TempDirGuard::new("t2-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let bridge =
            DictationBridgeServer::start(guest_dir.path().to_path_buf(), broker.endpoint_path.clone(), None)?;
        let router = bridge.router();

        let mut app_a = TestWireClient::connect(bridge.endpoint_path())?;
        app_a.request(&serialize_register_client_request(
            &Application {
                id: "org.example.AppA".into(),
                name: "App A".into(),
                icon: None,
                process_id: 101,
            },
            true,
        ))?;

        // Focus App A (pid 101) -> host broker activates App A.
        router.handle_window_focus(FocusedWindow {
            pid: 101,
            app_id: "org.example.AppA".into(),
            caption: "App A".into(),
            is_mac_proxy: false,
        });
        assert!(broker.focus().is_some());

        // Focus plain Linux App B (pid 202) -> bridge immediately sends Deactivate for App A.
        router.handle_window_focus(FocusedWindow {
            pid: 202,
            app_id: "org.kde.konsole".into(),
            caption: "Konsole".into(),
            is_mac_proxy: false,
        });
        assert!(broker.focus().is_none());
        assert!(broker
            .log()
            .iter()
            .any(|a| matches!(a, BrokerAction::Deactivated { .. })));

        Ok(())
    }

    #[test]
    fn test3_switching_focus_to_mac_proxy_window_deactivates_linux_client() -> io::Result<()> {
        let host_dir = TempDirGuard::new("t3-host")?;
        let guest_dir = TempDirGuard::new("t3-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let bridge =
            DictationBridgeServer::start(guest_dir.path().to_path_buf(), broker.endpoint_path.clone(), None)?;
        let router = bridge.router();

        let mut app_a = TestWireClient::connect(bridge.endpoint_path())?;
        app_a.request(&serialize_register_client_request(
            &Application {
                id: "org.example.AppA".into(),
                name: "App A".into(),
                icon: None,
                process_id: 101,
            },
            true,
        ))?;

        router.handle_window_focus(FocusedWindow {
            pid: 101,
            app_id: "org.example.AppA".into(),
            caption: "App A".into(),
            is_mac_proxy: false,
        });
        assert!(broker.focus().is_some());

        // Focus a macos-* proxy window -> deactivates Linux App A so macOS native app takes over.
        router.handle_window_focus(FocusedWindow {
            pid: 303,
            app_id: "macos-com.apple.Safari".into(),
            caption: "Safari".into(),
            is_mac_proxy: true,
        });
        assert!(broker.focus().is_none());
        assert!(broker
            .log()
            .iter()
            .any(|a| matches!(a, BrokerAction::Deactivated { .. })));

        Ok(())
    }

    #[test]
    fn test4_host_focus_loss_and_regain_reactivates_focused_linux_app() -> io::Result<()> {
        let host_dir = TempDirGuard::new("t4-host")?;
        let guest_dir = TempDirGuard::new("t4-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let bridge =
            DictationBridgeServer::start(guest_dir.path().to_path_buf(), broker.endpoint_path.clone(), None)?;
        let router = bridge.router();

        let mut app_a = TestWireClient::connect(bridge.endpoint_path())?;
        app_a.request(&serialize_register_client_request(
            &Application {
                id: "org.example.AppA".into(),
                name: "App A".into(),
                icon: None,
                process_id: 101,
            },
            true,
        ))?;

        router.handle_window_focus(FocusedWindow {
            pid: 101,
            app_id: "org.example.AppA".into(),
            caption: "App A".into(),
            is_mac_proxy: false,
        });
        let first_focus = broker.focus().unwrap();

        // User switches to a native macOS app: host KWin window loses focus.
        router.handle_host_focus(false);
        broker.clear_focus_simulating_native_macos_app();
        assert!(broker.focus().is_none());

        // While host_active == false, a spurious guest Activate must NOT steal host focus.
        let suppressed = app_a.request("{\"op\":\"activate\"}")?;
        assert_eq!(
            suppressed.get("reply").and_then(|r| r.get("activation")).and_then(JsonValue::as_i64),
            Some(0)
        );
        assert!(broker.focus().is_none());

        // User clicks back into KWin -> bridge immediately re-activates App A (pid=101).
        router.handle_host_focus(true);
        let second_focus = broker.focus().unwrap();
        assert_eq!(second_focus.0, first_focus.0);
        assert!(second_focus.1 > first_focus.1);

        Ok(())
    }

    #[test]
    fn test5_host_broker_restart_with_new_port_and_token_works_seamlessly() -> io::Result<()> {
        let host_dir = TempDirGuard::new("t5-host")?;
        let guest_dir = TempDirGuard::new("t5-guest")?;

        let broker1 = MockHostBroker::start(host_dir.path())?;
        let addr1 = broker1.endpoint.address;
        let tok1 = broker1.endpoint.token.clone();

        let bridge = DictationBridgeServer::start(
            guest_dir.path().to_path_buf(),
            broker1.endpoint_path.clone(),
            None,
        )?;

        let mut c1 = TestWireClient::connect(bridge.endpoint_path())?;
        let p1 = c1.request("{\"op\":\"ping\"}")?;
        assert_eq!(
            p1.get("reply").and_then(|r| r.get("kind")).and_then(JsonValue::as_str),
            Some("ok")
        );

        // Restart host broker (drops broker1 and writes fresh port + token to same endpoint.json).
        drop(broker1);
        let broker2 = MockHostBroker::start(host_dir.path())?;
        assert_ne!(broker2.endpoint.token, tok1);
        assert_ne!(broker2.endpoint.address, addr1);

        // New Linux client connects to the SAME bridge endpoint without restarting the bridge!
        let mut c2 = TestWireClient::connect(bridge.endpoint_path())?;
        let p2 = c2.request("{\"op\":\"ping\"}")?;
        assert_eq!(
            p2.get("reply").and_then(|r| r.get("kind")).and_then(JsonValue::as_str),
            Some("ok")
        );

        Ok(())
    }

    #[test]
    fn test6_dbus_broker1_request_next_event_close_and_name_owner_changed() -> io::Result<()> {
        let host_dir = TempDirGuard::new("t6-host")?;
        let guest_dir = TempDirGuard::new("t6-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let bridge =
            DictationBridgeServer::start(guest_dir.path().to_path_buf(), broker.endpoint_path.clone(), None)?;
        let router = bridge.router();

        let (mut bus_client, bus_server) = UnixStream::pair()?;
        bus_client.set_read_timeout(Some(Duration::from_secs(5)))?;

        let dbus_service = Arc::new(DictationDbusService::new(
            bridge.endpoint_path().to_path_buf(),
        ));
        let svc_bg = Arc::clone(&dbus_service);
        let loop_thread = thread::spawn(move || run_dbus_session_loop(bus_server, svc_bg));

        let send_call = |sock: &mut UnixStream,
                         serial: u32,
                         sender: &str,
                         iface: &str,
                         member: &str,
                         sig: Option<&str>,
                         body: Vec<u8>|
         -> io::Result<DbusMessage> {
            let msg = DbusMessage {
                endian: DbusEndian::Little,
                msg_type: MSG_TYPE_METHOD_CALL,
                flags: 0,
                serial,
                path: Some(DICTATION_DBUS_PATH.to_string()),
                interface: Some(iface.to_string()),
                member: Some(member.to_string()),
                error_name: None,
                reply_serial: None,
                destination: Some(DICTATION_DBUS_SERVICE.to_string()),
                sender: Some(sender.to_string()),
                signature: sig.map(str::to_string),
                body,
            };
            sock.write_all(&msg.encode())?;
            DbusMessage::decode(&read_dbus_frame(sock)?)
        };

        // 1. Peer.Ping & Introspectable.Introspect
        let ping_rep = send_call(
            &mut bus_client,
            1,
            ":1.50",
            DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        )?;
        assert_eq!(ping_rep.msg_type, MSG_TYPE_METHOD_RETURN);

        let intro_rep = send_call(
            &mut bus_client,
            2,
            ":1.50",
            DBUS_INTROSPECT_IFACE,
            "Introspect",
            None,
            vec![],
        )?;
        let xml = DbusReader::new(&intro_rep.body, intro_rep.endian).get_str()?;
        assert!(xml.contains("org.dictationapi.Broker1"));
        assert!(xml.contains("NextEvent"));

        // 2. Request(RegisterClient) via D-Bus.
        let mut w = DbusWriter::new_le();
        w.put_str(&serialize_register_client_request(
            &Application {
                id: "org.kde.kate".into(),
                name: "Kate".into(),
                icon: None,
                process_id: 7777,
            },
            true,
        ));
        let reg_rep = send_call(
            &mut bus_client,
            3,
            ":1.50",
            DICTATION_DBUS_IFACE,
            "Request",
            Some("s"),
            w.finish(),
        )?;
        assert_eq!(reg_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        let reg_json = DbusReader::new(&reg_rep.body, reg_rep.endian).get_str()?;
        assert!(reg_json.contains("\"registered\""));
        assert_eq!(dbus_service.active_sender_count(), 1);

        // 3. NextEvent with short timeout when no event is queued -> returns "null".
        let mut tw = DbusWriter::new_le();
        tw.put_u32(25);
        let timeout_rep = send_call(
            &mut bus_client,
            4,
            ":1.50",
            DICTATION_DBUS_IFACE,
            "NextEvent",
            Some("u"),
            tw.finish(),
        )?;
        assert_eq!(timeout_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            DbusReader::new(&timeout_rep.body, timeout_rep.endian).get_str()?,
            "null"
        );

        // 4. Focus Kate (pid 7777), host provider begins a session -> NextEvent returns Offer JSON!
        router.handle_window_focus(FocusedWindow {
            pid: 7777,
            app_id: "org.kde.kate".into(),
            caption: "Kate".into(),
            is_mac_proxy: false,
        });
        let mut provider = TestWireClient::connect(&broker.endpoint_path)?;
        provider.request("{\"op\":\"register_provider\",\"name\":\"HostASR\"}")?;
        provider.request("{\"op\":\"begin\",\"audio\":{\"level\":false,\"spectrum\":false}}")?;

        let mut tw2 = DbusWriter::new_le();
        tw2.put_u32(2000);
        let offer_rep = send_call(
            &mut bus_client,
            5,
            ":1.50",
            DICTATION_DBUS_IFACE,
            "NextEvent",
            Some("u"),
            tw2.finish(),
        )?;
        assert_eq!(offer_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        let offer_json = DbusReader::new(&offer_rep.body, offer_rep.endian).get_str()?;
        let offer_val = mini_json::parse(&offer_json).unwrap();
        assert_eq!(offer_val.get("kind").and_then(JsonValue::as_str), Some("offer"));
        assert_eq!(
            offer_val.get("provider").and_then(JsonValue::as_str),
            Some("HostASR")
        );

        // 5. Close() removes sender :1.50.
        let close_rep = send_call(
            &mut bus_client,
            6,
            ":1.50",
            DICTATION_DBUS_IFACE,
            "Close",
            None,
            vec![],
        )?;
        assert_eq!(close_rep.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(dbus_service.active_sender_count(), 0);

        // 6. Second sender :1.60 connects via Request(Ping), then disconnects via NameOwnerChanged.
        let mut pw = DbusWriter::new_le();
        pw.put_str("{\"op\":\"ping\"}");
        let ping2 = send_call(
            &mut bus_client,
            7,
            ":1.60",
            DICTATION_DBUS_IFACE,
            "Request",
            Some("s"),
            pw.finish(),
        )?;
        assert_eq!(ping2.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(dbus_service.active_sender_count(), 1);

        let mut noc_w = DbusWriter::new_le();
        noc_w.put_str(":1.60");
        noc_w.put_str(":1.60");
        noc_w.put_str("");
        let noc_sig = DbusMessage {
            endian: DbusEndian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 8,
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
        bus_client.write_all(&noc_sig.encode())?;

        // Synchronize with a Ping call after the signal to ensure signal has been processed.
        let _ = send_call(
            &mut bus_client,
            9,
            ":1.99",
            DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        )?;
        assert_eq!(dbus_service.active_sender_count(), 0);

        drop(bus_client);
        loop_thread.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn kwin_fallback_dispatcher_captures_window_and_respects_sink_readiness() -> io::Result<()> {
        let host_dir = TempDirGuard::new("fb-host")?;
        let guest_dir = TempDirGuard::new("fb-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let sink = Arc::new(MockTranscriptSink::new());
        let bridge = DictationBridgeServer::start(
            guest_dir.path().to_path_buf(),
            broker.endpoint_path.clone(),
            Some(Arc::clone(&sink) as Arc<dyn TranscriptSink>),
        )?;
        let router = bridge.router();

        // Focus a plain Linux app (Konsole) -> activates KWin fallback dispatcher.
        router.handle_window_focus(FocusedWindow {
            pid: 555,
            app_id: "org.kde.konsole".into(),
            caption: "Konsole — bash".into(),
            is_mac_proxy: false,
        });
        assert!(broker.focus().is_some());

        let mut provider = TestWireClient::connect(&broker.endpoint_path)?;
        provider.request("{\"op\":\"register_provider\",\"name\":\"Wispr\"}")?;
        let begin = provider.request("{\"op\":\"begin\",\"audio\":{\"level\":false,\"spectrum\":false}}")?;
        let session = begin
            .get("reply")
            .and_then(|r| r.get("session"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();

        // Fallback dispatcher accepts Offer -> provider gets Ready with kwin-dispatcher app.
        let ready = provider.next_event()?;
        assert_eq!(ready.get("kind").and_then(JsonValue::as_str), Some("ready"));
        assert_eq!(
            ready.get("application").and_then(|a| a.get("id")).and_then(JsonValue::as_str),
            Some(KWIN_FALLBACK_APP_ID)
        );
        assert_eq!(
            ready.get("application").and_then(|a| a.get("name")).and_then(JsonValue::as_str),
            Some("Konsole — bash")
        );

        // Provider completes transcript -> sink receives captured Konsole window & provider gets Finished(applied=true).
        provider.request(&format!(
            "{{\"op\":\"complete\",\"session\":{},\"transcript\":{{\"text\":\"ls -la\",\"submit\":true}}}}",
            escape_json_str(&session)
        ))?;
        let fin = provider.next_event()?;
        assert_eq!(fin.get("kind").and_then(JsonValue::as_str), Some("finished"));
        assert_eq!(fin.get("applied").and_then(JsonValue::as_bool), Some(true));

        let delivered = sink.delivered();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0.pid, 555);
        assert_eq!(delivered[0].0.app_id, "org.kde.konsole");
        assert_eq!(delivered[0].1.text, "ls -la");
        assert!(delivered[0].1.submit);

        // When sink is NOT ready, fallback must decline offers (provider gets Ready with application=null).
        sink.set_ready(false);
        let begin2 = provider.request("{\"op\":\"begin\",\"audio\":{\"level\":false,\"spectrum\":false}}")?;
        let _s2 = begin2.get("reply").and_then(|r| r.get("session")).unwrap();
        let ready2 = provider.next_event()?;
        assert_eq!(ready2.get("kind").and_then(JsonValue::as_str), Some("ready"));
        assert!(matches!(ready2.get("application"), Some(JsonValue::Null)));

        Ok(())
    }

    #[test]
    fn fallback_app_id_matching_handles_electron_child_pids() -> io::Result<()> {
        let host_dir = TempDirGuard::new("appid-host")?;
        let guest_dir = TempDirGuard::new("appid-guest")?;
        let broker = MockHostBroker::start(host_dir.path())?;
        let bridge =
            DictationBridgeServer::start(guest_dir.path().to_path_buf(), broker.endpoint_path.clone(), None)?;
        let router = bridge.router();

        let mut electron_main = TestWireClient::connect(bridge.endpoint_path())?;
        electron_main.request(&serialize_register_client_request(
            &Application {
                id: "org.t3code.T3".into(),
                name: "T3 Code".into(),
                icon: None,
                process_id: 9001,
            },
            true,
        ))?;

        // Window reports renderer child PID 9055 with desktopFileName "org.t3code.T3.desktop".
        router.handle_window_focus(FocusedWindow {
            pid: 9055,
            app_id: "org.t3code.T3.desktop".into(),
            caption: "T3 Code".into(),
            is_mac_proxy: false,
        });
        assert!(broker.focus().is_some());
        Ok(())
    }

    #[test]
    fn host_endpoint_discovery_precedence_and_json_id_rewrite() {
        let explicit = resolve_host_endpoint_path(
            Some(Path::new("/custom/endpoint.json")),
            Some(OsStr::new("/env/home")),
            Some(OsStr::new("/Users/alice")),
            Some(OsStr::new("/run/user/1000")),
            true,
        );
        assert_eq!(explicit, PathBuf::from("/custom/endpoint.json"));

        let env_override = resolve_host_endpoint_path(
            None,
            Some(OsStr::new("/env/dictation")),
            Some(OsStr::new("/Users/alice")),
            Some(OsStr::new("/run/user/1000")),
            true,
        );
        assert_eq!(env_override, PathBuf::from("/env/dictation/endpoint.json"));

        let macos_default = resolve_host_endpoint_path(
            None,
            None,
            Some(OsStr::new("/Users/alice")),
            None,
            true,
        );
        assert_eq!(
            macos_default,
            PathBuf::from(
                "/Users/alice/Library/Application Support/org.dictationapi.dictation-api/endpoint.json"
            )
        );

        let linux_runtime = resolve_host_endpoint_path(
            None,
            None,
            Some(OsStr::new("/home/alice")),
            Some(OsStr::new("/run/user/1000")),
            false,
        );
        assert_eq!(
            linux_runtime,
            PathBuf::from("/run/user/1000/dictation-api/endpoint.json")
        );

        let linux_fallback = resolve_host_endpoint_path(
            None,
            None,
            Some(OsStr::new("/home/alice")),
            None,
            false,
        );
        assert_eq!(
            linux_fallback,
            PathBuf::from("/home/alice/.local/share/dictation-api/endpoint.json")
        );

        let rewritten = replace_top_level_id(
            "{\"request\":{\"op\":\"audio\",\"id\":999},\"id\":7}",
            42,
        )
        .unwrap();
        assert_eq!(rewritten, "{\"request\":{\"op\":\"audio\",\"id\":999},\"id\":42}");
    }
}
