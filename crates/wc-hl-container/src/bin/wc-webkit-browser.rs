#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
//! Headless macOS WebKit (`WKWebView`) Native Wayland Client Browser with a
//! full-featured HTML/CSS/JS browser chrome UI.
//!
//! Runs completely headlessly on macOS (`NSApplicationActivationPolicyProhibited`
//! and an invisible offscreen backing `NSWindow`), connecting directly to a
//! Wayland compositor (`kwin-0`, `wayland-0`, or `--wayland-socket <path>`).
//! Composites the top browser chrome `WKWebView` and the active content
//! `WKWebView` into double-buffered `wl_shm` (or optional `zwp_linux_dmabuf_v1`)
//! buffers with 0.0% idle CPU.

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
#[cfg(target_os = "macos")]
use std::os::fd::RawFd;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Embedded single-file browser chrome UI (tab strip, toolbar, omnibox,
/// bookmarks bar, find bar, history drawer).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
const CHROME_HTML: &str = include_str!("../../assets/webkit-browser-chrome.html");

const APP_ID: &str = "org.waycompose.WebKitBrowser";
const DEFAULT_WIDTH: u32 = 1280;
const DEFAULT_HEIGHT: u32 = 800;
const DEFAULT_CHROME_HEIGHT: u32 = 76;
const MIN_CHROME_HEIGHT: u32 = 40;
const MAX_CHROME_HEIGHT: u32 = 480;
const DEFAULT_HOME_URL: &str = "https://duckduckgo.com";
const MIN_ZOOM: f64 = 0.25;
const MAX_ZOOM: f64 = 3.0;
const ZOOM_STEP: f64 = 0.1;
const MAX_HISTORY_ENTRIES: usize = 500;

// ------------------------------------------------------------------- JSON ---

mod json {
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq)]
    pub enum JsonValue {
        Null,
        Bool(bool),
        Number(f64),
        Str(String),
        Array(Vec<JsonValue>),
        Object(BTreeMap<String, JsonValue>),
    }

    impl JsonValue {
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Self::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }

        pub fn as_f64(&self) -> Option<f64> {
            match self {
                Self::Number(n) => Some(*n),
                _ => None,
            }
        }

        pub fn as_u64(&self) -> Option<u64> {
            self.as_f64()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n.round() as u64)
        }

        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(b) => Some(*b),
                _ => None,
            }
        }

        pub fn as_array(&self) -> Option<&[JsonValue]> {
            match self {
                Self::Array(arr) => Some(arr.as_slice()),
                _ => None,
            }
        }

        pub fn get(&self, key: &str) -> Option<&JsonValue> {
            match self {
                Self::Object(map) => map.get(key),
                _ => None,
            }
        }
    }

    pub fn escape_str(input: &str) -> String {
        let mut out = String::with_capacity(input.len() + 2);
        out.push('"');
        for ch in input.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0C}' => out.push_str("\\f"),
                '\u{2028}' => out.push_str("\\u2028"),
                '\u{2029}' => out.push_str("\\u2029"),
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

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }

    impl<'a> Parser<'a> {
        const MAX_DEPTH: usize = 64;

        fn new(src: &'a str) -> Self {
            Self {
                bytes: src.as_bytes(),
                pos: 0,
                depth: 0,
            }
        }

        fn skip_ws(&mut self) {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn parse_value(&mut self) -> Result<JsonValue, String> {
            if self.depth > Self::MAX_DEPTH {
                return Err("json nesting too deep".to_string());
            }
            self.skip_ws();
            let b = self
                .peek()
                .ok_or_else(|| "unexpected end of json".to_string())?;
            match b {
                b'{' => self.parse_object(),
                b'[' => self.parse_array(),
                b'"' => self.parse_string().map(JsonValue::Str),
                b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
                b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
                b'n' => self.expect_literal(b"null", JsonValue::Null),
                b'-' | b'0'..=b'9' => self.parse_number(),
                other => Err(format!("unexpected json byte 0x{other:02x}")),
            }
        }

        fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
            if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
                self.pos += lit.len();
                Ok(val)
            } else {
                Err("invalid json literal".to_string())
            }
        }

        fn parse_object(&mut self) -> Result<JsonValue, String> {
            self.pos += 1; // '{'
            self.depth += 1;
            let mut map = BTreeMap::new();
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(JsonValue::Object(map));
            }
            loop {
                self.skip_ws();
                if self.peek() != Some(b'"') {
                    return Err("expected string key in json object".to_string());
                }
                let key = self.parse_string()?;
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err("expected ':' in json object".to_string());
                }
                self.pos += 1;
                let value = self.parse_value()?;
                map.insert(key, value);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(JsonValue::Object(map));
                    }
                    _ => return Err("expected ',' or '}' in json object".to_string()),
                }
            }
        }

        fn parse_array(&mut self) -> Result<JsonValue, String> {
            self.pos += 1; // '['
            self.depth += 1;
            let mut items = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(JsonValue::Array(items));
            }
            loop {
                let item = self.parse_value()?;
                items.push(item);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b']') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(JsonValue::Array(items));
                    }
                    _ => return Err("expected ',' or ']' in json array".to_string()),
                }
            }
        }

        fn parse_string(&mut self) -> Result<String, String> {
            if self.peek() != Some(b'"') {
                return Err("expected '\"'".to_string());
            }
            self.pos += 1;
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    return Ok(out);
                }
                if b == b'\\' {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated json escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        let combined = 0x10000
                                            + (((code as u32 - 0xD800) << 10)
                                                | (low as u32 - 0xDC00));
                                        if let Some(ch) = char::from_u32(combined) {
                                            out.push(ch);
                                            continue;
                                        }
                                    }
                                }
                                return Err("invalid utf-16 surrogate pair".to_string());
                            }
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?;
                            out.push(ch);
                        }
                        _ => return Err("unknown json escape".to_string()),
                    }
                } else {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid utf-8 in json string".to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated json string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            Err("unterminated json string".to_string())
        }

        fn parse_hex4(&mut self) -> Result<u16, String> {
            let slice = self
                .bytes
                .get(self.pos..self.pos + 4)
                .ok_or_else(|| "truncated \\u escape".to_string())?;
            let hex = std::str::from_utf8(slice).map_err(|_| "invalid hex escape".to_string())?;
            self.pos += 4;
            u16::from_str_radix(hex, 16).map_err(|_| "invalid hex digits".to_string())
        }

        fn parse_number(&mut self) -> Result<JsonValue, String> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.peek() == Some(b'.') {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "invalid number".to_string())?;
            let num = slice
                .parse::<f64>()
                .map_err(|_| format!("invalid json number: {slice}"))?;
            Ok(JsonValue::Number(num))
        }
    }

    pub fn parse(src: &str) -> Result<JsonValue, String> {
        let mut parser = Parser::new(src);
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err("trailing characters after json value".to_string());
        }
        Ok(value)
    }
}

// ------------------------------------------------------------- CLI Config ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchEngine {
    DuckDuckGo,
    Google,
}

impl SearchEngine {
    fn query_url(self, query: &str) -> String {
        let encoded = percent_encode_query(query);
        match self {
            Self::DuckDuckGo => format!("https://duckduckgo.com/?q={encoded}"),
            Self::Google => format!("https://www.google.com/search?q={encoded}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliConfig {
    wayland_socket: Option<PathBuf>,
    width: u32,
    height: u32,
    scale: u32,
    search_engine: SearchEngine,
    initial_url: String,
    data_dir: PathBuf,
}

fn default_data_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("waycompose-webkit-browser");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("waycompose-webkit-browser");
    }
    PathBuf::from("/tmp/waycompose-webkit-browser")
}

fn resolve_wayland_socket_with_env(
    cli_override: Option<&Path>,
    wayland_display: Option<&str>,
    xdg_runtime_dir: Option<&str>,
    host_sockets: &[Option<&str>],
    home_dir: Option<&str>,
    uid: u32,
) -> PathBuf {
    if let Some(p) = cli_override.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    for cand in host_sockets.iter().flatten() {
        let trimmed = cand.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.exists() {
                return p;
            }
        }
    }
    let display = wayland_display
        .filter(|s| !s.is_empty())
        .unwrap_or("wayland-0");
    let display_path = Path::new(display);
    let primary = if display_path.is_absolute() {
        display_path.to_path_buf()
    } else {
        let base = xdg_runtime_dir.filter(|s| !s.is_empty()).unwrap_or("/tmp");
        Path::new(base).join(display)
    };
    if primary.exists() {
        return primary;
    }
    // When launched on host macOS from inside a Linux desktop session whose
    // XDG_RUNTIME_DIR is a container-local path (/run/user/<uid>), fall back to
    // the active Waycompose host session socket under ~/Library/Caches/waycompose.
    if let Some(home) = home_dir.filter(|s| !s.is_empty()) {
        let session_root = Path::new(home)
            .join("Library")
            .join("Caches")
            .join("waycompose")
            .join(format!("session-{uid}"));
        for rel in [
            "gnome/runtime/wayland-0",
            "kde/runtime/kwin-0",
            "cosmic/runtime/wayland-1",
            "cosmic/runtime/wayland-0",
        ] {
            let candidate = session_root.join(rel);
            if candidate.exists() {
                return candidate;
            }
        }
    }
    for cand in host_sockets.iter().flatten() {
        let trimmed = cand.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    primary
}

fn parse_cli(args: impl Iterator<Item = String>) -> Result<CliConfig, String> {
    let mut wayland_socket: Option<PathBuf> = None;
    let mut width = DEFAULT_WIDTH;
    let mut height = DEFAULT_HEIGHT;
    let mut scale = 1u32;
    let mut search_engine = SearchEngine::DuckDuckGo;
    let mut url_arg: Option<String> = None;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        if let Some(val) = arg.strip_prefix("--wayland-socket=") {
            if !val.trim().is_empty() {
                wayland_socket = Some(PathBuf::from(val));
            }
            continue;
        }
        match arg.as_str() {
            "--wayland-socket" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --wayland-socket".to_string())?;
                if !val.trim().is_empty() {
                    wayland_socket = Some(PathBuf::from(val));
                }
            }
            "--width" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --width".to_string())?;
                width = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --width: {val}"))?
                    .clamp(320, 7680);
            }
            "--height" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --height".to_string())?;
                height = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --height: {val}"))?
                    .clamp(240, 4320);
            }
            "--scale" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --scale".to_string())?;
                scale = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --scale: {val}"))?
                    .clamp(1, 4);
            }
            "--search-engine" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --search-engine".to_string())?;
                search_engine = match val.to_ascii_lowercase().as_str() {
                    "ddg" | "duckduckgo" => SearchEngine::DuckDuckGo,
                    "google" => SearchEngine::Google,
                    _ => return Err(format!("unsupported search engine: {val}")),
                };
            }
            "-h" | "--help" => {
                return Err(
                    "usage: wc-webkit-browser [--wayland-socket <path>] [--width <w>] [--height <h>] [--scale <s>] [--search-engine ddg|google] [url]"
                        .to_string(),
                );
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            positional => {
                // Ignore empty strings produced by desktop launcher `%u` expansion
                // when launched without a URL argument.
                if url_arg.is_none() && !positional.trim().is_empty() {
                    url_arg = Some(positional.to_string());
                }
            }
        }
    }

    let initial_url = match url_arg {
        Some(raw) => normalize_url_or_search(&raw, search_engine),
        None => DEFAULT_HOME_URL.to_string(),
    };

    Ok(CliConfig {
        wayland_socket,
        width,
        height,
        scale,
        search_engine,
        initial_url,
        data_dir: default_data_dir(),
    })
}

// --------------------------------------------------- URL & Hit-Testing ---

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push_str(&format!("%{other:02X}"));
            }
        }
    }
    out
}

/// Normalize user omnibox input into a navigable URL or search query URL.
fn normalize_url_or_search(raw: &str, engine: SearchEngine) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "about:blank".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("about:")
        || lower.starts_with("file://")
        || lower.starts_with("data:")
    {
        return trimmed.to_string();
    }

    if trimmed.chars().any(char::is_whitespace) {
        return engine.query_url(trimmed);
    }

    let host_part = trimmed.split('/').next().unwrap_or(trimmed);
    let host_no_port = host_part.split(':').next().unwrap_or(host_part);

    if host_no_port.eq_ignore_ascii_case("localhost") || is_ipv4_literal(host_no_port) {
        return format!("http://{trimmed}");
    }

    if host_no_port.contains('.')
        && !host_no_port.starts_with('.')
        && !host_no_port.ends_with('.')
        && host_no_port
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return format!("https://{trimmed}");
    }

    engine.query_url(trimmed)
}

fn is_ipv4_literal(host: &str) -> bool {
    let mut count = 0usize;
    for part in host.split('.') {
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum PointerTarget {
    Chrome { x: f64, y: f64 },
    Content { x: f64, y: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusTarget {
    Chrome,
    Content,
}

/// AppKit `NSEventType` constants (`NSEvent.h`).
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_LEFT_MOUSE_DOWN: usize = 1;
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_LEFT_MOUSE_UP: usize = 2;
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_RIGHT_MOUSE_DOWN: usize = 3;
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_RIGHT_MOUSE_UP: usize = 4;
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_MOUSE_MOVED: usize = 5;
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_LEFT_MOUSE_DRAGGED: usize = 6;
#[cfg(any(target_os = "macos", test))]
const APPKIT_EVENT_RIGHT_MOUSE_DRAGGED: usize = 7;

/// AppKit `NSEventModifierFlags` bitmasks (`NSEvent.h`).
#[cfg(any(target_os = "macos", test))]
const APPKIT_MOD_SHIFT: usize = 1 << 17;
#[cfg(any(target_os = "macos", test))]
const APPKIT_MOD_CONTROL: usize = 1 << 18;
#[cfg(any(target_os = "macos", test))]
const APPKIT_MOD_OPTION: usize = 1 << 19;
#[cfg(any(target_os = "macos", test))]
const APPKIT_MOD_COMMAND: usize = 1 << 20;

/// Linux evdev button codes used by `wl_pointer.button`.
#[cfg(any(target_os = "macos", test))]
const LINUX_BTN_LEFT: u32 = 0x110;
#[cfg(any(target_os = "macos", test))]
const LINUX_BTN_RIGHT: u32 = 0x111;

#[cfg(any(target_os = "macos", test))]
fn key_modifiers_to_appkit_flags(mods: KeyModifiers) -> usize {
    let mut flags = 0usize;
    if mods.shift {
        flags |= APPKIT_MOD_SHIFT;
    }
    if mods.ctrl {
        flags |= APPKIT_MOD_CONTROL;
    }
    if mods.alt {
        flags |= APPKIT_MOD_OPTION;
    }
    if mods.logo {
        flags |= APPKIT_MOD_COMMAND;
    }
    flags
}

/// Pure, cross-platform description of a synthesized AppKit `NSEvent` mouse
/// event in full `NSWindow` bottom-left coordinates.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq)]
struct AppKitMouseSpec {
    target: FocusTarget,
    event_type: usize,
    button_number: isize,
    location_in_window: (f64, f64),
    modifier_flags: usize,
    event_number: isize,
    click_count: isize,
    pressure: f32,
}

/// Convert a hit-tested Wayland `PointerTarget` into `NSWindow` bottom-left
/// `locationInWindow` coordinates (in logical points).
///
/// `chrome_view` occupies `y = [window_height - chrome_height, window_height]`
/// and `content_view` occupies `y = [0, window_height - chrome_height]`. Both
/// views expect `NSEvent.locationInWindow` in full window coordinates so
/// `-[NSView convertPoint:fromView:nil]` lands on the exact target pixel.
#[cfg(any(target_os = "macos", test))]
fn pointer_target_to_appkit_window_point(
    target: PointerTarget,
    window_width: u32,
    window_height: u32,
    chrome_height: u32,
) -> (f64, f64) {
    let win_w = f64::from(window_width);
    let win_h = f64::from(window_height);
    let ch = f64::from(chrome_height.min(window_height));
    let (surface_x, surface_y) = match target {
        PointerTarget::Chrome { x, y } => (x, y),
        PointerTarget::Content { x, y } => (x, ch + y),
    };
    let appkit_x = if surface_x.is_finite() {
        surface_x.clamp(0.0, win_w)
    } else {
        0.0
    };
    let appkit_y = if surface_y.is_finite() {
        (win_h - surface_y).clamp(0.0, win_h)
    } else {
        0.0
    };
    (appkit_x, appkit_y)
}

/// Tracks active mouse button presses, drag target lock, monotonically
/// increasing event numbers, and multi-click count (single/double/triple click).
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Default)]
struct MouseInteractionState {
    pressed_button: Option<(FocusTarget, u32)>,
    last_click: Option<(FocusTarget, u32, f64, f64, std::time::Instant, isize)>,
    next_event_number: isize,
}

#[cfg(any(target_os = "macos", test))]
impl MouseInteractionState {
    fn alloc_event_number(&mut self) -> isize {
        self.next_event_number = self.next_event_number.wrapping_add(1).max(1);
        self.next_event_number
    }

    fn resolve_motion(
        &mut self,
        target: PointerTarget,
        window_width: u32,
        window_height: u32,
        chrome_height: u32,
        mods: KeyModifiers,
    ) -> AppKitMouseSpec {
        let loc =
            pointer_target_to_appkit_window_point(target, window_width, window_height, chrome_height);
        let modifier_flags = key_modifiers_to_appkit_flags(mods);
        let event_number = self.alloc_event_number();
        match self.pressed_button {
            Some((drag_target, LINUX_BTN_LEFT)) => AppKitMouseSpec {
                target: drag_target,
                event_type: APPKIT_EVENT_LEFT_MOUSE_DRAGGED,
                button_number: 0,
                location_in_window: loc,
                modifier_flags,
                event_number,
                click_count: 1,
                pressure: 1.0,
            },
            Some((drag_target, LINUX_BTN_RIGHT)) => AppKitMouseSpec {
                target: drag_target,
                event_type: APPKIT_EVENT_RIGHT_MOUSE_DRAGGED,
                button_number: 1,
                location_in_window: loc,
                modifier_flags,
                event_number,
                click_count: 1,
                pressure: 1.0,
            },
            _ => {
                let focus_target = match target {
                    PointerTarget::Chrome { .. } => FocusTarget::Chrome,
                    PointerTarget::Content { .. } => FocusTarget::Content,
                };
                AppKitMouseSpec {
                    target: focus_target,
                    event_type: APPKIT_EVENT_MOUSE_MOVED,
                    button_number: 0,
                    location_in_window: loc,
                    modifier_flags,
                    event_number,
                    click_count: 0,
                    pressure: 0.0,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_button(
        &mut self,
        target: PointerTarget,
        button: u32,
        pressed: bool,
        window_width: u32,
        window_height: u32,
        chrome_height: u32,
        mods: KeyModifiers,
        now: std::time::Instant,
    ) -> Option<AppKitMouseSpec> {
        let (button_number, down_type, up_type) = match button {
            LINUX_BTN_LEFT => (0isize, APPKIT_EVENT_LEFT_MOUSE_DOWN, APPKIT_EVENT_LEFT_MOUSE_UP),
            LINUX_BTN_RIGHT => (
                1isize,
                APPKIT_EVENT_RIGHT_MOUSE_DOWN,
                APPKIT_EVENT_RIGHT_MOUSE_UP,
            ),
            _ => return None,
        };
        let hit_focus = match target {
            PointerTarget::Chrome { .. } => FocusTarget::Chrome,
            PointerTarget::Content { .. } => FocusTarget::Content,
        };
        let loc =
            pointer_target_to_appkit_window_point(target, window_width, window_height, chrome_height);
        let modifier_flags = key_modifiers_to_appkit_flags(mods);
        let event_number = self.alloc_event_number();

        if pressed {
            let click_count = match self.last_click {
                Some((prev_target, prev_btn, prev_x, prev_y, prev_at, prev_count))
                    if prev_target == hit_focus
                        && prev_btn == button
                        && now.saturating_duration_since(prev_at)
                            <= std::time::Duration::from_millis(500)
                        && (loc.0 - prev_x).abs() <= 4.0
                        && (loc.1 - prev_y).abs() <= 4.0 =>
                {
                    (prev_count % 3) + 1
                }
                _ => 1,
            };
            self.last_click = Some((hit_focus, button, loc.0, loc.1, now, click_count));
            self.pressed_button = Some((hit_focus, button));
            Some(AppKitMouseSpec {
                target: hit_focus,
                event_type: down_type,
                button_number,
                location_in_window: loc,
                modifier_flags,
                event_number,
                click_count,
                pressure: 1.0,
            })
        } else {
            let release_target = match self.pressed_button {
                Some((pressed_target, pressed_btn)) if pressed_btn == button => {
                    self.pressed_button = None;
                    pressed_target
                }
                _ => hit_focus,
            };
            let click_count = self
                .last_click
                .filter(|(t, b, _, _, _, _)| *t == release_target && *b == button)
                .map_or(1, |(_, _, _, _, _, c)| c);
            Some(AppKitMouseSpec {
                target: release_target,
                event_type: up_type,
                button_number,
                location_in_window: loc,
                modifier_flags,
                event_number,
                click_count,
                pressure: 0.0,
            })
        }
    }
}

/// Hit-test a surface-local Wayland pointer coordinate against chrome vs
/// content areas, clamping coordinates to the window bounds and translating Y
/// for the content view.
fn hit_test_pointer(
    surface_x: f64,
    surface_y: f64,
    window_width: u32,
    window_height: u32,
    chrome_height: u32,
) -> PointerTarget {
    let max_x = f64::from(window_width.saturating_sub(1));
    let max_y = f64::from(window_height.saturating_sub(1));
    let x = if surface_x.is_finite() {
        surface_x.clamp(0.0, max_x)
    } else {
        0.0
    };
    let y = if surface_y.is_finite() {
        surface_y.clamp(0.0, max_y)
    } else {
        0.0
    };
    let chrome_h = f64::from(chrome_height.min(window_height));
    if y < chrome_h {
        PointerTarget::Chrome { x, y }
    } else {
        PointerTarget::Content { x, y: y - chrome_h }
    }
}

// ------------------------------------------------ Persistence (0600 JSON) ---

#[derive(Debug, Clone, PartialEq, Eq)]
struct Bookmark {
    url: String,
    title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HistoryEntry {
    url: String,
    title: String,
    visited_epoch_s: u64,
}

fn unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_file_0600_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut file = File::options()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct PersistenceStore {
    dir: PathBuf,
}

impl PersistenceStore {
    fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn bookmarks_path(&self) -> PathBuf {
        self.dir.join("bookmarks.json")
    }

    fn history_path(&self) -> PathBuf {
        self.dir.join("history.json")
    }

    fn load_bookmarks(&self) -> Vec<Bookmark> {
        let Ok(raw) = fs::read_to_string(self.bookmarks_path()) else {
            return Vec::new();
        };
        let Ok(val) = json::parse(&raw) else {
            return Vec::new();
        };
        let Some(arr) = val.as_array() else {
            return Vec::new();
        };
        arr.iter()
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.to_string();
                let title = item
                    .get("title")
                    .and_then(json::JsonValue::as_str)
                    .unwrap_or(&url)
                    .to_string();
                Some(Bookmark { url, title })
            })
            .collect()
    }

    fn save_bookmarks(&self, bookmarks: &[Bookmark]) -> io::Result<()> {
        let mut out = String::from("[");
        for (i, b) in bookmarks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"url\":");
            out.push_str(&json::escape_str(&b.url));
            out.push_str(",\"title\":");
            out.push_str(&json::escape_str(&b.title));
            out.push('}');
        }
        out.push(']');
        write_file_0600_atomic(&self.bookmarks_path(), out.as_bytes())
    }

    fn load_history(&self) -> Vec<HistoryEntry> {
        let Ok(raw) = fs::read_to_string(self.history_path()) else {
            return Vec::new();
        };
        let Ok(val) = json::parse(&raw) else {
            return Vec::new();
        };
        let Some(arr) = val.as_array() else {
            return Vec::new();
        };
        arr.iter()
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.to_string();
                let title = item
                    .get("title")
                    .and_then(json::JsonValue::as_str)
                    .unwrap_or(&url)
                    .to_string();
                let visited_epoch_s = item
                    .get("visitedEpochS")
                    .and_then(json::JsonValue::as_u64)
                    .unwrap_or(0);
                Some(HistoryEntry {
                    url,
                    title,
                    visited_epoch_s,
                })
            })
            .collect()
    }

    fn save_history(&self, history: &[HistoryEntry]) -> io::Result<()> {
        let mut out = String::from("[");
        for (i, h) in history.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"url\":");
            out.push_str(&json::escape_str(&h.url));
            out.push_str(",\"title\":");
            out.push_str(&json::escape_str(&h.title));
            out.push_str(&format!(",\"visitedEpochS\":{}}}", h.visited_epoch_s));
        }
        out.push(']');
        write_file_0600_atomic(&self.history_path(), out.as_bytes())
    }
}

// ---------------------------------------------- Browser Controller State ---

#[derive(Debug, Clone, PartialEq)]
struct TabState {
    id: u64,
    url: String,
    title: String,
    loading: bool,
    progress: f64,
    can_go_back: bool,
    can_go_forward: bool,
    zoom: f64,
}

impl TabState {
    fn new(id: u64, url: String) -> Self {
        let title = if url == "about:blank" {
            "New Tab".to_string()
        } else {
            url.clone()
        };
        Self {
            id,
            url,
            title,
            loading: false,
            progress: 0.0,
            can_go_back: false,
            can_go_forward: false,
            zoom: 1.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum EngineCommand {
    CreateTab {
        tab_id: u64,
        url: String,
    },
    CloseTab {
        tab_id: u64,
    },
    SelectTab {
        tab_id: u64,
    },
    Navigate {
        tab_id: u64,
        url: String,
    },
    GoBack {
        tab_id: u64,
    },
    GoForward {
        tab_id: u64,
    },
    Reload {
        tab_id: u64,
    },
    Stop {
        tab_id: u64,
    },
    SetZoom {
        tab_id: u64,
        zoom: f64,
    },
    FindInPage {
        tab_id: u64,
        query: String,
        backwards: bool,
        clear: bool,
    },
    ChromeHeightChanged {
        chrome_height: u32,
    },
    SetWindowTitle {
        title: String,
    },
    PushChromeEvent {
        json_payload: String,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct KeyModifiers {
    shift: bool,
    ctrl: bool,
    alt: bool,
    logo: bool,
}

impl KeyModifiers {
    /// Decode XKB modifier mask (`mods_depressed` from `wl_keyboard.modifiers`).
    /// Standard XKB bit positions: Shift=0x1, Lock=0x2, Control=0x4, Mod1/Alt=0x8, Mod4/Logo=0x40.
    fn from_xkb_mask(mask: u32) -> Self {
        Self {
            shift: (mask & 0x01) != 0,
            ctrl: (mask & 0x04) != 0,
            alt: (mask & 0x08) != 0,
            logo: (mask & 0x40) != 0,
        }
    }
}

#[derive(Debug)]
struct BrowserController {
    tabs: Vec<TabState>,
    active_tab_id: u64,
    next_tab_id: u64,
    chrome_height: u32,
    search_engine: SearchEngine,
    bookmarks: Vec<Bookmark>,
    history: Vec<HistoryEntry>,
    store: Option<PersistenceStore>,
    focus: FocusTarget,
}

impl BrowserController {
    fn new(
        initial_url: String,
        search_engine: SearchEngine,
        store: Option<PersistenceStore>,
    ) -> (Self, Vec<EngineCommand>) {
        let bookmarks = store
            .as_ref()
            .map(PersistenceStore::load_bookmarks)
            .unwrap_or_default();
        let history = store
            .as_ref()
            .map(PersistenceStore::load_history)
            .unwrap_or_default();

        let first_tab = TabState::new(1, initial_url.clone());
        let mut ctrl = Self {
            tabs: vec![first_tab],
            active_tab_id: 1,
            next_tab_id: 2,
            chrome_height: DEFAULT_CHROME_HEIGHT,
            search_engine,
            bookmarks,
            history,
            store,
            focus: FocusTarget::Content,
        };

        let mut cmds = vec![
            EngineCommand::CreateTab {
                tab_id: 1,
                url: initial_url,
            },
            EngineCommand::SelectTab { tab_id: 1 },
        ];
        ctrl.push_full_chrome_sync(&mut cmds);
        (ctrl, cmds)
    }

    fn active_tab(&self) -> Option<&TabState> {
        self.tabs.iter().find(|t| t.id == self.active_tab_id)
    }

    fn active_tab_mut(&mut self) -> Option<&mut TabState> {
        let active_id = self.active_tab_id;
        self.tabs.iter_mut().find(|t| t.id == active_id)
    }

    fn tab_mut(&mut self, tab_id: u64) -> Option<&mut TabState> {
        self.tabs.iter_mut().find(|t| t.id == tab_id)
    }

    fn window_title(&self) -> String {
        match self.active_tab() {
            Some(tab) if !tab.title.is_empty() => format!("{} - WebKit Browser", tab.title),
            _ => "WebKit Browser".to_string(),
        }
    }

    fn tabs_changed_json(&self) -> String {
        let mut out = String::from("{\"type\":\"tabs_changed\",\"activeTabId\":");
        out.push_str(&self.active_tab_id.to_string());
        out.push_str(",\"tabs\":[");
        for (i, t) in self.tabs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"id\":{},\"title\":{},\"url\":{},\"loading\":{},\"progress\":{:.3},\"canGoBack\":{},\"canGoForward\":{},\"zoom\":{:.3}}}",
                t.id,
                json::escape_str(&t.title),
                json::escape_str(&t.url),
                t.loading,
                t.progress,
                t.can_go_back,
                t.can_go_forward,
                t.zoom,
            ));
        }
        out.push_str("]}");
        out
    }

    fn bookmarks_changed_json(&self) -> String {
        let mut out = String::from("{\"type\":\"bookmarks_changed\",\"bookmarks\":[");
        for (i, b) in self.bookmarks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"url\":");
            out.push_str(&json::escape_str(&b.url));
            out.push_str(",\"title\":");
            out.push_str(&json::escape_str(&b.title));
            out.push('}');
        }
        out.push_str("]}");
        out
    }

    fn history_changed_json(&self) -> String {
        let mut out = String::from("{\"type\":\"history_changed\",\"history\":[");
        for (i, h) in self.history.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"url\":");
            out.push_str(&json::escape_str(&h.url));
            out.push_str(",\"title\":");
            out.push_str(&json::escape_str(&h.title));
            out.push_str(&format!(",\"visitedEpochS\":{}}}", h.visited_epoch_s));
        }
        out.push_str("]}");
        out
    }

    fn push_full_chrome_sync(&mut self, cmds: &mut Vec<EngineCommand>) {
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.tabs_changed_json(),
        });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.bookmarks_changed_json(),
        });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.history_changed_json(),
        });
        cmds.push(EngineCommand::SetWindowTitle {
            title: self.window_title(),
        });
    }

    fn new_tab(&mut self, url: Option<String>, cmds: &mut Vec<EngineCommand>) -> u64 {
        let tab_id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        let initial = url.unwrap_or_else(|| "about:blank".to_string());
        self.tabs.push(TabState::new(tab_id, initial.clone()));
        self.active_tab_id = tab_id;
        cmds.push(EngineCommand::CreateTab {
            tab_id,
            url: initial,
        });
        cmds.push(EngineCommand::SelectTab { tab_id });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.tabs_changed_json(),
        });
        cmds.push(EngineCommand::SetWindowTitle {
            title: self.window_title(),
        });
        tab_id
    }

    fn close_tab(&mut self, tab_id: u64, cmds: &mut Vec<EngineCommand>) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        self.tabs.remove(idx);
        cmds.push(EngineCommand::CloseTab { tab_id });

        if self.tabs.is_empty() {
            self.new_tab(Some("about:blank".to_string()), cmds);
            return;
        }

        if self.active_tab_id == tab_id {
            let next_idx = idx.min(self.tabs.len() - 1);
            let next_id = self.tabs[next_idx].id;
            self.active_tab_id = next_id;
            cmds.push(EngineCommand::SelectTab { tab_id: next_id });
        }

        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.tabs_changed_json(),
        });
        cmds.push(EngineCommand::SetWindowTitle {
            title: self.window_title(),
        });
    }

    fn select_tab(&mut self, tab_id: u64, cmds: &mut Vec<EngineCommand>) {
        if self.active_tab_id == tab_id || !self.tabs.iter().any(|t| t.id == tab_id) {
            return;
        }
        self.active_tab_id = tab_id;
        cmds.push(EngineCommand::SelectTab { tab_id });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.tabs_changed_json(),
        });
        cmds.push(EngineCommand::SetWindowTitle {
            title: self.window_title(),
        });
    }

    fn cycle_tab(&mut self, delta: isize, cmds: &mut Vec<EngineCommand>) {
        if self.tabs.len() <= 1 {
            return;
        }
        let Some(idx) = self.tabs.iter().position(|t| t.id == self.active_tab_id) else {
            return;
        };
        let len = self.tabs.len() as isize;
        let next_idx = ((idx as isize + delta).rem_euclid(len)) as usize;
        let next_id = self.tabs[next_idx].id;
        self.select_tab(next_id, cmds);
    }

    fn select_tab_by_number(&mut self, one_based: usize, cmds: &mut Vec<EngineCommand>) {
        if self.tabs.is_empty() {
            return;
        }
        let target = if one_based == 9 {
            self.tabs.last()
        } else {
            self.tabs.get(one_based.saturating_sub(1))
        };
        if let Some(tab) = target {
            let id = tab.id;
            self.select_tab(id, cmds);
        }
    }

    fn reorder_tab(&mut self, tab_id: u64, target_tab_id: u64, cmds: &mut Vec<EngineCommand>) {
        if tab_id == target_tab_id {
            return;
        }
        let Some(from) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let Some(to) = self.tabs.iter().position(|t| t.id == target_tab_id) else {
            return;
        };
        let item = self.tabs.remove(from);
        self.tabs.insert(to, item);
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.tabs_changed_json(),
        });
    }

    fn navigate_active(&mut self, raw_input: &str, cmds: &mut Vec<EngineCommand>) {
        let normalized = normalize_url_or_search(raw_input, self.search_engine);
        let tab_id = self.active_tab_id;
        if let Some(tab) = self.active_tab_mut() {
            tab.url = normalized.clone();
            tab.loading = true;
            tab.progress = 0.15;
        }
        self.record_history(&normalized, &normalized);
        cmds.push(EngineCommand::Navigate {
            tab_id,
            url: normalized.clone(),
        });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: format!(
                "{{\"type\":\"url_changed\",\"tabId\":{},\"url\":{}}}",
                tab_id,
                json::escape_str(&normalized)
            ),
        });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: format!(
                "{{\"type\":\"loading_changed\",\"tabId\":{},\"loading\":true,\"progress\":0.15}}",
                tab_id
            ),
        });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.history_changed_json(),
        });
    }

    fn adjust_zoom(&mut self, action: &str, explicit: Option<f64>, cmds: &mut Vec<EngineCommand>) {
        let tab_id = self.active_tab_id;
        let new_zoom = {
            let Some(tab) = self.active_tab_mut() else {
                return;
            };
            let next = match action {
                "in" => tab.zoom + ZOOM_STEP,
                "out" => tab.zoom - ZOOM_STEP,
                "reset" => 1.0,
                "set" => explicit.unwrap_or(tab.zoom),
                _ => tab.zoom,
            };
            let clamped = (next.clamp(MIN_ZOOM, MAX_ZOOM) * 100.0).round() / 100.0;
            tab.zoom = clamped;
            clamped
        };
        cmds.push(EngineCommand::SetZoom {
            tab_id,
            zoom: new_zoom,
        });
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: format!(
                "{{\"type\":\"zoom_changed\",\"tabId\":{},\"zoom\":{:.3}}}",
                tab_id, new_zoom
            ),
        });
    }

    fn toggle_bookmark(&mut self, cmds: &mut Vec<EngineCommand>) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        if tab.url.is_empty() || tab.url == "about:blank" {
            return;
        }
        let url = tab.url.clone();
        let title = if tab.title.is_empty() {
            url.clone()
        } else {
            tab.title.clone()
        };
        if let Some(idx) = self.bookmarks.iter().position(|b| b.url == url) {
            self.bookmarks.remove(idx);
        } else {
            self.bookmarks.push(Bookmark { url, title });
        }
        if let Some(store) = &self.store {
            let _ = store.save_bookmarks(&self.bookmarks);
        }
        cmds.push(EngineCommand::PushChromeEvent {
            json_payload: self.bookmarks_changed_json(),
        });
    }

    fn record_history(&mut self, url: &str, title: &str) {
        if url.is_empty() || url == "about:blank" {
            return;
        }
        if let Some(front) = self.history.first_mut()
            && front.url == url
        {
            if !title.is_empty() {
                front.title = title.to_string();
            }
            front.visited_epoch_s = unix_epoch_secs();
        } else {
            self.history.insert(
                0,
                HistoryEntry {
                    url: url.to_string(),
                    title: if title.is_empty() {
                        url.to_string()
                    } else {
                        title.to_string()
                    },
                    visited_epoch_s: unix_epoch_secs(),
                },
            );
            if self.history.len() > MAX_HISTORY_ENTRIES {
                self.history.truncate(MAX_HISTORY_ENTRIES);
            }
        }
        if let Some(store) = &self.store {
            let _ = store.save_history(&self.history);
        }
    }

    fn handle_chrome_message(&mut self, raw_json: &str) -> Vec<EngineCommand> {
        let mut cmds = Vec::new();
        let Ok(val) = json::parse(raw_json) else {
            return cmds;
        };
        let Some(msg_type) = val.get("type").and_then(json::JsonValue::as_str) else {
            return cmds;
        };

        match msg_type {
            "new_tab" => {
                let url = val
                    .get("url")
                    .and_then(json::JsonValue::as_str)
                    .map(|u| normalize_url_or_search(u, self.search_engine));
                self.new_tab(url, &mut cmds);
            }
            "close_tab" => {
                let tab_id = val
                    .get("tabId")
                    .and_then(json::JsonValue::as_u64)
                    .unwrap_or(self.active_tab_id);
                self.close_tab(tab_id, &mut cmds);
            }
            "select_tab" => {
                if let Some(tab_id) = val.get("tabId").and_then(json::JsonValue::as_u64) {
                    self.select_tab(tab_id, &mut cmds);
                }
            }
            "reorder_tab" => {
                if let (Some(tab_id), Some(target_id)) = (
                    val.get("tabId").and_then(json::JsonValue::as_u64),
                    val.get("targetTabId").and_then(json::JsonValue::as_u64),
                ) {
                    self.reorder_tab(tab_id, target_id, &mut cmds);
                }
            }
            "navigate" => {
                if let Some(url) = val.get("url").and_then(json::JsonValue::as_str) {
                    self.navigate_active(url, &mut cmds);
                }
            }
            "back" => {
                cmds.push(EngineCommand::GoBack {
                    tab_id: self.active_tab_id,
                });
            }
            "forward" => {
                cmds.push(EngineCommand::GoForward {
                    tab_id: self.active_tab_id,
                });
            }
            "reload" => {
                cmds.push(EngineCommand::Reload {
                    tab_id: self.active_tab_id,
                });
            }
            "stop" => {
                cmds.push(EngineCommand::Stop {
                    tab_id: self.active_tab_id,
                });
            }
            "zoom" => {
                let action = val
                    .get("action")
                    .and_then(json::JsonValue::as_str)
                    .unwrap_or("reset");
                let explicit = val.get("value").and_then(json::JsonValue::as_f64);
                self.adjust_zoom(action, explicit, &mut cmds);
            }
            "find" => {
                let query = val
                    .get("query")
                    .and_then(json::JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let backwards = val
                    .get("backwards")
                    .and_then(json::JsonValue::as_bool)
                    .unwrap_or(false);
                let clear = val
                    .get("clear")
                    .and_then(json::JsonValue::as_bool)
                    .unwrap_or(false);
                cmds.push(EngineCommand::FindInPage {
                    tab_id: self.active_tab_id,
                    query,
                    backwards,
                    clear,
                });
            }
            "toggle_bookmark" => {
                self.toggle_bookmark(&mut cmds);
            }
            "open_history" => {
                cmds.push(EngineCommand::PushChromeEvent {
                    json_payload: self.history_changed_json(),
                });
            }
            "chrome_resize" => {
                if let Some(h) = val.get("height").and_then(json::JsonValue::as_u64) {
                    let clamped = (h as u32).clamp(MIN_CHROME_HEIGHT, MAX_CHROME_HEIGHT);
                    if clamped != self.chrome_height {
                        self.chrome_height = clamped;
                        cmds.push(EngineCommand::ChromeHeightChanged {
                            chrome_height: clamped,
                        });
                    }
                }
            }
            _ => {}
        }

        cmds
    }

    fn on_page_state_update(
        &mut self,
        tab_id: u64,
        url: Option<String>,
        title: Option<String>,
        loading: Option<(bool, f64)>,
        nav_caps: Option<(bool, bool)>,
    ) -> Vec<EngineCommand> {
        let mut cmds = Vec::new();
        let mut recorded_visit: Option<(String, String)> = None;

        if let Some(tab) = self.tab_mut(tab_id) {
            if let Some(new_url) = url {
                tab.url = new_url.clone();
                cmds.push(EngineCommand::PushChromeEvent {
                    json_payload: format!(
                        "{{\"type\":\"url_changed\",\"tabId\":{},\"url\":{}}}",
                        tab_id,
                        json::escape_str(&new_url)
                    ),
                });
                recorded_visit = Some((new_url, tab.title.clone()));
            }
            if let Some(new_title) = title {
                tab.title = new_title.clone();
                cmds.push(EngineCommand::PushChromeEvent {
                    json_payload: format!(
                        "{{\"type\":\"title_changed\",\"tabId\":{},\"title\":{}}}",
                        tab_id,
                        json::escape_str(&new_title)
                    ),
                });
                if let Some((_, ref mut t)) = recorded_visit {
                    *t = new_title;
                } else {
                    recorded_visit = Some((tab.url.clone(), new_title));
                }
            }
            if let Some((is_loading, progress)) = loading {
                tab.loading = is_loading;
                tab.progress = progress.clamp(0.0, 1.0);
                cmds.push(EngineCommand::PushChromeEvent {
                    json_payload: format!(
                        "{{\"type\":\"loading_changed\",\"tabId\":{},\"loading\":{},\"progress\":{:.3}}}",
                        tab_id, tab.loading, tab.progress
                    ),
                });
            }
            if let Some((can_back, can_fwd)) = nav_caps {
                tab.can_go_back = can_back;
                tab.can_go_forward = can_fwd;
                cmds.push(EngineCommand::PushChromeEvent {
                    json_payload: format!(
                        "{{\"type\":\"can_go_back_forward\",\"tabId\":{},\"canGoBack\":{},\"canGoForward\":{}}}",
                        tab_id, can_back, can_fwd
                    ),
                });
            }
        }

        if let Some((u, t)) = recorded_visit {
            self.record_history(&u, &t);
            cmds.push(EngineCommand::PushChromeEvent {
                json_payload: self.history_changed_json(),
            });
        }

        if tab_id == self.active_tab_id {
            cmds.push(EngineCommand::SetWindowTitle {
                title: self.window_title(),
            });
        }

        cmds
    }

    /// Intercept browser-level shortcuts on key press (Linux evdev keycodes).
    /// Returns `Some(commands)` when consumed by the browser chrome.
    fn handle_keyboard_shortcut(
        &mut self,
        evdev_key: u32,
        mods: KeyModifiers,
    ) -> Option<Vec<EngineCommand>> {
        // Linux evdev keycodes (input-event-codes.h)
        const KEY_1: u32 = 2;
        const KEY_9: u32 = 10;
        const KEY_0: u32 = 11;
        const KEY_MINUS: u32 = 12;
        const KEY_EQUAL: u32 = 13;
        const KEY_TAB: u32 = 15;
        const KEY_W: u32 = 17;
        const KEY_R: u32 = 19;
        const KEY_T: u32 = 20;
        const KEY_D: u32 = 32;
        const KEY_F: u32 = 33;
        const KEY_H: u32 = 35;
        const KEY_L: u32 = 38;
        const KEY_B: u32 = 48;
        const KEY_F5: u32 = 63;
        const KEY_LEFT: u32 = 105;
        const KEY_RIGHT: u32 = 106;

        let mut cmds = Vec::new();
        let primary = mods.ctrl || mods.logo;

        if primary && !mods.alt {
            match evdev_key {
                KEY_T => {
                    self.new_tab(None, &mut cmds);
                    self.focus = FocusTarget::Chrome;
                    cmds.push(EngineCommand::PushChromeEvent {
                        json_payload: "{\"type\":\"focus_omnibox\"}".to_string(),
                    });
                    return Some(cmds);
                }
                KEY_W => {
                    let active = self.active_tab_id;
                    self.close_tab(active, &mut cmds);
                    return Some(cmds);
                }
                KEY_L => {
                    self.focus = FocusTarget::Chrome;
                    cmds.push(EngineCommand::PushChromeEvent {
                        json_payload: "{\"type\":\"focus_omnibox\"}".to_string(),
                    });
                    return Some(cmds);
                }
                KEY_R => {
                    cmds.push(EngineCommand::Reload {
                        tab_id: self.active_tab_id,
                    });
                    return Some(cmds);
                }
                KEY_D => {
                    self.toggle_bookmark(&mut cmds);
                    return Some(cmds);
                }
                KEY_F => {
                    self.focus = FocusTarget::Chrome;
                    cmds.push(EngineCommand::PushChromeEvent {
                        json_payload: "{\"type\":\"toggle_find\"}".to_string(),
                    });
                    return Some(cmds);
                }
                KEY_H => {
                    self.focus = FocusTarget::Chrome;
                    cmds.push(EngineCommand::PushChromeEvent {
                        json_payload: "{\"type\":\"toggle_history\"}".to_string(),
                    });
                    return Some(cmds);
                }
                KEY_B if mods.shift => {
                    cmds.push(EngineCommand::PushChromeEvent {
                        json_payload: "{\"type\":\"toggle_bookmarks_bar\"}".to_string(),
                    });
                    return Some(cmds);
                }
                KEY_EQUAL => {
                    self.adjust_zoom("in", None, &mut cmds);
                    return Some(cmds);
                }
                KEY_MINUS => {
                    self.adjust_zoom("out", None, &mut cmds);
                    return Some(cmds);
                }
                KEY_0 => {
                    self.adjust_zoom("reset", None, &mut cmds);
                    return Some(cmds);
                }
                KEY_TAB => {
                    self.cycle_tab(if mods.shift { -1 } else { 1 }, &mut cmds);
                    return Some(cmds);
                }
                KEY_1..=KEY_9 => {
                    let n = (evdev_key - KEY_1 + 1) as usize;
                    self.select_tab_by_number(n, &mut cmds);
                    return Some(cmds);
                }
                _ => {}
            }
        } else if mods.alt && !primary {
            match evdev_key {
                KEY_LEFT => {
                    cmds.push(EngineCommand::GoBack {
                        tab_id: self.active_tab_id,
                    });
                    return Some(cmds);
                }
                KEY_RIGHT => {
                    cmds.push(EngineCommand::GoForward {
                        tab_id: self.active_tab_id,
                    });
                    return Some(cmds);
                }
                _ => {}
            }
        } else if evdev_key == KEY_F5 {
            cmds.push(EngineCommand::Reload {
                tab_id: self.active_tab_id,
            });
            return Some(cmds);
        }

        None
    }
}

// -------------------------------------------------- Wayland Wire Client ---

mod wayland {
    use super::*;

    pub const WL_DISPLAY_ID: u32 = 1;

    pub mod opcodes {
        // wl_display
        pub const WL_DISPLAY_SYNC: u16 = 0;
        pub const WL_DISPLAY_GET_REGISTRY: u16 = 1;
        pub const WL_DISPLAY_EVT_ERROR: u16 = 0;
        pub const WL_DISPLAY_EVT_DELETE_ID: u16 = 1;

        // wl_callback
        pub const WL_CALLBACK_EVT_DONE: u16 = 0;

        // wl_registry
        pub const WL_REGISTRY_BIND: u16 = 0;
        pub const WL_REGISTRY_EVT_GLOBAL: u16 = 0;

        // wl_compositor / wl_region
        pub const WL_COMPOSITOR_CREATE_SURFACE: u16 = 0;
        pub const WL_COMPOSITOR_CREATE_REGION: u16 = 1;
        pub const WL_REGION_DESTROY: u16 = 0;
        pub const WL_REGION_ADD: u16 = 1;

        // wl_surface
        pub const WL_SURFACE_DESTROY: u16 = 0;
        pub const WL_SURFACE_ATTACH: u16 = 1;
        pub const WL_SURFACE_DAMAGE: u16 = 2;
        pub const WL_SURFACE_FRAME: u16 = 3;
        pub const WL_SURFACE_SET_OPAQUE_REGION: u16 = 4;
        pub const WL_SURFACE_COMMIT: u16 = 6;
        pub const WL_SURFACE_SET_BUFFER_SCALE: u16 = 8;
        pub const WL_SURFACE_DAMAGE_BUFFER: u16 = 9;
        pub const WL_SURFACE_EVT_PREFERRED_BUFFER_SCALE: u16 = 2;

        // wl_shm / wl_shm_pool / wl_buffer
        pub const WL_SHM_CREATE_POOL: u16 = 0;
        pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
        pub const WL_SHM_POOL_CREATE_BUFFER: u16 = 0;
        pub const WL_SHM_POOL_DESTROY: u16 = 1;
        pub const WL_BUFFER_DESTROY: u16 = 0;
        pub const WL_BUFFER_EVT_RELEASE: u16 = 0;

        // zwp_linux_dmabuf_v1 / zwp_linux_buffer_params_v1
        pub const ZWP_LINUX_DMABUF_CREATE_PARAMS: u16 = 1;
        pub const ZWP_LINUX_DMABUF_EVT_FORMAT: u16 = 0;
        pub const ZWP_LINUX_DMABUF_EVT_MODIFIER: u16 = 1;
        pub const ZWP_LINUX_BUFFER_PARAMS_DESTROY: u16 = 0;
        pub const ZWP_LINUX_BUFFER_PARAMS_ADD: u16 = 1;
        pub const ZWP_LINUX_BUFFER_PARAMS_CREATE_IMMED: u16 = 3;

        // xdg_wm_base / xdg_surface / xdg_toplevel
        pub const XDG_WM_BASE_GET_XDG_SURFACE: u16 = 2;
        pub const XDG_WM_BASE_PONG: u16 = 3;
        pub const XDG_WM_BASE_EVT_PING: u16 = 0;

        pub const XDG_SURFACE_DESTROY: u16 = 0;
        pub const XDG_SURFACE_GET_TOPLEVEL: u16 = 1;
        pub const XDG_SURFACE_SET_WINDOW_GEOMETRY: u16 = 3;
        pub const XDG_SURFACE_ACK_CONFIGURE: u16 = 4;
        pub const XDG_SURFACE_EVT_CONFIGURE: u16 = 0;

        pub const XDG_TOPLEVEL_DESTROY: u16 = 0;
        pub const XDG_TOPLEVEL_SET_TITLE: u16 = 2;
        pub const XDG_TOPLEVEL_SET_APP_ID: u16 = 3;
        pub const XDG_TOPLEVEL_RESIZE: u16 = 6;
        pub const XDG_TOPLEVEL_SET_MIN_SIZE: u16 = 8;
        pub const XDG_TOPLEVEL_EVT_CONFIGURE: u16 = 0;
        pub const XDG_TOPLEVEL_EVT_CLOSE: u16 = 1;

        pub const XDG_TOPLEVEL_RESIZE_EDGE_TOP: u32 = 1;
        pub const XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM: u32 = 2;
        pub const XDG_TOPLEVEL_RESIZE_EDGE_LEFT: u32 = 4;
        pub const XDG_TOPLEVEL_RESIZE_EDGE_RIGHT: u32 = 8;

        // zxdg_decoration_manager_v1 / zxdg_toplevel_decoration_v1
        pub const ZXDG_DECORATION_MANAGER_GET_TOPLEVEL_DECORATION: u16 = 1;
        pub const ZXDG_TOPLEVEL_DECORATION_DESTROY: u16 = 0;
        pub const ZXDG_TOPLEVEL_DECORATION_SET_MODE: u16 = 1;
        pub const ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE: u16 = 0;
        pub const ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE: u32 = 2;

        pub const BTN_LEFT: u32 = 0x110;

        // wl_seat / wl_pointer / wl_keyboard
        pub const WL_SEAT_GET_POINTER: u16 = 0;
        pub const WL_SEAT_GET_KEYBOARD: u16 = 1;
        pub const WL_SEAT_EVT_CAPABILITIES: u16 = 0;
        pub const WL_SEAT_CAP_POINTER: u32 = 1;
        pub const WL_SEAT_CAP_KEYBOARD: u32 = 2;

        pub const WL_POINTER_EVT_ENTER: u16 = 0;
        pub const WL_POINTER_EVT_LEAVE: u16 = 1;
        pub const WL_POINTER_EVT_MOTION: u16 = 2;
        pub const WL_POINTER_EVT_BUTTON: u16 = 3;
        pub const WL_POINTER_EVT_AXIS: u16 = 4;
        pub const WL_POINTER_EVT_FRAME: u16 = 5;

        pub const WL_KEYBOARD_EVT_KEYMAP: u16 = 0;
        pub const WL_KEYBOARD_EVT_KEY: u16 = 3;
        pub const WL_KEYBOARD_EVT_MODIFIERS: u16 = 4;

        // zwp_pointer_gestures_v1 / zwp_pointer_gesture_pinch_v1
        pub const ZWP_POINTER_GESTURES_GET_PINCH_GESTURE: u16 = 1;
        pub const ZWP_POINTER_GESTURE_PINCH_EVT_BEGIN: u16 = 0;
        pub const ZWP_POINTER_GESTURE_PINCH_EVT_UPDATE: u16 = 1;
        pub const ZWP_POINTER_GESTURE_PINCH_EVT_END: u16 = 2;
    }

    pub struct WireWriter {
        buf: Vec<u8>,
    }

    impl WireWriter {
        pub fn new() -> Self {
            Self {
                buf: Vec::with_capacity(64),
            }
        }

        pub fn put_u32(&mut self, v: u32) {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }

        pub fn put_i32(&mut self, v: i32) {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }

        pub fn put_string(&mut self, s: &str) {
            let bytes = s.as_bytes();
            let len_with_nul = (bytes.len() + 1) as u32;
            self.put_u32(len_with_nul);
            self.buf.extend_from_slice(bytes);
            self.buf.push(0);
            while !self.buf.len().is_multiple_of(4) {
                self.buf.push(0);
            }
        }

        pub fn finish(self, object_id: u32, opcode: u16) -> io::Result<Vec<u8>> {
            let total = 8 + self.buf.len();
            if total > u16::MAX as usize || !total.is_multiple_of(4) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid wayland message size {total}"),
                ));
            }
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&object_id.to_le_bytes());
            let word1 = ((total as u32) << 16) | u32::from(opcode);
            out.extend_from_slice(&word1.to_le_bytes());
            out.extend_from_slice(&self.buf);
            Ok(out)
        }
    }

    pub struct WireReader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> WireReader<'a> {
        pub fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        pub fn get_u32(&mut self) -> io::Result<u32> {
            let slice = self
                .buf
                .get(self.pos..self.pos + 4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u32"))?;
            let arr: [u8; 4] = slice.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
            self.pos += 4;
            Ok(u32::from_le_bytes(arr))
        }

        pub fn get_i32(&mut self) -> io::Result<i32> {
            self.get_u32().map(|v| v as i32)
        }

        pub fn get_fixed(&mut self) -> io::Result<f64> {
            self.get_i32().map(|v| f64::from(v) / 256.0)
        }

        pub fn get_string(&mut self) -> io::Result<String> {
            let len = self.get_u32()? as usize;
            if len == 0 {
                return Ok(String::new());
            }
            let padded = (len + 3) & !3;
            let raw = self
                .buf
                .get(self.pos..self.pos + len)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated string"))?;
            if self.pos + padded > self.buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated string padding",
                ));
            }
            self.pos += padded;
            let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
            Ok(String::from_utf8_lossy(trimmed).into_owned())
        }

        pub fn get_array(&mut self) -> io::Result<Vec<u8>> {
            let len = self.get_u32()? as usize;
            let padded = (len + 3) & !3;
            if self.pos + padded > self.buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated array",
                ));
            }
            let out = self.buf[self.pos..self.pos + len].to_vec();
            self.pos += padded;
            Ok(out)
        }
    }

    #[derive(Debug)]
    pub struct RawEvent {
        pub object_id: u32,
        pub opcode: u16,
        pub payload: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    pub enum WaylandEvent {
        Configured {
            width: u32,
            height: u32,
            scale: u32,
        },
        CloseRequested,
        FrameDone,
        BufferReleased,
        PointerMotion {
            x: f64,
            y: f64,
        },
        PointerButton {
            button: u32,
            pressed: bool,
            x: f64,
            y: f64,
        },
        PointerScroll {
            dx: f64,
            dy: f64,
            x: f64,
            y: f64,
        },
        PinchScale {
            scale: f64,
        },
        Key {
            evdev_key: u32,
            pressed: bool,
            mods: KeyModifiers,
        },
        ProtocolError {
            message: String,
        },
    }

    /// One slot in the double-buffered `wl_shm` ring.
    pub struct ShmSlot {
        _fd: OwnedFd,
        ptr: *mut u8,
        len: usize,
        pool_id: u32,
        buffer_id: u32,
        pub busy: bool,
    }

    impl ShmSlot {
        fn new(
            client: &mut WaylandClient,
            width: u32,
            height: u32,
            slot_idx: usize,
        ) -> io::Result<Self> {
            let stride = width
                .checked_mul(4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "stride overflow"))?;
            let len = (stride as usize)
                .checked_mul(height as usize)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "shm size overflow"))?;
            let len = len.max(4);
            let fd = wc_unix_ipc::create_private_shm(&format!("wc-webkit-shm-{slot_idx}"), len)?;
            // SAFETY: fd is a freshly created private shm file sized to `len` bytes.
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }

            let pool_id = client.alloc_id();
            let mut w = WireWriter::new();
            w.put_u32(pool_id);
            w.put_i32(len as i32);
            let frame = w.finish(client.shm_id, opcodes::WL_SHM_CREATE_POOL)?;
            client.send_bytes(&frame, &[fd.as_fd()])?;

            let buffer_id = client.alloc_id();
            let mut bw = WireWriter::new();
            bw.put_u32(buffer_id);
            bw.put_i32(0); // offset
            bw.put_i32(width as i32);
            bw.put_i32(height as i32);
            bw.put_i32(stride as i32);
            bw.put_u32(opcodes::WL_SHM_FORMAT_ARGB8888);
            let bframe = bw.finish(pool_id, opcodes::WL_SHM_POOL_CREATE_BUFFER)?;
            client.send_bytes(&bframe, &[])?;

            Ok(Self {
                _fd: fd,
                ptr: mapped.cast::<u8>(),
                len,
                pool_id,
                buffer_id,
                busy: false,
            })
        }

        pub fn bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: `self.ptr` is an active mmap of `self.len` bytes owned exclusively by `self`.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }
    }

    impl Drop for ShmSlot {
        fn drop(&mut self) {
            if !self.ptr.is_null() && self.len > 0 {
                // SAFETY: `self.ptr` and `self.len` came from a successful `mmap` in `ShmSlot::new`.
                unsafe {
                    libc::munmap(self.ptr.cast(), self.len);
                }
            }
        }
    }

    #[derive(Debug, Default)]
    struct GlobalAdvert {
        name: u32,
        version: u32,
    }

    pub struct WaylandClient {
        stream: UnixStream,
        next_id: u32,
        rx_buf: Vec<u8>,
        rx_fds: VecDeque<OwnedFd>,
        globals: HashMap<String, GlobalAdvert>,

        compositor_id: u32,
        compositor_version: u32,
        shm_id: u32,
        dmabuf_id: Option<u32>,
        dmabuf_formats: Vec<u32>,
        wm_base_id: u32,
        decoration_mgr_id: Option<u32>,
        seat_id: Option<u32>,
        pointer_gestures_id: Option<u32>,

        surface_id: u32,
        xdg_surface_id: u32,
        xdg_toplevel_id: u32,
        decoration_id: Option<u32>,
        pointer_id: Option<u32>,
        keyboard_id: Option<u32>,
        pinch_id: Option<u32>,
        frame_cb_id: Option<u32>,

        logical_width: u32,
        logical_height: u32,
        buffer_scale: u32,
        pending_width: u32,
        pending_height: u32,
        configured: bool,
        needs_configure_commit: bool,
        server_decorations: bool,

        slots: Vec<ShmSlot>,
        slot_width: u32,
        slot_height: u32,

        pointer_x: f64,
        pointer_y: f64,
        scroll_dx: f64,
        scroll_dy: f64,
        scroll_pending: bool,
        last_pinch_scale: f64,
        mods: KeyModifiers,
    }

    impl WaylandClient {
        pub fn connect(
            socket_path: &Path,
            initial_width: u32,
            initial_height: u32,
            initial_scale: u32,
        ) -> io::Result<Self> {
            let stream = UnixStream::connect(socket_path)?;
            Self::from_stream(stream, initial_width, initial_height, initial_scale)
        }

        pub fn from_stream(
            stream: UnixStream,
            initial_width: u32,
            initial_height: u32,
            initial_scale: u32,
        ) -> io::Result<Self> {
            let mut client = Self {
                stream,
                next_id: 2,
                rx_buf: Vec::with_capacity(8192),
                rx_fds: VecDeque::new(),
                globals: HashMap::new(),
                compositor_id: 0,
                compositor_version: 1,
                shm_id: 0,
                dmabuf_id: None,
                dmabuf_formats: Vec::new(),
                wm_base_id: 0,
                decoration_mgr_id: None,
                seat_id: None,
                pointer_gestures_id: None,
                surface_id: 0,
                xdg_surface_id: 0,
                xdg_toplevel_id: 0,
                decoration_id: None,
                pointer_id: None,
                keyboard_id: None,
                pinch_id: None,
                frame_cb_id: None,
                logical_width: initial_width.max(320),
                logical_height: initial_height.max(240),
                buffer_scale: initial_scale.clamp(1, 4),
                pending_width: initial_width.max(320),
                pending_height: initial_height.max(240),
                configured: false,
                needs_configure_commit: false,
                server_decorations: false,
                slots: Vec::new(),
                slot_width: 0,
                slot_height: 0,
                pointer_x: 0.0,
                pointer_y: 0.0,
                scroll_dx: 0.0,
                scroll_dy: 0.0,
                scroll_pending: false,
                last_pinch_scale: 1.0,
                mods: KeyModifiers::default(),
            };
            client.handshake()?;
            Ok(client)
        }

        #[cfg(target_os = "macos")]
        pub fn raw_fd(&self) -> RawFd {
            self.stream.as_raw_fd()
        }

        #[cfg(any(not(target_os = "macos"), test))]
        pub fn as_fd(&self) -> BorrowedFd<'_> {
            self.stream.as_fd()
        }

        pub fn set_nonblocking(&self, enabled: bool) -> io::Result<()> {
            wc_unix_ipc::set_nonblocking(self.stream.as_fd(), enabled)
        }

        pub fn width(&self) -> u32 {
            self.logical_width
        }

        pub fn height(&self) -> u32 {
            self.logical_height
        }

        pub fn scale(&self) -> u32 {
            self.buffer_scale
        }

        pub fn is_configured(&self) -> bool {
            self.configured
        }

        pub fn needs_configure_commit(&self) -> bool {
            self.needs_configure_commit
        }

        #[cfg(test)]
        pub fn has_server_decorations(&self) -> bool {
            self.server_decorations
        }

        #[cfg(test)]
        pub fn has_dmabuf(&self) -> bool {
            self.dmabuf_id.is_some()
        }

        pub fn frame_pending(&self) -> bool {
            self.frame_cb_id.is_some()
        }

        pub fn modifiers(&self) -> KeyModifiers {
            self.mods
        }

        fn alloc_id(&mut self) -> u32 {
            let id = self.next_id;
            self.next_id = self.next_id.checked_add(1).unwrap_or(2);
            id
        }

        fn send_bytes(&self, data: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
            let mut rest = data;
            let mut attached = fds;
            while !rest.is_empty() {
                match wc_unix_ipc::send_with_fds(self.stream.as_fd(), rest, attached) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short write to wayland socket",
                        ));
                    }
                    Ok(n) => {
                        rest = &rest[n..];
                        attached = &[];
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let mut entries = [wc_unix_ipc::PollEntry::new(
                            self.stream.as_fd(),
                            libc::POLLOUT,
                        )];
                        let ready = wc_unix_ipc::poll_fds(&mut entries, 500)?;
                        if ready == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out writing to wayland socket",
                            ));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }

        fn send_simple(&self, object_id: u32, opcode: u16, words: &[u32]) -> io::Result<()> {
            let mut w = WireWriter::new();
            for &word in words {
                w.put_u32(word);
            }
            let frame = w.finish(object_id, opcode)?;
            self.send_bytes(&frame, &[])
        }

        fn bind_global(&mut self, iface: &str, max_version: u32) -> io::Result<Option<(u32, u32)>> {
            let Some(ad) = self.globals.get(iface) else {
                return Ok(None);
            };
            let name = ad.name;
            let version = ad.version.min(max_version);
            let new_id = self.alloc_id();
            let mut w = WireWriter::new();
            w.put_u32(name);
            w.put_string(iface);
            w.put_u32(version);
            w.put_u32(new_id);
            let frame = w.finish(2, opcodes::WL_REGISTRY_BIND)?;
            self.send_bytes(&frame, &[])?;
            Ok(Some((new_id, version)))
        }

        fn handshake(&mut self) -> io::Result<()> {
            // 1. wl_display.get_registry(id=2) + wl_display.sync(id=3)
            let registry_id = self.alloc_id(); // 2
            let sync_id = self.alloc_id(); // 3
            self.send_simple(
                WL_DISPLAY_ID,
                opcodes::WL_DISPLAY_GET_REGISTRY,
                &[registry_id],
            )?;
            self.send_simple(WL_DISPLAY_ID, opcodes::WL_DISPLAY_SYNC, &[sync_id])?;

            // Wait for sync callback done to collect all globals.
            loop {
                let msg = self.read_one_raw_blocking()?;
                if msg.object_id == registry_id && msg.opcode == opcodes::WL_REGISTRY_EVT_GLOBAL {
                    let mut r = WireReader::new(&msg.payload);
                    let name = r.get_u32()?;
                    let iface = r.get_string()?;
                    let version = r.get_u32()?;
                    self.globals.insert(iface, GlobalAdvert { name, version });
                } else if msg.object_id == sync_id && msg.opcode == opcodes::WL_CALLBACK_EVT_DONE {
                    break;
                } else if msg.object_id == WL_DISPLAY_ID
                    && msg.opcode == opcodes::WL_DISPLAY_EVT_ERROR
                {
                    let mut r = WireReader::new(&msg.payload);
                    let _obj = r.get_u32()?;
                    let code = r.get_u32()?;
                    let text = r.get_string()?;
                    return Err(io::Error::other(format!(
                        "wayland display error {code}: {text}"
                    )));
                }
            }

            // 2. Bind required globals.
            let (comp_id, comp_ver) = self
                .bind_global("wl_compositor", 6)?
                .ok_or_else(|| io::Error::other("compositor missing wl_compositor"))?;
            self.compositor_id = comp_id;
            self.compositor_version = comp_ver;

            let (shm_id, _) = self
                .bind_global("wl_shm", 1)?
                .ok_or_else(|| io::Error::other("compositor missing wl_shm"))?;
            self.shm_id = shm_id;

            let (wm_base_id, _) = self
                .bind_global("xdg_wm_base", 2)?
                .ok_or_else(|| io::Error::other("compositor missing xdg_wm_base"))?;
            self.wm_base_id = wm_base_id;

            // Optional globals.
            if let Some((id, _)) = self.bind_global("zwp_linux_dmabuf_v1", 3)? {
                self.dmabuf_id = Some(id);
            }
            if let Some((id, _)) = self.bind_global("zxdg_decoration_manager_v1", 1)? {
                self.decoration_mgr_id = Some(id);
            }
            if let Some((id, _)) = self.bind_global("zwp_pointer_gestures_v1", 2)? {
                self.pointer_gestures_id = Some(id);
            }
            if let Some((id, _)) = self.bind_global("wl_seat", 5)? {
                self.seat_id = Some(id);
            }

            // 3. Create surface + xdg_surface + xdg_toplevel + server-side decoration.
            self.surface_id = self.alloc_id();
            self.send_simple(
                self.compositor_id,
                opcodes::WL_COMPOSITOR_CREATE_SURFACE,
                &[self.surface_id],
            )?;

            self.xdg_surface_id = self.alloc_id();
            self.send_simple(
                self.wm_base_id,
                opcodes::XDG_WM_BASE_GET_XDG_SURFACE,
                &[self.xdg_surface_id, self.surface_id],
            )?;

            self.xdg_toplevel_id = self.alloc_id();
            self.send_simple(
                self.xdg_surface_id,
                opcodes::XDG_SURFACE_GET_TOPLEVEL,
                &[self.xdg_toplevel_id],
            )?;

            self.set_app_id(APP_ID)?;
            self.set_title("WebKit Browser")?;
            self.set_min_size(320, 240)?;

            if let Some(dec_mgr) = self.decoration_mgr_id {
                let dec_id = self.alloc_id();
                self.send_simple(
                    dec_mgr,
                    opcodes::ZXDG_DECORATION_MANAGER_GET_TOPLEVEL_DECORATION,
                    &[dec_id, self.xdg_toplevel_id],
                )?;
                self.send_simple(
                    dec_id,
                    opcodes::ZXDG_TOPLEVEL_DECORATION_SET_MODE,
                    &[opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE],
                )?;
                self.decoration_id = Some(dec_id);
                self.server_decorations = true;
            } else {
                self.server_decorations = false;
            }

            if self.compositor_version >= 3 && self.buffer_scale > 1 {
                self.send_simple(
                    self.surface_id,
                    opcodes::WL_SURFACE_SET_BUFFER_SCALE,
                    &[self.buffer_scale],
                )?;
            }

            // Commit without buffer to trigger initial xdg_surface.configure.
            self.send_simple(self.surface_id, opcodes::WL_SURFACE_COMMIT, &[])?;
            Ok(())
        }

        pub fn set_title(&self, title: &str) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_string(title);
            let frame = w.finish(self.xdg_toplevel_id, opcodes::XDG_TOPLEVEL_SET_TITLE)?;
            self.send_bytes(&frame, &[])
        }

        pub fn set_app_id(&self, app_id: &str) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_string(app_id);
            let frame = w.finish(self.xdg_toplevel_id, opcodes::XDG_TOPLEVEL_SET_APP_ID)?;
            self.send_bytes(&frame, &[])
        }

        pub fn set_min_size(&self, width: i32, height: i32) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_i32(width.max(0));
            w.put_i32(height.max(0));
            let frame = w.finish(self.xdg_toplevel_id, opcodes::XDG_TOPLEVEL_SET_MIN_SIZE)?;
            self.send_bytes(&frame, &[])
        }

        fn set_window_geometry(&self, x: i32, y: i32, width: i32, height: i32) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_i32(x);
            w.put_i32(y);
            w.put_i32(width.max(1));
            w.put_i32(height.max(1));
            let frame = w.finish(self.xdg_surface_id, opcodes::XDG_SURFACE_SET_WINDOW_GEOMETRY)?;
            self.send_bytes(&frame, &[])
        }

        fn set_opaque_region(&mut self, width: i32, height: i32) -> io::Result<()> {
            let region_id = self.alloc_id();
            self.send_simple(
                self.compositor_id,
                opcodes::WL_COMPOSITOR_CREATE_REGION,
                &[region_id],
            )?;
            let mut rw = WireWriter::new();
            rw.put_i32(0);
            rw.put_i32(0);
            rw.put_i32(width.max(1));
            rw.put_i32(height.max(1));
            let add_frame = rw.finish(region_id, opcodes::WL_REGION_ADD)?;
            self.send_bytes(&add_frame, &[])?;
            self.send_simple(
                self.surface_id,
                opcodes::WL_SURFACE_SET_OPAQUE_REGION,
                &[region_id],
            )?;
            self.send_simple(region_id, opcodes::WL_REGION_DESTROY, &[])
        }

        /// Optional zero-copy DMA-BUF / IOSurface buffer import when the compositor
        /// advertises `zwp_linux_dmabuf_v1` and an external DMA-BUF fd is available.
        /// Returns `None` if `zwp_linux_dmabuf_v1` is unavailable so callers fall back
        /// seamlessly to `wl_shm`.
        #[allow(dead_code)]
        pub fn create_dmabuf_buffer_immed(
            &mut self,
            dmabuf_fd: BorrowedFd<'_>,
            width: u32,
            height: u32,
            stride: u32,
            drm_fourcc: u32,
            modifier: u64,
        ) -> io::Result<Option<u32>> {
            let Some(dmabuf_id) = self.dmabuf_id else {
                return Ok(None);
            };
            let params_id = self.alloc_id();
            self.send_simple(
                dmabuf_id,
                opcodes::ZWP_LINUX_DMABUF_CREATE_PARAMS,
                &[params_id],
            )?;

            let mut add = WireWriter::new();
            add.put_u32(0); // plane_idx
            add.put_u32(0); // offset
            add.put_u32(stride);
            add.put_u32((modifier >> 32) as u32);
            add.put_u32((modifier & 0xFFFF_FFFF) as u32);
            let add_frame = add.finish(params_id, opcodes::ZWP_LINUX_BUFFER_PARAMS_ADD)?;
            self.send_bytes(&add_frame, &[dmabuf_fd])?;

            let buffer_id = self.alloc_id();
            let mut create = WireWriter::new();
            create.put_u32(buffer_id);
            create.put_i32(width as i32);
            create.put_i32(height as i32);
            create.put_u32(drm_fourcc);
            create.put_u32(0); // flags
            let create_frame =
                create.finish(params_id, opcodes::ZWP_LINUX_BUFFER_PARAMS_CREATE_IMMED)?;
            self.send_bytes(&create_frame, &[])?;

            self.send_simple(params_id, opcodes::ZWP_LINUX_BUFFER_PARAMS_DESTROY, &[])?;
            Ok(Some(buffer_id))
        }

        fn ensure_shm_slots(&mut self) -> io::Result<()> {
            let pixel_w = self.logical_width.saturating_mul(self.buffer_scale).max(1);
            let pixel_h = self.logical_height.saturating_mul(self.buffer_scale).max(1);
            if self.slots.len() == 2 && self.slot_width == pixel_w && self.slot_height == pixel_h {
                return Ok(());
            }
            for old in std::mem::take(&mut self.slots) {
                let _ = self.send_simple(old.buffer_id, opcodes::WL_BUFFER_DESTROY, &[]);
                let _ = self.send_simple(old.pool_id, opcodes::WL_SHM_POOL_DESTROY, &[]);
            }
            let s0 = ShmSlot::new(self, pixel_w, pixel_h, 0)?;
            let s1 = ShmSlot::new(self, pixel_w, pixel_h, 1)?;
            self.slots.push(s0);
            self.slots.push(s1);
            self.slot_width = pixel_w;
            self.slot_height = pixel_h;
            Ok(())
        }

        /// Render via `draw_fn` into an idle double-buffered `wl_shm` slot and
        /// commit it to the Wayland compositor. Returns `Ok(true)` if a buffer
        /// was committed, `Ok(false)` if both buffers are currently busy.
        pub fn present_shm(
            &mut self,
            request_frame_cb: bool,
            draw_fn: impl FnOnce(&mut [u8], u32, u32, u32) -> bool,
        ) -> io::Result<bool> {
            if !self.configured {
                return Ok(false);
            }
            self.ensure_shm_slots()?;
            let Some(slot_idx) = self.slots.iter().position(|s| !s.busy) else {
                return Ok(false);
            };
            let pixel_w = self.slot_width;
            let pixel_h = self.slot_height;
            let scale = self.buffer_scale;
            let logical_w = self.logical_width;
            let logical_h = self.logical_height;

            let drew = draw_fn(self.slots[slot_idx].bytes_mut(), pixel_w, pixel_h, scale);
            if !drew {
                return Ok(false);
            }
            let buffer_id = self.slots[slot_idx].buffer_id;
            self.slots[slot_idx].busy = true;

            self.set_window_geometry(0, 0, logical_w as i32, logical_h as i32)?;
            self.set_opaque_region(logical_w as i32, logical_h as i32)?;
            if self.compositor_version >= 3 {
                self.send_simple(
                    self.surface_id,
                    opcodes::WL_SURFACE_SET_BUFFER_SCALE,
                    &[scale],
                )?;
            }
            self.send_simple(
                self.surface_id,
                opcodes::WL_SURFACE_ATTACH,
                &[buffer_id, 0, 0],
            )?;
            if self.compositor_version >= 4 {
                self.send_simple(
                    self.surface_id,
                    opcodes::WL_SURFACE_DAMAGE_BUFFER,
                    &[0, 0, pixel_w, pixel_h],
                )?;
            } else {
                self.send_simple(
                    self.surface_id,
                    opcodes::WL_SURFACE_DAMAGE,
                    &[0, 0, logical_w, logical_h],
                )?;
            }
            if request_frame_cb && self.frame_cb_id.is_none() {
                let cb_id = self.alloc_id();
                self.send_simple(self.surface_id, opcodes::WL_SURFACE_FRAME, &[cb_id])?;
                self.frame_cb_id = Some(cb_id);
            }
            self.send_simple(self.surface_id, opcodes::WL_SURFACE_COMMIT, &[])?;
            self.needs_configure_commit = false;
            Ok(true)
        }

        fn recv_more(&mut self) -> io::Result<usize> {
            let mut tmp = [0u8; 4096];
            let (n, fds) = wc_unix_ipc::recv_with_fds(self.stream.as_fd(), &mut tmp, 16)?;
            if n > 0 {
                self.rx_buf.extend_from_slice(&tmp[..n]);
            }
            self.rx_fds.extend(fds);
            Ok(n)
        }

        fn pop_raw_event(&mut self) -> io::Result<Option<RawEvent>> {
            if self.rx_buf.len() < 8 {
                return Ok(None);
            }
            let obj_arr: [u8; 4] = self.rx_buf[0..4]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            let word1_arr: [u8; 4] = self.rx_buf[4..8]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            let object_id = u32::from_le_bytes(obj_arr);
            let word1 = u32::from_le_bytes(word1_arr);
            let size = (word1 >> 16) as usize;
            let opcode = (word1 & 0xFFFF) as u16;
            if size < 8 || !size.is_multiple_of(4) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt wayland header size {size}"),
                ));
            }
            if self.rx_buf.len() < size {
                return Ok(None);
            }
            let payload = self.rx_buf[8..size].to_vec();
            self.rx_buf.drain(..size);
            Ok(Some(RawEvent {
                object_id,
                opcode,
                payload,
            }))
        }

        fn read_one_raw_blocking(&mut self) -> io::Result<RawEvent> {
            loop {
                if let Some(ev) = self.pop_raw_event()? {
                    return Ok(ev);
                }
                let n = self.recv_more()?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "wayland compositor disconnected",
                    ));
                }
            }
        }

        /// Drain all available incoming events from a non-blocking socket.
        pub fn dispatch_nonblocking(&mut self) -> io::Result<Vec<WaylandEvent>> {
            let mut saw_eof = false;
            loop {
                match self.recv_more() {
                    Ok(0) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }

            let mut out = Vec::new();
            while let Some(raw) = self.pop_raw_event()? {
                self.handle_raw_event(raw, &mut out)?;
            }
            if saw_eof && out.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "wayland compositor disconnected",
                ));
            }
            Ok(out)
        }

        fn handle_raw_event(
            &mut self,
            raw: RawEvent,
            out: &mut Vec<WaylandEvent>,
        ) -> io::Result<()> {
            if raw.object_id == WL_DISPLAY_ID {
                match raw.opcode {
                    opcodes::WL_DISPLAY_EVT_ERROR => {
                        let mut r = WireReader::new(&raw.payload);
                        let _obj = r.get_u32()?;
                        let code = r.get_u32()?;
                        let msg = r.get_string()?;
                        out.push(WaylandEvent::ProtocolError {
                            message: format!("code {code}: {msg}"),
                        });
                    }
                    opcodes::WL_DISPLAY_EVT_DELETE_ID => {}
                    _ => {}
                }
                return Ok(());
            }

            if raw.object_id == self.wm_base_id && raw.opcode == opcodes::XDG_WM_BASE_EVT_PING {
                let mut r = WireReader::new(&raw.payload);
                let serial = r.get_u32()?;
                self.send_simple(self.wm_base_id, opcodes::XDG_WM_BASE_PONG, &[serial])?;
                return Ok(());
            }

            if raw.object_id == self.xdg_toplevel_id {
                match raw.opcode {
                    opcodes::XDG_TOPLEVEL_EVT_CONFIGURE => {
                        let mut r = WireReader::new(&raw.payload);
                        let w = r.get_i32()?;
                        let h = r.get_i32()?;
                        let _states = r.get_array()?;
                        if w > 0 {
                            self.pending_width = (w as u32).clamp(320, 7680);
                        }
                        if h > 0 {
                            self.pending_height = (h as u32).clamp(240, 4320);
                        }
                    }
                    opcodes::XDG_TOPLEVEL_EVT_CLOSE => {
                        out.push(WaylandEvent::CloseRequested);
                    }
                    _ => {}
                }
                return Ok(());
            }

            if raw.object_id == self.xdg_surface_id
                && raw.opcode == opcodes::XDG_SURFACE_EVT_CONFIGURE
            {
                let mut r = WireReader::new(&raw.payload);
                let serial = r.get_u32()?;
                self.send_simple(
                    self.xdg_surface_id,
                    opcodes::XDG_SURFACE_ACK_CONFIGURE,
                    &[serial],
                )?;
                self.logical_width = self.pending_width;
                self.logical_height = self.pending_height;
                self.configured = true;
                self.needs_configure_commit = true;
                out.push(WaylandEvent::Configured {
                    width: self.logical_width,
                    height: self.logical_height,
                    scale: self.buffer_scale,
                });
                return Ok(());
            }

            if Some(raw.object_id) == self.decoration_id
                && raw.opcode == opcodes::ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE
            {
                let mut r = WireReader::new(&raw.payload);
                let mode = r.get_u32()?;
                self.server_decorations =
                    mode == opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE;
                return Ok(());
            }

            if raw.object_id == self.surface_id
                && raw.opcode == opcodes::WL_SURFACE_EVT_PREFERRED_BUFFER_SCALE
            {
                let mut r = WireReader::new(&raw.payload);
                let factor = r.get_i32()?;
                let new_scale = (factor.max(1) as u32).clamp(1, 4);
                if new_scale != self.buffer_scale {
                    self.buffer_scale = new_scale;
                    if self.configured {
                        out.push(WaylandEvent::Configured {
                            width: self.logical_width,
                            height: self.logical_height,
                            scale: self.buffer_scale,
                        });
                    }
                }
                return Ok(());
            }

            if Some(raw.object_id) == self.frame_cb_id
                && raw.opcode == opcodes::WL_CALLBACK_EVT_DONE
            {
                self.frame_cb_id = None;
                out.push(WaylandEvent::FrameDone);
                return Ok(());
            }

            if let Some(slot) = self.slots.iter_mut().find(|s| s.buffer_id == raw.object_id)
                && raw.opcode == opcodes::WL_BUFFER_EVT_RELEASE
            {
                slot.busy = false;
                out.push(WaylandEvent::BufferReleased);
                return Ok(());
            }

            if Some(raw.object_id) == self.dmabuf_id {
                match raw.opcode {
                    opcodes::ZWP_LINUX_DMABUF_EVT_FORMAT => {
                        let mut r = WireReader::new(&raw.payload);
                        let fmt = r.get_u32()?;
                        self.dmabuf_formats.push(fmt);
                    }
                    opcodes::ZWP_LINUX_DMABUF_EVT_MODIFIER => {
                        let mut r = WireReader::new(&raw.payload);
                        let fmt = r.get_u32()?;
                        let _hi = r.get_u32()?;
                        let _lo = r.get_u32()?;
                        if !self.dmabuf_formats.contains(&fmt) {
                            self.dmabuf_formats.push(fmt);
                        }
                    }
                    _ => {}
                }
                return Ok(());
            }

            if Some(raw.object_id) == self.seat_id
                && raw.opcode == opcodes::WL_SEAT_EVT_CAPABILITIES
            {
                let mut r = WireReader::new(&raw.payload);
                let caps = r.get_u32()?;
                if (caps & opcodes::WL_SEAT_CAP_POINTER) != 0 && self.pointer_id.is_none() {
                    let pid = self.alloc_id();
                    self.send_simple(raw.object_id, opcodes::WL_SEAT_GET_POINTER, &[pid])?;
                    self.pointer_id = Some(pid);
                    if let Some(pg_id) = self.pointer_gestures_id
                        && self.pinch_id.is_none()
                    {
                        let pinch_id = self.alloc_id();
                        self.send_simple(
                            pg_id,
                            opcodes::ZWP_POINTER_GESTURES_GET_PINCH_GESTURE,
                            &[pinch_id, pid],
                        )?;
                        self.pinch_id = Some(pinch_id);
                    }
                }
                if (caps & opcodes::WL_SEAT_CAP_KEYBOARD) != 0 && self.keyboard_id.is_none() {
                    let kid = self.alloc_id();
                    self.send_simple(raw.object_id, opcodes::WL_SEAT_GET_KEYBOARD, &[kid])?;
                    self.keyboard_id = Some(kid);
                }
                return Ok(());
            }

            if Some(raw.object_id) == self.pointer_id {
                match raw.opcode {
                    opcodes::WL_POINTER_EVT_ENTER => {
                        let mut r = WireReader::new(&raw.payload);
                        let _serial = r.get_u32()?;
                        let _surface = r.get_u32()?;
                        self.pointer_x = r.get_fixed()?;
                        self.pointer_y = r.get_fixed()?;
                        out.push(WaylandEvent::PointerMotion {
                            x: self.pointer_x,
                            y: self.pointer_y,
                        });
                    }
                    opcodes::WL_POINTER_EVT_LEAVE => {}
                    opcodes::WL_POINTER_EVT_MOTION => {
                        let mut r = WireReader::new(&raw.payload);
                        let _time = r.get_u32()?;
                        self.pointer_x = r.get_fixed()?;
                        self.pointer_y = r.get_fixed()?;
                        out.push(WaylandEvent::PointerMotion {
                            x: self.pointer_x,
                            y: self.pointer_y,
                        });
                    }
                    opcodes::WL_POINTER_EVT_BUTTON => {
                        let mut r = WireReader::new(&raw.payload);
                        let serial = r.get_u32()?;
                        let _time = r.get_u32()?;
                        let button = r.get_u32()?;
                        let state = r.get_u32()?;
                        let pressed = state == 1;
                        if pressed
                            && button == opcodes::BTN_LEFT
                            && !self.server_decorations
                            && let Some(seat_id) = self.seat_id
                        {
                            let border = 5.0;
                            let w = f64::from(self.logical_width);
                            let h = f64::from(self.logical_height);
                            let mut edges = 0u32;
                            if self.pointer_x < border {
                                edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_LEFT;
                            } else if self.pointer_x >= (w - border).max(0.0) {
                                edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_RIGHT;
                            }
                            if self.pointer_y < border {
                                edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_TOP;
                            } else if self.pointer_y >= (h - border).max(0.0) {
                                edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM;
                            }
                            if edges != 0 {
                                self.send_simple(
                                    self.xdg_toplevel_id,
                                    opcodes::XDG_TOPLEVEL_RESIZE,
                                    &[seat_id, serial, edges],
                                )?;
                                return Ok(());
                            }
                        }
                        out.push(WaylandEvent::PointerButton {
                            button,
                            pressed,
                            x: self.pointer_x,
                            y: self.pointer_y,
                        });
                    }
                    opcodes::WL_POINTER_EVT_AXIS => {
                        let mut r = WireReader::new(&raw.payload);
                        let _time = r.get_u32()?;
                        let axis = r.get_u32()?;
                        let value = r.get_fixed()?;
                        if axis == 0 {
                            self.scroll_dy += value;
                        } else {
                            self.scroll_dx += value;
                        }
                        self.scroll_pending = true;
                    }
                    opcodes::WL_POINTER_EVT_FRAME if self.scroll_pending => {
                        self.scroll_pending = false;
                        let dx = std::mem::take(&mut self.scroll_dx);
                        let dy = std::mem::take(&mut self.scroll_dy);
                        out.push(WaylandEvent::PointerScroll {
                            dx,
                            dy,
                            x: self.pointer_x,
                            y: self.pointer_y,
                        });
                    }
                    _ => {}
                }
                return Ok(());
            }

            if Some(raw.object_id) == self.pinch_id {
                match raw.opcode {
                    opcodes::ZWP_POINTER_GESTURE_PINCH_EVT_BEGIN => {
                        self.last_pinch_scale = 1.0;
                    }
                    opcodes::ZWP_POINTER_GESTURE_PINCH_EVT_UPDATE => {
                        let mut r = WireReader::new(&raw.payload);
                        let _time = r.get_u32()?;
                        let _dx = r.get_fixed()?;
                        let _dy = r.get_fixed()?;
                        let scale = r.get_fixed()?;
                        let _rotation = r.get_fixed()?;
                        if scale > 0.0 && self.last_pinch_scale > 0.0 {
                            let ratio = scale / self.last_pinch_scale;
                            self.last_pinch_scale = scale;
                            out.push(WaylandEvent::PinchScale { scale: ratio });
                        }
                    }
                    opcodes::ZWP_POINTER_GESTURE_PINCH_EVT_END => {
                        self.last_pinch_scale = 1.0;
                    }
                    _ => {}
                }
                return Ok(());
            }

            if Some(raw.object_id) == self.keyboard_id {
                match raw.opcode {
                    opcodes::WL_KEYBOARD_EVT_KEYMAP => {
                        // Drain the attached keymap fd so ancillary fd ordering stays aligned.
                        let _keymap_fd = self.rx_fds.pop_front();
                    }
                    opcodes::WL_KEYBOARD_EVT_KEY => {
                        let mut r = WireReader::new(&raw.payload);
                        let _serial = r.get_u32()?;
                        let _time = r.get_u32()?;
                        let key = r.get_u32()?;
                        let state = r.get_u32()?;
                        out.push(WaylandEvent::Key {
                            evdev_key: key,
                            pressed: state == 1,
                            mods: self.mods,
                        });
                    }
                    opcodes::WL_KEYBOARD_EVT_MODIFIERS => {
                        let mut r = WireReader::new(&raw.payload);
                        let _serial = r.get_u32()?;
                        let depressed = r.get_u32()?;
                        self.mods = KeyModifiers::from_xkb_mask(depressed);
                    }
                    _ => {}
                }
                return Ok(());
            }

            Ok(())
        }
    }

    impl Drop for WaylandClient {
        fn drop(&mut self) {
            for slot in std::mem::take(&mut self.slots) {
                let _ = self.send_simple(slot.buffer_id, opcodes::WL_BUFFER_DESTROY, &[]);
                let _ = self.send_simple(slot.pool_id, opcodes::WL_SHM_POOL_DESTROY, &[]);
            }
            if let Some(dec_id) = self.decoration_id.take() {
                let _ = self.send_simple(dec_id, opcodes::ZXDG_TOPLEVEL_DECORATION_DESTROY, &[]);
            }
            if self.xdg_toplevel_id != 0 {
                let _ = self.send_simple(self.xdg_toplevel_id, opcodes::XDG_TOPLEVEL_DESTROY, &[]);
            }
            if self.xdg_surface_id != 0 {
                let _ = self.send_simple(self.xdg_surface_id, opcodes::XDG_SURFACE_DESTROY, &[]);
            }
            if self.surface_id != 0 {
                let _ = self.send_simple(self.surface_id, opcodes::WL_SURFACE_DESTROY, &[]);
            }
        }
    }
}

// -------------------------------------------------- Browser Engine Trait ---

#[derive(Debug, Clone)]
enum EngineEvent {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ChromeMessage(String),
    PageState {
        tab_id: u64,
        url: Option<String>,
        title: Option<String>,
        loading: Option<(bool, f64)>,
        nav_caps: Option<(bool, bool)>,
    },
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    FrameReady,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    RefreshPlane(FocusTarget),
}

trait BrowserEngine {
    fn apply_command(&mut self, cmd: &EngineCommand);
    fn resize(&mut self, width: u32, height: u32, chrome_height: u32, scale: u32);
    fn set_modifiers(&mut self, _mods: KeyModifiers) {}
    fn dispatch_pointer_motion(&mut self, target: PointerTarget);
    fn dispatch_pointer_button(&mut self, target: PointerTarget, button: u32, pressed: bool);
    fn dispatch_scroll(&mut self, target: PointerTarget, dx: f64, dy: f64);
    fn dispatch_pinch(&mut self, ratio: f64);
    fn dispatch_key(&mut self, focus: FocusTarget, evdev_key: u32, pressed: bool, mods: KeyModifiers);
    fn drain_events(&mut self) -> Vec<EngineEvent>;
    fn is_dirty(&self) -> bool;
    fn composite_argb(
        &mut self,
        out_argb: &mut [u8],
        pixel_width: u32,
        pixel_height: u32,
        chrome_height_logical: u32,
        scale: u32,
    ) -> bool;
}

// -------------------------------------------- Cross-Platform Mock Engine ---

#[cfg(any(not(target_os = "macos"), test))]
mod mock_engine {
    use super::*;

    #[derive(Debug, Clone)]
    struct MockTab {
        history: Vec<String>,
        cursor: usize,
        zoom: f64,
    }

    pub struct MockBrowserEngine {
        tabs: HashMap<u64, MockTab>,
        active_tab: Option<u64>,
        chrome_events: Vec<String>,
        pending_events: Vec<EngineEvent>,
        dirty: bool,
        width: u32,
        height: u32,
        chrome_height: u32,
        scale: u32,
    }

    impl MockBrowserEngine {
        pub fn new(width: u32, height: u32, chrome_height: u32, scale: u32) -> Self {
            Self {
                tabs: HashMap::new(),
                active_tab: None,
                chrome_events: Vec::new(),
                pending_events: Vec::new(),
                dirty: true,
                width,
                height,
                chrome_height,
                scale,
            }
        }

        fn emit_tab_state(&mut self, tab_id: u64) {
            let Some(tab) = self.tabs.get(&tab_id) else {
                return;
            };
            let url = tab
                .history
                .get(tab.cursor)
                .cloned()
                .unwrap_or_else(|| "about:blank".to_string());
            let title = if url == "about:blank" {
                "New Tab".to_string()
            } else {
                url.clone()
            };
            let can_back = tab.cursor > 0;
            let can_fwd = tab.cursor + 1 < tab.history.len();
            self.pending_events.push(EngineEvent::PageState {
                tab_id,
                url: Some(url),
                title: Some(title),
                loading: Some((false, 1.0)),
                nav_caps: Some((can_back, can_fwd)),
            });
            self.dirty = true;
        }
    }

    impl BrowserEngine for MockBrowserEngine {
        fn apply_command(&mut self, cmd: &EngineCommand) {
            match cmd {
                EngineCommand::CreateTab { tab_id, url } => {
                    self.tabs.insert(
                        *tab_id,
                        MockTab {
                            history: vec![url.clone()],
                            cursor: 0,
                            zoom: 1.0,
                        },
                    );
                    self.emit_tab_state(*tab_id);
                }
                EngineCommand::CloseTab { tab_id } => {
                    self.tabs.remove(tab_id);
                    self.dirty = true;
                }
                EngineCommand::SelectTab { tab_id } => {
                    self.active_tab = Some(*tab_id);
                    self.dirty = true;
                }
                EngineCommand::Navigate { tab_id, url } => {
                    if let Some(tab) = self.tabs.get_mut(tab_id) {
                        tab.history.truncate(tab.cursor + 1);
                        tab.history.push(url.clone());
                        tab.cursor = tab.history.len() - 1;
                    }
                    self.emit_tab_state(*tab_id);
                }
                EngineCommand::GoBack { tab_id } => {
                    if let Some(tab) = self.tabs.get_mut(tab_id)
                        && tab.cursor > 0
                    {
                        tab.cursor -= 1;
                        self.emit_tab_state(*tab_id);
                    }
                }
                EngineCommand::GoForward { tab_id } => {
                    if let Some(tab) = self.tabs.get_mut(tab_id)
                        && tab.cursor + 1 < tab.history.len()
                    {
                        tab.cursor += 1;
                        self.emit_tab_state(*tab_id);
                    }
                }
                EngineCommand::Reload { tab_id } | EngineCommand::Stop { tab_id } => {
                    self.emit_tab_state(*tab_id);
                }
                EngineCommand::SetZoom { tab_id, zoom } => {
                    if let Some(tab) = self.tabs.get_mut(tab_id) {
                        tab.zoom = *zoom;
                    }
                    self.dirty = true;
                }
                EngineCommand::FindInPage { .. } => {
                    self.dirty = true;
                }
                EngineCommand::ChromeHeightChanged { chrome_height } => {
                    self.chrome_height = *chrome_height;
                    self.dirty = true;
                }
                EngineCommand::SetWindowTitle { .. } => {}
                EngineCommand::PushChromeEvent { json_payload } => {
                    self.chrome_events.push(json_payload.clone());
                    self.dirty = true;
                }
            }
        }

        fn resize(&mut self, width: u32, height: u32, chrome_height: u32, scale: u32) {
            self.width = width;
            self.height = height;
            self.chrome_height = chrome_height;
            self.scale = scale;
            self.dirty = true;
        }

        fn dispatch_pointer_motion(&mut self, _target: PointerTarget) {}

        fn dispatch_pointer_button(&mut self, _target: PointerTarget, _button: u32, _pressed: bool) {
            self.dirty = true;
        }

        fn dispatch_scroll(&mut self, _target: PointerTarget, _dx: f64, _dy: f64) {
            self.dirty = true;
        }

        fn dispatch_pinch(&mut self, _ratio: f64) {
            self.dirty = true;
        }

        fn dispatch_key(
            &mut self,
            _focus: FocusTarget,
            _evdev_key: u32,
            _pressed: bool,
            _mods: KeyModifiers,
        ) {
            self.dirty = true;
        }

        fn drain_events(&mut self) -> Vec<EngineEvent> {
            std::mem::take(&mut self.pending_events)
        }

        fn is_dirty(&self) -> bool {
            self.dirty
        }

        fn composite_argb(
            &mut self,
            out_argb: &mut [u8],
            pixel_width: u32,
            pixel_height: u32,
            chrome_height_logical: u32,
            scale: u32,
        ) -> bool {
            let expected = (pixel_width as usize)
                .saturating_mul(pixel_height as usize)
                .saturating_mul(4);
            if out_argb.len() < expected {
                return false;
            }
            let chrome_px = chrome_height_logical
                .saturating_mul(scale)
                .min(pixel_height);
            let strip_px = 36u32.saturating_mul(scale).min(chrome_px);
            let row_bytes = (pixel_width as usize) * 4;

            for y in 0..pixel_height {
                let color: [u8; 4] = if y < strip_px {
                    // Tab strip (#16181d in BGRA little-endian ARGB8888)
                    [0x1d, 0x18, 0x16, 0xff]
                } else if y < chrome_px {
                    // Toolbar (#20232a)
                    [0x2a, 0x23, 0x20, 0xff]
                } else if y == chrome_px {
                    // 1px separator (#383d47)
                    [0x47, 0x3d, 0x38, 0xff]
                } else {
                    // Content backdrop (#111419)
                    [0x19, 0x14, 0x11, 0xff]
                };
                let row = &mut out_argb[(y as usize) * row_bytes..(y as usize + 1) * row_bytes];
                for px in row.chunks_exact_mut(4) {
                    px.copy_from_slice(&color);
                }
            }
            self.dirty = false;
            true
        }
    }
}

// ----------------------------------------- Headless macOS WKWebView Engine ---

#[cfg(target_os = "macos")]
mod macos_webkit {
    use super::*;
    use block2::RcBlock;
    use objc2::{
        AnyThread, DefinedClass, define_class, extern_protocol, msg_send,
        rc::{Allocated, Retained},
        runtime::{AnyObject, NSObject, NSObjectProtocol},
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString, NSURL};
    use std::cell::RefCell;
    use std::ffi::{c_char, c_void};
    use std::ptr::{null, null_mut};
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, mpsc};

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_allocateClassPair(
            superclass: *mut c_void,
            name: *const c_char,
            extra_bytes: usize,
        ) -> *mut c_void;
        fn objc_registerClassPair(cls: *mut c_void);
        fn class_addMethod(
            cls: *mut c_void,
            sel: *mut c_void,
            imp: *const c_void,
            types: *const c_char,
        ) -> u8;
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _dispatch_main_q: c_void;
        fn dispatch_time(when: u64, delta: i64) -> u64;
        fn dispatch_after_f(
            when: u64,
            queue: *const c_void,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }

    const DISPATCH_TIME_NOW: u64 = 0;

    extern "C" fn objc_return_yes(_this: *mut AnyObject, _cmd: *mut c_void) -> u8 {
        1
    }

    extern "C" fn objc_accepts_first_mouse(
        _this: *mut AnyObject,
        _cmd: *mut c_void,
        _event: *mut AnyObject,
    ) -> u8 {
        1
    }

    extern "C" fn objc_suppress_offscreen_menu(
        _this: *mut AnyObject,
        _cmd: *mut c_void,
        menu: *mut AnyObject,
        _event: *mut AnyObject,
    ) {
        if !menu.is_null() {
            // SAFETY: `menu` is a live `NSMenu` passed by AppKit to `willOpenMenu:withEvent:`.
            // Clearing its items prevents macOS from popping up a stray native menu clamped to
            // the wrong screen corner for our offscreen `(-32000, -32000)` NSWindow.
            unsafe {
                let _: () = msg_send![menu, removeAllItems];
            }
        }
    }

    fn headless_window_class() -> &'static objc2::runtime::AnyClass {
        static CLS: OnceLock<usize> = OnceLock::new();
        let raw = *CLS.get_or_init(|| {
            // SAFETY: Registers `WcHeadlessBrowserWindow : NSWindow` once on the main thread
            // with standard Objective-C runtime class registration calls.
            unsafe {
                let existing = objc_getClass(c"WcHeadlessBrowserWindow".as_ptr());
                if !existing.is_null() {
                    return existing as usize;
                }
                let super_cls = objc_getClass(c"NSWindow".as_ptr());
                let cls = objc_allocateClassPair(
                    super_cls,
                    c"WcHeadlessBrowserWindow".as_ptr(),
                    0,
                );
                if cls.is_null() {
                    return super_cls as usize;
                }
                let _ = class_addMethod(
                    cls,
                    sel_registerName(c"canBecomeKeyWindow".as_ptr()),
                    objc_return_yes as *const c_void,
                    c"B@:".as_ptr(),
                );
                let _ = class_addMethod(
                    cls,
                    sel_registerName(c"canBecomeMainWindow".as_ptr()),
                    objc_return_yes as *const c_void,
                    c"B@:".as_ptr(),
                );
                objc_registerClassPair(cls);
                cls as usize
            }
        });
        // SAFETY: `raw` points to a registered Objective-C Class living for the process lifetime.
        unsafe { &*(raw as *const objc2::runtime::AnyClass) }
    }

    fn headless_webview_class() -> &'static objc2::runtime::AnyClass {
        static CLS: OnceLock<usize> = OnceLock::new();
        let raw = *CLS.get_or_init(|| {
            // SAFETY: Registers `WcHeadlessWebView : WKWebView` once on the main thread
            // overriding `acceptsFirstMouse:` and `willOpenMenu:withEvent:`.
            unsafe {
                let existing = objc_getClass(c"WcHeadlessWebView".as_ptr());
                if !existing.is_null() {
                    return existing as usize;
                }
                let super_cls = objc_getClass(c"WKWebView".as_ptr());
                let cls =
                    objc_allocateClassPair(super_cls, c"WcHeadlessWebView".as_ptr(), 0);
                if cls.is_null() {
                    return super_cls as usize;
                }
                let _ = class_addMethod(
                    cls,
                    sel_registerName(c"acceptsFirstMouse:".as_ptr()),
                    objc_accepts_first_mouse as *const c_void,
                    c"B@:@".as_ptr(),
                );
                let _ = class_addMethod(
                    cls,
                    sel_registerName(c"willOpenMenu:withEvent:".as_ptr()),
                    objc_suppress_offscreen_menu as *const c_void,
                    c"v@:@@".as_ptr(),
                );
                objc_registerClassPair(cls);
                cls as usize
            }
        });
        // SAFETY: `raw` points to a registered Objective-C Class living for the process lifetime.
        unsafe { &*(raw as *const objc2::runtime::AnyClass) }
    }

    fn appkit_uptime() -> f64 {
        // SAFETY: `NSProcessInfo.processInfo.systemUptime` returns monotonic seconds since boot.
        unsafe {
            let info: *mut AnyObject = msg_send![objc2::class!(NSProcessInfo), processInfo];
            if info.is_null() {
                return 0.0;
            }
            msg_send![info, systemUptime]
        }
    }

    struct DelayedRefreshCtx {
        tx: mpsc::Sender<EngineEvent>,
        target: FocusTarget,
        pending: Arc<AtomicBool>,
    }

    extern "C" fn delayed_refresh_callback(raw: *mut c_void) {
        if raw.is_null() {
            return;
        }
        // SAFETY: Box was allocated in `schedule_delayed_refresh` and is consumed exactly once here.
        let ctx = unsafe { Box::from_raw(raw.cast::<DelayedRefreshCtx>()) };
        ctx.pending.store(false, Ordering::Release);
        let _ = ctx.tx.send(EngineEvent::RefreshPlane(ctx.target));
        wake_main_runloop();
    }

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "WebKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
        fn CGColorSpaceRelease(space: *mut c_void);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut c_void,
            bitmap_info: u32,
        ) -> *mut c_void;
        fn CGContextDrawImage(ctx: *mut c_void, rect: NSRect, image: *mut c_void);
        fn CGContextRelease(ctx: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: *const c_void;
        static kCFRunLoopCommonModes: *const c_void;
        fn CFRunLoopGetMain() -> *mut c_void;
        fn CFRunLoopStop(rl: *mut c_void);
        fn CFRunLoopRunInMode(
            mode: *const c_void,
            seconds: f64,
            return_after_source_handled: u8,
        ) -> i32;
        fn CFRunLoopAddSource(rl: *mut c_void, source: *mut c_void, mode: *const c_void);
        fn CFRunLoopRemoveSource(rl: *mut c_void, source: *mut c_void, mode: *const c_void);
        fn CFFileDescriptorCreate(
            allocator: *const c_void,
            fd: i32,
            close_on_invalidate: u8,
            callout: extern "C" fn(*mut c_void, usize, *mut c_void),
            context: *const CFFileDescriptorContext,
        ) -> *mut c_void;
        fn CFFileDescriptorEnableCallBacks(f: *mut c_void, call_back_types: usize);
        fn CFFileDescriptorCreateRunLoopSource(
            allocator: *const c_void,
            f: *mut c_void,
            order: isize,
        ) -> *mut c_void;
        fn CFFileDescriptorInvalidate(f: *mut c_void);
        fn CFRelease(cf: *const c_void);
    }

    #[repr(C)]
    struct CFFileDescriptorContext {
        version: isize,
        info: *mut c_void,
        retain: Option<extern "C" fn(*mut c_void) -> *mut c_void>,
        release: Option<extern "C" fn(*mut c_void)>,
        copy_description: Option<extern "C" fn(*mut c_void) -> *const c_void>,
    }

    const K_CF_FILE_DESCRIPTOR_READ_CALLBACK: usize = 1 << 0;

    // kCGImageAlphaPremultipliedFirst (2) | kCGBitmapByteOrder32Little (2 << 12)
    // Produces BGRA bytes in memory, matching Wayland WL_SHM_FORMAT_ARGB8888 on little-endian.
    const BITMAP_INFO_ARGB8888_LE: u32 = 2 | (2 << 12);

    // NSApplicationActivationPolicyProhibited = 2 (zero Dock icon, zero menu bar).
    const NS_APP_ACTIVATION_POLICY_PROHIBITED: isize = 2;
    // NSWindowCollectionBehaviorCanJoinAllSpaces (1<<0) | Stationary (1<<4) | IgnoresCycle (1<<6)
    const NS_WINDOW_COLLECTION_BEHAVIOR_HEADLESS: usize = (1 << 0) | (1 << 4) | (1 << 6);

    extern "C" fn wayland_fd_callout(_cfd: *mut c_void, _types: usize, _info: *mut c_void) {
        // SAFETY: CFRunLoopStop on the main runloop wakes CFRunLoopRunInMode immediately.
        unsafe {
            CFRunLoopStop(CFRunLoopGetMain());
        }
    }

    pub struct WaylandRunLoopSource {
        cfd: *mut c_void,
        source: *mut c_void,
    }

    impl WaylandRunLoopSource {
        pub fn attach(fd: RawFd) -> io::Result<Self> {
            let ctx = CFFileDescriptorContext {
                version: 0,
                info: null_mut(),
                retain: None,
                release: None,
                copy_description: None,
            };
            // SAFETY: CoreFoundation fd wrapper does not close `fd` (`close_on_invalidate = 0`).
            unsafe {
                let cfd = CFFileDescriptorCreate(
                    null(),
                    fd,
                    0,
                    wayland_fd_callout,
                    &raw const ctx,
                );
                if cfd.is_null() {
                    return Err(io::Error::other("CFFileDescriptorCreate failed"));
                }
                CFFileDescriptorEnableCallBacks(cfd, K_CF_FILE_DESCRIPTOR_READ_CALLBACK);
                let source = CFFileDescriptorCreateRunLoopSource(null(), cfd, 0);
                if source.is_null() {
                    CFFileDescriptorInvalidate(cfd);
                    CFRelease(cfd);
                    return Err(io::Error::other(
                        "CFFileDescriptorCreateRunLoopSource failed",
                    ));
                }
                CFRunLoopAddSource(CFRunLoopGetMain(), source, kCFRunLoopCommonModes);
                Ok(Self { cfd, source })
            }
        }

        pub fn rearm_read(&self) {
            // SAFETY: `self.cfd` is a live CFFileDescriptor until Drop.
            unsafe {
                CFFileDescriptorEnableCallBacks(self.cfd, K_CF_FILE_DESCRIPTOR_READ_CALLBACK);
            }
        }

        pub fn wait_once(&self, timeout_secs: f64) {
            // SAFETY: Runs the main CFRunLoop in default mode until an event arrives or timeout.
            unsafe {
                let _ = CFRunLoopRunInMode(kCFRunLoopDefaultMode, timeout_secs, 1);
            }
        }
    }

    impl Drop for WaylandRunLoopSource {
        fn drop(&mut self) {
            // SAFETY: Detaches and releases the CFRunLoopSource and CFFileDescriptor owned by self.
            unsafe {
                CFRunLoopRemoveSource(CFRunLoopGetMain(), self.source, kCFRunLoopCommonModes);
                CFRelease(self.source);
                CFFileDescriptorInvalidate(self.cfd);
                CFRelease(self.cfd);
            }
        }
    }

    fn wake_main_runloop() {
        // SAFETY: CFRunLoopStop is thread-safe and wakes the main CFRunLoop.
        unsafe {
            CFRunLoopStop(CFRunLoopGetMain());
        }
    }

    struct ScriptHandlerIvars {
        tx: Mutex<mpsc::Sender<EngineEvent>>,
    }

    extern_protocol!(
        /// # Safety
        /// Implements WebKit's `WKScriptMessageHandler` ABI.
        #[expect(
            clippy::missing_safety_doc,
            reason = "Clippy misses docs on objc2 macro-generated protocols"
        )]
        unsafe trait WKScriptMessageHandler: NSObjectProtocol {}
    );

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "WcWaycomposeChromeScriptHandler"]
        #[ivars = ScriptHandlerIvars]
        struct ChromeScriptHandler;

        // SAFETY: ChromeScriptHandler inherits NSObject.
        unsafe impl NSObjectProtocol for ChromeScriptHandler {}
        // SAFETY: Implements userContentController:didReceiveScriptMessage: matching WebKit ABI.
        unsafe impl WKScriptMessageHandler for ChromeScriptHandler {}

        impl ChromeScriptHandler {
            #[unsafe(method(userContentController:didReceiveScriptMessage:))]
            fn did_receive_message(&self, _controller: &AnyObject, message: &AnyObject) {
                // SAFETY: `message` is a live `WKScriptMessage`; `body` returns an id (NSString).
                let text = unsafe {
                    let body: *mut AnyObject = msg_send![message, body];
                    if body.is_null() {
                        return;
                    }
                    let desc: *mut NSString = msg_send![body, description];
                    if desc.is_null() {
                        return;
                    }
                    (*desc).to_string()
                };
                if let Ok(tx) = self.ivars().tx.lock() {
                    let _ = tx.send(EngineEvent::ChromeMessage(text));
                }
                wake_main_runloop();
            }
        }
    );

    struct NavDelegateIvars {
        tab_id: u64,
        tx: Mutex<mpsc::Sender<EngineEvent>>,
    }

    extern_protocol!(
        /// # Safety
        /// Implements WebKit's `WKNavigationDelegate` ABI.
        #[expect(
            clippy::missing_safety_doc,
            reason = "Clippy misses docs on objc2 macro-generated protocols"
        )]
        unsafe trait WKNavigationDelegate: NSObjectProtocol {}
    );

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "WcWaycomposeTabNavDelegate"]
        #[ivars = NavDelegateIvars]
        struct TabNavDelegate;

        // SAFETY: TabNavDelegate inherits NSObject.
        unsafe impl NSObjectProtocol for TabNavDelegate {}
        // SAFETY: Implements WKNavigationDelegate selectors matching WebKit ABI.
        unsafe impl WKNavigationDelegate for TabNavDelegate {}

        impl TabNavDelegate {
            #[unsafe(method(webView:didStartProvisionalNavigation:))]
            fn did_start(&self, webview: &AnyObject, _nav: *mut AnyObject) {
                self.emit_snapshot(webview, true, 0.25);
            }

            #[unsafe(method(webView:didCommitNavigation:))]
            fn did_commit(&self, webview: &AnyObject, _nav: *mut AnyObject) {
                self.emit_snapshot(webview, true, 0.65);
            }

            #[unsafe(method(webView:didFinishNavigation:))]
            fn did_finish(&self, webview: &AnyObject, _nav: *mut AnyObject) {
                self.emit_snapshot(webview, false, 1.0);
            }

            #[unsafe(method(webView:didFailNavigation:withError:))]
            fn did_fail(&self, webview: &AnyObject, _nav: *mut AnyObject, _err: *mut AnyObject) {
                self.emit_snapshot(webview, false, 1.0);
            }

            #[unsafe(method(webView:didFailProvisionalNavigation:withError:))]
            fn did_fail_provisional(
                &self,
                webview: &AnyObject,
                _nav: *mut AnyObject,
                _err: *mut AnyObject,
            ) {
                self.emit_snapshot(webview, false, 1.0);
            }
        }
    );

    impl TabNavDelegate {
        fn emit_snapshot(&self, webview: &AnyObject, loading: bool, progress: f64) {
            if self.ivars().tab_id == 0 {
                // Chrome WKWebView finished or committed loading HTML; request a fresh snapshot.
                if let Ok(tx) = self.ivars().tx.lock() {
                    let _ = tx.send(EngineEvent::FrameReady);
                }
                wake_main_runloop();
                return;
            }
            // SAFETY: `webview` is a live `WKWebView` on the main thread.
            let (url, title, can_back, can_fwd) = unsafe {
                let ns_url: *mut AnyObject = msg_send![webview, URL];
                let url = if !ns_url.is_null() {
                    let abs: *mut NSString = msg_send![ns_url, absoluteString];
                    if !abs.is_null() {
                        Some((*abs).to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };
                let ns_title: *mut NSString = msg_send![webview, title];
                let title = if !ns_title.is_null() {
                    let t = (*ns_title).to_string();
                    if t.is_empty() { None } else { Some(t) }
                } else {
                    None
                };
                let can_back: bool = msg_send![webview, canGoBack];
                let can_fwd: bool = msg_send![webview, canGoForward];
                (url, title, can_back, can_fwd)
            };

            if let Ok(tx) = self.ivars().tx.lock() {
                let _ = tx.send(EngineEvent::PageState {
                    tab_id: self.ivars().tab_id,
                    url,
                    title,
                    loading: Some((loading, progress)),
                    nav_caps: Some((can_back, can_fwd)),
                });
            }
            wake_main_runloop();
        }
    }

    #[derive(Default)]
    struct SnapshotPlane {
        width: u32,
        height: u32,
        pixels: Vec<u8>,
        in_flight: bool,
        dirty: bool,
    }

    struct TabWebView {
        view: Retained<AnyObject>,
        _delegate: Retained<TabNavDelegate>,
    }

    pub struct MacOsWebKitEngine {
        window: Retained<AnyObject>,
        root_view: Retained<AnyObject>,
        chrome_view: Retained<AnyObject>,
        _chrome_handler: Retained<ChromeScriptHandler>,
        _chrome_nav_delegate: Retained<TabNavDelegate>,
        tabs: HashMap<u64, TabWebView>,
        active_tab: Option<u64>,
        tx: mpsc::Sender<EngineEvent>,
        rx: mpsc::Receiver<EngineEvent>,
        chrome_plane: Arc<Mutex<SnapshotPlane>>,
        content_plane: Arc<Mutex<SnapshotPlane>>,
        width: u32,
        height: u32,
        chrome_height: u32,
        scale: u32,
        composite_dirty: Rc<RefCell<bool>>,
        mouse_state: MouseInteractionState,
        modifiers: KeyModifiers,
        pending_chrome_refresh: Arc<AtomicBool>,
        pending_content_refresh: Arc<AtomicBool>,
    }

    impl MacOsWebKitEngine {
        pub fn new(width: u32, height: u32, chrome_height: u32, scale: u32) -> io::Result<Self> {
            let (tx, rx) = mpsc::channel();
            // SAFETY: Main-thread AppKit & WebKit initialization. Sets Prohibited
            // activation policy and creates an invisible offscreen NSWindow.
            unsafe {
                let app: *mut AnyObject = msg_send![objc2::class!(NSApplication), sharedApplication];
                if app.is_null() {
                    return Err(io::Error::other("NSApplication sharedApplication returned null"));
                }
                let _: bool = msg_send![
                    app,
                    setActivationPolicy: NS_APP_ACTIVATION_POLICY_PROHIBITED
                ];
                // Complete AppKit launch handshake so WebKit WebContent XPC and
                // offscreen backing-store snapshots bootstrap reliably on macOS.
                let _: () = msg_send![app, finishLaunching];

                // Hidden offscreen backing window placed far outside all displays so
                // WebContent GPU process renders crisp frames (alpha=1.0 prevents
                // WindowServer from culling backing stores) without ever appearing
                // on any macOS display.
                let win_rect = NSRect::new(
                    NSPoint::new(-32000.0, -32000.0),
                    NSSize::new(f64::from(width), f64::from(height)),
                );
                let win_alloc: Allocated<AnyObject> = msg_send![headless_window_class(), alloc];
                let window: Retained<AnyObject> = msg_send![
                    win_alloc,
                    initWithContentRect: win_rect,
                    styleMask: 0usize,
                    backing: 2usize,
                    defer: false
                ];
                let _: () = msg_send![&*window, setAlphaValue: 1.0f64];
                let _: () = msg_send![&*window, setHasShadow: false];
                let _: () = msg_send![&*window, setIgnoresMouseEvents: false];
                let _: () = msg_send![&*window, setReleasedWhenClosed: false];
                let _: () = msg_send![
                    &*window,
                    setCollectionBehavior: NS_WINDOW_COLLECTION_BEHAVIOR_HEADLESS
                ];
                let _: () = msg_send![&*window, orderBack: null_mut::<AnyObject>()];

                let root_rect = NSRect::new(
                    NSPoint::new(0.0, 0.0),
                    NSSize::new(f64::from(width), f64::from(height)),
                );
                let root_alloc: Allocated<AnyObject> = msg_send![objc2::class!(NSView), alloc];
                let root_view: Retained<AnyObject> = msg_send![root_alloc, initWithFrame: root_rect];
                let _: () = msg_send![&*root_view, setWantsLayer: true];
                let _: () = msg_send![&*window, setContentView: &*root_view];

                // Chrome WKWebView at top (AppKit Y origin is bottom-left).
                let handler_alloc = ChromeScriptHandler::alloc().set_ivars(ScriptHandlerIvars {
                    tx: Mutex::new(tx.clone()),
                });
                let chrome_handler: Retained<ChromeScriptHandler> =
                    msg_send![super(handler_alloc), init];

                let ucc: Retained<AnyObject> =
                    msg_send![objc2::class!(WKUserContentController), new];
                let handler_name = NSString::from_str("waycomposeBrowser");
                let _: () = msg_send![
                    &*ucc,
                    addScriptMessageHandler: &*chrome_handler,
                    name: &*handler_name
                ];

                let chrome_cfg: Retained<AnyObject> =
                    msg_send![objc2::class!(WKWebViewConfiguration), new];
                let _: () = msg_send![&*chrome_cfg, setUserContentController: &*ucc];

                let chrome_rect = NSRect::new(
                    NSPoint::new(0.0, f64::from(height.saturating_sub(chrome_height))),
                    NSSize::new(f64::from(width), f64::from(chrome_height)),
                );
                let chrome_alloc: Allocated<AnyObject> = msg_send![headless_webview_class(), alloc];
                let chrome_view: Retained<AnyObject> = msg_send![
                    chrome_alloc,
                    initWithFrame: chrome_rect,
                    configuration: &*chrome_cfg
                ];
                let chrome_nav_alloc = TabNavDelegate::alloc().set_ivars(NavDelegateIvars {
                    tab_id: 0,
                    tx: Mutex::new(tx.clone()),
                });
                let chrome_nav_delegate: Retained<TabNavDelegate> =
                    msg_send![super(chrome_nav_alloc), init];
                let _: () = msg_send![&*chrome_view, setWantsLayer: true];
                let _: () = msg_send![&*chrome_view, setNavigationDelegate: &*chrome_nav_delegate];
                let _: () = msg_send![&*root_view, addSubview: &*chrome_view];

                let html = NSString::from_str(CHROME_HTML);
                let _: *mut AnyObject = msg_send![
                    &*chrome_view,
                    loadHTMLString: &*html,
                    baseURL: null_mut::<AnyObject>()
                ];

                let chrome_plane = Arc::new(Mutex::new(SnapshotPlane {
                    dirty: true,
                    ..SnapshotPlane::default()
                }));
                let content_plane = Arc::new(Mutex::new(SnapshotPlane {
                    dirty: true,
                    ..SnapshotPlane::default()
                }));

                let mut engine = Self {
                    window,
                    root_view,
                    chrome_view,
                    _chrome_handler: chrome_handler,
                    _chrome_nav_delegate: chrome_nav_delegate,
                    tabs: HashMap::new(),
                    active_tab: None,
                    tx,
                    rx,
                    chrome_plane,
                    content_plane,
                    width,
                    height,
                    chrome_height,
                    scale,
                    composite_dirty: Rc::new(RefCell::new(true)),
                    mouse_state: MouseInteractionState::default(),
                    modifiers: KeyModifiers::default(),
                    pending_chrome_refresh: Arc::new(AtomicBool::new(false)),
                    pending_content_refresh: Arc::new(AtomicBool::new(false)),
                };
                engine.schedule_snapshot_chrome();
                Ok(engine)
            }
        }

        fn content_rect(&self) -> NSRect {
            let content_h = self.height.saturating_sub(self.chrome_height).max(1);
            NSRect::new(
                NSPoint::new(0.0, 0.0),
                NSSize::new(f64::from(self.width), f64::from(content_h)),
            )
        }

        fn chrome_rect(&self) -> NSRect {
            let ch = self.chrome_height.min(self.height);
            NSRect::new(
                NSPoint::new(0.0, f64::from(self.height.saturating_sub(ch))),
                NSSize::new(f64::from(self.width), f64::from(ch)),
            )
        }

        fn relayout(&mut self) {
            let win_size = NSSize::new(f64::from(self.width), f64::from(self.height));
            let root_rect = NSRect::new(NSPoint::new(0.0, 0.0), win_size);
            let chrome_rect = self.chrome_rect();
            let content_rect = self.content_rect();
            // SAFETY: Main-thread AppKit layout updates on owned window and subviews.
            unsafe {
                let _: () = msg_send![&*self.window, setContentSize: win_size];
                let _: () = msg_send![&*self.root_view, setFrame: root_rect];
                let _: () = msg_send![&*self.chrome_view, setFrame: chrome_rect];
                for tab in self.tabs.values() {
                    let _: () = msg_send![&*tab.view, setFrame: content_rect];
                }
            }
            *self.composite_dirty.borrow_mut() = true;
            self.mark_both_dirty();
        }

        fn mark_chrome_dirty(&mut self) {
            if let Ok(mut plane) = self.chrome_plane.lock() {
                plane.dirty = true;
            }
            self.schedule_snapshot_chrome();
        }

        fn mark_content_dirty(&mut self) {
            if let Ok(mut plane) = self.content_plane.lock() {
                plane.dirty = true;
            }
            self.schedule_snapshot_content();
        }

        fn mark_both_dirty(&mut self) {
            self.mark_chrome_dirty();
            self.mark_content_dirty();
        }

        fn schedule_snapshot_chrome(&mut self) {
            let pw = self.width.saturating_mul(self.scale).max(1);
            let ph = self
                .chrome_height
                .min(self.height)
                .saturating_mul(self.scale)
                .max(1);
            Self::trigger_snapshot(
                &self.chrome_view,
                Arc::clone(&self.chrome_plane),
                self.tx.clone(),
                pw,
                ph,
            );
        }

        fn schedule_snapshot_content(&mut self) {
            let Some(active_id) = self.active_tab else {
                return;
            };
            let Some(tab) = self.tabs.get(&active_id) else {
                return;
            };
            let pw = self.width.saturating_mul(self.scale).max(1);
            let ph = self
                .height
                .saturating_sub(self.chrome_height)
                .saturating_mul(self.scale)
                .max(1);
            Self::trigger_snapshot(
                &tab.view,
                Arc::clone(&self.content_plane),
                self.tx.clone(),
                pw,
                ph,
            );
        }

        fn trigger_snapshot(
            webview: &AnyObject,
            plane: Arc<Mutex<SnapshotPlane>>,
            tx: mpsc::Sender<EngineEvent>,
            target_pw: u32,
            target_ph: u32,
        ) {
            {
                let Ok(mut guard) = plane.lock() else {
                    return;
                };
                if guard.in_flight || !guard.dirty {
                    return;
                }
                guard.in_flight = true;
                guard.dirty = false;
            }

            let block = RcBlock::new(move |image: *mut AnyObject, _err: *mut AnyObject| {
                let mut captured: Option<Vec<u8>> = None;
                if !image.is_null() {
                    captured = rasterize_nsimage_argb8888(image, target_pw, target_ph);
                }
                if let Ok(mut guard) = plane.lock() {
                    guard.in_flight = false;
                    if let Some(pixels) = captured {
                        guard.width = target_pw;
                        guard.height = target_ph;
                        guard.pixels = pixels;
                    } else if guard.pixels.is_empty() {
                        // Retry on next navigation/event if initial snapshot arrived before WebContent drew.
                        guard.dirty = true;
                    }
                }
                let _ = tx.send(EngineEvent::FrameReady);
                wake_main_runloop();
            });

            // SAFETY: `webview` is a live `WKWebView` on the main thread and `block` matches
            // `takeSnapshotWithConfiguration:completionHandler:`.
            unsafe {
                let cfg: Retained<AnyObject> =
                    msg_send![objc2::class!(WKSnapshotConfiguration), new];
                let _: () = msg_send![
                    webview,
                    takeSnapshotWithConfiguration: &*cfg,
                    completionHandler: &*block
                ];
            }
        }

        fn active_webview(&self) -> Option<&AnyObject> {
            self.active_tab
                .and_then(|id| self.tabs.get(&id))
                .map(|t| &*t.view)
        }

        fn eval_js(webview: &AnyObject, js: &str) {
            let script = NSString::from_str(js);
            // SAFETY: Main-thread `evaluateJavaScript:completionHandler:` with nil handler.
            unsafe {
                let _: () = msg_send![
                    webview,
                    evaluateJavaScript: &*script,
                    completionHandler: None::<&block2::DynBlock<dyn Fn(*mut AnyObject, *mut AnyObject)>>
                ];
            }
        }

        fn load_url(webview: &AnyObject, url_str: &str) {
            let ns_str = NSString::from_str(url_str);
            let Some(url) = NSURL::URLWithString(&ns_str) else {
                return;
            };
            // SAFETY: Main-thread `NSURLRequest` creation and `WKWebView loadRequest:`.
            unsafe {
                let req: Retained<AnyObject> =
                    msg_send![objc2::class!(NSURLRequest), requestWithURL: &*url];
                let _: *mut AnyObject = msg_send![webview, loadRequest: &*req];
            }
        }

        fn schedule_delayed_refresh(&self, target: FocusTarget, delay_ms: i64) {
            let pending = match target {
                FocusTarget::Chrome => Arc::clone(&self.pending_chrome_refresh),
                FocusTarget::Content => Arc::clone(&self.pending_content_refresh),
            };
            if pending.swap(true, Ordering::AcqRel) {
                return;
            }
            let ctx = Box::into_raw(Box::new(DelayedRefreshCtx {
                tx: self.tx.clone(),
                target,
                pending,
            }));
            // SAFETY: Schedules a single one-shot GCD main-queue callback that consumes `ctx`.
            unsafe {
                let when = dispatch_time(DISPATCH_TIME_NOW, delay_ms.saturating_mul(1_000_000));
                dispatch_after_f(
                    when,
                    &raw const _dispatch_main_q,
                    ctx.cast::<c_void>(),
                    delayed_refresh_callback,
                );
            }
        }

        fn send_mouse_spec(&self, spec: AppKitMouseSpec) {
            let webview: &AnyObject = match spec.target {
                FocusTarget::Chrome => &*self.chrome_view,
                FocusTarget::Content => match self.active_webview() {
                    Some(v) => v,
                    None => return,
                },
            };
            let appkit_pt = NSPoint::new(spec.location_in_window.0, spec.location_in_window.1);
            let timestamp = appkit_uptime();
            // SAFETY: Synthesizes an `NSEvent` with exact full-window AppKit coordinates and
            // monotonic `systemUptime` timestamp and delivers it to the hit `WKWebView`.
            unsafe {
                let win_num: isize = msg_send![&*self.window, windowNumber];
                let ev: *mut AnyObject = msg_send![
                    objc2::class!(NSEvent),
                    mouseEventWithType: spec.event_type,
                    location: appkit_pt,
                    modifierFlags: spec.modifier_flags,
                    timestamp: timestamp,
                    windowNumber: win_num,
                    context: null_mut::<AnyObject>(),
                    eventNumber: spec.event_number,
                    clickCount: spec.click_count,
                    pressure: spec.pressure
                ];
                if ev.is_null() {
                    return;
                }
                match spec.event_type {
                    APPKIT_EVENT_MOUSE_MOVED => {
                        let _: () = msg_send![webview, mouseMoved: ev];
                    }
                    APPKIT_EVENT_LEFT_MOUSE_DOWN => {
                        let _: () = msg_send![&*self.window, makeKeyWindow];
                        let _: bool = msg_send![&*self.window, makeFirstResponder: webview];
                        let _: () = msg_send![webview, mouseDown: ev];
                    }
                    APPKIT_EVENT_LEFT_MOUSE_DRAGGED => {
                        let _: () = msg_send![webview, mouseDragged: ev];
                    }
                    APPKIT_EVENT_LEFT_MOUSE_UP => {
                        let _: () = msg_send![webview, mouseUp: ev];
                    }
                    APPKIT_EVENT_RIGHT_MOUSE_DOWN => {
                        let _: () = msg_send![&*self.window, makeKeyWindow];
                        let _: bool = msg_send![&*self.window, makeFirstResponder: webview];
                        let _: () = msg_send![webview, rightMouseDown: ev];
                    }
                    APPKIT_EVENT_RIGHT_MOUSE_DRAGGED => {
                        let _: () = msg_send![webview, rightMouseDragged: ev];
                    }
                    APPKIT_EVENT_RIGHT_MOUSE_UP => {
                        let _: () = msg_send![webview, rightMouseUp: ev];
                    }
                    _ => {}
                }
            }
        }
    }

    fn rasterize_nsimage_argb8888(image: *mut AnyObject, w: u32, h: u32) -> Option<Vec<u8>> {
        let width = w as usize;
        let height = h as usize;
        let stride = width.checked_mul(4)?;
        let total = stride.checked_mul(height)?;
        let mut pixels = vec![0u8; total];
        // SAFETY: Draws the snapshot `NSImage`'s `CGImage` into a heap-backed `CGBitmapContext`.
        unsafe {
            let cg_img: *mut c_void = msg_send![
                image,
                CGImageForProposedRect: null_mut::<NSRect>(),
                context: null_mut::<AnyObject>(),
                hints: null_mut::<AnyObject>()
            ];
            if cg_img.is_null() {
                return None;
            }
            let cs = CGColorSpaceCreateDeviceRGB();
            if cs.is_null() {
                return None;
            }
            let ctx = CGBitmapContextCreate(
                pixels.as_mut_ptr().cast(),
                width,
                height,
                8,
                stride,
                cs,
                BITMAP_INFO_ARGB8888_LE,
            );
            CGColorSpaceRelease(cs);
            if ctx.is_null() {
                return None;
            }
            let rect = NSRect::new(
                NSPoint::new(0.0, 0.0),
                NSSize::new(w as f64, h as f64),
            );
            CGContextDrawImage(ctx, rect, cg_img);
            CGContextRelease(ctx);
        }
        Some(pixels)
    }

    fn evdev_to_macos_key(evdev: u32, shift: bool) -> (u16, String) {
        // Minimal Linux evdev -> macOS virtual keycode + character mapping for navigation/typing.
        match evdev {
            1 => (53, "\u{1b}".to_string()),                  // Escape
            14 => (51, "\u{7f}".to_string()),                 // Backspace
            15 => (48, "\t".to_string()),                     // Tab
            28 => (36, "\r".to_string()),                     // Enter
            57 => (49, " ".to_string()),                      // Space
            103 => (126, "\u{f700}".to_string()),             // Up
            105 => (123, "\u{f702}".to_string()),             // Left
            106 => (124, "\u{f703}".to_string()),             // Right
            108 => (125, "\u{f701}".to_string()),             // Down
            111 => (117, "\u{f728}".to_string()),             // Delete
            2..=11 => {
                let normal = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'];
                let shifted = ['!', '@', '#', '$', '%', '^', '&', '*', '(', ')'];
                let mac_codes = [18, 19, 20, 21, 23, 22, 26, 28, 25, 29];
                let idx = (evdev - 2) as usize;
                let ch = if shift { shifted[idx] } else { normal[idx] };
                (mac_codes[idx], ch.to_string())
            }
            12 => (27, if shift { "_" } else { "-" }.to_string()),
            13 => (24, if shift { "+" } else { "=" }.to_string()),
            16..=25 => {
                let letters = ['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p'];
                let mac_codes = [12, 13, 14, 15, 17, 16, 32, 34, 31, 35];
                let idx = (evdev - 16) as usize;
                let ch = if shift {
                    letters[idx].to_ascii_uppercase()
                } else {
                    letters[idx]
                };
                (mac_codes[idx], ch.to_string())
            }
            30..=38 => {
                let letters = ['a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l'];
                let mac_codes = [0, 1, 2, 3, 5, 4, 38, 40, 37];
                let idx = (evdev - 30) as usize;
                let ch = if shift {
                    letters[idx].to_ascii_uppercase()
                } else {
                    letters[idx]
                };
                (mac_codes[idx], ch.to_string())
            }
            39 => (41, if shift { ":" } else { ";" }.to_string()),
            40 => (39, if shift { "\"" } else { "'" }.to_string()),
            44..=50 => {
                let letters = ['z', 'x', 'c', 'v', 'b', 'n', 'm'];
                let mac_codes = [6, 7, 8, 9, 11, 45, 46];
                let idx = (evdev - 44) as usize;
                let ch = if shift {
                    letters[idx].to_ascii_uppercase()
                } else {
                    letters[idx]
                };
                (mac_codes[idx], ch.to_string())
            }
            51 => (43, if shift { "<" } else { "," }.to_string()),
            52 => (47, if shift { ">" } else { "." }.to_string()),
            53 => (44, if shift { "?" } else { "/" }.to_string()),
            _ => (0, String::new()),
        }
    }

    impl BrowserEngine for MacOsWebKitEngine {
        fn apply_command(&mut self, cmd: &EngineCommand) {
            match cmd {
                EngineCommand::CreateTab { tab_id, url } => {
                    let content_rect = self.content_rect();
                    let nav_alloc = TabNavDelegate::alloc().set_ivars(NavDelegateIvars {
                        tab_id: *tab_id,
                        tx: Mutex::new(self.tx.clone()),
                    });
                    // SAFETY: Main-thread creation of per-tab `WKWebView` attached to offscreen window.
                    unsafe {
                        let delegate: Retained<TabNavDelegate> = msg_send![super(nav_alloc), init];
                        let cfg: Retained<AnyObject> =
                            msg_send![objc2::class!(WKWebViewConfiguration), new];
                        let alloc: Allocated<AnyObject> =
                            msg_send![headless_webview_class(), alloc];
                        let view: Retained<AnyObject> = msg_send![
                            alloc,
                            initWithFrame: content_rect,
                            configuration: &*cfg
                        ];
                        let _: () = msg_send![&*view, setWantsLayer: true];
                        let _: () = msg_send![&*view, setNavigationDelegate: &*delegate];
                        let _: () = msg_send![&*view, setHidden: true];
                        let _: () = msg_send![&*self.root_view, addSubview: &*view];
                        Self::load_url(&view, url);
                        self.tabs.insert(
                            *tab_id,
                            TabWebView {
                                view,
                                _delegate: delegate,
                            },
                        );
                    }
                    self.mark_content_dirty();
                }
                EngineCommand::CloseTab { tab_id } => {
                    if let Some(tab) = self.tabs.remove(tab_id) {
                        // SAFETY: Removes the closed tab's `WKWebView` from the view hierarchy.
                        unsafe {
                            let _: () = msg_send![&*tab.view, removeFromSuperview];
                        }
                    }
                    self.mark_content_dirty();
                }
                EngineCommand::SelectTab { tab_id } => {
                    self.active_tab = Some(*tab_id);
                    for (id, tab) in &self.tabs {
                        let hidden = *id != *tab_id;
                        // SAFETY: Toggles visibility of tab subviews on the main thread.
                        unsafe {
                            let _: () = msg_send![&*tab.view, setHidden: hidden];
                        }
                    }
                    self.mark_content_dirty();
                }
                EngineCommand::Navigate { tab_id, url } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        Self::load_url(&tab.view, url);
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::GoBack { tab_id } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        // SAFETY: Main-thread `WKWebView goBack`.
                        unsafe {
                            let _: *mut AnyObject = msg_send![&*tab.view, goBack];
                        }
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::GoForward { tab_id } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        // SAFETY: Main-thread `WKWebView goForward`.
                        unsafe {
                            let _: *mut AnyObject = msg_send![&*tab.view, goForward];
                        }
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::Reload { tab_id } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        // SAFETY: Main-thread `WKWebView reload`.
                        unsafe {
                            let _: *mut AnyObject = msg_send![&*tab.view, reload];
                        }
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::Stop { tab_id } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        // SAFETY: Main-thread `WKWebView stopLoading`.
                        unsafe {
                            let _: () = msg_send![&*tab.view, stopLoading];
                        }
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::SetZoom { tab_id, zoom } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        // SAFETY: Main-thread `WKWebView setPageZoom:` (macOS 11+).
                        unsafe {
                            let _: () = msg_send![&*tab.view, setPageZoom: *zoom];
                        }
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::FindInPage {
                    tab_id,
                    query,
                    backwards,
                    clear,
                } => {
                    if let Some(tab) = self.tabs.get(tab_id) {
                        let js = if *clear || query.is_empty() {
                            "window.getSelection && window.getSelection().removeAllRanges();"
                                .to_string()
                        } else {
                            format!(
                                "window.find({}, false, {}, true, false, true, false);",
                                json::escape_str(query),
                                backwards
                            )
                        };
                        Self::eval_js(&tab.view, &js);
                        self.mark_content_dirty();
                    }
                }
                EngineCommand::ChromeHeightChanged { chrome_height } => {
                    self.chrome_height = *chrome_height;
                    self.relayout();
                }
                EngineCommand::SetWindowTitle { .. } => {}
                EngineCommand::PushChromeEvent { json_payload } => {
                    let js = format!(
                        "window.waycomposeChrome && window.waycomposeChrome.dispatch({json_payload});"
                    );
                    Self::eval_js(&self.chrome_view, &js);
                    self.mark_chrome_dirty();
                }
            }
        }

        fn resize(&mut self, width: u32, height: u32, chrome_height: u32, scale: u32) {
            self.width = width;
            self.height = height;
            self.chrome_height = chrome_height;
            self.scale = scale;
            self.relayout();
        }

        fn set_modifiers(&mut self, mods: KeyModifiers) {
            self.modifiers = mods;
        }

        fn dispatch_pointer_motion(&mut self, target: PointerTarget) {
            let spec = self.mouse_state.resolve_motion(
                target,
                self.width,
                self.height,
                self.chrome_height,
                self.modifiers,
            );
            self.send_mouse_spec(spec);
            if matches!(
                spec.event_type,
                APPKIT_EVENT_LEFT_MOUSE_DRAGGED | APPKIT_EVENT_RIGHT_MOUSE_DRAGGED
            ) {
                match spec.target {
                    FocusTarget::Chrome => self.mark_chrome_dirty(),
                    FocusTarget::Content => self.mark_content_dirty(),
                }
                self.schedule_delayed_refresh(spec.target, 45);
            }
        }

        fn dispatch_pointer_button(&mut self, target: PointerTarget, button: u32, pressed: bool) {
            let Some(spec) = self.mouse_state.resolve_button(
                target,
                button,
                pressed,
                self.width,
                self.height,
                self.chrome_height,
                self.modifiers,
                std::time::Instant::now(),
            ) else {
                return;
            };
            self.send_mouse_spec(spec);
            match spec.target {
                FocusTarget::Chrome => self.mark_chrome_dirty(),
                FocusTarget::Content => self.mark_content_dirty(),
            }
            self.schedule_delayed_refresh(spec.target, 45);
        }

        fn dispatch_scroll(&mut self, target: PointerTarget, dx: f64, dy: f64) {
            let (view, x, y) = match target {
                PointerTarget::Chrome { x, y } => (&*self.chrome_view, x, y),
                PointerTarget::Content { x, y } => {
                    let Some(v) = self.active_webview() else {
                        return;
                    };
                    (v, x, y)
                }
            };
            let js = format!(
                "(function(){{var el=document.elementFromPoint({x:.1},{y:.1});while(el&&el!==document.body&&el!==document.documentElement){{var st=getComputedStyle(el);if((st.overflowY==='auto'||st.overflowY==='scroll'||st.overflowX==='auto'||st.overflowX==='scroll')&&(el.scrollHeight>el.clientHeight||el.scrollWidth>el.clientWidth)){{el.scrollBy({dx:.2},{dy:.2});return;}}el=el.parentElement;}}window.scrollBy({dx:.2},{dy:.2});}})();"
            );
            Self::eval_js(view, &js);
            match target {
                PointerTarget::Chrome { .. } => self.mark_chrome_dirty(),
                PointerTarget::Content { .. } => self.mark_content_dirty(),
            }
        }

        fn dispatch_pinch(&mut self, ratio: f64) {
            if let Some(view) = self.active_webview() {
                // SAFETY: Adjusts `WKWebView` pageZoom smoothly on main thread.
                unsafe {
                    let current: f64 = msg_send![view, pageZoom];
                    let next = (current * ratio).clamp(MIN_ZOOM, MAX_ZOOM);
                    let _: () = msg_send![view, setPageZoom: next];
                }
                self.mark_content_dirty();
            }
        }

        fn dispatch_key(
            &mut self,
            focus: FocusTarget,
            evdev_key: u32,
            pressed: bool,
            mods: KeyModifiers,
        ) {
            let view = match focus {
                FocusTarget::Chrome => &*self.chrome_view,
                FocusTarget::Content => match self.active_webview() {
                    Some(v) => v,
                    None => return,
                },
            };
            let (mac_code, chars) = evdev_to_macos_key(evdev_key, mods.shift);
            let ns_chars = NSString::from_str(&chars);
            let flags = key_modifiers_to_appkit_flags(mods);
            let ev_type: usize = if pressed { 10 } else { 11 }; // NSKeyDown / NSKeyUp
            let timestamp = appkit_uptime();
            // SAFETY: Synthesizes an `NSEvent` key event and delivers it to the focused `WKWebView`.
            unsafe {
                let win_num: isize = msg_send![&*self.window, windowNumber];
                let ev: *mut AnyObject = msg_send![
                    objc2::class!(NSEvent),
                    keyEventWithType: ev_type,
                    location: NSPoint::new(0.0, 0.0),
                    modifierFlags: flags,
                    timestamp: timestamp,
                    windowNumber: win_num,
                    context: null_mut::<AnyObject>(),
                    characters: &*ns_chars,
                    charactersIgnoringModifiers: &*ns_chars,
                    isARepeat: false,
                    keyCode: mac_code
                ];
                if !ev.is_null() {
                    if pressed {
                        let _: () = msg_send![view, keyDown: ev];
                    } else {
                        let _: () = msg_send![view, keyUp: ev];
                    }
                }
            }
            match focus {
                FocusTarget::Chrome => self.mark_chrome_dirty(),
                FocusTarget::Content => self.mark_content_dirty(),
            }
            self.schedule_delayed_refresh(focus, 45);
        }

        fn drain_events(&mut self) -> Vec<EngineEvent> {
            let mut out = Vec::new();
            while let Ok(ev) = self.rx.try_recv() {
                if matches!(ev, EngineEvent::FrameReady) {
                    *self.composite_dirty.borrow_mut() = true;
                    if let Ok(mut chrome) = self.chrome_plane.lock()
                        && chrome.pixels.is_empty()
                    {
                        chrome.dirty = true;
                    }
                } else if let EngineEvent::RefreshPlane(target) = ev {
                    match target {
                        FocusTarget::Chrome => self.mark_chrome_dirty(),
                        FocusTarget::Content => self.mark_content_dirty(),
                    }
                } else if matches!(ev, EngineEvent::PageState { .. }) {
                    self.mark_both_dirty();
                }
                out.push(ev);
            }
            self.schedule_snapshot_chrome();
            self.schedule_snapshot_content();
            out
        }

        fn is_dirty(&self) -> bool {
            *self.composite_dirty.borrow()
        }

        fn composite_argb(
            &mut self,
            out_argb: &mut [u8],
            pixel_width: u32,
            pixel_height: u32,
            chrome_height_logical: u32,
            scale: u32,
        ) -> bool {
            let expected = (pixel_width as usize)
                .saturating_mul(pixel_height as usize)
                .saturating_mul(4);
            if out_argb.len() < expected {
                return false;
            }
            // Clear to dark opaque background before blitting planes.
            for px in out_argb[..expected].chunks_exact_mut(4) {
                px.copy_from_slice(&[0x19, 0x14, 0x11, 0xff]);
            }

            let chrome_px = chrome_height_logical
                .saturating_mul(scale)
                .min(pixel_height);
            let dst_stride = (pixel_width as usize) * 4;

            if let Ok(chrome) = self.chrome_plane.lock()
                && !chrome.pixels.is_empty()
            {
                let copy_w = (chrome.width.min(pixel_width) as usize) * 4;
                let copy_h = chrome.height.min(chrome_px) as usize;
                let src_stride = (chrome.width as usize) * 4;
                for y in 0..copy_h {
                    let src_off = y * src_stride;
                    let dst_off = y * dst_stride;
                    if src_off + copy_w <= chrome.pixels.len()
                        && dst_off + copy_w <= out_argb.len()
                    {
                        out_argb[dst_off..dst_off + copy_w]
                            .copy_from_slice(&chrome.pixels[src_off..src_off + copy_w]);
                    }
                }
            }

            if let Ok(content) = self.content_plane.lock()
                && !content.pixels.is_empty()
            {
                let avail_h = pixel_height.saturating_sub(chrome_px);
                let copy_w = (content.width.min(pixel_width) as usize) * 4;
                let copy_h = content.height.min(avail_h) as usize;
                let src_stride = (content.width as usize) * 4;
                for y in 0..copy_h {
                    let src_off = y * src_stride;
                    let dst_off = (chrome_px as usize + y) * dst_stride;
                    if src_off + copy_w <= content.pixels.len()
                        && dst_off + copy_w <= out_argb.len()
                    {
                        out_argb[dst_off..dst_off + copy_w]
                            .copy_from_slice(&content.pixels[src_off..src_off + copy_w]);
                    }
                }
            }

            *self.composite_dirty.borrow_mut() = false;
            true
        }
    }
}

// ------------------------------------------------------------ Event Loop ---

fn apply_commands(
    cmds: Vec<EngineCommand>,
    wl: &mut wayland::WaylandClient,
    engine: &mut dyn BrowserEngine,
    controller: &BrowserController,
) -> io::Result<()> {
    for cmd in cmds {
        match &cmd {
            EngineCommand::SetWindowTitle { title } => {
                wl.set_title(title)?;
            }
            EngineCommand::ChromeHeightChanged { chrome_height } => {
                engine.resize(wl.width(), wl.height(), *chrome_height, wl.scale());
            }
            _ => {
                engine.apply_command(&cmd);
            }
        }
    }
    let _ = controller;
    Ok(())
}

fn process_wayland_events(
    events: Vec<wayland::WaylandEvent>,
    wl: &mut wayland::WaylandClient,
    controller: &mut BrowserController,
    engine: &mut dyn BrowserEngine,
) -> io::Result<bool> {
    for ev in events {
        match ev {
            wayland::WaylandEvent::Configured {
                width,
                height,
                scale,
            } => {
                engine.resize(width, height, controller.chrome_height, scale);
            }
            wayland::WaylandEvent::CloseRequested => return Ok(false),
            wayland::WaylandEvent::FrameDone | wayland::WaylandEvent::BufferReleased => {}
            wayland::WaylandEvent::PointerMotion { x, y } => {
                engine.set_modifiers(wl.modifiers());
                let target =
                    hit_test_pointer(x, y, wl.width(), wl.height(), controller.chrome_height);
                engine.dispatch_pointer_motion(target);
            }
            wayland::WaylandEvent::PointerButton {
                button,
                pressed,
                x,
                y,
            } => {
                engine.set_modifiers(wl.modifiers());
                let target =
                    hit_test_pointer(x, y, wl.width(), wl.height(), controller.chrome_height);
                if pressed {
                    controller.focus = match target {
                        PointerTarget::Chrome { .. } => FocusTarget::Chrome,
                        PointerTarget::Content { .. } => FocusTarget::Content,
                    };
                }
                engine.dispatch_pointer_button(target, button, pressed);
            }
            wayland::WaylandEvent::PointerScroll { dx, dy, x, y } => {
                let target =
                    hit_test_pointer(x, y, wl.width(), wl.height(), controller.chrome_height);
                engine.dispatch_scroll(target, dx, dy);
            }
            wayland::WaylandEvent::PinchScale { scale } => {
                engine.dispatch_pinch(scale);
            }
            wayland::WaylandEvent::Key {
                evdev_key,
                pressed,
                mods,
            } => {
                if pressed
                    && let Some(cmds) = controller.handle_keyboard_shortcut(evdev_key, mods)
                {
                    apply_commands(cmds, wl, engine, controller)?;
                    continue;
                }
                engine.dispatch_key(controller.focus, evdev_key, pressed, mods);
            }
            wayland::WaylandEvent::ProtocolError { message } => {
                return Err(io::Error::other(format!(
                    "wayland protocol error: {message}"
                )));
            }
        }
    }
    Ok(true)
}

fn process_engine_events(
    wl: &mut wayland::WaylandClient,
    controller: &mut BrowserController,
    engine: &mut dyn BrowserEngine,
) -> io::Result<()> {
    for ev in engine.drain_events() {
        match ev {
            EngineEvent::ChromeMessage(raw_json) => {
                let cmds = controller.handle_chrome_message(&raw_json);
                apply_commands(cmds, wl, engine, controller)?;
            }
            EngineEvent::PageState {
                tab_id,
                url,
                title,
                loading,
                nav_caps,
            } => {
                let cmds = controller.on_page_state_update(tab_id, url, title, loading, nav_caps);
                apply_commands(cmds, wl, engine, controller)?;
            }
            EngineEvent::FrameReady | EngineEvent::RefreshPlane(_) => {}
        }
    }
    Ok(())
}

fn maybe_present(
    wl: &mut wayland::WaylandClient,
    controller: &BrowserController,
    engine: &mut dyn BrowserEngine,
) -> io::Result<()> {
    if !wl.is_configured() {
        return Ok(());
    }
    let must_commit_configure = wl.needs_configure_commit();
    if !must_commit_configure && (!engine.is_dirty() || wl.frame_pending()) {
        return Ok(());
    }
    let chrome_h = controller.chrome_height;
    let _ = wl.present_shm(true, |buf, pw, ph, scale| {
        engine.composite_argb(buf, pw, ph, chrome_h, scale)
    })?;
    Ok(())
}

fn connect_wayland_with_retry(
    socket_path: &Path,
    width: u32,
    height: u32,
    scale: u32,
) -> io::Result<wayland::WaylandClient> {
    let mut last_err = None;
    for attempt in 0..10u32 {
        match wayland::WaylandClient::connect(socket_path, width, height, scale) {
            Ok(client) => return Ok(client),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) && attempt < 9 =>
            {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "failed to connect to wayland compositor",
        )
    }))
}

fn run(cfg: CliConfig) -> io::Result<()> {
    let wayland_display = env::var("WAYLAND_DISPLAY").ok();
    let xdg_runtime = env::var("XDG_RUNTIME_DIR").ok();
    let host_gnome = env::var("WC_HOST_GNOME_SOCKET").ok();
    let host_kwin = env::var("WC_HOST_KWIN_SOCKET").ok();
    let host_cosmic = env::var("WC_HOST_COSMIC_SOCKET").ok();
    let home = env::var("HOME").ok();
    let host_sockets = [
        host_gnome.as_deref(),
        host_kwin.as_deref(),
        host_cosmic.as_deref(),
    ];
    let socket_path = resolve_wayland_socket_with_env(
        cfg.wayland_socket.as_deref(),
        wayland_display.as_deref(),
        xdg_runtime.as_deref(),
        &host_sockets,
        home.as_deref(),
        wc_unix_ipc::current_euid(),
    );

    let mut wl = connect_wayland_with_retry(&socket_path, cfg.width, cfg.height, cfg.scale)?;
    wl.set_nonblocking(true)?;

    let store = PersistenceStore::new(cfg.data_dir.clone());
    let (mut controller, init_cmds) =
        BrowserController::new(cfg.initial_url, cfg.search_engine, Some(store));

    #[cfg(target_os = "macos")]
    {
        let mut engine = macos_webkit::MacOsWebKitEngine::new(
            cfg.width,
            cfg.height,
            controller.chrome_height,
            cfg.scale,
        )?;
        apply_commands(init_cmds, &mut wl, &mut engine, &controller)?;
        let rl_source = macos_webkit::WaylandRunLoopSource::attach(wl.raw_fd())?;

        loop {
            let wl_events = wl.dispatch_nonblocking()?;
            if !process_wayland_events(wl_events, &mut wl, &mut controller, &mut engine)? {
                break;
            }
            process_engine_events(&mut wl, &mut controller, &mut engine)?;
            maybe_present(&mut wl, &controller, &mut engine)?;

            rl_source.rearm_read();
            // Pure event-driven wait on CFRunLoop + Wayland socket fd (0.0% idle CPU).
            rl_source.wait_once(3600.0);
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let mut engine = mock_engine::MockBrowserEngine::new(
            cfg.width,
            cfg.height,
            controller.chrome_height,
            cfg.scale,
        );
        apply_commands(init_cmds, &mut wl, &mut engine, &controller)?;

        loop {
            let wl_events = wl.dispatch_nonblocking()?;
            if !process_wayland_events(wl_events, &mut wl, &mut controller, &mut engine)? {
                break;
            }
            process_engine_events(&mut wl, &mut controller, &mut engine)?;
            maybe_present(&mut wl, &controller, &mut engine)?;

            // Pure event-driven poll(2) with infinite timeout when idle (0.0% idle CPU).
            let mut entries = [wc_unix_ipc::PollEntry::new(wl.as_fd(), libc::POLLIN)];
            let _ = wc_unix_ipc::poll_fds(&mut entries, -1)?;
        }
    }

    Ok(())
}

fn main() {
    let cfg = match parse_cli(env::args().skip(1)) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    if let Err(err) = run(cfg) {
        eprintln!("wc-webkit-browser: {err}");
        std::process::exit(1);
    }
}

// ------------------------------------------------------------------ Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn url_normalization_and_search_detection() {
        assert_eq!(
            normalize_url_or_search("example.com", SearchEngine::DuckDuckGo),
            "https://example.com"
        );
        assert_eq!(
            normalize_url_or_search("example.com/docs/intro", SearchEngine::DuckDuckGo),
            "https://example.com/docs/intro"
        );
        assert_eq!(
            normalize_url_or_search("https://webkit.org", SearchEngine::DuckDuckGo),
            "https://webkit.org"
        );
        assert_eq!(
            normalize_url_or_search("http://internal.lan", SearchEngine::DuckDuckGo),
            "http://internal.lan"
        );
        assert_eq!(
            normalize_url_or_search("localhost:8080/api", SearchEngine::DuckDuckGo),
            "http://localhost:8080/api"
        );
        assert_eq!(
            normalize_url_or_search("127.0.0.1:3000", SearchEngine::DuckDuckGo),
            "http://127.0.0.1:3000"
        );
        assert_eq!(
            normalize_url_or_search("hello world", SearchEngine::DuckDuckGo),
            "https://duckduckgo.com/?q=hello+world"
        );
        assert_eq!(
            normalize_url_or_search("rust wayland", SearchEngine::Google),
            "https://www.google.com/search?q=rust+wayland"
        );
        assert_eq!(
            normalize_url_or_search("   ", SearchEngine::DuckDuckGo),
            "about:blank"
        );
    }

    #[test]
    fn pointer_hit_testing_and_coordinate_clamping() {
        // Inside chrome strip (y < 76)
        assert_eq!(
            hit_test_pointer(120.5, 40.0, 1280, 800, 76),
            PointerTarget::Chrome { x: 120.5, y: 40.0 }
        );
        // Exact boundary y == chrome_height routes to content at y = 0
        assert_eq!(
            hit_test_pointer(50.0, 76.0, 1280, 800, 76),
            PointerTarget::Content { x: 50.0, y: 0.0 }
        );
        // Below chrome translates Y by -chrome_height
        assert_eq!(
            hit_test_pointer(300.0, 276.0, 1280, 800, 76),
            PointerTarget::Content { x: 300.0, y: 200.0 }
        );
        // Negative / out-of-bounds coordinates clamp safely
        assert_eq!(
            hit_test_pointer(-15.0, -5.0, 1280, 800, 76),
            PointerTarget::Chrome { x: 0.0, y: 0.0 }
        );
        assert_eq!(
            hit_test_pointer(5000.0, 4000.0, 1280, 800, 76),
            PointerTarget::Content {
                x: 1279.0,
                y: 799.0 - 76.0
            }
        );
        // Expanded chrome height (e.g. find bar open: 76 + 38 = 114)
        assert_eq!(
            hit_test_pointer(100.0, 100.0, 1280, 800, 114),
            PointerTarget::Chrome { x: 100.0, y: 100.0 }
        );
        assert_eq!(
            hit_test_pointer(100.0, 150.0, 1280, 800, 114),
            PointerTarget::Content { x: 100.0, y: 36.0 }
        );
    }

    #[test]
    fn browser_controller_tabs_navigation_zoom_and_persistence() {
        let tmp_dir = env::temp_dir().join(format!(
            "wc-webkit-browser-test-{}-{}",
            std::process::id(),
            unix_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store = PersistenceStore::new(tmp_dir.clone());

        let (mut ctrl, init_cmds) = BrowserController::new(
            "https://duckduckgo.com".to_string(),
            SearchEngine::DuckDuckGo,
            Some(store.clone()),
        );
        assert_eq!(ctrl.tabs.len(), 1);
        assert_eq!(ctrl.active_tab_id, 1);
        assert!(init_cmds
            .iter()
            .any(|c| matches!(c, EngineCommand::CreateTab { tab_id: 1, .. })));

        // Open second tab via chrome bridge JSON
        let cmds = ctrl.handle_chrome_message(r#"{"type":"new_tab","url":"example.com"}"#);
        assert_eq!(ctrl.tabs.len(), 2);
        assert_eq!(ctrl.active_tab_id, 2);
        assert_eq!(ctrl.active_tab().unwrap().url, "https://example.com");
        assert!(cmds.iter().any(|c| matches!(
            c,
            EngineCommand::CreateTab { tab_id: 2, url } if url == "https://example.com"
        )));

        // Navigate active tab with search query
        let cmds = ctrl.handle_chrome_message(r#"{"type":"navigate","url":"waycompose browser"}"#);
        assert_eq!(
            ctrl.active_tab().unwrap().url,
            "https://duckduckgo.com/?q=waycompose+browser"
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            EngineCommand::Navigate { tab_id: 2, url }
                if url == "https://duckduckgo.com/?q=waycompose+browser"
        )));

        // Toggle bookmark -> adds and persists with 0600 mode
        let _ = ctrl.handle_chrome_message(r#"{"type":"toggle_bookmark"}"#);
        assert_eq!(ctrl.bookmarks.len(), 1);
        let bm_meta = fs::metadata(store.bookmarks_path()).unwrap();
        assert_eq!(bm_meta.permissions().mode() & 0o777, 0o600);

        // Reload persistence into a fresh controller and verify bookmarks + history survive
        let (ctrl_reloaded, _) = BrowserController::new(
            "about:blank".to_string(),
            SearchEngine::DuckDuckGo,
            Some(store.clone()),
        );
        assert_eq!(ctrl_reloaded.bookmarks.len(), 1);
        assert_eq!(
            ctrl_reloaded.bookmarks[0].url,
            "https://duckduckgo.com/?q=waycompose+browser"
        );
        assert!(!ctrl_reloaded.history.is_empty());

        // Toggle bookmark again removes it
        let _ = ctrl.handle_chrome_message(r#"{"type":"toggle_bookmark"}"#);
        assert!(ctrl.bookmarks.is_empty());

        // Zoom in / out / reset / clamp
        let cmds = ctrl.handle_chrome_message(r#"{"type":"zoom","action":"in"}"#);
        assert!((ctrl.active_tab().unwrap().zoom - 1.1).abs() < 1e-6);
        assert!(cmds
            .iter()
            .any(|c| matches!(c, EngineCommand::SetZoom { tab_id: 2, .. })));
        let _ = ctrl.handle_chrome_message(r#"{"type":"zoom","action":"set","value":99.0}"#);
        assert!((ctrl.active_tab().unwrap().zoom - MAX_ZOOM).abs() < 1e-6);
        let _ = ctrl.handle_chrome_message(r#"{"type":"zoom","action":"reset"}"#);
        assert!((ctrl.active_tab().unwrap().zoom - 1.0).abs() < 1e-6);

        // Back / forward / reload / find / reorder / switch / close
        let cmds = ctrl.handle_chrome_message(r#"{"type":"back"}"#);
        assert!(cmds
            .iter()
            .any(|c| matches!(c, EngineCommand::GoBack { tab_id: 2 })));
        let cmds = ctrl.handle_chrome_message(r#"{"type":"forward"}"#);
        assert!(cmds
            .iter()
            .any(|c| matches!(c, EngineCommand::GoForward { tab_id: 2 })));
        let cmds = ctrl.handle_chrome_message(r#"{"type":"find","query":"webkit","backwards":true}"#);
        assert!(cmds.iter().any(|c| matches!(
            c,
            EngineCommand::FindInPage { tab_id: 2, query, backwards: true, clear: false }
                if query == "webkit"
        )));

        // Reorder tabs (move tab 2 before tab 1)
        let _ = ctrl.handle_chrome_message(r#"{"type":"reorder_tab","tabId":2,"targetTabId":1}"#);
        assert_eq!(ctrl.tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![2, 1]);

        // Switch back to tab 1
        let _ = ctrl.handle_chrome_message(r#"{"type":"select_tab","tabId":1}"#);
        assert_eq!(ctrl.active_tab_id, 1);

        // Close both tabs -> closing the last tab automatically spawns a fresh blank tab
        let _ = ctrl.handle_chrome_message(r#"{"type":"close_tab","tabId":1}"#);
        assert_eq!(ctrl.tabs.len(), 1);
        assert_eq!(ctrl.active_tab_id, 2);
        let _ = ctrl.handle_chrome_message(r#"{"type":"close_tab","tabId":2}"#);
        assert_eq!(ctrl.tabs.len(), 1);
        assert_eq!(ctrl.active_tab().unwrap().url, "about:blank");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn keyboard_shortcuts_work_across_tabs_and_chrome() {
        let (mut ctrl, _) = BrowserController::new(
            "https://duckduckgo.com".to_string(),
            SearchEngine::DuckDuckGo,
            None,
        );
        let ctrl_mod = KeyModifiers {
            ctrl: true,
            ..KeyModifiers::default()
        };
        let alt_mod = KeyModifiers {
            alt: true,
            ..KeyModifiers::default()
        };

        // Ctrl+T creates tab 2 and focuses chrome omnibox
        let cmds = ctrl.handle_keyboard_shortcut(20, ctrl_mod).unwrap();
        assert_eq!(ctrl.tabs.len(), 2);
        assert_eq!(ctrl.active_tab_id, 2);
        assert_eq!(ctrl.focus, FocusTarget::Chrome);
        assert!(cmds.iter().any(|c| matches!(
            c,
            EngineCommand::PushChromeEvent { json_payload } if json_payload.contains("focus_omnibox")
        )));

        // Ctrl+Tab cycles back to tab 1
        let _ = ctrl.handle_keyboard_shortcut(15, ctrl_mod).unwrap();
        assert_eq!(ctrl.active_tab_id, 1);

        // Ctrl+2 switches directly to tab 2
        let _ = ctrl.handle_keyboard_shortcut(3, ctrl_mod).unwrap();
        assert_eq!(ctrl.active_tab_id, 2);

        // Alt+Left triggers GoBack
        let cmds = ctrl.handle_keyboard_shortcut(105, alt_mod).unwrap();
        assert!(cmds
            .iter()
            .any(|c| matches!(c, EngineCommand::GoBack { tab_id: 2 })));

        // Plain typing key (KEY_A = 30, no modifiers) is NOT consumed as a shortcut
        assert!(ctrl
            .handle_keyboard_shortcut(30, KeyModifiers::default())
            .is_none());
    }

    #[test]
    fn embedded_chrome_html_contains_all_required_bridge_handlers() {
        assert!(CHROME_HTML.starts_with("<!DOCTYPE html>"));
        assert!(CHROME_HTML.contains("window.webkit.messageHandlers.waycomposeBrowser.postMessage"));
        assert!(CHROME_HTML.contains("window.waycomposeChrome"));
        assert!(CHROME_HTML.contains("prefers-color-scheme: dark"));

        for action in [
            "new_tab",
            "close_tab",
            "select_tab",
            "navigate",
            "back",
            "forward",
            "reload",
            "stop",
            "zoom",
            "find",
            "toggle_bookmark",
            "open_history",
            "chrome_resize",
        ] {
            assert!(
                CHROME_HTML.contains(&format!("\"{action}\"")),
                "chrome HTML missing outbound action {action}"
            );
        }

        for event in [
            "tabs_changed",
            "url_changed",
            "title_changed",
            "loading_changed",
            "can_go_back_forward",
            "bookmarks_changed",
            "history_changed",
        ] {
            assert!(
                CHROME_HTML.contains(&format!("\"{event}\"")),
                "chrome HTML missing inbound event {event}"
            );
        }
    }

    // Helper for mock in-process Wayland compositor server in tests.
    fn server_send_msg(sock: &UnixStream, obj: u32, opcode: u16, payload: &[u8]) {
        let mut w = wayland::WireWriter::new();
        for chunk in payload.chunks_exact(4) {
            w.put_u32(u32::from_le_bytes(chunk.try_into().unwrap()));
        }
        let frame = w.finish(obj, opcode).unwrap();
        let _ = wc_unix_ipc::send_with_fds(sock.as_fd(), &frame, &[]).unwrap();
    }

    fn server_send_global(sock: &UnixStream, reg_id: u32, name: u32, iface: &str, ver: u32) {
        let mut w = wayland::WireWriter::new();
        w.put_u32(name);
        w.put_string(iface);
        w.put_u32(ver);
        let frame = w
            .finish(reg_id, wayland::opcodes::WL_REGISTRY_EVT_GLOBAL)
            .unwrap();
        let _ = wc_unix_ipc::send_with_fds(sock.as_fd(), &frame, &[]).unwrap();
    }

    fn server_read_msg(sock: &UnixStream) -> (u32, u16, Vec<u8>, Vec<OwnedFd>) {
        let mut buf = [0u8; 4096];
        let mut acc = Vec::new();
        let mut all_fds = Vec::new();
        while acc.len() < 8 {
            let (n, fds) = wc_unix_ipc::recv_with_fds(sock.as_fd(), &mut buf, 8).unwrap();
            assert!(n > 0);
            acc.extend_from_slice(&buf[..n]);
            all_fds.extend(fds);
        }
        let obj = u32::from_le_bytes(acc[0..4].try_into().unwrap());
        let word1 = u32::from_le_bytes(acc[4..8].try_into().unwrap());
        let size = (word1 >> 16) as usize;
        let opcode = (word1 & 0xFFFF) as u16;
        while acc.len() < size {
            let (n, fds) = wc_unix_ipc::recv_with_fds(sock.as_fd(), &mut buf, 8).unwrap();
            assert!(n > 0);
            acc.extend_from_slice(&buf[..n]);
            all_fds.extend(fds);
        }
        (obj, opcode, acc[8..size].to_vec(), all_fds)
    }

    #[test]
    fn wayland_handshake_configure_resize_and_shm_commit() {
        let (client_sock, server_sock) = UnixStream::pair().unwrap();

        let server = std::thread::spawn(move || {
            // Read client's get_registry(id=2) and sync(id=3) burst
            let mut rx = Vec::new();
            let mut fds = Vec::new();
            let mut buf = [0u8; 4096];
            while rx.len() < 24 {
                let (n, rfds) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 8).unwrap();
                rx.extend_from_slice(&buf[..n]);
                fds.extend(rfds);
            }
            assert_eq!(u32::from_le_bytes(rx[0..4].try_into().unwrap()), 1);
            assert_eq!(
                u32::from_le_bytes(rx[4..8].try_into().unwrap()) & 0xFFFF,
                u32::from(wayland::opcodes::WL_DISPLAY_GET_REGISTRY)
            );
            let reg_id = u32::from_le_bytes(rx[8..12].try_into().unwrap());
            let sync_id = u32::from_le_bytes(rx[20..24].try_into().unwrap());

            // Advertise globals (compositor, shm, xdg_wm_base, decoration, seat, dmabuf)
            server_send_global(&server_sock, reg_id, 1, "wl_compositor", 4);
            server_send_global(&server_sock, reg_id, 2, "wl_shm", 1);
            server_send_global(&server_sock, reg_id, 3, "xdg_wm_base", 2);
            server_send_global(&server_sock, reg_id, 4, "zxdg_decoration_manager_v1", 1);
            server_send_global(&server_sock, reg_id, 5, "zwp_linux_dmabuf_v1", 3);
            server_send_global(&server_sock, reg_id, 6, "wl_seat", 5);
            server_send_msg(
                &server_sock,
                sync_id,
                wayland::opcodes::WL_CALLBACK_EVT_DONE,
                &0u32.to_le_bytes(),
            );

            // Drain client's bind + surface + xdg_surface + xdg_toplevel + decoration + commit
            let mut xdg_surface_id = 0u32;
            let mut xdg_toplevel_id = 0u32;
            let mut surface_id = 0u32;
            let mut saw_app_id = false;
            let mut saw_ssd = false;

            let mut stream_buf = Vec::new();
            let mut stream_fds = Vec::new();
            let mut saw_initial_commit = false;
            while !saw_initial_commit {
                let (n, rfds) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 16).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                stream_fds.extend(rfds);
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);

                    if obj == 4 && op == wayland::opcodes::WL_COMPOSITOR_CREATE_SURFACE {
                        surface_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == 6 && op == wayland::opcodes::XDG_WM_BASE_GET_XDG_SURFACE {
                        xdg_surface_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == xdg_surface_id
                        && op == wayland::opcodes::XDG_SURFACE_GET_TOPLEVEL
                    {
                        xdg_toplevel_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == xdg_toplevel_id
                        && op == wayland::opcodes::XDG_TOPLEVEL_SET_APP_ID
                    {
                        let mut r = wayland::WireReader::new(&payload);
                        if r.get_string().unwrap() == APP_ID {
                            saw_app_id = true;
                        }
                    } else if op == wayland::opcodes::ZXDG_TOPLEVEL_DECORATION_SET_MODE
                        && u32::from_le_bytes(payload[0..4].try_into().unwrap())
                            == wayland::opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
                    {
                        saw_ssd = true;
                    } else if obj == surface_id && op == wayland::opcodes::WL_SURFACE_COMMIT {
                        saw_initial_commit = true;
                    }
                }
            }
            assert!(saw_app_id, "client must set org.waycompose.WebKitBrowser app_id");
            assert!(saw_ssd, "client must request server-side decorations");

            // Send xdg_toplevel.configure(960, 640, []) + xdg_surface.configure(serial=42)
            let mut cw = wayland::WireWriter::new();
            cw.put_i32(960);
            cw.put_i32(640);
            cw.put_u32(0); // empty states array
            let cframe = cw
                .finish(xdg_toplevel_id, wayland::opcodes::XDG_TOPLEVEL_EVT_CONFIGURE)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &cframe, &[]).unwrap();
            server_send_msg(
                &server_sock,
                xdg_surface_id,
                wayland::opcodes::XDG_SURFACE_EVT_CONFIGURE,
                &42u32.to_le_bytes(),
            );

            // Expect ack_configure(42), wl_shm.create_pool (2 slots with fds!), attach + commit!
            let mut saw_ack = false;
            let mut shm_fds_received = 0usize;
            let mut saw_attach = false;
            let mut saw_frame_commit = false;
            while !(saw_ack && shm_fds_received >= 2 && saw_attach && saw_frame_commit) {
                let (n, rfds) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 16).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                shm_fds_received += rfds.len();
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);

                    if obj == xdg_surface_id
                        && op == wayland::opcodes::XDG_SURFACE_ACK_CONFIGURE
                        && u32::from_le_bytes(payload[0..4].try_into().unwrap()) == 42
                    {
                        saw_ack = true;
                    } else if obj == surface_id && op == wayland::opcodes::WL_SURFACE_ATTACH {
                        saw_attach = true;
                    } else if obj == surface_id
                        && op == wayland::opcodes::WL_SURFACE_COMMIT
                        && saw_attach
                    {
                        saw_frame_commit = true;
                    }
                }
            }
            assert!(saw_ack);
            assert_eq!(shm_fds_received, 2);
            assert!(saw_attach);
            assert!(saw_frame_commit);
            let _ = server_read_msg; // keep helper referenced
        });

        let mut wl = wayland::WaylandClient::from_stream(client_sock, 1280, 800, 1).unwrap();
        assert!(wl.has_dmabuf());
        wl.set_nonblocking(true).unwrap();

        // Wait until configure event arrives (toplevel.configure + surface.configure may arrive in separate reads)
        let mut saw_configured = false;
        for _ in 0..10 {
            let mut entries = [wc_unix_ipc::PollEntry::new(wl.as_fd(), libc::POLLIN)];
            if wc_unix_ipc::poll_fds(&mut entries, 500).unwrap() == 0 {
                break;
            }
            let events = wl.dispatch_nonblocking().unwrap();
            if events.iter().any(|e| matches!(
                e,
                wayland::WaylandEvent::Configured {
                    width: 960,
                    height: 640,
                    scale: 1
                }
            )) {
                saw_configured = true;
                break;
            }
        }
        assert!(saw_configured, "expected Configured(960x640, scale=1)");
        assert_eq!(wl.width(), 960);
        assert_eq!(wl.height(), 640);

        let mut engine = mock_engine::MockBrowserEngine::new(960, 640, DEFAULT_CHROME_HEIGHT, 1);
        let committed = wl
            .present_shm(true, |buf, pw, ph, scale| {
                engine.composite_argb(buf, pw, ph, DEFAULT_CHROME_HEIGHT, scale)
            })
            .unwrap();
        assert!(committed);

        server.join().unwrap();
    }

    #[test]
    fn mock_engine_history_navigation_and_argb_compositing() {
        let mut engine = mock_engine::MockBrowserEngine::new(320, 240, 76, 1);
        engine.apply_command(&EngineCommand::CreateTab {
            tab_id: 1,
            url: "https://duckduckgo.com".to_string(),
        });
        engine.apply_command(&EngineCommand::SelectTab { tab_id: 1 });
        let _ = engine.drain_events();

        engine.apply_command(&EngineCommand::Navigate {
            tab_id: 1,
            url: "https://webkit.org".to_string(),
        });
        let evs = engine.drain_events();
        assert!(evs.iter().any(|e| matches!(
            e,
            EngineEvent::PageState {
                tab_id: 1,
                url: Some(u),
                nav_caps: Some((true, false)),
                ..
            } if u == "https://webkit.org"
        )));

        engine.apply_command(&EngineCommand::GoBack { tab_id: 1 });
        let evs = engine.drain_events();
        assert!(evs.iter().any(|e| matches!(
            e,
            EngineEvent::PageState {
                tab_id: 1,
                url: Some(u),
                nav_caps: Some((false, true)),
                ..
            } if u == "https://duckduckgo.com"
        )));

        let mut buf = vec![0u8; 320 * 240 * 4];
        assert!(engine.composite_argb(&mut buf, 320, 240, 76, 1));
        assert!(!engine.is_dirty());
        // Row 0 = tab strip, row 50 = toolbar, row 100 = content
        assert_eq!(&buf[0..4], &[0x1d, 0x18, 0x16, 0xff]);
        assert_eq!(&buf[50 * 320 * 4..50 * 320 * 4 + 4], &[0x2a, 0x23, 0x20, 0xff]);
        assert_eq!(
            &buf[100 * 320 * 4..100 * 320 * 4 + 4],
            &[0x19, 0x14, 0x11, 0xff]
        );
    }

    #[test]
    fn wayland_seat_pointer_scroll_pinch_keyboard_and_buffer_release() {
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut rx = Vec::new();
            let mut buf = [0u8; 4096];
            while rx.len() < 24 {
                let (n, _) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 8).unwrap();
                rx.extend_from_slice(&buf[..n]);
            }
            let reg_id = u32::from_le_bytes(rx[8..12].try_into().unwrap());
            let sync_id = u32::from_le_bytes(rx[20..24].try_into().unwrap());

            server_send_global(&server_sock, reg_id, 1, "wl_compositor", 4);
            server_send_global(&server_sock, reg_id, 2, "wl_shm", 1);
            server_send_global(&server_sock, reg_id, 3, "xdg_wm_base", 2);
            server_send_global(&server_sock, reg_id, 4, "zwp_pointer_gestures_v1", 2);
            server_send_global(&server_sock, reg_id, 5, "wl_seat", 5);
            server_send_msg(
                &server_sock,
                sync_id,
                wayland::opcodes::WL_CALLBACK_EVT_DONE,
                &0u32.to_le_bytes(),
            );

            // Track bound seat, pointer, keyboard, pinch ids
            let mut seat_id = 0u32;
            let mut pg_id = 0u32;
            let mut surface_id = 0u32;
            let mut xdg_surface_id = 0u32;
            let mut xdg_toplevel_id = 0u32;
            let mut stream_buf = Vec::new();
            let mut saw_commit = false;
            while !saw_commit {
                let (n, _) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 16).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);
                    if obj == reg_id && op == wayland::opcodes::WL_REGISTRY_BIND {
                        let mut r = wayland::WireReader::new(&payload);
                        let _name = r.get_u32().unwrap();
                        let iface = r.get_string().unwrap();
                        let _ver = r.get_u32().unwrap();
                        let new_id = r.get_u32().unwrap();
                        if iface == "wl_seat" {
                            seat_id = new_id;
                        } else if iface == "zwp_pointer_gestures_v1" {
                            pg_id = new_id;
                        }
                    } else if op == wayland::opcodes::WL_COMPOSITOR_CREATE_SURFACE && surface_id == 0
                    {
                        surface_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if op == wayland::opcodes::XDG_WM_BASE_GET_XDG_SURFACE
                        && xdg_surface_id == 0
                    {
                        xdg_surface_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == xdg_surface_id
                        && op == wayland::opcodes::XDG_SURFACE_GET_TOPLEVEL
                    {
                        xdg_toplevel_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == surface_id && op == wayland::opcodes::WL_SURFACE_COMMIT {
                        saw_commit = true;
                    }
                }
            }
            assert!(seat_id != 0 && pg_id != 0 && xdg_toplevel_id != 0);

            // Advertise pointer + keyboard capabilities on wl_seat
            let caps = wayland::opcodes::WL_SEAT_CAP_POINTER
                | wayland::opcodes::WL_SEAT_CAP_KEYBOARD;
            server_send_msg(
                &server_sock,
                seat_id,
                wayland::opcodes::WL_SEAT_EVT_CAPABILITIES,
                &caps.to_le_bytes(),
            );

            // Wait for get_pointer, get_pinch_gesture, get_keyboard
            let mut pointer_id = 0u32;
            let mut pinch_id = 0u32;
            let mut keyboard_id = 0u32;
            while pointer_id == 0 || pinch_id == 0 || keyboard_id == 0 {
                let (n, _) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 16).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);
                    if obj == seat_id && op == wayland::opcodes::WL_SEAT_GET_POINTER {
                        pointer_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == seat_id && op == wayland::opcodes::WL_SEAT_GET_KEYBOARD {
                        keyboard_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == pg_id
                        && op == wayland::opcodes::ZWP_POINTER_GESTURES_GET_PINCH_GESTURE
                    {
                        pinch_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    }
                }
            }

            // Send keymap event WITH an attached shm fd to verify fd draining
            let km_fd = wc_unix_ipc::create_private_shm("test-keymap", 16).unwrap();
            let mut km = wayland::WireWriter::new();
            km.put_u32(1); // xkb_v1
            km.put_u32(16); // size
            let km_frame = km
                .finish(keyboard_id, wayland::opcodes::WL_KEYBOARD_EVT_KEYMAP)
                .unwrap();
            let _ =
                wc_unix_ipc::send_with_fds(server_sock.as_fd(), &km_frame, &[km_fd.as_fd()])
                    .unwrap();

            // Send pointer motion, smooth scroll + frame, pinch begin/update, modifiers + key
            let mut pm = wayland::WireWriter::new();
            pm.put_u32(10); // time
            pm.put_i32(200 * 256); // x
            pm.put_i32(150 * 256); // y
            let f = pm
                .finish(pointer_id, wayland::opcodes::WL_POINTER_EVT_MOTION)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &f, &[]).unwrap();

            let mut ax = wayland::WireWriter::new();
            ax.put_u32(11);
            ax.put_u32(0); // vertical
            ax.put_i32(15 * 256);
            let f = ax
                .finish(pointer_id, wayland::opcodes::WL_POINTER_EVT_AXIS)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &f, &[]).unwrap();
            server_send_msg(&server_sock, pointer_id, wayland::opcodes::WL_POINTER_EVT_FRAME, &[]);

            let mut pb = wayland::WireWriter::new();
            pb.put_u32(1);
            pb.put_u32(12);
            pb.put_u32(surface_id);
            pb.put_u32(2);
            let f = pb
                .finish(pinch_id, wayland::opcodes::ZWP_POINTER_GESTURE_PINCH_EVT_BEGIN)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &f, &[]).unwrap();

            let mut pu = wayland::WireWriter::new();
            pu.put_u32(13);
            pu.put_i32(0);
            pu.put_i32(0);
            pu.put_i32((1.25 * 256.0) as i32);
            pu.put_i32(0);
            let f = pu
                .finish(pinch_id, wayland::opcodes::ZWP_POINTER_GESTURE_PINCH_EVT_UPDATE)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &f, &[]).unwrap();

            let mut md = wayland::WireWriter::new();
            md.put_u32(2);
            md.put_u32(0x04); // Ctrl
            md.put_u32(0);
            md.put_u32(0);
            md.put_u32(0);
            let f = md
                .finish(keyboard_id, wayland::opcodes::WL_KEYBOARD_EVT_MODIFIERS)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &f, &[]).unwrap();

            let mut ky = wayland::WireWriter::new();
            ky.put_u32(3);
            ky.put_u32(14);
            ky.put_u32(20); // KEY_T
            ky.put_u32(1); // pressed
            let f = ky
                .finish(keyboard_id, wayland::opcodes::WL_KEYBOARD_EVT_KEY)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &f, &[]).unwrap();
        });

        let mut wl = wayland::WaylandClient::from_stream(client_sock, 800, 600, 1).unwrap();
        wl.set_nonblocking(true).unwrap();

        let mut saw_motion = false;
        let mut saw_scroll = false;
        let mut saw_pinch = false;
        let mut saw_ctrl_t = false;

        for _ in 0..10 {
            let mut entries = [wc_unix_ipc::PollEntry::new(wl.as_fd(), libc::POLLIN)];
            let n = wc_unix_ipc::poll_fds(&mut entries, 500).unwrap();
            if n == 0 {
                break;
            }
            for ev in wl.dispatch_nonblocking().unwrap() {
                match ev {
                    wayland::WaylandEvent::PointerMotion { x, y }
                        if (x - 200.0).abs() < 0.1 && (y - 150.0).abs() < 0.1 =>
                    {
                        saw_motion = true;
                    }
                    wayland::WaylandEvent::PointerScroll { dy, .. } if (dy - 15.0).abs() < 0.1 => {
                        saw_scroll = true;
                    }
                    wayland::WaylandEvent::PinchScale { scale } if (scale - 1.25).abs() < 0.05 => {
                        saw_pinch = true;
                    }
                    wayland::WaylandEvent::Key {
                        evdev_key: 20,
                        pressed: true,
                        mods,
                    } if mods.ctrl => {
                        saw_ctrl_t = true;
                    }
                    _ => {}
                }
            }
            if saw_motion && saw_scroll && saw_pinch && saw_ctrl_t {
                break;
            }
        }
        assert!(saw_motion, "expected PointerMotion event");
        assert!(saw_scroll, "expected PointerScroll event");
        assert!(saw_pinch, "expected PinchScale event");
        assert!(saw_ctrl_t, "expected Ctrl+T Key event");

        server.join().unwrap();
    }

    #[test]
    fn gnome_no_decoration_manager_acks_configure_sets_geometry_and_commits_rw_shm_even_when_clean()
    {
        let (client_sock, server_sock) = UnixStream::pair().unwrap();

        let server = std::thread::spawn(move || {
            let mut rx = Vec::new();
            let mut buf = [0u8; 4096];
            while rx.len() < 24 {
                let (n, _) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 8).unwrap();
                rx.extend_from_slice(&buf[..n]);
            }
            let reg_id = u32::from_le_bytes(rx[8..12].try_into().unwrap());
            let sync_id = u32::from_le_bytes(rx[20..24].try_into().unwrap());

            // GNOME Mutter style: NO zxdg_decoration_manager_v1 advertised!
            server_send_global(&server_sock, reg_id, 1, "wl_compositor", 4);
            server_send_global(&server_sock, reg_id, 2, "wl_shm", 1);
            server_send_global(&server_sock, reg_id, 3, "xdg_wm_base", 2);
            server_send_global(&server_sock, reg_id, 4, "wl_seat", 5);
            server_send_msg(
                &server_sock,
                sync_id,
                wayland::opcodes::WL_CALLBACK_EVT_DONE,
                &0u32.to_le_bytes(),
            );

            let mut seat_id = 0u32;
            let mut surface_id = 0u32;
            let mut xdg_surface_id = 0u32;
            let mut xdg_toplevel_id = 0u32;
            let mut saw_min_size = None;
            let mut saw_initial_commit = false;
            let mut stream_buf = Vec::new();
            while !saw_initial_commit {
                let (n, _) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 16).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);

                    if obj == reg_id && op == wayland::opcodes::WL_REGISTRY_BIND {
                        let mut r = wayland::WireReader::new(&payload);
                        let _name = r.get_u32().unwrap();
                        let iface = r.get_string().unwrap();
                        let _ver = r.get_u32().unwrap();
                        let new_id = r.get_u32().unwrap();
                        if iface == "wl_seat" {
                            seat_id = new_id;
                        }
                    } else if op == wayland::opcodes::WL_COMPOSITOR_CREATE_SURFACE
                        && surface_id == 0
                    {
                        surface_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if op == wayland::opcodes::XDG_WM_BASE_GET_XDG_SURFACE
                        && xdg_surface_id == 0
                    {
                        xdg_surface_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == xdg_surface_id
                        && op == wayland::opcodes::XDG_SURFACE_GET_TOPLEVEL
                    {
                        xdg_toplevel_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == xdg_toplevel_id
                        && op == wayland::opcodes::XDG_TOPLEVEL_SET_MIN_SIZE
                    {
                        let mut r = wayland::WireReader::new(&payload);
                        saw_min_size = Some((r.get_i32().unwrap(), r.get_i32().unwrap()));
                    } else if obj == surface_id && op == wayland::opcodes::WL_SURFACE_COMMIT {
                        saw_initial_commit = true;
                    }
                }
            }
            assert_eq!(saw_min_size, Some((320, 240)));

            // Advertise pointer capability + send GNOME's typical initial 0x0 configure!
            server_send_msg(
                &server_sock,
                seat_id,
                wayland::opcodes::WL_SEAT_EVT_CAPABILITIES,
                &wayland::opcodes::WL_SEAT_CAP_POINTER.to_le_bytes(),
            );
            let mut cw = wayland::WireWriter::new();
            cw.put_i32(0);
            cw.put_i32(0);
            cw.put_u32(0);
            let cframe = cw
                .finish(xdg_toplevel_id, wayland::opcodes::XDG_TOPLEVEL_EVT_CONFIGURE)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &cframe, &[]).unwrap();
            server_send_msg(
                &server_sock,
                xdg_surface_id,
                wayland::opcodes::XDG_SURFACE_EVT_CONFIGURE,
                &7u32.to_le_bytes(),
            );

            // Expect ack_configure(7), RW-mappable shm pools, set_window_geometry(0,0,1280,800),
            // opaque region, attach, and commit!
            let mut pointer_id = 0u32;
            let mut saw_ack = false;
            let mut saw_geometry = None;
            let mut saw_opaque = false;
            let mut saw_attach = false;
            let mut saw_commit = false;
            let mut shm_fds = Vec::new();
            while !(saw_ack
                && saw_geometry.is_some()
                && saw_opaque
                && saw_attach
                && saw_commit
                && shm_fds.len() >= 2
                && pointer_id != 0)
            {
                let (n, rfds) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 16).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                shm_fds.extend(rfds);
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);

                    if obj == seat_id && op == wayland::opcodes::WL_SEAT_GET_POINTER {
                        pointer_id = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    } else if obj == xdg_surface_id
                        && op == wayland::opcodes::XDG_SURFACE_ACK_CONFIGURE
                        && u32::from_le_bytes(payload[0..4].try_into().unwrap()) == 7
                    {
                        saw_ack = true;
                    } else if obj == xdg_surface_id
                        && op == wayland::opcodes::XDG_SURFACE_SET_WINDOW_GEOMETRY
                    {
                        let mut r = wayland::WireReader::new(&payload);
                        saw_geometry = Some((
                            r.get_i32().unwrap(),
                            r.get_i32().unwrap(),
                            r.get_i32().unwrap(),
                            r.get_i32().unwrap(),
                        ));
                    } else if obj == surface_id
                        && op == wayland::opcodes::WL_SURFACE_SET_OPAQUE_REGION
                    {
                        saw_opaque = true;
                    } else if obj == surface_id && op == wayland::opcodes::WL_SURFACE_ATTACH {
                        saw_attach = true;
                    } else if obj == surface_id
                        && op == wayland::opcodes::WL_SURFACE_COMMIT
                        && saw_attach
                    {
                        saw_commit = true;
                    }
                }
            }
            assert_eq!(saw_geometry, Some((0, 0, 1280, 800)));

            // Verify EVERY wl_shm fd can be mmap'd PROT_READ | PROT_WRITE, MAP_SHARED
            // (matching libwayland-server's wl_shm.create_pool validation).
            for fd in &shm_fds {
                // SAFETY: Valid received SHM file descriptor; mapping one page to verify RW access.
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        4096,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED,
                        fd.as_raw_fd(),
                        0,
                    )
                };
                assert_ne!(
                    ptr,
                    libc::MAP_FAILED,
                    "wl_shm.create_pool fd must be RW-mappable: {}",
                    io::Error::last_os_error()
                );
                // SAFETY: `ptr` was mapped with length 4096 above.
                unsafe {
                    libc::munmap(ptr, 4096);
                }
            }

            // Send pointer enter + left click on outer left border (x=2.0, y=200.0) ->
            // under GNOME CSD mode (!server_decorations), client emits xdg_toplevel.resize(LEFT)!
            let mut pe = wayland::WireWriter::new();
            pe.put_u32(1);
            pe.put_u32(surface_id);
            pe.put_i32(2 * 256);
            pe.put_i32(200 * 256);
            let pe_frame = pe
                .finish(pointer_id, wayland::opcodes::WL_POINTER_EVT_ENTER)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &pe_frame, &[]).unwrap();

            let mut pb = wayland::WireWriter::new();
            pb.put_u32(99); // serial
            pb.put_u32(10); // time
            pb.put_u32(wayland::opcodes::BTN_LEFT);
            pb.put_u32(1); // pressed
            let pb_frame = pb
                .finish(pointer_id, wayland::opcodes::WL_POINTER_EVT_BUTTON)
                .unwrap();
            let _ = wc_unix_ipc::send_with_fds(server_sock.as_fd(), &pb_frame, &[]).unwrap();

            let mut saw_resize = None;
            while saw_resize.is_none() {
                let (n, _) =
                    wc_unix_ipc::recv_with_fds(server_sock.as_fd(), &mut buf, 8).unwrap();
                stream_buf.extend_from_slice(&buf[..n]);
                while stream_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(stream_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(stream_buf[4..8].try_into().unwrap());
                    let sz = (w1 >> 16) as usize;
                    let op = (w1 & 0xFFFF) as u16;
                    if stream_buf.len() < sz {
                        break;
                    }
                    let payload = stream_buf[8..sz].to_vec();
                    stream_buf.drain(..sz);
                    if obj == xdg_toplevel_id && op == wayland::opcodes::XDG_TOPLEVEL_RESIZE {
                        let mut r = wayland::WireReader::new(&payload);
                        saw_resize = Some((
                            r.get_u32().unwrap(),
                            r.get_u32().unwrap(),
                            r.get_u32().unwrap(),
                        ));
                    }
                }
            }
            assert_eq!(
                saw_resize,
                Some((seat_id, 99, wayland::opcodes::XDG_TOPLEVEL_RESIZE_EDGE_LEFT))
            );
        });

        let mut wl = wayland::WaylandClient::from_stream(client_sock, 1280, 800, 1).unwrap();
        assert!(!wl.has_server_decorations());
        wl.set_nonblocking(true).unwrap();

        let (controller, _) = BrowserController::new(
            "about:blank".to_string(),
            SearchEngine::DuckDuckGo,
            None,
        );
        let mut engine = mock_engine::MockBrowserEngine::new(1280, 800, DEFAULT_CHROME_HEIGHT, 1);
        // Clear engine dirty bit to prove maybe_present STILL commits after configure!
        let mut scratch = vec![0u8; 1280 * 800 * 4];
        assert!(engine.composite_argb(&mut scratch, 1280, 800, DEFAULT_CHROME_HEIGHT, 1));
        assert!(!engine.is_dirty());

        let mut configured = false;
        for _ in 0..10 {
            let mut entries = [wc_unix_ipc::PollEntry::new(wl.as_fd(), libc::POLLIN)];
            if wc_unix_ipc::poll_fds(&mut entries, 500).unwrap() == 0 {
                break;
            }
            let evs = wl.dispatch_nonblocking().unwrap();
            if evs
                .iter()
                .any(|e| matches!(e, wayland::WaylandEvent::Configured { .. }))
            {
                configured = true;
                break;
            }
        }
        assert!(configured);
        assert_eq!(wl.width(), 1280);
        assert_eq!(wl.height(), 800);
        assert!(wl.needs_configure_commit());

        maybe_present(&mut wl, &controller, &mut engine).unwrap();
        assert!(!wl.needs_configure_commit());

        // Pump pointer border click so client emits xdg_toplevel.resize;
        // once the server verifies resize it closes the test socket cleanly.
        for _ in 0..10 {
            let mut entries = [wc_unix_ipc::PollEntry::new(wl.as_fd(), libc::POLLIN)];
            if wc_unix_ipc::poll_fds(&mut entries, 200).unwrap() == 0 {
                break;
            }
            match wl.dispatch_nonblocking() {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("unexpected wayland dispatch error: {e}"),
            }
        }

        server.join().unwrap();
    }

    #[test]
    fn cli_supports_equals_socket_ignores_empty_url_and_resolves_host_gnome_socket() {
        let cfg = parse_cli(
            [
                "--wayland-socket=/tmp/custom-wayland-0",
                "   ",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            cfg.wayland_socket.as_deref(),
            Some(Path::new("/tmp/custom-wayland-0"))
        );
        assert_eq!(cfg.initial_url, DEFAULT_HOME_URL);

        let dir = env::temp_dir().join(format!(
            "wc-webkit-sock-fallback-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let gnome_sock = dir
            .join("Library/Caches/waycompose/session-501/gnome/runtime/wayland-0");
        fs::create_dir_all(gnome_sock.parent().unwrap()).unwrap();
        fs::write(&gnome_sock, b"").unwrap();

        // When container XDG_RUNTIME_DIR/wayland-0 does not exist on macOS host,
        // fallback discovers ~/Library/Caches/waycompose/session-<uid>/gnome/runtime/wayland-0.
        let resolved = resolve_wayland_socket_with_env(
            None,
            Some("wayland-0"),
            Some("/nonexistent/run/user/501"),
            &[None, None, None],
            Some(dir.to_str().unwrap()),
            501,
        );
        assert_eq!(resolved, gnome_sock);

        // Explicit WC_HOST_GNOME_SOCKET takes precedence over container XDG_RUNTIME_DIR.
        let resolved_env = resolve_wayland_socket_with_env(
            None,
            Some("wayland-0"),
            Some("/nonexistent/run/user/501"),
            &[Some(gnome_sock.to_str().unwrap())],
            None,
            501,
        );
        assert_eq!(resolved_env, gnome_sock);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn appkit_mouse_mapping_handles_left_right_drag_multiclick_and_full_window_y_flip() {
        let mut state = MouseInteractionState::default();
        let t0 = std::time::Instant::now();
        let no_mods = KeyModifiers::default();

        // 1. Clicking inside the top chrome omnibox (y=50 on a 1280x800 window with 76px chrome):
        // locationInWindow MUST be (300, 800 - 50 = 750), NOT (300, 76 - 50 = 26)!
        let chrome_hit = hit_test_pointer(300.0, 50.0, 1280, 800, 76);
        assert_eq!(chrome_hit, PointerTarget::Chrome { x: 300.0, y: 50.0 });
        let down = state
            .resolve_button(chrome_hit, LINUX_BTN_LEFT, true, 1280, 800, 76, no_mods, t0)
            .unwrap();
        assert_eq!(down.target, FocusTarget::Chrome);
        assert_eq!(down.event_type, APPKIT_EVENT_LEFT_MOUSE_DOWN);
        assert_eq!(down.button_number, 0);
        assert_eq!(down.modifier_flags, 0, "left click must never set stray Control flag");
        assert_eq!(down.location_in_window, (300.0, 750.0));
        assert_eq!(down.click_count, 1);
        assert_eq!(down.pressure, 1.0);
        assert!(down.event_number > 0);

        // 2. Dragging while left button is held produces LeftMouseDragged (6), locked to Chrome.
        let drag_hit = hit_test_pointer(420.0, 50.0, 1280, 800, 76);
        let drag = state.resolve_motion(drag_hit, 1280, 800, 76, no_mods);
        assert_eq!(drag.target, FocusTarget::Chrome);
        assert_eq!(drag.event_type, APPKIT_EVENT_LEFT_MOUSE_DRAGGED);
        assert_eq!(drag.button_number, 0);
        assert_eq!(drag.location_in_window, (420.0, 750.0));
        assert_eq!(drag.pressure, 1.0);

        // 3. Releasing left button emits LeftMouseUp (2) with pressure 0.0.
        let up = state
            .resolve_button(drag_hit, LINUX_BTN_LEFT, false, 1280, 800, 76, no_mods, t0)
            .unwrap();
        assert_eq!(up.target, FocusTarget::Chrome);
        assert_eq!(up.event_type, APPKIT_EVENT_LEFT_MOUSE_UP);
        assert_eq!(up.button_number, 0);
        assert_eq!(up.pressure, 0.0);
        assert_eq!(up.click_count, 1);

        // 4. Hovering in content area (surface y=200 -> content local y=124 -> appkit y=600).
        let content_hit = hit_test_pointer(640.0, 200.0, 1280, 800, 76);
        assert_eq!(content_hit, PointerTarget::Content { x: 640.0, y: 124.0 });
        let hover = state.resolve_motion(content_hit, 1280, 800, 76, no_mods);
        assert_eq!(hover.target, FocusTarget::Content);
        assert_eq!(hover.event_type, APPKIT_EVENT_MOUSE_MOVED);
        assert_eq!(hover.click_count, 0);
        assert_eq!(hover.pressure, 0.0);
        assert_eq!(hover.location_in_window, (640.0, 600.0));

        // 5. Rapid double-click on content increments clickCount to 2 without stray modifiers.
        let c1 = state
            .resolve_button(content_hit, LINUX_BTN_LEFT, true, 1280, 800, 76, no_mods, t0)
            .unwrap();
        assert_eq!(c1.click_count, 1);
        let _ = state.resolve_button(
            content_hit,
            LINUX_BTN_LEFT,
            false,
            1280,
            800,
            76,
            no_mods,
            t0 + std::time::Duration::from_millis(40),
        );
        let c2 = state
            .resolve_button(
                content_hit,
                LINUX_BTN_LEFT,
                true,
                1280,
                800,
                76,
                no_mods,
                t0 + std::time::Duration::from_millis(120),
            )
            .unwrap();
        assert_eq!(c2.click_count, 2);
        assert_eq!(c2.event_type, APPKIT_EVENT_LEFT_MOUSE_DOWN);
        assert_eq!(c2.modifier_flags, 0);
        let _ = state.resolve_button(
            content_hit,
            LINUX_BTN_LEFT,
            false,
            1280,
            800,
            76,
            no_mods,
            t0 + std::time::Duration::from_millis(150),
        );

        // 6. Explicit right click (BTN_RIGHT = 0x111) maps to RightMouseDown (3) / button 1.
        let rdown = state
            .resolve_button(
                content_hit,
                LINUX_BTN_RIGHT,
                true,
                1280,
                800,
                76,
                KeyModifiers {
                    shift: true,
                    ctrl: false,
                    alt: false,
                    logo: false,
                },
                t0 + std::time::Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(rdown.event_type, APPKIT_EVENT_RIGHT_MOUSE_DOWN);
        assert_eq!(rdown.button_number, 1);
        assert_eq!(rdown.modifier_flags, APPKIT_MOD_SHIFT);
        assert_eq!(rdown.location_in_window, (640.0, 600.0));
        assert_eq!(rdown.pressure, 1.0);
        let rup = state
            .resolve_button(
                content_hit,
                LINUX_BTN_RIGHT,
                false,
                1280,
                800,
                76,
                no_mods,
                t0 + std::time::Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(rup.event_type, APPKIT_EVENT_RIGHT_MOUSE_UP);
        assert_eq!(rup.button_number, 1);
        assert_eq!(rup.pressure, 0.0);

        // 7. Dynamic chrome height (e.g., bookmarks + find bar = 144px) preserves exact window Y.
        let expanded_chrome = hit_test_pointer(500.0, 120.0, 1280, 800, 144);
        assert_eq!(expanded_chrome, PointerTarget::Chrome { x: 500.0, y: 120.0 });
        assert_eq!(
            pointer_target_to_appkit_window_point(expanded_chrome, 1280, 800, 144),
            (500.0, 680.0)
        );
    }
}
