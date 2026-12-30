//! Unix domain socket JSON-lines IPC server and client for KWin geometry/state
//! events and bridge control RPCs (`$session/kwin-window-bridge.sock`).
//!
//! Uses a self-contained RFC 8259 JSON parser and encoder so the crate needs
//! zero external dependencies beyond `libc` (and `objc2` on macOS).

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::geometry::{Rect, TrackedMacWindow};

// -------------------------------------------------- Minimal RFC 8259 JSON ---

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        self.as_f64().map(|n| n.round() as i32)
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_f64().and_then(|n| {
            if n >= 0.0 && n <= u32::MAX as f64 {
                Some(n.round() as u32)
            } else {
                None
            }
        })
    }
}

const MAX_JSON_DEPTH: usize = 128;

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing characters at byte {}", p.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected end of JSON".into());
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape".into());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".into());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid utf8 in \\u escape")?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid hex in \\u escape")?;
                            self.pos += 4;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // Decode UTF-16 surrogate pair when followed by a low surrogate.
                                if self.pos + 6 <= self.bytes.len()
                                    && self.bytes[self.pos] == b'\\'
                                    && self.bytes[self.pos + 1] == b'u'
                                    && let Ok(low_hex) =
                                        std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6])
                                    && let Ok(low) = u32::from_str_radix(low_hex, 16)
                                    && (0xDC00..=0xDFFF).contains(&low)
                                {
                                    self.pos += 6;
                                    let combined =
                                        0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                    }
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                out.push('\u{FFFD}');
                            } else if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("unknown escape \\{}", other as char)),
                    }
                }
                _ => {
                    // Decode UTF-8 sequence starting at self.pos - 1.
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    let ch = s.chars().next().ok_or("empty UTF-8 slice")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number")?;
        let n: f64 = s.parse().map_err(|_| format!("invalid JSON number {s:?}"))?;
        if !n.is_finite() {
            return Err(format!("non-finite JSON number {s:?}"));
        }
        Ok(JsonValue::Number(n))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = match self.parse_value() {
                Ok(v) => v,
                Err(e) => {
                    self.depth -= 1;
                    return Err(e);
                }
            };
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    self.depth -= 1;
                    return Err(format!("expected ',' or ']' at {}", self.pos));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = match self.parse_string() {
                Ok(k) => k,
                Err(e) => {
                    self.depth -= 1;
                    return Err(e);
                }
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                self.depth -= 1;
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = match self.parse_value() {
                Ok(v) => v,
                Err(e) => {
                    self.depth -= 1;
                    return Err(e);
                }
            };
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    self.depth -= 1;
                    return Err(format!("expected ',' or '}}' at {}", self.pos));
                }
            }
        }
    }
}

pub fn json_escape(s: &str) -> String {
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

// ------------------------------------------------------------ IPC Schema ---

/// Parsed incoming JSON-line message from KWin/GNOME bridge or a control client.
#[derive(Debug, Clone, PartialEq)]
pub enum IpcMessage {
    GeometryEvent {
        app_id: Option<String>,
        cg_window_id: Option<u32>,
        rect: Rect,
        client_rect: Option<Rect>,
        occluders: Vec<Rect>,
        workspace_visible: Option<bool>,
        overview_active: Option<bool>,
        active: bool,
        minimized: bool,
    },
    ClosedEvent {
        app_id: Option<String>,
        cg_window_id: Option<u32>,
    },
    ActivateWindow {
        app_id: Option<String>,
        cg_window_id: Option<u32>,
    },
    RecordingEvent {
        active: bool,
    },
    RegisterWindow {
        cg_window_id: u32,
        host_pid: i32,
        bundle_id: String,
        title: String,
        app_id: Option<String>,
        rect: Rect,
        drm_hole_punch: bool,
    },
    UnregisterWindow {
        cg_window_id: u32,
    },
    SetKwinOrigin {
        x: f64,
        y: f64,
        scale: Option<f64>,
        screen_height: Option<f64>,
    },
    SetRecording {
        active: bool,
    },
    SetDrmHolePunch {
        bundle_id: Option<String>,
        cg_window_id: Option<u32>,
        host_pid: Option<i32>,
        enabled: bool,
    },
    ListWindows,
    GetWindowState {
        cg_window_id: Option<u32>,
        app_id: Option<String>,
    },
    WatchBundle {
        bundle_id: String,
        drm_hole_punch: bool,
    },
    OpenWebKit {
        url: String,
    },
    LaunchWebKitBrowser {
        url: Option<String>,
    },
    ShowAppsManager,
    OpenPermissionsChecklist,
    RestartHelper,
    OpenAppMenu {
        host_pid: i32,
    },
    GetAppMenu {
        host_pid: i32,
    },
    GetPermissions,
    WatchPid {
        host_pid: i32,
        is_print_dialog: bool,
    },
    NotifyPrintFallback {
        missing: Vec<String>,
    },
    ActiveWindowChanged {
        pid: u32,
        app_id: String,
        caption: String,
        is_mac_proxy: bool,
    },
    HostFocus {
        active: bool,
    },
    SetMacosDecorations {
        mode: String,
    },
    GetMacosDecorations,
    /// Push a live Linux compositor background snapshot (either per-window or
    /// full-desktop) so macOS Liquid Glass chrome behind staged windows refracts
    /// the real Linux desktop behind them.
    UpdateBackdrop {
        cg_window_id: Option<u32>,
        app_id: Option<String>,
        shm_path: Option<String>,
        iosurface_id: u32,
        pw: i32,
        ph: i32,
        stride: i32,
        clear: bool,
    },
    Ping,
}

impl IpcMessage {
    pub fn parse_line(line: &str) -> Result<Self, String> {
        let val = parse_json(line.trim())?;
        let obj = val
            .as_object()
            .ok_or_else(|| "IPC line must be a JSON object".to_string())?;

        if let Some(ev) = obj.get("event").and_then(JsonValue::as_str) {
            return match ev {
                "geometry" => {
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32);
                    let x = obj.get("x").and_then(JsonValue::as_i32).unwrap_or(0);
                    let y = obj.get("y").and_then(JsonValue::as_i32).unwrap_or(0);
                    let w = obj.get("w").and_then(JsonValue::as_i32).unwrap_or(1);
                    let h = obj.get("h").and_then(JsonValue::as_i32).unwrap_or(1);
                    let active = obj
                        .get("active")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let minimized = obj
                        .get("minimized")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let client_rect = obj
                        .get("client_rect")
                        .and_then(parse_rect_value)
                        .or_else(|| {
                            let cx = obj.get("cx").and_then(JsonValue::as_i32)?;
                            let cy = obj.get("cy").and_then(JsonValue::as_i32)?;
                            let cw = obj.get("cw").and_then(JsonValue::as_i32)?;
                            let ch = obj.get("ch").and_then(JsonValue::as_i32)?;
                            Some(Rect::new(cx, cy, cw, ch))
                        });
                    let occluders = obj
                        .get("occluders")
                        .and_then(JsonValue::as_array)
                        .map(|arr| arr.iter().filter_map(parse_rect_value).collect())
                        .unwrap_or_default();
                    let workspace_visible = obj
                        .get("workspace_visible")
                        .and_then(JsonValue::as_bool);
                    let overview_active = obj
                        .get("overview_active")
                        .and_then(JsonValue::as_bool);
                    Ok(Self::GeometryEvent {
                        app_id,
                        cg_window_id,
                        rect: Rect::new(x, y, w, h),
                        client_rect,
                        occluders,
                        workspace_visible,
                        overview_active,
                        active,
                        minimized,
                    })
                }
                "closed" => {
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32);
                    Ok(Self::ClosedEvent {
                        app_id,
                        cg_window_id,
                    })
                }
                "activate" => {
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32);
                    Ok(Self::ActivateWindow {
                        app_id,
                        cg_window_id,
                    })
                }
                "recording" => {
                    let active = obj
                        .get("active")
                        .and_then(JsonValue::as_bool)
                        .ok_or("recording event missing boolean 'active'")?;
                    Ok(Self::RecordingEvent { active })
                }
                "active_window" => {
                    let pid = obj.get("pid").and_then(JsonValue::as_u32).unwrap_or(0);
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let caption = obj
                        .get("caption")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let is_mac_proxy = obj
                        .get("is_mac_proxy")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    Ok(Self::ActiveWindowChanged {
                        pid,
                        app_id,
                        caption,
                        is_mac_proxy,
                    })
                }
                "host_focus" => {
                    let active = obj
                        .get("active")
                        .and_then(JsonValue::as_bool)
                        .ok_or("host_focus event missing boolean 'active'")?;
                    Ok(Self::HostFocus { active })
                }
                "update_backdrop" => parse_update_backdrop_obj(obj),
                other => Err(format!("unknown IPC event {other:?}")),
            };
        }

        if let Some(cmd) = obj.get("cmd").and_then(JsonValue::as_str) {
            return match cmd {
                "register_window" => {
                    let cg_window_id = obj
                        .get("cg_window_id")
                        .and_then(JsonValue::as_u32)
                        .ok_or("register_window missing 'cg_window_id'")?;
                    let host_pid = obj.get("host_pid").and_then(JsonValue::as_i32).unwrap_or(0);
                    let bundle_id = obj
                        .get("bundle_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("org.waycompose.macos")
                        .to_string();
                    let title = obj
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .unwrap_or(&bundle_id)
                        .to_string();
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let x = obj.get("x").and_then(JsonValue::as_i32).unwrap_or(0);
                    let y = obj.get("y").and_then(JsonValue::as_i32).unwrap_or(0);
                    let w = obj.get("w").and_then(JsonValue::as_i32).unwrap_or(640);
                    let h = obj.get("h").and_then(JsonValue::as_i32).unwrap_or(480);
                    let drm_hole_punch = obj
                        .get("drm_hole_punch")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    Ok(Self::RegisterWindow {
                        cg_window_id,
                        host_pid,
                        bundle_id,
                        title,
                        app_id,
                        rect: Rect::new(x, y, w, h),
                        drm_hole_punch,
                    })
                }
                "unregister_window" => {
                    let cg_window_id = obj
                        .get("cg_window_id")
                        .and_then(JsonValue::as_u32)
                        .ok_or("unregister_window missing 'cg_window_id'")?;
                    Ok(Self::UnregisterWindow { cg_window_id })
                }
                "set_kwin_origin" => {
                    let x = obj.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
                    let y = obj.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
                    let scale = obj.get("scale").and_then(JsonValue::as_f64);
                    let screen_height = obj.get("screen_height").and_then(JsonValue::as_f64);
                    Ok(Self::SetKwinOrigin {
                        x,
                        y,
                        scale,
                        screen_height,
                    })
                }
                "set_recording" => {
                    let active = obj
                        .get("active")
                        .and_then(JsonValue::as_bool)
                        .ok_or("set_recording missing boolean 'active'")?;
                    Ok(Self::SetRecording { active })
                }
                "set_drm_hole_punch" => {
                    let enabled = obj
                        .get("enabled")
                        .and_then(JsonValue::as_bool)
                        .ok_or("set_drm_hole_punch missing boolean 'enabled'")?;
                    let bundle_id = obj
                        .get("bundle_id")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty() && s.len() <= 512)
                        .map(str::to_string);
                    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32);
                    let host_pid = obj
                        .get("host_pid")
                        .and_then(JsonValue::as_i32)
                        .filter(|&p| p > 0);
                    if bundle_id.is_none() && cg_window_id.is_none() && host_pid.is_none() {
                        return Err(
                            "set_drm_hole_punch requires at least one of bundle_id, cg_window_id, or host_pid"
                                .into(),
                        );
                    }
                    Ok(Self::SetDrmHolePunch {
                        bundle_id,
                        cg_window_id,
                        host_pid,
                        enabled,
                    })
                }
                "list_windows" => Ok(Self::ListWindows),
                "get_window_state" => {
                    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32);
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    Ok(Self::GetWindowState {
                        cg_window_id,
                        app_id,
                    })
                }
                "activate_window" => {
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32);
                    Ok(Self::ActivateWindow {
                        app_id,
                        cg_window_id,
                    })
                }
                "watch_bundle" => {
                    let bundle_id = obj
                        .get("bundle_id")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty() && s.len() <= 512)
                        .ok_or("watch_bundle requires a bundle_id")?;
                    let drm_hole_punch = obj
                        .get("drm_hole_punch")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    Ok(Self::WatchBundle {
                        bundle_id: bundle_id.into(),
                        drm_hole_punch,
                    })
                }
                "open_webkit" => {
                    let url = match obj.get("url") {
                        None => "https://www.apple.com",
                        Some(value) => value.as_str().ok_or("expected URL string")?,
                    };
                    if !valid_web_url(url) {
                        return Err("expected HTTP(S) URL or about:blank".into());
                    }
                    Ok(Self::OpenWebKit { url: url.into() })
                }
                "launch_webkit_browser" => {
                    let url = match obj.get("url") {
                        None | Some(JsonValue::Null) => None,
                        Some(value) => {
                            let raw = value
                                .as_str()
                                .ok_or("launch_webkit_browser 'url' must be a string")?;
                            let trimmed = raw.trim();
                            if trimmed.is_empty() {
                                None
                            } else {
                                if !valid_web_url(trimmed) {
                                    return Err("expected HTTP(S) URL or about:blank".into());
                                }
                                Some(trimmed.to_string())
                            }
                        }
                    };
                    Ok(Self::LaunchWebKitBrowser { url })
                }
                "ping" => Ok(Self::Ping),
                "show_apps_manager" => Ok(Self::ShowAppsManager),
                "open_permissions_checklist" => Ok(Self::OpenPermissionsChecklist),
                "restart_helper" => Ok(Self::RestartHelper),
                "open_app_menu" => {
                    let host_pid = obj
                        .get("host_pid")
                        .or_else(|| obj.get("pid"))
                        .and_then(JsonValue::as_i32)
                        .filter(|&p| p > 0)
                        .ok_or("open_app_menu missing positive 'host_pid'")?;
                    Ok(Self::OpenAppMenu { host_pid })
                }
                "get_app_menu" => {
                    let host_pid = obj
                        .get("host_pid")
                        .or_else(|| obj.get("pid"))
                        .and_then(JsonValue::as_i32)
                        .filter(|&p| p > 0)
                        .ok_or("get_app_menu missing positive 'host_pid'")?;
                    Ok(Self::GetAppMenu { host_pid })
                }
                "get_permissions" => Ok(Self::GetPermissions),
                "watch_pid" | "register_print_dialog" => {
                    let host_pid = obj
                        .get("host_pid")
                        .or_else(|| obj.get("pid"))
                        .and_then(JsonValue::as_i32)
                        .filter(|&p| p > 0)
                        .ok_or("watch_pid/register_print_dialog missing positive 'host_pid'")?;
                    Ok(Self::WatchPid {
                        host_pid,
                        is_print_dialog: cmd == "register_print_dialog",
                    })
                }
                "notify_print_fallback" => {
                    let missing = obj
                        .get("missing")
                        .and_then(JsonValue::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(JsonValue::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(Self::NotifyPrintFallback { missing })
                }
                "active_window" => {
                    let pid = obj.get("pid").and_then(JsonValue::as_u32).unwrap_or(0);
                    let app_id = obj
                        .get("app_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let caption = obj
                        .get("caption")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let is_mac_proxy = obj
                        .get("is_mac_proxy")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    Ok(Self::ActiveWindowChanged {
                        pid,
                        app_id,
                        caption,
                        is_mac_proxy,
                    })
                }
                "host_focus" => {
                    let active = obj
                        .get("active")
                        .and_then(JsonValue::as_bool)
                        .ok_or("host_focus cmd missing boolean 'active'")?;
                    Ok(Self::HostFocus { active })
                }
                "get_macos_decorations" => Ok(Self::GetMacosDecorations),
                "set_macos_decorations" => {
                    let mode = if let Some(mode_val) = obj.get("mode") {
                        mode_val
                            .as_str()
                            .ok_or("set_macos_decorations 'mode' must be a string")?
                            .to_string()
                    } else if let Some(enabled_val) = obj.get("enabled") {
                        let flag = enabled_val
                            .as_bool()
                            .ok_or("set_macos_decorations 'enabled' must be a boolean")?;
                        if flag {
                            "on".to_string()
                        } else {
                            "off".to_string()
                        }
                    } else {
                        "toggle".to_string()
                    };
                    Ok(Self::SetMacosDecorations { mode })
                }
                "set_macos_decorations_on" => Ok(Self::SetMacosDecorations {
                    mode: "on".to_string(),
                }),
                "set_macos_decorations_off" => Ok(Self::SetMacosDecorations {
                    mode: "off".to_string(),
                }),
                "update_backdrop" => parse_update_backdrop_obj(obj),
                other => Err(format!("unknown IPC cmd {other:?}")),
            };
        }

        Err("IPC JSON object must contain 'event' or 'cmd'".into())
    }
}

/// Parse a JSON rect represented either as `[x, y, w, h]` or `{"x":..,"y":..,"w":..,"h":..}`.
pub fn parse_rect_value(val: &JsonValue) -> Option<Rect> {
    if let Some(arr) = val.as_array()
        && arr.len() >= 4
    {
        let x = arr[0].as_i32()?;
        let y = arr[1].as_i32()?;
        let w = arr[2].as_i32()?;
        let h = arr[3].as_i32()?;
        return Some(Rect::new(x, y, w, h));
    }
    if let Some(obj) = val.as_object() {
        let x = obj.get("x").and_then(JsonValue::as_i32)?;
        let y = obj.get("y").and_then(JsonValue::as_i32)?;
        let w = obj
            .get("w")
            .or_else(|| obj.get("width"))
            .and_then(JsonValue::as_i32)?;
        let h = obj
            .get("h")
            .or_else(|| obj.get("height"))
            .and_then(JsonValue::as_i32)?;
        return Some(Rect::new(x, y, w, h));
    }
    None
}

/// Parse a JSON array of occluder rectangles (`[[x,y,w,h], ...]`).
pub fn parse_occluders_json(input: &str) -> Result<Vec<Rect>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Ok(Vec::new());
    }
    let val = parse_json(trimmed)?;
    let arr = val
        .as_array()
        .ok_or_else(|| "occluders JSON must be an array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(r) = parse_rect_value(item)
            && r.has_positive_size()
        {
            out.push(r);
        }
    }
    Ok(out)
}

/// Format a [`TrackedMacWindow`] as a JSON object string.
pub fn format_window_json(
    win: &TrackedMacWindow,
    effective_mode: Option<&str>,
    capture_status: &str,
) -> String {
    let mode_label = effective_mode.unwrap_or(match win.bundle_id.as_str() {
        crate::macos_ax::WEBKIT_ID => "embedded_webview",
        _ => win.render_mode.as_str(),
    });
    format!(
        concat!(
            "{{\"cg_window_id\":{},\"host_pid\":{},\"bundle_id\":{},\"title\":{},\"app_id\":{},",
            "\"kwin_rect\":{{\"x\":{},\"y\":{},\"w\":{},\"h\":{}}},",
            "\"macos_rect\":{{\"x\":{:.2},\"y\":{:.2},\"w\":{:.2},\"h\":{:.2}}},",
            "\"active\":{},\"minimized\":{},\"render_mode\":{},\"capture_status\":{}}}"
        ),
        win.cg_window_id,
        win.host_pid,
        json_escape(&win.bundle_id),
        json_escape(&win.title),
        json_escape(&win.app_id),
        win.kwin_rect.x,
        win.kwin_rect.y,
        win.kwin_rect.width,
        win.kwin_rect.height,
        win.macos_rect.x,
        win.macos_rect.y,
        win.macos_rect.width,
        win.macos_rect.height,
        win.active,
        win.minimized,
        json_escape(mode_label),
        json_escape(capture_status),
    )
}

pub fn format_ok_reply(extra_fields: &str) -> String {
    if extra_fields.is_empty() {
        "{\"ok\":true}\n".to_string()
    } else {
        format!("{{\"ok\":true,{extra_fields}}}\n")
    }
}

pub fn format_err_reply(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}\n", json_escape(msg))
}

// --------------------------------------------------- Unix socket server ---

const MAX_IPC_READ_BUF_BYTES: usize = 4 * 1024 * 1024;

struct ConnectedClient {
    stream: UnixStream,
    read_buf: Vec<u8>,
}

fn write_reply_nonblocking(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    use std::os::fd::AsFd;
    let mut written = 0usize;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
    while written < bytes.len() {
        match stream.write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "IPC client closed while writing reply",
                ));
            }
            Ok(n) => written += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "IPC reply write timed out",
                    ));
                };
                let mut pfd = [wc_unix_ipc::PollEntry::new(stream.as_fd(), libc::POLLOUT)];
                match wc_unix_ipc::poll_fds(&mut pfd, rem.as_millis().clamp(1, 250) as i32) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "IPC reply write timed out",
                        ));
                    }
                    Ok(_) => {}
                    Err(pe) if pe.kind() == io::ErrorKind::Interrupted => continue,
                    Err(pe) => return Err(pe),
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Non-blocking multi-client Unix domain socket server for JSON-lines IPC.
pub struct KwinIpcServer {
    path: PathBuf,
    listener: UnixListener,
    clients: Vec<ConnectedClient>,
}

impl KwinIpcServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        let listener = UnixListener::bind(path)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            path: path.to_path_buf(),
            listener,
            clients: Vec::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn collect_poll_fds(&self, out: &mut Vec<std::os::fd::RawFd>) {
        use std::os::fd::AsRawFd;
        out.push(self.listener.as_raw_fd());
        for c in &self.clients {
            out.push(c.stream.as_raw_fd());
        }
    }

    /// Accept new connections and process all complete JSON lines using `handler`.
    /// Each line receives the JSON reply returned by `handler`.
    pub fn poll<F>(&mut self, mut handler: F) -> io::Result<usize>
    where
        F: FnMut(Result<IpcMessage, String>) -> String,
    {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    self.clients.push(ConnectedClient {
                        stream,
                        read_buf: Vec::with_capacity(512),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }

        let mut handled = 0usize;
        let mut idx = 0;
        while idx < self.clients.len() {
            let mut drop_client = false;
            let mut chunk = [0u8; 4096];
            loop {
                match self.clients[idx].stream.read(&mut chunk) {
                    Ok(0) => {
                        drop_client = true;
                        break;
                    }
                    Ok(n) => {
                        self.clients[idx].read_buf.extend_from_slice(&chunk[..n]);
                        if self.clients[idx].read_buf.len() > MAX_IPC_READ_BUF_BYTES {
                            drop_client = true;
                            break;
                        }
                        if n < chunk.len() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        drop_client = true;
                        break;
                    }
                }
            }

            if !drop_client {
                while let Some(nl) = self.clients[idx].read_buf.iter().position(|&b| b == b'\n') {
                    let raw_line: Vec<u8> = self.clients[idx].read_buf.drain(..=nl).collect();
                    let line = String::from_utf8_lossy(&raw_line);
                    if line.trim().is_empty() {
                        continue;
                    }
                    let parsed = IpcMessage::parse_line(&line);
                    let mut reply = handler(parsed);
                    if !reply.ends_with('\n') {
                        reply.push('\n');
                    }
                    if write_reply_nonblocking(&mut self.clients[idx].stream, reply.as_bytes())
                        .is_err()
                    {
                        drop_client = true;
                        break;
                    }
                    handled += 1;
                }
            }

            if drop_client {
                self.clients.swap_remove(idx);
            } else {
                idx += 1;
            }
        }

        Ok(handled)
    }
}

impl Drop for KwinIpcServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Simple synchronous client helper for sending one JSON-line RPC and reading its reply.
pub struct KwinIpcClient;

impl KwinIpcClient {
    pub fn send_line(socket_path: &Path, json_line: &str) -> io::Result<String> {
        let mut stream = UnixStream::connect(socket_path)?;
        stream.write_all(json_line.trim_end().as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        let mut reply = String::new();
        reader.read_line(&mut reply)?;
        Ok(reply)
    }
}

pub(crate) fn valid_web_url(url: &str) -> bool {
    url.len() <= 16384
        && !url.chars().any(char::is_control)
        && (url == "about:blank"
            || url.split_once("://").is_some_and(|(scheme, rest)| {
                (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
                    && !rest.is_empty()
                    && !rest.starts_with('/')
            }))
}

// ----------------------------------------- wc-compositor SetHoles client ---

/// Live host desktop `NSWindow` content-area geometry returned by
/// `wc-compositor` over `<wayland>.holes`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostOriginInfo {
    pub window_id: u64,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub scale: f64,
    pub screen_height: f64,
    pub host_pid: Option<i32>,
}

/// Format a `set_holes` JSON-line request for `wc-compositor`'s `<wayland>.holes` socket
/// (at 1:1 scale, equivalent to `format_set_holes_request_scaled(..., 1.0)`).
pub fn format_set_holes_request(
    target: &str,
    updates: &[crate::geometry::HoleGeometryUpdate],
    hosted_pids: &[i32],
) -> String {
    format_set_holes_request_scaled(target, updates, hosted_pids, 1.0)
}

/// Format a `set_holes` JSON-line request for `wc-compositor`'s `<wayland>.holes`
/// socket, dividing KWin logical coordinates by `display_scale` (`kwin_units_per_mac_pt`)
/// so cutout holes and occluders land in `wc-compositor`'s logical host-window
/// coordinate space (`0..host_width_pt, 0..host_height_pt`) with zero HiDPI drift.
pub fn format_set_holes_request_scaled(
    target: &str,
    updates: &[crate::geometry::HoleGeometryUpdate],
    hosted_pids: &[i32],
    display_scale: f64,
) -> String {
    let scale = if display_scale.is_finite() && display_scale > 0.0 {
        display_scale
    } else {
        1.0
    };
    let unity = (scale - 1.0).abs() < 1e-6;
    let mut holes_parts = Vec::new();
    let mut occ_parts = Vec::new();
    for upd in updates {
        if !upd.visible || !upd.content_rect.has_positive_size() {
            continue;
        }
        let r = upd.content_rect;
        if unity {
            holes_parts.push(format!(
                "{{\"x\":{},\"y\":{},\"w\":{},\"h\":{},\"r\":{:.2}}}",
                r.x, r.y, r.width, r.height, upd.corner_radius.max(0.0)
            ));
        } else {
            holes_parts.push(format!(
                "{{\"x\":{:.2},\"y\":{:.2},\"w\":{:.2},\"h\":{:.2},\"r\":{:.2}}}",
                f64::from(r.x) / scale,
                f64::from(r.y) / scale,
                f64::from(r.width) / scale,
                f64::from(r.height) / scale,
                f64::from(upd.corner_radius.max(0.0)) / scale,
            ));
        }
        for occ in &upd.occluders {
            if occ.has_positive_size() {
                if unity {
                    occ_parts.push(format!(
                        "{{\"x\":{},\"y\":{},\"w\":{},\"h\":{}}}",
                        occ.x, occ.y, occ.width, occ.height
                    ));
                } else {
                    occ_parts.push(format!(
                        "{{\"x\":{:.2},\"y\":{:.2},\"w\":{:.2},\"h\":{:.2}}}",
                        f64::from(occ.x) / scale,
                        f64::from(occ.y) / scale,
                        f64::from(occ.width) / scale,
                        f64::from(occ.height) / scale,
                    ));
                }
            }
        }
    }
    let pids_str: Vec<String> = hosted_pids
        .iter()
        .copied()
        .filter(|&p| p > 0)
        .map(|p| p.to_string())
        .collect();
    format!(
        "{{\"cmd\":\"set_holes\",\"target\":{},\"holes\":[{}],\"occluders\":[{}],\"hosted_pids\":[{}]}}\n",
        json_escape(target),
        holes_parts.join(","),
        occ_parts.join(","),
        pids_str.join(","),
    )
}

/// Parse a `wc-compositor` `<wayland>.holes` JSON reply into [`HostOriginInfo`]
/// when the compositor reported a live content rectangle.
pub fn parse_host_origin_reply(line: &str) -> Option<HostOriginInfo> {
    let val = parse_json(line.trim()).ok()?;
    let obj = val.as_object()?;
    if obj.get("ok").and_then(JsonValue::as_bool) != Some(true) {
        return None;
    }
    let window_id = obj.get("window_id").and_then(JsonValue::as_f64)? as u64;
    if window_id == 0 {
        return None;
    }
    let x = obj.get("x").and_then(JsonValue::as_f64)?;
    let y = obj.get("y").and_then(JsonValue::as_f64)?;
    let width = obj.get("w").and_then(JsonValue::as_f64)?;
    let height = obj.get("h").and_then(JsonValue::as_f64)?;
    let scale = obj.get("scale").and_then(JsonValue::as_f64).unwrap_or(1.0);
    let screen_height = obj
        .get("screen_height")
        .and_then(JsonValue::as_f64)
        .unwrap_or(900.0);
    let host_pid = obj
        .get("host_pid")
        .and_then(JsonValue::as_i32)
        .filter(|&p| p > 0);
    if !x.is_finite()
        || !y.is_finite()
        || !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 0.0
    {
        return None;
    }
    Some(HostOriginInfo {
        window_id,
        x,
        y,
        width,
        height,
        scale,
        screen_height,
        host_pid,
    })
}

/// Persistent Unix-socket client forwarding `SetHoles` + `hosted_pids` and
/// querying live host desktop `NSWindow` content geometry from `wc-compositor`.
pub struct CompositorHolesClient {
    candidates: Vec<PathBuf>,
    target: String,
    stream: Option<UnixStream>,
    last_sent_holes: Option<String>,
}

impl CompositorHolesClient {
    pub fn new(candidates: Vec<PathBuf>, target: impl Into<String>) -> Self {
        Self {
            candidates,
            target: target.into(),
            stream: None,
            last_sent_holes: None,
        }
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// True if a compositor `.holes` Unix socket is connected or exists on disk.
    pub fn has_live_socket(&self) -> bool {
        self.stream.is_some() || self.candidates.iter().any(|p| p.exists())
    }

    fn send_rpc(&mut self, payload: &str) -> Option<String> {
        for attempt in 0..2 {
            if self.stream.is_none() {
                let path = self.candidates.iter().find(|p| p.exists())?;
                let Ok(stream) = UnixStream::connect(path) else {
                    return None;
                };
                let timeout = Some(std::time::Duration::from_millis(250));
                let _ = stream.set_read_timeout(timeout);
                let _ = stream.set_write_timeout(timeout);
                self.stream = Some(stream);
            }
            let stream = self.stream.as_mut()?;
            if stream.write_all(payload.as_bytes()).is_ok() && stream.flush().is_ok() {
                let mut reply = String::new();
                let mut reader = BufReader::new(&*stream);
                if reader.read_line(&mut reply).is_ok() && !reply.is_empty() {
                    return Some(reply);
                }
            }
            self.stream = None;
            if attempt == 1 {
                return None;
            }
        }
        None
    }

    pub fn query_host_rect(&mut self) -> Option<HostOriginInfo> {
        let req = format!(
            "{{\"cmd\":\"get_host_rect\",\"target\":{}}}\n",
            json_escape(&self.target)
        );
        let reply = self.send_rpc(&req)?;
        parse_host_origin_reply(&reply)
    }

    pub fn push_holes(
        &mut self,
        updates: &[crate::geometry::HoleGeometryUpdate],
        hosted_pids: &[i32],
    ) -> Option<HostOriginInfo> {
        self.push_holes_scaled(updates, hosted_pids, 1.0)
    }

    pub fn push_holes_scaled(
        &mut self,
        updates: &[crate::geometry::HoleGeometryUpdate],
        hosted_pids: &[i32],
        display_scale: f64,
    ) -> Option<HostOriginInfo> {
        let payload =
            format_set_holes_request_scaled(&self.target, updates, hosted_pids, display_scale);
        if self.last_sent_holes.as_deref() == Some(payload.as_str()) {
            return None;
        }
        let reply = self.send_rpc(&payload)?;
        self.last_sent_holes = Some(payload);
        parse_host_origin_reply(&reply)
    }

    pub fn clear_holes(&mut self) {
        let payload = format_set_holes_request(&self.target, &[], &[]);
        self.last_sent_holes = None;
        let _ = self.send_rpc(&payload);
    }
}

fn parse_update_backdrop_obj(obj: &BTreeMap<String, JsonValue>) -> Result<IpcMessage, String> {
    let cg_window_id = obj
        .get("cg_window_id")
        .or_else(|| obj.get("window_id"))
        .and_then(JsonValue::as_u32)
        .filter(|&id| id > 0);
    let app_id = obj
        .get("app_id")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clear = obj
        .get("clear")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let shm_path = obj
        .get("shm_path")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let iosurface_id = obj
        .get("iosurface_id")
        .and_then(JsonValue::as_u32)
        .unwrap_or(0);
    let pw = obj
        .get("pw")
        .or_else(|| obj.get("width"))
        .or_else(|| obj.get("w"))
        .and_then(JsonValue::as_i32)
        .unwrap_or(0);
    let ph = obj
        .get("ph")
        .or_else(|| obj.get("height"))
        .or_else(|| obj.get("h"))
        .and_then(JsonValue::as_i32)
        .unwrap_or(0);
    let stride = match obj.get("stride").and_then(JsonValue::as_i32) {
        Some(s) => s,
        None => pw.checked_mul(4).unwrap_or(-1),
    };
    if !clear {
        if shm_path.is_none() && iosurface_id == 0 {
            return Err("update_backdrop requires 'shm_path' or positive 'iosurface_id'".into());
        }
        let Some(min_stride) = pw.checked_mul(4) else {
            return Err("update_backdrop 'pw' overflows stride".into());
        };
        if pw <= 0 || ph <= 0 || stride < min_stride {
            return Err(
                "update_backdrop requires positive 'pw', 'ph', and 'stride' >= pw * 4".into(),
            );
        }
    }
    Ok(IpcMessage::UpdateBackdrop {
        cg_window_id,
        app_id,
        shm_path,
        iosurface_id,
        pw,
        ph,
        stride,
        clear,
    })
}

#[cfg(test)]
mod backdrop_ipc_tests {
    use super::*;

    #[test]
    fn parses_update_backdrop_cmd_and_event() {
        let cmd = IpcMessage::parse_line(
            r#"{"cmd":"update_backdrop","cg_window_id":42,"shm_path":"/tmp/bg.bgra","pw":320,"ph":240,"stride":1280}"#,
        )
        .unwrap();
        assert_eq!(
            cmd,
            IpcMessage::UpdateBackdrop {
                cg_window_id: Some(42),
                app_id: None,
                shm_path: Some("/tmp/bg.bgra".to_string()),
                iosurface_id: 0,
                pw: 320,
                ph: 240,
                stride: 1280,
                clear: false,
            }
        );

        let ev = IpcMessage::parse_line(
            r#"{"event":"update_backdrop","shm_path":"/tmp/desktop.bgra","width":1920,"height":1080}"#,
        )
        .unwrap();
        assert_eq!(
            ev,
            IpcMessage::UpdateBackdrop {
                cg_window_id: None,
                app_id: None,
                shm_path: Some("/tmp/desktop.bgra".to_string()),
                iosurface_id: 0,
                pw: 1920,
                ph: 1080,
                stride: 7680,
                clear: false,
            }
        );

        let clear = IpcMessage::parse_line(r#"{"cmd":"update_backdrop","cg_window_id":42,"clear":true}"#).unwrap();
        assert_eq!(
            clear,
            IpcMessage::UpdateBackdrop {
                cg_window_id: Some(42),
                app_id: None,
                shm_path: None,
                iosurface_id: 0,
                pw: 0,
                ph: 0,
                stride: 0,
                clear: true,
            }
        );

        assert!(IpcMessage::parse_line(r#"{"cmd":"update_backdrop","cg_window_id":42}"#).is_err());
        assert!(
            IpcMessage::parse_line(
                r#"{"cmd":"update_backdrop","cg_window_id":42,"shm_path":"/tmp/bg.bgra","pw":600000000,"ph":1,"stride":2147483647}"#
            )
            .is_err(),
            "overflowing pw * 4 must not pass stride validation via saturating_mul"
        );
    }

    #[test]
    fn set_holes_request_scales_cutouts_and_occluders_for_hidpi() {
        let updates = vec![crate::geometry::HoleGeometryUpdate {
            app_id: "macos-org.waycompose.safari-webkit".to_string(),
            content_rect: Rect::new(1200, 700, 1024, 720),
            corner_radius: 12.0,
            occluders: vec![Rect::new(0, 0, 2408, 72)],
            visible: true,
        }];
        let req_2x = format_set_holes_request_scaled("kwin", &updates, &[42], 2.0);
        let val = parse_json(req_2x.trim()).unwrap();
        let holes = val.as_object().unwrap().get("holes").unwrap().as_array().unwrap();
        assert_eq!(holes.len(), 1);
        let h0 = holes[0].as_object().unwrap();
        assert_eq!(h0.get("x").unwrap().as_f64(), Some(600.0));
        assert_eq!(h0.get("y").unwrap().as_f64(), Some(350.0));
        assert_eq!(h0.get("w").unwrap().as_f64(), Some(512.0));
        assert_eq!(h0.get("h").unwrap().as_f64(), Some(360.0));
        assert_eq!(h0.get("r").unwrap().as_f64(), Some(6.0));
        let occs = val
            .as_object()
            .unwrap()
            .get("occluders")
            .unwrap()
            .as_array()
            .unwrap();
        let o0 = occs[0].as_object().unwrap();
        assert_eq!(o0.get("w").unwrap().as_f64(), Some(1204.0));
        assert_eq!(o0.get("h").unwrap().as_f64(), Some(36.0));
    }

    #[test]
    fn json_parser_rejects_excessive_nesting_non_finite_numbers_and_decodes_surrogates() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(parse_json(&deep).is_err(), "deeply nested JSON must fail cleanly");

        let deep_obj = format!(
            "{}1{}",
            "{\"a\":".repeat(200),
            "}".repeat(200)
        );
        assert!(parse_json(&deep_obj).is_err(), "deeply nested object must fail cleanly");

        assert!(
            parse_json("1e999").is_err(),
            "overflowing JSON float must be rejected instead of producing Infinity"
        );

        let emoji = parse_json(r#""Safari \uD83D\uDE00 Tab""#).unwrap();
        assert_eq!(emoji.as_str(), Some("Safari 😀 Tab"));

        let lone = parse_json(r#""bad \uD83D end""#).unwrap();
        assert_eq!(lone.as_str(), Some("bad \u{FFFD} end"));
    }
}
