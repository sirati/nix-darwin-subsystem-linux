//! Zero-dependency D-Bus wire client/service over Unix domain sockets.
//!
//! Connects to the session D-Bus (`$session/bus` by default), performs standard
//! `EXTERNAL` SASL authentication, registers `org.waycompose.MacWindowBridge`,
//! and dispatches incoming KWin 6 JS bridge (`main.js`) and screen-recording
//! D-Bus method calls into [`crate::bridge::WindowBridge`]:
//!
//! - Service:   `org.waycompose.MacWindowBridge`
//! - Path:      `/org/waycompose/MacWindowBridge`
//! - Interface: `org.waycompose.MacWindowBridge`
//! - Methods:
//!   - `WindowGeometry(app_id: s, x: i, y: i, w: i, h: i, active: b, minimized: b)`
//!   - `WindowClosed(app_id: s)`
//!   - `SetRecording(active: b)`

use std::fmt::Write as FmtWrite;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::geometry::Rect;
use crate::kwin_ipc::IpcMessage;

// --------------------------------------------------------------- Constants ---

pub const DBUS_SERVICE_NAME: &str = "org.waycompose.MacWindowBridge";
pub const DBUS_OBJECT_PATH: &str = "/org/waycompose/MacWindowBridge";
pub const DBUS_INTERFACE: &str = "org.waycompose.MacWindowBridge";

pub const DBUS_WM_SERVICE_NAME: &str = "org.waycompose.MacWindowBridge.WM";
pub const DBUS_WM_OBJECT_PATH: &str = "/org/waycompose/MacWindowBridge/WM";
pub const DBUS_WM_INTERFACE: &str = "org.waycompose.MacWindowBridge.WM";

pub const DBUS_DAEMON_DEST: &str = "org.freedesktop.DBus";
pub const DBUS_DAEMON_PATH: &str = "/org/freedesktop/DBus";
pub const DBUS_DAEMON_IFACE: &str = "org.freedesktop.DBus";
const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";

pub const MSG_TYPE_METHOD_CALL: u8 = 1;
pub const MSG_TYPE_METHOD_RETURN: u8 = 2;
pub const MSG_TYPE_ERROR: u8 = 3;
pub const MSG_TYPE_SIGNAL: u8 = 4;

pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;

const REQUEST_NAME_REPLY_PRIMARY_OWNER: u32 = 1;
const REQUEST_NAME_REPLY_ALREADY_OWNER: u32 = 4;

const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
const MAX_DBUS_TYPE_DEPTH: usize = 64;
const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_millis(500);

const INTROSPECT_XML: &str = concat!(
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n",
    " \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n",
    "<node>\n",
    "  <interface name=\"org.waycompose.MacWindowBridge\">\n",
    "    <method name=\"WindowGeometry\">\n",
    "      <arg name=\"app_id\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"w\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"h\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"active\" type=\"b\" direction=\"in\"/>\n",
    "      <arg name=\"minimized\" type=\"b\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"WindowState\">\n",
    "      <arg name=\"app_id\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"frame_x\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"frame_y\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"frame_w\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"frame_h\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"client_x\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"client_y\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"client_w\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"client_h\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"active\" type=\"b\" direction=\"in\"/>\n",
    "      <arg name=\"minimized\" type=\"b\" direction=\"in\"/>\n",
    "      <arg name=\"workspace_visible\" type=\"b\" direction=\"in\"/>\n",
    "      <arg name=\"overview_active\" type=\"b\" direction=\"in\"/>\n",
    "      <arg name=\"occluders_json\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"WindowClosed\">\n",
    "      <arg name=\"app_id\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"ActivateWindow\">\n",
    "      <arg name=\"app_id\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"WaitActivateWindow\">\n",
    "      <arg name=\"app_id\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"SetRecording\">\n",
    "      <arg name=\"active\" type=\"b\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"OpenAppMenu\">\n",
    "      <arg name=\"pid\" type=\"u\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"GetAppMenu\">\n",
    "      <arg name=\"pid\" type=\"u\" direction=\"in\"/>\n",
    "      <arg name=\"menu_json\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"ShowAppsManager\"/>\n",
    "    <method name=\"OpenPermissionsChecklist\"/>\n",
    "    <method name=\"RestartHardwareHelper\"/>\n",
    "    <method name=\"RestartService\">\n",
    "      <arg name=\"service_id\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"GetPermissionsStatus\">\n",
    "      <arg name=\"status_json\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"OpenPermissionSettings\">\n",
    "      <arg name=\"permission\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"ActiveWindowChanged\">\n",
    "      <arg name=\"pid\" type=\"u\" direction=\"in\"/>\n",
    "      <arg name=\"app_id\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"caption\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"is_mac_proxy\" type=\"b\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"SetMacosDecorations\">\n",
    "      <arg name=\"mode\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"enabled\" type=\"b\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"GetMacosDecorations\">\n",
    "      <arg name=\"enabled\" type=\"b\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"LaunchWebKitBrowser\">\n",
    "      <arg name=\"url\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"ListRunningApps\">\n",
    "      <arg name=\"apps_json\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"ActivateApp\">\n",
    "      <arg name=\"pid\" type=\"i\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"ReopenApp\">\n",
    "      <arg name=\"bundle_id\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"CycleClosePolicy\">\n",
    "      <arg name=\"bundle_id\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"policy\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"PressMenuItem\">\n",
    "      <arg name=\"pid\" type=\"u\" direction=\"in\"/>\n",
    "      <arg name=\"path\" type=\"au\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"GetSoleWmMode\">\n",
    "      <arg name=\"enabled\" type=\"b\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"SetSoleWmMode\">\n",
    "      <arg name=\"enabled\" type=\"b\" direction=\"in\"/>\n",
    "      <arg name=\"effective\" type=\"b\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <signal name=\"ActivateWindow\">\n",
    "      <arg name=\"app_id\" type=\"s\"/>\n",
    "    </signal>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Peer\">\n",
    "    <method name=\"Ping\"/>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Introspectable\">\n",
    "    <method name=\"Introspect\">\n",
    "      <arg name=\"xml\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "  </interface>\n",
    "</node>\n",
);

// ------------------------------------------------------------ SASL helpers ---

/// Hex-encode the ASCII decimal UID string as required by D-Bus `AUTH EXTERNAL`.
pub fn encode_hex_uid(uid: u32) -> String {
    let dec = uid.to_string();
    let mut out = String::with_capacity(dec.len() * 2);
    for b in dec.bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Build the initial client SASL line `\0AUTH EXTERNAL <hex-uid>\r\n`.
pub fn format_external_auth(uid: u32) -> Vec<u8> {
    let hex_uid = encode_hex_uid(uid);
    let mut out = Vec::with_capacity(18 + hex_uid.len());
    out.push(0);
    out.extend_from_slice(b"AUTH EXTERNAL ");
    out.extend_from_slice(hex_uid.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaslResponse {
    Ok(String),
    Data(String),
    Rejected(Vec<String>),
    Error(String),
    Other(String),
}

pub fn parse_sasl_line(line: &str) -> SaslResponse {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if let Some(rest) = trimmed.strip_prefix("OK") {
        return SaslResponse::Ok(rest.trim().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("DATA") {
        return SaslResponse::Data(rest.trim().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("REJECTED") {
        let mechs = rest.split_whitespace().map(str::to_string).collect();
        return SaslResponse::Rejected(mechs);
    }
    if let Some(rest) = trimmed.strip_prefix("ERROR") {
        return SaslResponse::Error(rest.trim().to_string());
    }
    SaslResponse::Other(trimmed.to_string())
}

fn current_euid() -> u32 {
    wc_unix_ipc::current_euid()
}

// ----------------------------------------------------- D-Bus binary codec ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid D-Bus endian flag 0x{b:02x}"),
            )),
        }
    }

    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Little => b'l',
            Self::Big => b'B',
        }
    }

    fn u16_from_bytes(self, b: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        }
    }

    fn u32_from_bytes(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }

    fn u64_from_bytes(self, b: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(b),
            Self::Big => u64::from_be_bytes(b),
        }
    }

    fn u32_to_bytes(self, v: u32) -> [u8; 4] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    fn u64_to_bytes(self, v: u64) -> [u8; 8] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }
}

#[inline]
const fn align_up(pos: usize, align: usize) -> usize {
    (pos + align - 1) & !(align - 1)
}

/// D-Bus binary wire serializer with spec-compliant alignment.
#[derive(Debug, Clone)]
pub struct DbusWriter {
    buf: Vec<u8>,
    endian: Endian,
}

impl DbusWriter {
    pub fn new(endian: Endian) -> Self {
        Self {
            buf: Vec::with_capacity(64),
            endian,
        }
    }

    pub fn new_le() -> Self {
        Self::new(Endian::Little)
    }

    pub fn align(&mut self, align: usize) {
        let target = align_up(self.buf.len(), align);
        self.buf.resize(target, 0);
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&self.endian.u32_to_bytes(v));
    }

    pub fn put_i32(&mut self, v: i32) {
        self.put_u32(v as u32);
    }

    pub fn put_f64(&mut self, v: f64) {
        self.align(8);
        self.buf
            .extend_from_slice(&self.endian.u64_to_bytes(v.to_bits()));
    }

    pub fn put_bool(&mut self, v: bool) {
        self.put_u32(u32::from(v));
    }

    pub fn put_string(&mut self, s: &str) {
        self.put_u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    pub fn put_object_path(&mut self, path: &str) {
        self.put_string(path);
    }

    pub fn put_signature(&mut self, sig: &str) {
        self.put_u8(sig.len() as u8);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
    }

    pub fn put_bytes(&mut self, data: &[u8]) {
        self.put_u32(data.len() as u32);
        self.buf.extend_from_slice(data);
    }

    pub fn put_array<F>(&mut self, elem_align: usize, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&[0u8; 4]);
        self.align(elem_align);
        let data_start = self.buf.len();
        f(self);
        let byte_len = (self.buf.len() - data_start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&self.endian.u32_to_bytes(byte_len));
    }

    pub fn put_struct<F>(&mut self, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(8);
        f(self);
    }

    pub fn put_dict_entry<F>(&mut self, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(8);
        f(self);
    }

    pub fn put_string_array(&mut self, items: &[&str]) {
        self.put_array(4, |w| {
            for item in items {
                w.put_string(item);
            }
        });
    }

    pub fn put_variant<F>(&mut self, sig: &str, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.put_signature(sig);
        f(self);
    }

    pub fn put_variant_string(&mut self, val: &str) {
        self.put_signature("s");
        self.put_string(val);
    }

    pub fn put_variant_object_path(&mut self, path: &str) {
        self.put_signature("o");
        self.put_object_path(path);
    }

    pub fn put_variant_bool(&mut self, val: bool) {
        self.put_signature("b");
        self.put_bool(val);
    }

    pub fn put_variant_u32(&mut self, val: u32) {
        self.put_signature("u");
        self.put_u32(val);
    }

    pub fn put_variant_i32(&mut self, val: i32) {
        self.put_signature("i");
        self.put_i32(val);
    }

    pub fn put_variant_u8(&mut self, val: u8) {
        self.put_signature("y");
        self.put_u8(val);
    }

    pub fn put_variant_string_array(&mut self, items: &[&str]) {
        self.put_signature("as");
        self.put_string_array(items);
    }

    fn put_header_field_str(&mut self, code: u8, sig: &str, val: &str) {
        self.align(8);
        self.put_u8(code);
        self.put_signature(sig);
        self.put_string(val);
    }

    fn put_header_field_u32(&mut self, code: u8, val: u32) {
        self.align(8);
        self.put_u8(code);
        self.put_signature("u");
        self.put_u32(val);
    }

    fn put_header_field_sig(&mut self, code: u8, val: &str) {
        self.align(8);
        self.put_u8(code);
        self.put_signature("g");
        self.put_signature(val);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// D-Bus binary wire deserializer supporting both `'l'` and `'B'` byte orders.
pub struct DbusReader<'a> {
    buf: &'a [u8],
    pos: usize,
    endian: Endian,
}

impl<'a> DbusReader<'a> {
    pub fn new(buf: &'a [u8], endian: Endian) -> Self {
        Self {
            buf,
            pos: 0,
            endian,
        }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn align(&mut self, align: usize) -> io::Result<()> {
        let next = align_up(self.pos, align);
        if next > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus alignment padding",
            ));
        }
        self.pos = next;
        Ok(())
    }

    pub fn get_u8(&mut self) -> io::Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus byte",
            ));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn get_u16(&mut self) -> io::Result<u16> {
        self.align(2)?;
        if self.pos + 2 > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus u16",
            ));
        }
        let b: [u8; 2] = self.buf[self.pos..self.pos + 2]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        self.pos += 2;
        Ok(self.endian.u16_from_bytes(b))
    }

    pub fn get_i16(&mut self) -> io::Result<i16> {
        self.get_u16().map(|v| v as i16)
    }

    pub fn get_u32(&mut self) -> io::Result<u32> {
        self.align(4)?;
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus u32",
            ));
        }
        let b: [u8; 4] = self.buf[self.pos..self.pos + 4]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        self.pos += 4;
        Ok(self.endian.u32_from_bytes(b))
    }

    pub fn get_i32(&mut self) -> io::Result<i32> {
        self.get_u32().map(|v| v as i32)
    }

    pub fn get_u64(&mut self) -> io::Result<u64> {
        self.align(8)?;
        if self.pos + 8 > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus u64",
            ));
        }
        let b: [u8; 8] = self.buf[self.pos..self.pos + 8]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        self.pos += 8;
        Ok(self.endian.u64_from_bytes(b))
    }

    pub fn get_i64(&mut self) -> io::Result<i64> {
        self.get_u64().map(|v| v as i64)
    }

    pub fn get_f64(&mut self) -> io::Result<f64> {
        self.get_u64().map(f64::from_bits)
    }

    pub fn get_bool(&mut self) -> io::Result<bool> {
        match self.get_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid D-Bus boolean value {other}"),
            )),
        }
    }

    pub fn get_string(&mut self) -> io::Result<String> {
        let len = self.get_u32()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "string length overflow"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus string",
            ));
        }
        if self.buf[self.pos + len] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus string missing trailing NUL",
            ));
        }
        let raw = &self.buf[self.pos..self.pos + len];
        let s = std::str::from_utf8(raw)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 D-Bus string"))?
            .to_string();
        self.pos = end;
        Ok(s)
    }

    pub fn get_signature(&mut self) -> io::Result<String> {
        let len = self.get_u8()? as usize;
        let end = self.pos + len + 1;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus signature",
            ));
        }
        if self.buf[self.pos + len] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus signature missing trailing NUL",
            ));
        }
        let raw = &self.buf[self.pos..self.pos + len];
        let s = std::str::from_utf8(raw)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 D-Bus signature"))?
            .to_string();
        self.pos = end;
        Ok(s)
    }

    pub fn get_string_array(&mut self) -> io::Result<Vec<String>> {
        let byte_len = self.get_u32()? as usize;
        self.align(4)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "string array overflow"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated string array",
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(self.get_string()?);
        }
        Ok(out)
    }

    pub fn get_i32_array(&mut self) -> io::Result<Vec<i32>> {
        let byte_len = self.get_u32()? as usize;
        self.align(4)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "i32 array overflow"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated i32 array",
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(self.get_i32()?);
        }
        Ok(out)
    }

    pub fn get_u32_array(&mut self) -> io::Result<Vec<u32>> {
        let byte_len = self.get_u32()? as usize;
        self.align(4)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "u32 array overflow"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated u32 array",
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(self.get_u32()?);
        }
        Ok(out)
    }

    pub fn skip_variant(&mut self) -> io::Result<()> {
        let inner = self.get_signature()?;
        let mut idx = 0;
        self.skip_single_complete_type(inner.as_bytes(), &mut idx, 0)
    }

    fn get_numeric_as_i32(&mut self, type_code: u8) -> io::Result<i32> {
        match type_code {
            b'i' => self.get_i32(),
            b'u' => self.get_u32().map(|v| v as i32),
            b'd' => self.get_f64().map(|v| v.round() as i32),
            b'x' => self.get_i64().map(|v| v as i32),
            b't' => self.get_u64().map(|v| v as i32),
            b'n' => self.get_i16().map(i32::from),
            b'q' => self.get_u16().map(i32::from),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported numeric D-Bus type '{}'", other as char),
            )),
        }
    }

    fn get_numeric_as_u32(&mut self, type_code: u8) -> io::Result<u32> {
        match type_code {
            b'u' => self.get_u32(),
            b'i' => self.get_i32().map(|v| v.max(0) as u32),
            b'd' => self.get_f64().map(|v| {
                if v.is_finite() && v >= 0.0 {
                    v.round().min(u32::MAX as f64) as u32
                } else {
                    0
                }
            }),
            b'x' => self.get_i64().map(|v| v.clamp(0, i64::from(u32::MAX)) as u32),
            b't' => self.get_u64().map(|v| v.min(u64::from(u32::MAX)) as u32),
            b'n' => self.get_i16().map(|v| v.max(0) as u32),
            b'q' => self.get_u16().map(u32::from),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported numeric D-Bus type '{}'", other as char),
            )),
        }
    }

    fn skip_bytes(&mut self, n: usize) -> io::Result<()> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "skip overflow"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus payload",
            ));
        }
        self.pos = end;
        Ok(())
    }

    fn skip_single_complete_type(
        &mut self,
        sig: &[u8],
        idx: &mut usize,
        depth: usize,
    ) -> io::Result<()> {
        if depth >= MAX_DBUS_TYPE_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus type nesting depth exceeded",
            ));
        }
        let Some(&code) = sig.get(*idx) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected end of D-Bus type signature",
            ));
        };
        *idx += 1;
        match code {
            b'y' => self.skip_bytes(1),
            b'n' | b'q' => {
                self.align(2)?;
                self.skip_bytes(2)
            }
            b'b' | b'i' | b'u' | b'h' => {
                self.align(4)?;
                self.skip_bytes(4)
            }
            b'x' | b't' | b'd' => {
                self.align(8)?;
                self.skip_bytes(8)
            }
            b's' | b'o' => self.get_string().map(|_| ()),
            b'g' => self.get_signature().map(|_| ()),
            b'v' => {
                let inner = self.get_signature()?;
                let mut inner_idx = 0;
                self.skip_single_complete_type(inner.as_bytes(), &mut inner_idx, depth + 1)
            }
            b'a' => {
                let elem_code = *sig.get(*idx).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "truncated array signature")
                })?;
                let elem_align = type_alignment(elem_code)?;
                let byte_len = self.get_u32()? as usize;
                self.align(elem_align)?;
                self.skip_bytes(byte_len)?;
                advance_type_sig(sig, idx, depth + 1)
            }
            b'(' => {
                self.align(8)?;
                while *idx < sig.len() && sig[*idx] != b')' {
                    self.skip_single_complete_type(sig, idx, depth + 1)?;
                }
                if sig.get(*idx) != Some(&b')') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unclosed struct signature",
                    ));
                }
                *idx += 1;
                Ok(())
            }
            b'{' => {
                self.align(8)?;
                self.skip_single_complete_type(sig, idx, depth + 1)?;
                self.skip_single_complete_type(sig, idx, depth + 1)?;
                if sig.get(*idx) != Some(&b'}') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unclosed dict entry signature",
                    ));
                }
                *idx += 1;
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown D-Bus type code 0x{other:02x}"),
            )),
        }
    }
}

fn type_alignment(code: u8) -> io::Result<usize> {
    match code {
        b'y' | b'g' | b'v' => Ok(1),
        b'n' | b'q' => Ok(2),
        b'b' | b'i' | b'u' | b's' | b'o' | b'h' | b'a' => Ok(4),
        b'x' | b't' | b'd' | b'(' | b'{' => Ok(8),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown D-Bus type alignment for 0x{other:02x}"),
        )),
    }
}

fn advance_type_sig(sig: &[u8], idx: &mut usize, depth: usize) -> io::Result<()> {
    if depth >= MAX_DBUS_TYPE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "D-Bus signature nesting depth exceeded",
        ));
    }
    let Some(&code) = sig.get(*idx) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected end of D-Bus signature",
        ));
    };
    *idx += 1;
    match code {
        b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b's' | b'o' | b'g'
        | b'v' | b'h' => Ok(()),
        b'a' => advance_type_sig(sig, idx, depth + 1),
        b'(' => {
            while *idx < sig.len() && sig[*idx] != b')' {
                advance_type_sig(sig, idx, depth + 1)?;
            }
            if sig.get(*idx) != Some(&b')') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unclosed struct signature",
                ));
            }
            *idx += 1;
            Ok(())
        }
        b'{' => {
            advance_type_sig(sig, idx, depth + 1)?;
            advance_type_sig(sig, idx, depth + 1)?;
            if sig.get(*idx) != Some(&b'}') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unclosed dict entry signature",
                ));
            }
            *idx += 1;
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown D-Bus type 0x{other:02x}"),
        )),
    }
}

// ----------------------------------------------------------- D-Bus message ---

/// Decoded D-Bus wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusMessage {
    pub endian: Endian,
    pub msg_type: u8,
    pub flags: u8,
    pub serial: u32,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    pub signature: Option<String>,
    pub body: Vec<u8>,
}

impl DbusMessage {
    pub fn hello(serial: u32) -> Self {
        Self {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(DBUS_DAEMON_PATH.to_string()),
            interface: Some(DBUS_DAEMON_IFACE.to_string()),
            member: Some("Hello".to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(DBUS_DAEMON_DEST.to_string()),
            sender: None,
            signature: None,
            body: Vec::new(),
        }
    }

    pub fn request_name(serial: u32, name: &str, flags: u32) -> Self {
        let mut body = DbusWriter::new_le();
        body.put_string(name);
        body.put_u32(flags);
        Self {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(DBUS_DAEMON_PATH.to_string()),
            interface: Some(DBUS_DAEMON_IFACE.to_string()),
            member: Some("RequestName".to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(DBUS_DAEMON_DEST.to_string()),
            sender: None,
            signature: Some("su".to_string()),
            body: body.into_bytes(),
        }
    }

    pub fn method_return(
        serial: u32,
        reply_serial: u32,
        destination: Option<&str>,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_RETURN,
            flags: 0,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: Some(reply_serial),
            destination: destination.map(str::to_string),
            sender: None,
            signature: signature.filter(|s| !s.is_empty()).map(str::to_string),
            body,
        }
    }

    pub fn error_reply(
        serial: u32,
        reply_serial: u32,
        destination: Option<&str>,
        error_name: &str,
        error_message: &str,
    ) -> Self {
        let mut body = DbusWriter::new_le();
        body.put_string(error_message);
        Self {
            endian: Endian::Little,
            msg_type: MSG_TYPE_ERROR,
            flags: 0,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: Some(error_name.to_string()),
            reply_serial: Some(reply_serial),
            destination: destination.map(str::to_string),
            sender: None,
            signature: Some("s".to_string()),
            body: body.into_bytes(),
        }
    }

    pub fn method_call(
        serial: u32,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(interface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(destination.to_string()),
            sender: None,
            signature: signature.filter(|s| !s.is_empty()).map(str::to_string),
            body,
        }
    }

    pub fn signal(
        serial: u32,
        path: &str,
        interface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            endian: Endian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(interface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: signature.filter(|s| !s.is_empty()).map(str::to_string),
            body,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = DbusWriter::new(self.endian);
        w.put_u8(self.endian.to_byte());
        w.put_u8(self.msg_type);
        w.put_u8(self.flags);
        w.put_u8(1); // D-Bus wire protocol major version 1
        w.put_u32(self.body.len() as u32);
        w.put_u32(self.serial);
        w.put_u32(0); // placeholder for header fields array byte length

        let fields_start = w.buf.len();
        if let Some(ref path) = self.path {
            w.put_header_field_str(FIELD_PATH, "o", path);
        }
        if let Some(ref iface) = self.interface {
            w.put_header_field_str(FIELD_INTERFACE, "s", iface);
        }
        if let Some(ref member) = self.member {
            w.put_header_field_str(FIELD_MEMBER, "s", member);
        }
        if let Some(ref error_name) = self.error_name {
            w.put_header_field_str(FIELD_ERROR_NAME, "s", error_name);
        }
        if let Some(reply_serial) = self.reply_serial {
            w.put_header_field_u32(FIELD_REPLY_SERIAL, reply_serial);
        }
        if let Some(ref destination) = self.destination {
            w.put_header_field_str(FIELD_DESTINATION, "s", destination);
        }
        if let Some(ref sender) = self.sender {
            w.put_header_field_str(FIELD_SENDER, "s", sender);
        }
        if let Some(ref sig) = self.signature
            && !sig.is_empty()
        {
            w.put_header_field_sig(FIELD_SIGNATURE, sig);
        }

        let fields_len = (w.buf.len() - fields_start) as u32;
        w.buf[12..16].copy_from_slice(&self.endian.u32_to_bytes(fields_len));

        // D-Bus spec: header is always padded to an 8-byte boundary, even with an empty body.
        w.align(8);
        w.buf.extend_from_slice(&self.body);
        w.into_bytes()
    }

    /// Try to decode one complete D-Bus message from the front of `buf`.
    ///
    /// Returns `Ok(None)` when `buf` does not yet contain a complete message,
    /// or `Ok(Some((msg, bytes_consumed)))` once a full message is available.
    pub fn try_decode(buf: &[u8]) -> io::Result<Option<(Self, usize)>> {
        if buf.len() < 16 {
            return Ok(None);
        }
        let endian = Endian::from_byte(buf[0])?;
        let msg_type = buf[1];
        let flags = buf[2];
        let version = buf[3];
        if version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported D-Bus protocol version {version}"),
            ));
        }
        let body_len = endian.u32_from_bytes(
            buf[4..8]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ) as usize;
        let serial = endian.u32_from_bytes(
            buf[8..12]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        if serial == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus message has invalid serial 0",
            ));
        }
        let fields_len = endian.u32_from_bytes(
            buf[12..16]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ) as usize;

        if fields_len > MAX_MESSAGE_SIZE || body_len > MAX_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus message exceeds max size",
            ));
        }

        let fields_end = 16usize
            .checked_add(fields_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header fields overflow"))?;
        let body_start = align_up(fields_end, 8);
        let total_len = body_start
            .checked_add(body_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "message length overflow"))?;
        if total_len > MAX_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("D-Bus message exceeds max size ({total_len} > {MAX_MESSAGE_SIZE})"),
            ));
        }
        if buf.len() < total_len {
            return Ok(None);
        }

        let mut path = None;
        let mut interface = None;
        let mut member = None;
        let mut error_name = None;
        let mut reply_serial = None;
        let mut destination = None;
        let mut sender = None;
        let mut signature = None;

        // Slice starts at offset 0 so all 4/8-byte alignments match message-relative offsets.
        let mut r = DbusReader::new(&buf[..fields_end], endian);
        r.pos = 16;
        while r.pos < fields_end {
            r.align(8)?;
            if r.pos >= fields_end {
                break;
            }
            let code = r.get_u8()?;
            let var_sig = r.get_signature()?;
            match (code, var_sig.as_str()) {
                (FIELD_PATH, "o") => path = Some(r.get_string()?),
                (FIELD_INTERFACE, "s") => interface = Some(r.get_string()?),
                (FIELD_MEMBER, "s") => member = Some(r.get_string()?),
                (FIELD_ERROR_NAME, "s") => error_name = Some(r.get_string()?),
                (FIELD_REPLY_SERIAL, "u") => reply_serial = Some(r.get_u32()?),
                (FIELD_DESTINATION, "s") => destination = Some(r.get_string()?),
                (FIELD_SENDER, "s") => sender = Some(r.get_string()?),
                (FIELD_SIGNATURE, "g") => signature = Some(r.get_signature()?),
                (_, sig_str) => {
                    let mut idx = 0;
                    r.skip_single_complete_type(sig_str.as_bytes(), &mut idx, 0)?;
                }
            }
        }

        let body = buf[body_start..total_len].to_vec();
        Ok(Some((
            Self {
                endian,
                msg_type,
                flags,
                serial,
                path,
                interface,
                member,
                error_name,
                reply_serial,
                destination,
                sender,
                signature,
                body,
            },
            total_len,
        )))
    }
}

// ------------------------------------------------------ Bridge D-Bus events ---

/// High-level bridge event decoded from an incoming D-Bus `METHOD_CALL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbusBridgeEvent {
    WindowGeometry {
        app_id: String,
        rect: Rect,
        active: bool,
        minimized: bool,
    },
    WindowState {
        app_id: String,
        frame_rect: Rect,
        client_rect: Rect,
        active: bool,
        minimized: bool,
        workspace_visible: bool,
        overview_active: bool,
        occluders: Vec<Rect>,
    },
    WindowClosed {
        app_id: String,
    },
    ActivateWindow {
        app_id: String,
    },
    SetRecording {
        active: bool,
    },
    ActiveWindowChanged {
        pid: u32,
        app_id: String,
        caption: String,
        is_mac_proxy: bool,
    },
}

impl From<DbusBridgeEvent> for IpcMessage {
    fn from(ev: DbusBridgeEvent) -> Self {
        match ev {
            DbusBridgeEvent::WindowGeometry {
                app_id,
                rect,
                active,
                minimized,
            } => Self::GeometryEvent {
                app_id: Some(app_id),
                cg_window_id: None,
                rect,
                client_rect: None,
                occluders: Vec::new(),
                workspace_visible: None,
                overview_active: None,
                active,
                minimized,
            },
            DbusBridgeEvent::WindowState {
                app_id,
                frame_rect,
                client_rect,
                active,
                minimized,
                workspace_visible,
                overview_active,
                occluders,
            } => Self::GeometryEvent {
                app_id: Some(app_id),
                cg_window_id: None,
                rect: frame_rect,
                client_rect: Some(client_rect),
                occluders,
                workspace_visible: Some(workspace_visible),
                overview_active: Some(overview_active),
                active,
                minimized,
            },
            DbusBridgeEvent::WindowClosed { app_id } => Self::ClosedEvent {
                app_id: Some(app_id),
                cg_window_id: None,
            },
            DbusBridgeEvent::ActivateWindow { app_id } => Self::ActivateWindow {
                app_id: Some(app_id),
                cg_window_id: None,
            },
            DbusBridgeEvent::SetRecording { active } => Self::SetRecording { active },
            DbusBridgeEvent::ActiveWindowChanged {
                pid,
                app_id,
                caption,
                is_mac_proxy,
            } => Self::ActiveWindowChanged {
                pid,
                app_id,
                caption,
                is_mac_proxy,
            },
        }
    }
}

enum MethodDispatch {
    Event(DbusBridgeEvent),
    EmptyOk,
    IntrospectXml,
    WaitActivateWindow,
    Error(&'static str, String),
}

/// Decode an incoming `org.waycompose.MacWindowBridge` `METHOD_CALL` into a [`DbusBridgeEvent`].
pub fn decode_bridge_method_call(msg: &DbusMessage) -> Result<DbusBridgeEvent, (&'static str, String)> {
    match dispatch_method_call(msg) {
        MethodDispatch::Event(ev) => Ok(ev),
        MethodDispatch::Error(name, detail) => Err((name, detail)),
        MethodDispatch::EmptyOk
        | MethodDispatch::IntrospectXml
        | MethodDispatch::WaitActivateWindow => Err((
            "org.freedesktop.DBus.Error.UnknownMethod",
            "not a bridge event method".to_string(),
        )),
    }
}

fn dispatch_method_call(msg: &DbusMessage) -> MethodDispatch {
    let iface = msg.interface.as_deref();
    let member = msg.member.as_deref().unwrap_or("");
    let path = msg.path.as_deref().unwrap_or("");

    if iface == Some(DBUS_PEER_IFACE) && member == "Ping" {
        return MethodDispatch::EmptyOk;
    }
    if iface == Some(DBUS_INTROSPECT_IFACE)
        && member == "Introspect"
        && (path == DBUS_OBJECT_PATH || path == "/")
    {
        return MethodDispatch::IntrospectXml;
    }

    if path != DBUS_OBJECT_PATH {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.UnknownObject",
            format!("unknown object path {path:?}"),
        );
    }

    if let Some(i) = iface
        && i != DBUS_INTERFACE
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.UnknownInterface",
            format!("unknown interface {i:?}"),
        );
    }

    let sig = msg.signature.as_deref();
    match member {
        "WindowGeometry" => decode_window_geometry_args(&msg.body, msg.endian, sig),
        "WindowState" => decode_window_state_args(&msg.body, msg.endian, sig),
        "WindowClosed" => decode_window_closed_args(&msg.body, msg.endian, sig),
        "ActivateWindow" => decode_activate_window_args(&msg.body, msg.endian, sig),
        "WaitActivateWindow" => MethodDispatch::WaitActivateWindow,
        "SetRecording" => decode_set_recording_args(&msg.body, msg.endian, sig),
        "ActiveWindowChanged" => decode_active_window_changed_args(&msg.body, msg.endian, sig),
        other => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.UnknownMethod",
            format!("unknown method {other:?} on {DBUS_INTERFACE}"),
        ),
    }
}

fn is_numeric_dbus_type(c: u8) -> bool {
    matches!(c, b'i' | b'u' | b'd' | b'x' | b't' | b'n' | b'q')
}

fn decode_window_state_args(
    body: &[u8],
    endian: Endian,
    signature: Option<&str>,
) -> MethodDispatch {
    let effective_sig = signature.unwrap_or("siiiiiiiibbbbs");
    let sig_bytes = effective_sig.as_bytes();
    if sig_bytes.len() < 14
        || sig_bytes[0] != b's'
        || !sig_bytes[1..9].iter().all(|&c| is_numeric_dbus_type(c))
        || sig_bytes[9] != b'b'
        || sig_bytes[10] != b'b'
        || sig_bytes[11] != b'b'
        || sig_bytes[12] != b'b'
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowState expects signature 'siiiiiiiibbbbs' (or a(iiii)/ai), got {effective_sig:?}"),
        );
    }
    let occ_sig = &effective_sig[13..];
    if !matches!(occ_sig, "s" | "a(iiii)" | "ai") {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowState unsupported occluders signature {occ_sig:?}"),
        );
    }

    let mut r = DbusReader::new(body, endian);
    let parsed = (|| -> io::Result<DbusBridgeEvent> {
        let app_id = r.get_string()?;
        let fx = r.get_numeric_as_i32(sig_bytes[1])?;
        let fy = r.get_numeric_as_i32(sig_bytes[2])?;
        let fw = r.get_numeric_as_i32(sig_bytes[3])?;
        let fh = r.get_numeric_as_i32(sig_bytes[4])?;
        let cx = r.get_numeric_as_i32(sig_bytes[5])?;
        let cy = r.get_numeric_as_i32(sig_bytes[6])?;
        let cw = r.get_numeric_as_i32(sig_bytes[7])?;
        let ch = r.get_numeric_as_i32(sig_bytes[8])?;
        let active = r.get_bool()?;
        let minimized = r.get_bool()?;
        let workspace_visible = r.get_bool()?;
        let overview_active = r.get_bool()?;
        let occluders = match occ_sig {
            "s" => {
                let json = r.get_string()?;
                crate::kwin_ipc::parse_occluders_json(&json).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("invalid occluders JSON: {e}"))
                })?
            }
            "a(iiii)" => {
                let byte_len = r.get_u32()? as usize;
                r.align(8)?;
                let end = r.position().checked_add(byte_len).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "occluders length overflow")
                })?;
                if end > r.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated occluders array",
                    ));
                }
                let mut rects = Vec::new();
                while r.position() < end {
                    r.align(8)?;
                    let ox = r.get_i32()?;
                    let oy = r.get_i32()?;
                    let ow = r.get_i32()?;
                    let oh = r.get_i32()?;
                    let rect = Rect::new(ox, oy, ow, oh);
                    if rect.has_positive_size() {
                        rects.push(rect);
                    }
                }
                if r.position() != end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "occluders array boundary mismatch",
                    ));
                }
                rects
            }
            "ai" => {
                let byte_len = r.get_u32()? as usize;
                r.align(4)?;
                let end = r.position().checked_add(byte_len).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "occluders length overflow")
                })?;
                if end > r.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated occluders array",
                    ));
                }
                let mut vals = Vec::new();
                while r.position() < end {
                    vals.push(r.get_i32()?);
                }
                if r.position() != end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "occluders array boundary mismatch",
                    ));
                }
                vals.as_chunks::<4>().0.iter()
                    .map(|c| Rect::new(c[0], c[1], c[2], c[3]))
                    .filter(Rect::has_positive_size)
                    .collect()
            }
            _ => Vec::new(),
        };
        Ok(DbusBridgeEvent::WindowState {
            app_id,
            frame_rect: Rect::new(fx, fy, fw, fh),
            client_rect: Rect::new(cx, cy, cw, ch),
            active,
            minimized,
            workspace_visible,
            overview_active,
            occluders,
        })
    })();

    match parsed {
        Ok(ev) => MethodDispatch::Event(ev),
        Err(e) => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowState decode failed: {e}"),
        ),
    }
}

fn decode_activate_window_args(
    body: &[u8],
    endian: Endian,
    signature: Option<&str>,
) -> MethodDispatch {
    if let Some(sig) = signature
        && sig != "s"
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("ActivateWindow expects signature 's', got {sig:?}"),
        );
    }
    let mut r = DbusReader::new(body, endian);
    match r.get_string() {
        Ok(app_id) => MethodDispatch::Event(DbusBridgeEvent::ActivateWindow { app_id }),
        Err(e) => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("ActivateWindow decode failed: {e}"),
        ),
    }
}

fn decode_window_geometry_args(
    body: &[u8],
    endian: Endian,
    signature: Option<&str>,
) -> MethodDispatch {
    let effective_sig = signature.unwrap_or("siiiibb");
    let sig_bytes = effective_sig.as_bytes();
    if sig_bytes.len() != 7
        || sig_bytes[0] != b's'
        || sig_bytes[5] != b'b'
        || sig_bytes[6] != b'b'
        || !sig_bytes[1..5]
            .iter()
            .all(|&c| matches!(c, b'i' | b'u' | b'd' | b'x' | b't' | b'n' | b'q'))
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowGeometry expects signature 'siiiibb', got {effective_sig:?}"),
        );
    }

    let mut r = DbusReader::new(body, endian);
    let parsed = (|| -> io::Result<DbusBridgeEvent> {
        let app_id = r.get_string()?;
        let x = r.get_numeric_as_i32(sig_bytes[1])?;
        let y = r.get_numeric_as_i32(sig_bytes[2])?;
        let w = r.get_numeric_as_i32(sig_bytes[3])?;
        let h = r.get_numeric_as_i32(sig_bytes[4])?;
        let active = r.get_bool()?;
        let minimized = r.get_bool()?;
        Ok(DbusBridgeEvent::WindowGeometry {
            app_id,
            rect: Rect::new(x, y, w, h),
            active,
            minimized,
        })
    })();

    match parsed {
        Ok(ev) => MethodDispatch::Event(ev),
        Err(e) => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowGeometry decode failed: {e}"),
        ),
    }
}

fn decode_window_closed_args(
    body: &[u8],
    endian: Endian,
    signature: Option<&str>,
) -> MethodDispatch {
    if let Some(sig) = signature
        && sig != "s"
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowClosed expects signature 's', got {sig:?}"),
        );
    }
    let mut r = DbusReader::new(body, endian);
    match r.get_string() {
        Ok(app_id) => MethodDispatch::Event(DbusBridgeEvent::WindowClosed { app_id }),
        Err(e) => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("WindowClosed decode failed: {e}"),
        ),
    }
}

fn decode_set_recording_args(
    body: &[u8],
    endian: Endian,
    signature: Option<&str>,
) -> MethodDispatch {
    if let Some(sig) = signature
        && sig != "b"
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("SetRecording expects signature 'b', got {sig:?}"),
        );
    }
    let mut r = DbusReader::new(body, endian);
    match r.get_bool() {
        Ok(active) => MethodDispatch::Event(DbusBridgeEvent::SetRecording { active }),
        Err(e) => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("SetRecording decode failed: {e}"),
        ),
    }
}

fn decode_active_window_changed_args(
    body: &[u8],
    endian: Endian,
    signature: Option<&str>,
) -> MethodDispatch {
    let effective_sig = signature.unwrap_or("ussb");
    let sig_bytes = effective_sig.as_bytes();
    if sig_bytes.len() != 4
        || !is_numeric_dbus_type(sig_bytes[0])
        || sig_bytes[1] != b's'
        || sig_bytes[2] != b's'
        || sig_bytes[3] != b'b'
    {
        return MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("ActiveWindowChanged expects signature 'ussb', got {effective_sig:?}"),
        );
    }
    let mut r = DbusReader::new(body, endian);
    let parsed = (|| -> io::Result<DbusBridgeEvent> {
        let pid = r.get_numeric_as_u32(sig_bytes[0])?;
        let app_id = r.get_string()?;
        let caption = r.get_string()?;
        let is_mac_proxy = r.get_bool()?;
        Ok(DbusBridgeEvent::ActiveWindowChanged {
            pid,
            app_id,
            caption,
            is_mac_proxy,
        })
    })();
    match parsed {
        Ok(ev) => MethodDispatch::Event(ev),
        Err(e) => MethodDispatch::Error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            format!("ActiveWindowChanged decode failed: {e}"),
        ),
    }
}

// ------------------------------------------------- Non-blocking D-Bus client ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbusState {
    Disconnected,
    Authenticating,
    WaitingHello,
    WaitingRequestName,
    Ready,
}

struct ActiveConn {
    stream: UnixStream,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    hello_serial: u32,
    request_name_serial: u32,
    tried_empty_external: bool,
    tried_anonymous: bool,
    /// Pending zero-timer `WaitActivateWindow` calls from KWin 6 JS bridge (`(serial, sender)`).
    activate_waiters: Vec<(u32, Option<String>)>,
}

/// Non-blocking session D-Bus client and `org.waycompose.MacWindowBridge` service.
///
/// Automatically retries connecting when the D-Bus Unix socket does not exist
/// yet (for example while `dbus-daemon` is still starting inside a container)
/// and reconnects if the bus restarts.
pub struct DbusBridge {
    socket_path: PathBuf,
    service_name: String,
    uid: u32,
    retry_interval: Duration,
    next_retry: Option<Instant>,
    next_serial: u32,
    conn: Option<ActiveConn>,
    state: DbusState,
    unique_name: Option<String>,
    name_acquired: bool,
    auto_register_session_services: bool,
}

/// Incoming D-Bus dispatch item delivered by [`DbusBridge::poll_dispatch`].
pub enum DbusIncoming<'a> {
    BridgeEvent(DbusBridgeEvent),
    ExtMethodCall(&'a DbusMessage),
    MethodReturn {
        reply_serial: u32,
        msg: &'a DbusMessage,
    },
    Signal(&'a DbusMessage),
}

impl DbusBridge {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self::with_options(
            socket_path.into(),
            DBUS_SERVICE_NAME.to_string(),
            current_euid(),
            DEFAULT_RETRY_INTERVAL,
        )
    }

    pub fn with_options(
        socket_path: PathBuf,
        service_name: String,
        uid: u32,
        retry_interval: Duration,
    ) -> Self {
        Self {
            socket_path,
            service_name,
            uid,
            retry_interval,
            next_retry: None,
            next_serial: 1,
            conn: None,
            state: DbusState::Disconnected,
            unique_name: None,
            name_acquired: false,
            auto_register_session_services: false,
        }
    }

    /// Enable automatic `org.freedesktop.Notifications` signal subscription and
    /// `org.kde.StatusNotifierWatcher.RegisterStatusNotifierItem` registration
    /// whenever the bus enters [`DbusState::Ready`].
    pub fn set_auto_register_session_services(&mut self, enabled: bool) {
        self.auto_register_session_services = enabled;
    }

    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.conn.as_ref().map(|c| c.stream.as_raw_fd())
    }

    pub fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    pub fn has_pending_tx(&self) -> bool {
        self.conn.as_ref().is_some_and(|c| !c.tx_buf.is_empty())
    }

    pub fn time_until_retry(&self, now: Instant) -> Option<Duration> {
        self.next_retry.map(|d| d.saturating_duration_since(now))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn state(&self) -> DbusState {
        self.state
    }

    pub fn is_ready(&self) -> bool {
        self.state == DbusState::Ready
    }

    pub fn unique_name(&self) -> Option<&str> {
        if self.state == DbusState::Ready {
            self.unique_name.as_deref()
        } else {
            None
        }
    }

    pub fn is_name_acquired(&self) -> bool {
        self.name_acquired
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1);
        if self.next_serial == 0 {
            self.next_serial = 1;
        }
        s
    }

    /// Allocate a non-zero D-Bus message serial for outbound calls (such as
    /// `org.freedesktop.Notifications.Notify`).
    pub fn next_serial(&mut self) -> u32 {
        self.alloc_serial()
    }

    /// Queue and flush an outbound D-Bus message once the bus connection is ready.
    pub fn send_message(&mut self, msg: &DbusMessage) -> bool {
        if self.state != DbusState::Ready {
            return false;
        }
        if let Some(conn) = self.conn.as_mut() {
            conn.tx_buf.extend_from_slice(&msg.encode());
        } else {
            return false;
        }
        let _ = self.flush_tx(Instant::now());
        true
    }

    /// Broadcast an activation request for `app_id` to the active Linux window
    /// manager (GNOME Shell 50 `org.waycompose.MacWindowBridge.WM.ActivateWindow`,
    /// D-Bus signal `ActivateWindow(s)`, and any pending KWin 6 JS
    /// `WaitActivateWindow` waiters).
    pub fn send_activate_window(&mut self, app_id: &str) {
        if self.state != DbusState::Ready {
            return;
        }
        let mut body = DbusWriter::new_le();
        body.put_string(app_id);
        let body_bytes = body.into_bytes();

        // 1. Complete any pending zero-timer KWin 6 `WaitActivateWindow` calls.
        let waiters = self
            .conn
            .as_mut()
            .map(|c| std::mem::take(&mut c.activate_waiters))
            .unwrap_or_default();
        for (reply_serial, sender) in waiters {
            let s = self.alloc_serial();
            let reply = DbusMessage::method_return(
                s,
                reply_serial,
                sender.as_deref(),
                Some("s"),
                body_bytes.clone(),
            );
            if let Some(conn) = self.conn.as_mut() {
                conn.tx_buf.extend_from_slice(&reply.encode());
            }
        }

        // 2. Emit `ActivateWindow(s)` signal on `/org/waycompose/MacWindowBridge`.
        let sig_serial = self.alloc_serial();
        let sig_msg = DbusMessage {
            endian: Endian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: sig_serial,
            path: Some(DBUS_OBJECT_PATH.to_string()),
            interface: Some(DBUS_INTERFACE.to_string()),
            member: Some("ActivateWindow".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: Some("s".to_string()),
            body: body_bytes.clone(),
        };

        // 3. Send fire-and-forget `ActivateWindow(s)` call to GNOME Shell 50 WM service.
        let call_serial = self.alloc_serial();
        let wm_call = DbusMessage {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: FLAG_NO_REPLY_EXPECTED,
            serial: call_serial,
            path: Some(DBUS_WM_OBJECT_PATH.to_string()),
            interface: Some(DBUS_WM_INTERFACE.to_string()),
            member: Some("ActivateWindow".to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(DBUS_WM_SERVICE_NAME.to_string()),
            sender: None,
            signature: Some("s".to_string()),
            body: body_bytes,
        };

        if let Some(conn) = self.conn.as_mut() {
            conn.tx_buf.extend_from_slice(&sig_msg.encode());
            conn.tx_buf.extend_from_slice(&wm_call.encode());
        }
        let _ = self.flush_tx(Instant::now());
    }

    fn disconnect(&mut self, now: Instant) {
        self.conn = None;
        self.state = DbusState::Disconnected;
        self.unique_name = None;
        self.name_acquired = false;
        self.next_retry = Some(now + self.retry_interval);
    }

    fn try_connect(&mut self, now: Instant) {
        if let Some(deadline) = self.next_retry
            && now < deadline
        {
            return;
        }
        let Ok(stream) = UnixStream::connect(&self.socket_path) else {
            self.next_retry = Some(now + self.retry_interval);
            return;
        };
        if stream.set_nonblocking(true).is_err() {
            self.next_retry = Some(now + self.retry_interval);
            return;
        }

        let tx_buf = format_external_auth(self.uid);
        self.conn = Some(ActiveConn {
            stream,
            tx_buf,
            rx_buf: Vec::with_capacity(512),
            hello_serial: 0,
            request_name_serial: 0,
            tried_empty_external: false,
            tried_anonymous: false,
            activate_waiters: Vec::new(),
        });
        self.state = DbusState::Authenticating;
        self.unique_name = None;
        self.name_acquired = false;
        self.next_retry = None;
    }

    fn flush_tx(&mut self, now: Instant) -> bool {
        let Some(conn) = self.conn.as_mut() else {
            return false;
        };
        while !conn.tx_buf.is_empty() {
            match conn.stream.write(&conn.tx_buf) {
                Ok(0) => {
                    eprintln!(
                        "wc-macos-window-bridge: D-Bus write EOF in state {:?} on {}",
                        self.state,
                        self.socket_path.display()
                    );
                    self.disconnect(now);
                    return false;
                }
                Ok(n) => {
                    conn.tx_buf.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!(
                        "wc-macos-window-bridge: D-Bus write error in state {:?} on {}: {e}",
                        self.state,
                        self.socket_path.display()
                    );
                    self.disconnect(now);
                    return false;
                }
            }
        }
        true
    }

    fn read_rx(&mut self, now: Instant) -> bool {
        let Some(conn) = self.conn.as_mut() else {
            return false;
        };
        let mut chunk = [0u8; 4096];
        loop {
            match conn.stream.read(&mut chunk) {
                Ok(0) => {
                    eprintln!(
                        "wc-macos-window-bridge: D-Bus peer closed connection in state {:?} on {}",
                        self.state,
                        self.socket_path.display()
                    );
                    self.disconnect(now);
                    return false;
                }
                Ok(n) => {
                    conn.rx_buf.extend_from_slice(&chunk[..n]);
                    if conn.rx_buf.len() > MAX_MESSAGE_SIZE * 2 {
                        self.disconnect(now);
                        return false;
                    }
                    if n < chunk.len() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!(
                        "wc-macos-window-bridge: D-Bus read error in state {:?} on {}: {e}",
                        self.state,
                        self.socket_path.display()
                    );
                    self.disconnect(now);
                    return false;
                }
            }
        }
        true
    }

    /// Drive non-blocking connection, SASL authentication, `Hello`, `RequestName`,
    /// and incoming `METHOD_CALL` dispatch. Returns the number of bridge events handled.
    pub fn poll<F>(&mut self, now: Instant, mut on_event: F) -> usize
    where
        F: FnMut(DbusBridgeEvent),
    {
        self.poll_dispatch(now, |inc| {
            if let DbusIncoming::BridgeEvent(ev) = inc {
                on_event(ev);
            }
            None
        })
    }

    /// Extended poll delivering bridge events, custom object method calls
    /// (`/MenuBar/<pid>`, `/StatusNotifierItem`, `/StatusNotifierMenu`,
    /// `OpenAppMenu`/`GetAppMenu`/`ShowAppsManager`), outbound notification
    /// `METHOD_RETURN`s, and incoming D-Bus signals through a single callback.
    pub fn poll_dispatch<F>(&mut self, now: Instant, mut on_incoming: F) -> usize
    where
        F: FnMut(DbusIncoming<'_>) -> Option<crate::appmenu::MenuDbusReply>,
    {
        if self.conn.is_none() {
            self.try_connect(now);
            if self.conn.is_none() {
                return 0;
            }
        }

        if !self.flush_tx(now) || !self.read_rx(now) {
            return 0;
        }

        if self.state == DbusState::Authenticating {
            if !self.step_sasl(now) {
                return 0;
            }
            if !self.flush_tx(now) {
                return 0;
            }
        }

        if self.state == DbusState::Authenticating {
            return 0;
        }

        let mut handled = 0usize;
        loop {
            let decoded = {
                let Some(conn) = self.conn.as_mut() else {
                    break;
                };
                match DbusMessage::try_decode(&conn.rx_buf) {
                    Ok(Some((msg, consumed))) => {
                        conn.rx_buf.drain(..consumed);
                        Some(msg)
                    }
                    Ok(None) => None,
                    Err(_) => {
                        self.disconnect(now);
                        return handled;
                    }
                }
            };

            let Some(msg) = decoded else {
                break;
            };

            if !self.handle_message(msg, now, &mut on_incoming, &mut handled) {
                return handled;
            }
        }

        let _ = self.flush_tx(now);
        handled
    }

    fn step_sasl(&mut self, now: Instant) -> bool {
        loop {
            let line = {
                let Some(conn) = self.conn.as_mut() else {
                    return false;
                };
                let Some(crlf) = conn.rx_buf.windows(2).position(|w| w == b"\r\n") else {
                    return true;
                };
                let raw: Vec<u8> = conn.rx_buf.drain(..crlf + 2).collect();
                String::from_utf8_lossy(&raw).into_owned()
            };

            match parse_sasl_line(&line) {
                SaslResponse::Ok(_guid) => {
                    let hello_serial = self.alloc_serial();
                    let hello_bytes = DbusMessage::hello(hello_serial).encode();
                    if let Some(conn) = self.conn.as_mut() {
                        conn.tx_buf.extend_from_slice(b"BEGIN\r\n");
                        conn.tx_buf.extend_from_slice(&hello_bytes);
                        conn.hello_serial = hello_serial;
                    }
                    self.state = DbusState::WaitingHello;
                    return true;
                }
                SaslResponse::Data(_) => {
                    if let Some(conn) = self.conn.as_mut() {
                        conn.tx_buf.extend_from_slice(b"DATA\r\n");
                    }
                }
                SaslResponse::Rejected(mechs) => {
                    let next_cmd = {
                        let Some(conn) = self.conn.as_mut() else {
                            return false;
                        };
                        if !conn.tried_empty_external && mechs.iter().any(|m| m == "EXTERNAL") {
                            conn.tried_empty_external = true;
                            Some(b"AUTH EXTERNAL\r\n".as_slice())
                        } else if !conn.tried_anonymous && mechs.iter().any(|m| m == "ANONYMOUS") {
                            conn.tried_anonymous = true;
                            Some(b"AUTH ANONYMOUS\r\n".as_slice())
                        } else {
                            None
                        }
                    };
                    if let Some(cmd) = next_cmd {
                        if let Some(conn) = self.conn.as_mut() {
                            conn.tx_buf.extend_from_slice(cmd);
                        }
                    } else {
                        self.disconnect(now);
                        return false;
                    }
                }
                SaslResponse::Error(_) | SaslResponse::Other(_) => {
                    self.disconnect(now);
                    return false;
                }
            }
        }
    }

    fn handle_message<F>(
        &mut self,
        msg: DbusMessage,
        now: Instant,
        on_incoming: &mut F,
        handled: &mut usize,
    ) -> bool
    where
        F: FnMut(DbusIncoming<'_>) -> Option<crate::appmenu::MenuDbusReply>,
    {
        match msg.msg_type {
            MSG_TYPE_METHOD_RETURN => {
                let (hello_serial, req_serial) = match self.conn.as_ref() {
                    Some(c) => (c.hello_serial, c.request_name_serial),
                    None => return false,
                };
                if self.state == DbusState::WaitingHello && msg.reply_serial == Some(hello_serial) {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let unique = match r.get_string() {
                        Ok(s) => s,
                        Err(_) => {
                            self.disconnect(now);
                            return false;
                        }
                    };
                    self.unique_name = Some(unique);

                    let next_req = self.alloc_serial();
                    let req_bytes = DbusMessage::request_name(next_req, &self.service_name, 0).encode();
                    if let Some(conn) = self.conn.as_mut() {
                        conn.request_name_serial = next_req;
                        conn.tx_buf.extend_from_slice(&req_bytes);
                    }
                    self.state = DbusState::WaitingRequestName;
                } else if self.state == DbusState::WaitingRequestName
                    && msg.reply_serial == Some(req_serial)
                {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let code = r.get_u32().unwrap_or(0);
                    self.name_acquired = code == REQUEST_NAME_REPLY_PRIMARY_OWNER
                        || code == REQUEST_NAME_REPLY_ALREADY_OWNER;
                    self.state = DbusState::Ready;
                    if self.auto_register_session_services {
                        // Subscribe to org.freedesktop.Notifications signals and register
                        // the StatusNotifierItem tray icon cleanly (non-fatal if absent).
                        let match_serial = self.alloc_serial();
                        let sni_serial = self.alloc_serial();
                        let match_bytes =
                            crate::app_lifecycle::build_notifications_add_match_call(match_serial)
                                .encode();
                        let sni_bytes =
                            crate::apps_manager::build_register_sni_call(sni_serial).encode();
                        if let Some(conn) = self.conn.as_mut() {
                            conn.tx_buf.extend_from_slice(&match_bytes);
                            conn.tx_buf.extend_from_slice(&sni_bytes);
                        }
                    }
                    eprintln!(
                        "wc-macos-window-bridge: D-Bus service {} ready on {} (unique={}, acquired={})",
                        self.service_name,
                        self.socket_path.display(),
                        self.unique_name.as_deref().unwrap_or("?"),
                        self.name_acquired,
                    );
                } else if let Some(reply_serial) = msg.reply_serial {
                    let _ = on_incoming(DbusIncoming::MethodReturn {
                        reply_serial,
                        msg: &msg,
                    });
                }
                true
            }
            MSG_TYPE_ERROR => {
                let is_init_error = self.conn.as_ref().is_some_and(|c| {
                    msg.reply_serial == Some(c.hello_serial)
                        || (c.request_name_serial != 0
                            && msg.reply_serial == Some(c.request_name_serial))
                });
                if is_init_error {
                    eprintln!(
                        "wc-macos-window-bridge: D-Bus setup error ({}) on {}, retrying",
                        msg.error_name.as_deref().unwrap_or("unknown"),
                        self.socket_path.display()
                    );
                    self.disconnect(now);
                    return false;
                }
                true
            }
            MSG_TYPE_METHOD_CALL => {
                let expect_reply = (msg.flags & FLAG_NO_REPLY_EXPECTED) == 0;
                if let Some(ext_reply) = on_incoming(DbusIncoming::ExtMethodCall(&msg)) {
                    *handled += 1;
                    if expect_reply {
                        let s = self.alloc_serial();
                        let reply_msg = match ext_reply {
                            crate::appmenu::MenuDbusReply::Return { signature, body } => {
                                DbusMessage::method_return(
                                    s,
                                    msg.serial,
                                    msg.sender.as_deref(),
                                    signature,
                                    body,
                                )
                            }
                            crate::appmenu::MenuDbusReply::Error { name, message } => {
                                DbusMessage::error_reply(
                                    s,
                                    msg.serial,
                                    msg.sender.as_deref(),
                                    name,
                                    &message,
                                )
                            }
                        };
                        if let Some(conn) = self.conn.as_mut() {
                            conn.tx_buf.extend_from_slice(&reply_msg.encode());
                        }
                    }
                    return true;
                }
                let reply = match dispatch_method_call(&msg) {
                    MethodDispatch::Event(ev) => {
                        let _ = on_incoming(DbusIncoming::BridgeEvent(ev));
                        *handled += 1;
                        expect_reply.then(|| {
                            let s = self.alloc_serial();
                            DbusMessage::method_return(
                                s,
                                msg.serial,
                                msg.sender.as_deref(),
                                None,
                                Vec::new(),
                            )
                        })
                    }
                    MethodDispatch::EmptyOk => expect_reply.then(|| {
                        let s = self.alloc_serial();
                        DbusMessage::method_return(
                            s,
                            msg.serial,
                            msg.sender.as_deref(),
                            None,
                            Vec::new(),
                        )
                    }),
                    MethodDispatch::IntrospectXml => expect_reply.then(|| {
                        let s = self.alloc_serial();
                        let mut body = DbusWriter::new_le();
                        body.put_string(INTROSPECT_XML);
                        DbusMessage::method_return(
                            s,
                            msg.serial,
                            msg.sender.as_deref(),
                            Some("s"),
                            body.into_bytes(),
                        )
                    }),
                    MethodDispatch::WaitActivateWindow => {
                        if expect_reply
                            && let Some(conn) = self.conn.as_mut()
                        {
                            // Keep only bounded waiters (latest KWin JS script instance).
                            if conn.activate_waiters.len() >= 4 {
                                conn.activate_waiters.remove(0);
                            }
                            conn.activate_waiters.push((msg.serial, msg.sender.clone()));
                        }
                        None
                    }
                    MethodDispatch::Error(err_name, detail) => expect_reply.then(|| {
                        let s = self.alloc_serial();
                        DbusMessage::error_reply(
                            s,
                            msg.serial,
                            msg.sender.as_deref(),
                            err_name,
                            &detail,
                        )
                    }),
                };
                if let Some(reply_msg) = reply
                    && let Some(conn) = self.conn.as_mut()
                {
                    conn.tx_buf.extend_from_slice(&reply_msg.encode());
                }
                true
            }
            MSG_TYPE_SIGNAL => {
                let _ = on_incoming(DbusIncoming::Signal(&msg));
                true
            }
            _ => true,
        }
    }
}

// ------------------------------------------------------------------ Tests ---

/// Build an `org.freedesktop.systemd1.Manager.StartTransientUnit` D-Bus method
/// call to launch a one-shot guest process (such as
/// `/usr/bin/waycompose-macos-apps-manager --tab permissions`) inside the
/// container's `systemd --user` session with native desktop environment
/// variables (`XDG_CURRENT_DESKTOP`, `WAYLAND_DISPLAY`, Qt6/GTK4 theme).
pub fn build_systemd_start_transient_unit_call(
    serial: u32,
    unit_name: &str,
    exec_path: &str,
    argv: &[&str],
) -> DbusMessage {
    let mut body = DbusWriter::new_le();
    body.put_string(unit_name);
    body.put_string("replace");
    body.put_array(8, |props| {
        props.put_struct(|p| {
            p.put_string("ExecStart");
            p.put_variant("a(sasb)", |v| {
                v.put_array(8, |execs| {
                    execs.put_struct(|e| {
                        e.put_string(exec_path);
                        e.put_string_array(argv);
                        e.put_bool(false);
                    });
                });
            });
        });
        props.put_struct(|p| {
            p.put_string("CollectMode");
            p.put_variant_string("inactive-or-failed");
        });
    });
    // Empty `aux` array: `a(sa(sv))`.
    body.put_array(8, |_| {});

    DbusMessage::method_call(
        serial,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        Some("ssa(sv)a(sa(sv))"),
        body.into_bytes(),
    )
}

/// Synchronously connect to a session D-Bus Unix socket, perform `EXTERNAL`
/// SASL auth + `Hello`, and invoke `org.freedesktop.systemd1.Manager.StartTransientUnit`
/// to launch a guest executable inside the active desktop session.
pub fn call_systemd_start_transient_unit(
    dbus_socket: &Path,
    unit_name: &str,
    exec_path: &str,
    argv: &[&str],
    timeout: Duration,
) -> io::Result<()> {
    let mut stream = UnixStream::connect(dbus_socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let uid = current_euid();
    stream.write_all(&format_external_auth(uid))?;
    stream.flush()?;

    let mut line_buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte)?;
        line_buf.push(byte[0]);
        if line_buf.ends_with(b"\r\n") || line_buf.len() >= 1024 {
            break;
        }
    }
    let line = String::from_utf8_lossy(&line_buf);
    match parse_sasl_line(&line) {
        SaslResponse::Ok(_) => {}
        other => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("session D-Bus SASL failed: {other:?}"),
            ));
        }
    }
    stream.write_all(b"BEGIN\r\n")?;

    let hello = DbusMessage::method_call(
        1,
        DBUS_DAEMON_DEST,
        DBUS_DAEMON_PATH,
        DBUS_DAEMON_IFACE,
        "Hello",
        None,
        Vec::new(),
    );
    let start = build_systemd_start_transient_unit_call(2, unit_name, exec_path, argv);
    stream.write_all(&hello.encode())?;
    stream.write_all(&start.encode())?;
    stream.flush()?;

    let deadline = Instant::now() + timeout;
    let mut rx = Vec::with_capacity(512);
    let mut chunk = [0u8; 4096];
    while Instant::now() < deadline {
        while let Some((msg, consumed)) = DbusMessage::try_decode(&rx)? {
            rx.drain(..consumed);
            if msg.reply_serial == Some(2) {
                return match msg.msg_type {
                    MSG_TYPE_METHOD_RETURN => Ok(()),
                    MSG_TYPE_ERROR => {
                        let err_name = msg
                            .error_name
                            .unwrap_or_else(|| "org.freedesktop.DBus.Error.Failed".into());
                        Err(io::Error::other(format!(
                            "StartTransientUnit error: {err_name}"
                        )))
                    }
                    other => Err(io::Error::other(format!(
                        "unexpected StartTransientUnit reply type {other}"
                    ))),
                };
            }
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "session D-Bus closed before StartTransientUnit reply",
            ));
        }
        if rx.len().saturating_add(n) > MAX_MESSAGE_SIZE * 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "session D-Bus reply exceeded max buffer size",
            ));
        }
        rx.extend_from_slice(&chunk[..n]);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for StartTransientUnit reply",
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::bridge::WindowBridge;
    use crate::geometry::{DisplayGeometry, Rect, WindowReconciler};
    use crate::macos_ax::{MockMacCommand, MockMacWindowBackend};
    use crate::screencapture::{CaptureStatus, MockCaptureBackend, WindowCaptureBackend};

    fn make_method_call(
        endian: Endian,
        serial: u32,
        flags: u8,
        sender: Option<&str>,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags,
            serial,
            path: Some(DBUS_OBJECT_PATH.to_string()),
            interface: Some(DBUS_INTERFACE.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(DBUS_SERVICE_NAME.to_string()),
            sender: sender.map(str::to_string),
            signature: signature.map(str::to_string),
            body,
        }
    }

    fn read_dbus_message_blocking(stream: &mut UnixStream, rx: &mut Vec<u8>) -> DbusMessage {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some((msg, consumed)) = DbusMessage::try_decode(rx).expect("decode message") {
                rx.drain(..consumed);
                return msg;
            }
            let n = stream.read(&mut chunk).expect("read from stream");
            assert!(n > 0, "unexpected EOF while waiting for D-Bus message");
            rx.extend_from_slice(&chunk[..n]);
        }
    }

    #[test]
    fn sasl_external_auth_encoding_and_response_parsing() {
        assert_eq!(encode_hex_uid(0), "30");
        assert_eq!(encode_hex_uid(501), "353031");
        assert_eq!(encode_hex_uid(1000), "31303030");
        assert_eq!(
            format_external_auth(1000),
            b"\0AUTH EXTERNAL 31303030\r\n".to_vec()
        );

        assert_eq!(
            parse_sasl_line("OK 0123456789abcdef\r\n"),
            SaslResponse::Ok("0123456789abcdef".into())
        );
        assert_eq!(parse_sasl_line("DATA\r\n"), SaslResponse::Data(String::new()));
        assert_eq!(
            parse_sasl_line("REJECTED EXTERNAL ANONYMOUS\r\n"),
            SaslResponse::Rejected(vec!["EXTERNAL".into(), "ANONYMOUS".into()])
        );
        assert_eq!(
            parse_sasl_line("ERROR bad command\r\n"),
            SaslResponse::Error("bad command".into())
        );
    }

    #[test]
    fn marshal_and_unmarshal_hello_and_request_name() {
        let hello = DbusMessage::hello(1);
        let raw_hello = hello.encode();
        assert_eq!(raw_hello.len() % 8, 0, "header must be 8-byte aligned");
        let (decoded_hello, consumed) = DbusMessage::try_decode(&raw_hello).unwrap().unwrap();
        assert_eq!(consumed, raw_hello.len());
        assert_eq!(decoded_hello.msg_type, MSG_TYPE_METHOD_CALL);
        assert_eq!(decoded_hello.serial, 1);
        assert_eq!(decoded_hello.path.as_deref(), Some(DBUS_DAEMON_PATH));
        assert_eq!(decoded_hello.interface.as_deref(), Some(DBUS_DAEMON_IFACE));
        assert_eq!(decoded_hello.member.as_deref(), Some("Hello"));
        assert_eq!(decoded_hello.destination.as_deref(), Some(DBUS_DAEMON_DEST));
        assert!(decoded_hello.body.is_empty());

        let req = DbusMessage::request_name(2, DBUS_SERVICE_NAME, 0);
        let raw_req = req.encode();
        let (decoded_req, consumed) = DbusMessage::try_decode(&raw_req).unwrap().unwrap();
        assert_eq!(consumed, raw_req.len());
        assert_eq!(decoded_req.member.as_deref(), Some("RequestName"));
        assert_eq!(decoded_req.signature.as_deref(), Some("su"));

        let mut r = DbusReader::new(&decoded_req.body, decoded_req.endian);
        assert_eq!(r.get_string().unwrap(), DBUS_SERVICE_NAME);
        assert_eq!(r.get_u32().unwrap(), 0);
    }

    #[test]
    fn marshal_and_unmarshal_window_geometry_little_and_big_endian() {
        // Test varied app_id lengths to exercise every 4-byte padding alignment after string.
        for endian in [Endian::Little, Endian::Big] {
            for app_id in ["macos.a", "macos.ab", "macos.abc", "macos.abcd", "macos.com.apple.Safari"] {
                let mut w = DbusWriter::new(endian);
                w.put_string(app_id);
                w.put_i32(-120);
                w.put_i32(45);
                w.put_i32(1280);
                w.put_i32(720);
                w.put_bool(true);
                w.put_bool(false);

                let msg = make_method_call(
                    endian,
                    7,
                    0,
                    Some(":1.42"),
                    "WindowGeometry",
                    Some("siiiibb"),
                    w.into_bytes(),
                );
                let wire = msg.encode();
                let (decoded, consumed) = DbusMessage::try_decode(&wire).unwrap().unwrap();
                assert_eq!(consumed, wire.len());
                assert_eq!(decoded.endian, endian);

                let ev = decode_bridge_method_call(&decoded).unwrap();
                assert_eq!(
                    ev,
                    DbusBridgeEvent::WindowGeometry {
                        app_id: app_id.to_string(),
                        rect: Rect::new(-120, 45, 1280, 720),
                        active: true,
                        minimized: false,
                    }
                );
            }
        }
    }

    #[test]
    fn window_geometry_accepts_qt_double_boxed_coordinates() {
        for endian in [Endian::Little, Endian::Big] {
            let mut w = DbusWriter::new(endian);
            w.put_string("macos.org.kde.test");
            w.put_f64(100.4);
            w.put_f64(200.6);
            w.put_f64(800.0);
            w.put_f64(600.0);
            w.put_bool(false);
            w.put_bool(true);

            let msg = make_method_call(
                endian,
                9,
                0,
                Some(":1.50"),
                "WindowGeometry",
                Some("sddddbb"),
                w.into_bytes(),
            );
            let wire = msg.encode();
            let (decoded, _) = DbusMessage::try_decode(&wire).unwrap().unwrap();
            let ev = decode_bridge_method_call(&decoded).unwrap();
            assert_eq!(
                ev,
                DbusBridgeEvent::WindowGeometry {
                    app_id: "macos.org.kde.test".into(),
                    rect: Rect::new(100, 201, 800, 600),
                    active: false,
                    minimized: true,
                }
            );
        }
    }

    #[test]
    fn marshal_and_unmarshal_window_closed_and_set_recording() {
        for endian in [Endian::Little, Endian::Big] {
            let mut w_closed = DbusWriter::new(endian);
            w_closed.put_string("macos.com.apple.Terminal");
            let msg_closed = make_method_call(
                endian,
                10,
                0,
                Some(":1.12"),
                "WindowClosed",
                Some("s"),
                w_closed.into_bytes(),
            );
            let (dec_closed, _) = DbusMessage::try_decode(&msg_closed.encode())
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_bridge_method_call(&dec_closed).unwrap(),
                DbusBridgeEvent::WindowClosed {
                    app_id: "macos.com.apple.Terminal".into()
                }
            );

            for active in [true, false] {
                let mut w_rec = DbusWriter::new(endian);
                w_rec.put_bool(active);
                let msg_rec = make_method_call(
                    endian,
                    11,
                    0,
                    Some(":1.13"),
                    "SetRecording",
                    Some("b"),
                    w_rec.into_bytes(),
                );
                let (dec_rec, _) = DbusMessage::try_decode(&msg_rec.encode()).unwrap().unwrap();
                assert_eq!(
                    decode_bridge_method_call(&dec_rec).unwrap(),
                    DbusBridgeEvent::SetRecording { active }
                );
            }
        }

        // Invalid boolean value (> 1) must be rejected with InvalidArgs.
        let mut bad_body = DbusWriter::new_le();
        bad_body.put_u32(2);
        let bad_msg = make_method_call(
            Endian::Little,
            12,
            0,
            None,
            "SetRecording",
            Some("b"),
            bad_body.into_bytes(),
        );
        let err = decode_bridge_method_call(&bad_msg).unwrap_err();
        assert_eq!(err.0, "org.freedesktop.DBus.Error.InvalidArgs");
    }

    #[test]
    fn partial_frame_buffering_and_unknown_header_fields() {
        // Build a valid WindowClosed message, then inject an extra UNIX_FDS (code 9, u32) field.
        let mut w = DbusWriter::new_le();
        w.put_u8(b'l');
        w.put_u8(MSG_TYPE_METHOD_CALL);
        w.put_u8(0);
        w.put_u8(1);
        let mut body = DbusWriter::new_le();
        body.put_string("macos.test.app");
        let body_bytes = body.into_bytes();
        w.put_u32(body_bytes.len() as u32);
        w.put_u32(42);
        w.put_u32(0); // fields len placeholder

        let fields_start = w.buf.len();
        w.put_header_field_str(FIELD_PATH, "o", DBUS_OBJECT_PATH);
        w.put_header_field_str(FIELD_INTERFACE, "s", DBUS_INTERFACE);
        w.put_header_field_str(FIELD_MEMBER, "s", "WindowClosed");
        w.put_header_field_u32(9, 0); // UNIX_FDS unknown/optional field
        w.put_header_field_sig(FIELD_SIGNATURE, "s");
        let fields_len = (w.buf.len() - fields_start) as u32;
        w.buf[12..16].copy_from_slice(&fields_len.to_le_bytes());
        w.align(8);
        w.buf.extend_from_slice(&body_bytes);
        let full = w.into_bytes();

        // Every strict prefix must return Ok(None).
        for prefix_len in 0..full.len() {
            assert!(
                DbusMessage::try_decode(&full[..prefix_len])
                    .unwrap()
                    .is_none(),
                "prefix of length {prefix_len} should be incomplete"
            );
        }
        let (decoded, consumed) = DbusMessage::try_decode(&full).unwrap().unwrap();
        assert_eq!(consumed, full.len());
        assert_eq!(
            decode_bridge_method_call(&decoded).unwrap(),
            DbusBridgeEvent::WindowClosed {
                app_id: "macos.test.app".into()
            }
        );
    }

    #[test]
    fn mock_unix_bus_roundtrip_dispatches_into_window_bridge() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wc-dbus-bridge-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("bus");

        // 1. Before the bus socket exists, DbusBridge must stay Disconnected without failing.
        let uid = 1000u32;
        let mut dbus = DbusBridge::with_options(
            sock_path.clone(),
            DBUS_SERVICE_NAME.to_string(),
            uid,
            Duration::from_millis(5),
        );
        let t0 = Instant::now();
        assert_eq!(dbus.poll(t0, |_| panic!("unexpected event")), 0);
        assert_eq!(dbus.state(), DbusState::Disconnected);

        // 2. Start a local Unix-socket mock D-Bus daemon.
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            // Verify NUL byte + SASL EXTERNAL <hex-uid> + BEGIN.
            let mut nul = [0u8; 1];
            stream.read_exact(&mut nul).unwrap();
            assert_eq!(nul[0], 0);

            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            assert_eq!(auth_line, "AUTH EXTERNAL 31303030\r\n");

            stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .unwrap();
            stream.flush().unwrap();

            let mut begin_line = String::new();
            reader.read_line(&mut begin_line).unwrap();
            assert_eq!(begin_line, "BEGIN\r\n");

            // Carry over any buffered bytes read ahead by BufReader into binary rx buffer.
            let mut rx = reader.buffer().to_vec();

            // Expect Hello.
            let hello = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(hello.member.as_deref(), Some("Hello"));
            let mut hello_body = DbusWriter::new_le();
            hello_body.put_string(":1.7");
            let hello_reply = DbusMessage::method_return(
                100,
                hello.serial,
                None,
                Some("s"),
                hello_body.into_bytes(),
            );
            stream.write_all(&hello_reply.encode()).unwrap();

            // Also send an unsolicited NameAcquired signal (real dbus-daemon does this).
            let mut sig_body = DbusWriter::new_le();
            sig_body.put_string(":1.7");
            let name_acquired_sig = DbusMessage {
                endian: Endian::Little,
                msg_type: MSG_TYPE_SIGNAL,
                flags: 0,
                serial: 101,
                path: Some(DBUS_DAEMON_PATH.into()),
                interface: Some(DBUS_DAEMON_IFACE.into()),
                member: Some("NameAcquired".into()),
                error_name: None,
                reply_serial: None,
                destination: Some(":1.7".into()),
                sender: Some(DBUS_DAEMON_DEST.into()),
                signature: Some("s".into()),
                body: sig_body.into_bytes(),
            };
            stream.write_all(&name_acquired_sig.encode()).unwrap();
            stream.flush().unwrap();

            // Expect RequestName("org.waycompose.MacWindowBridge", 0).
            let req = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(req.member.as_deref(), Some("RequestName"));
            let mut req_r = DbusReader::new(&req.body, req.endian);
            assert_eq!(req_r.get_string().unwrap(), DBUS_SERVICE_NAME);
            assert_eq!(req_r.get_u32().unwrap(), 0);

            let mut req_body = DbusWriter::new_le();
            req_body.put_u32(REQUEST_NAME_REPLY_PRIMARY_OWNER);
            let req_reply = DbusMessage::method_return(
                102,
                req.serial,
                Some(":1.7"),
                Some("u"),
                req_body.into_bytes(),
            );
            stream.write_all(&req_reply.encode()).unwrap();
            stream.flush().unwrap();

            // 1) Incoming WindowGeometry (little-endian, expects METHOD_RETURN).
            let mut geom_w = DbusWriter::new_le();
            geom_w.put_string("macos.com.apple.TextEdit");
            geom_w.put_i32(140);
            geom_w.put_i32(90);
            geom_w.put_i32(900);
            geom_w.put_i32(640);
            geom_w.put_bool(true);
            geom_w.put_bool(false);
            let geom_call = make_method_call(
                Endian::Little,
                201,
                0,
                Some(":1.99"),
                "WindowGeometry",
                Some("siiiibb"),
                geom_w.into_bytes(),
            );
            stream.write_all(&geom_call.encode()).unwrap();
            stream.flush().unwrap();

            let r1 = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(r1.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(r1.reply_serial, Some(201));
            assert_eq!(r1.destination.as_deref(), Some(":1.99"));
            assert!(r1.body.is_empty());

            // 2) Incoming SetRecording(true) in big-endian (expects METHOD_RETURN).
            let mut rec_on = DbusWriter::new(Endian::Big);
            rec_on.put_bool(true);
            let rec_on_call = make_method_call(
                Endian::Big,
                202,
                0,
                Some(":1.88"),
                "SetRecording",
                Some("b"),
                rec_on.into_bytes(),
            );
            stream.write_all(&rec_on_call.encode()).unwrap();
            stream.flush().unwrap();

            let r2 = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(r2.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(r2.reply_serial, Some(202));
            assert_eq!(r2.destination.as_deref(), Some(":1.88"));

            // 3) Incoming SetRecording(false) with NO_REPLY_EXPECTED + Ping immediately after.
            // Because NO_REPLY_EXPECTED is set, the next reply MUST be for Ping (204), not 203.
            let mut rec_off = DbusWriter::new_le();
            rec_off.put_bool(false);
            let rec_off_call = make_method_call(
                Endian::Little,
                203,
                FLAG_NO_REPLY_EXPECTED,
                Some(":1.88"),
                "SetRecording",
                Some("b"),
                rec_off.into_bytes(),
            );
            let ping_call = DbusMessage {
                endian: Endian::Little,
                msg_type: MSG_TYPE_METHOD_CALL,
                flags: 0,
                serial: 204,
                path: Some(DBUS_OBJECT_PATH.into()),
                interface: Some(DBUS_PEER_IFACE.into()),
                member: Some("Ping".into()),
                error_name: None,
                reply_serial: None,
                destination: Some(DBUS_SERVICE_NAME.into()),
                sender: Some(":1.88".into()),
                signature: None,
                body: Vec::new(),
            };
            stream.write_all(&rec_off_call.encode()).unwrap();
            stream.write_all(&ping_call.encode()).unwrap();
            stream.flush().unwrap();

            let r3 = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(r3.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(
                r3.reply_serial,
                Some(204),
                "NO_REPLY_EXPECTED call 203 must not emit a reply"
            );

            // 4) Introspectable.Introspect returns valid XML describing our methods.
            let introspect_call = DbusMessage {
                endian: Endian::Little,
                msg_type: MSG_TYPE_METHOD_CALL,
                flags: 0,
                serial: 205,
                path: Some(DBUS_OBJECT_PATH.into()),
                interface: Some(DBUS_INTROSPECT_IFACE.into()),
                member: Some("Introspect".into()),
                error_name: None,
                reply_serial: None,
                destination: Some(DBUS_SERVICE_NAME.into()),
                sender: Some(":1.88".into()),
                signature: None,
                body: Vec::new(),
            };
            stream.write_all(&introspect_call.encode()).unwrap();
            stream.flush().unwrap();

            let r4 = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(r4.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(r4.reply_serial, Some(205));
            let xml = DbusReader::new(&r4.body, r4.endian).get_string().unwrap();
            assert!(xml.contains("WindowGeometry"));
            assert!(xml.contains("WindowClosed"));
            assert!(xml.contains("SetRecording"));
            assert!(xml.contains("SetMacosDecorations"));
            assert!(xml.contains("GetMacosDecorations"));

            // 5) Unknown method returns ERROR.
            let bad_call = make_method_call(
                Endian::Little,
                206,
                0,
                Some(":1.88"),
                "DoesNotExist",
                None,
                Vec::new(),
            );
            stream.write_all(&bad_call.encode()).unwrap();
            stream.flush().unwrap();

            let r5 = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(r5.msg_type, MSG_TYPE_ERROR);
            assert_eq!(r5.reply_serial, Some(206));
            assert_eq!(
                r5.error_name.as_deref(),
                Some("org.freedesktop.DBus.Error.UnknownMethod")
            );

            // 6) Incoming WindowClosed (expects METHOD_RETURN).
            let mut close_w = DbusWriter::new_le();
            close_w.put_string("macos.com.apple.TextEdit");
            let close_call = make_method_call(
                Endian::Little,
                207,
                0,
                Some(":1.99"),
                "WindowClosed",
                Some("s"),
                close_w.into_bytes(),
            );
            stream.write_all(&close_call.encode()).unwrap();
            stream.flush().unwrap();

            let r6 = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(r6.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(r6.reply_serial, Some(207));
        });

        // 3. Set up a real WindowBridge with mock macOS & capture backends.
        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            MockCaptureBackend::new(),
        );
        bridge
            .register_window(
                777,
                4242,
                "com.apple.TextEdit",
                "Notes.txt",
                None,
                Rect::new(10, 10, 400, 300),
            )
            .unwrap();

        let mut total_events = 0usize;
        let mut saw_recording_active = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && total_events < 4 {
            let now = Instant::now();
            total_events += dbus.poll(now, |ev| {
                let _ = bridge.handle_dbus_event(ev, now);
                if bridge.is_recording_active() {
                    saw_recording_active = true;
                    assert_eq!(bridge.capture_backend().status(777), CaptureStatus::Active);
                }
            });
            std::thread::sleep(Duration::from_millis(5));
        }

        server.join().unwrap();

        assert_eq!(dbus.state(), DbusState::Ready);
        assert_eq!(dbus.unique_name(), Some(":1.7"));
        assert!(dbus.is_name_acquired());
        assert_eq!(total_events, 4);
        assert!(saw_recording_active, "SetRecording(true) should have activated capture");
        assert!(
            !bridge.is_recording_active(),
            "SetRecording(false) should have stopped recording"
        );
        assert!(
            bridge.window(777).is_none(),
            "WindowClosed should have unregistered window 777"
        );

        let cmds = &bridge.mac_backend().commands;
        assert!(cmds.iter().any(|c| matches!(
            c,
            MockMacCommand::SetGeometry {
                cg_window_id: 777,
                quartz_rect,
                ..
            } if (quartz_rect.x - 140.0).abs() < 0.5
                && (quartz_rect.y - 90.0).abs() < 0.5
                && (quartz_rect.width - 900.0).abs() < 0.5
                && (quartz_rect.height - 640.0).abs() < 0.5
        )));
        assert!(cmds.iter().any(|c| matches!(
            c,
            MockMacCommand::RaiseAndFocus {
                cg_window_id: 777,
                ..
            }
        )));
        assert!(cmds.iter().any(|c| matches!(
            c,
            MockMacCommand::CloseWindow {
                cg_window_id: 777,
                ..
            }
        )));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_driven_poll_minus_one_completes_dbus_handshake_and_window_geometry() {
        static SEQ: AtomicU64 = AtomicU64::new(100);
        let dir = std::env::temp_dir().join(format!(
            "wc-macos-bridge-dbus-ed-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("bus");
        let listener = UnixListener::bind(&sock_path).expect("bind mock bus");

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut stream = stream;

            // 1. Read NUL + AUTH EXTERNAL <hex-uid>\r\n, force fallback to empty AUTH EXTERNAL.
            let mut nul = [0u8; 1];
            reader.read_exact(&mut nul).unwrap();
            assert_eq!(nul[0], 0);
            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            assert!(auth_line.starts_with("AUTH EXTERNAL "));
            stream.write_all(b"REJECTED EXTERNAL\r\n").unwrap();

            auth_line.clear();
            reader.read_line(&mut auth_line).unwrap();
            assert_eq!(auth_line, "AUTH EXTERNAL\r\n");
            stream.write_all(b"DATA\r\n").unwrap();

            auth_line.clear();
            reader.read_line(&mut auth_line).unwrap();
            assert_eq!(auth_line, "DATA\r\n");
            stream
                .write_all(b"OK fedcba9876543210fedcba9876543210\r\n")
                .unwrap();

            let mut begin = String::new();
            reader.read_line(&mut begin).unwrap();
            assert_eq!(begin, "BEGIN\r\n");

            let mut rx = reader.buffer().to_vec();
            let hello = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(hello.member.as_deref(), Some("Hello"));
            let mut hb = DbusWriter::new_le();
            hb.put_string(":1.42");
            stream
                .write_all(
                    &DbusMessage::method_return(
                        1,
                        hello.serial,
                        Some(":1.42"),
                        Some("s"),
                        hb.into_bytes(),
                    )
                    .encode(),
                )
                .unwrap();

            let req = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(req.member.as_deref(), Some("RequestName"));
            let mut rb = DbusWriter::new_le();
            rb.put_u32(REQUEST_NAME_REPLY_PRIMARY_OWNER);
            stream
                .write_all(
                    &DbusMessage::method_return(
                        2,
                        req.serial,
                        Some(":1.42"),
                        Some("u"),
                        rb.into_bytes(),
                    )
                    .encode(),
                )
                .unwrap();

            // Send WindowGeometry method call and wait for METHOD_RETURN reply.
            let mut gb = DbusWriter::new_le();
            gb.put_string("macos.org.waycompose.test-cocoa-window");
            gb.put_i32(180);
            gb.put_i32(110);
            gb.put_i32(700);
            gb.put_i32(460);
            gb.put_bool(true);
            gb.put_bool(false);
            stream
                .write_all(
                    &make_method_call(
                        Endian::Little,
                        99,
                        0,
                        Some(":1.9"),
                        "WindowGeometry",
                        Some("siiiibb"),
                        gb.into_bytes(),
                    )
                    .encode(),
                )
                .unwrap();

            let reply = read_dbus_message_blocking(&mut stream, &mut rx);
            assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(reply.reply_serial, Some(99));
        });

        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 1,
            host_pid: 100,
            bundle_id: "org.waycompose.test-cocoa-window".into(),
            title: "Test".into(),
            quartz_rect: crate::geometry::MacRect::new(100.0, 120.0, 480.0, 320.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        mac_backend.mark_in_process(1);
        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(100.0, 120.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac_backend,
            MockCaptureBackend::new(),
        );
        bridge
            .register_window(
                1,
                100,
                "org.waycompose.test-cocoa-window",
                "Test",
                Some("macos.org.waycompose.test-cocoa-window"),
                Rect::new(80, 80, 480, 320),
            )
            .unwrap();

        // Pure event-driven poll (timeout = -1 once connected & ready, matching
        // wc-macos-window-bridge's wait_for_bridge_events).
        let mut dbus = DbusBridge::new(&sock_path);
        let mut handled = 0usize;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && handled < 1 {
            let now = Instant::now();
            handled += dbus.poll(now, |ev| {
                let _ = bridge.handle_dbus_event(ev, now);
            });
            if handled >= 1 && !dbus.has_pending_tx() {
                break;
            }
            if let Some(fd) = dbus.raw_fd() {
                let mut events = libc::POLLIN;
                if dbus.has_pending_tx() {
                    events |= libc::POLLOUT;
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                };
                // Use -1 once Ready (0 Hz idle), bounded only by test deadline safety.
                let timeout = if dbus.is_ready() { 2000 } else { 250 };
                // SAFETY: poll receives one initialized, writable pollfd and a count of one.
                unsafe {
                    libc::poll(&mut pfd, 1, timeout);
                }
            }
        }
        server.join().unwrap();
        assert!(dbus.is_ready());
        assert!(dbus.is_name_acquired());
        assert_eq!(bridge.window(1).unwrap().kwin_rect, Rect::new(180, 110, 700, 460));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn marshal_and_unmarshal_window_state_and_activate_window() {
        for endian in [Endian::Little, Endian::Big] {
            let mut w = DbusWriter::new(endian);
            w.put_string("macos-com.apple.Safari");
            w.put_i32(100);
            w.put_i32(40);
            w.put_i32(1000);
            w.put_i32(700);
            w.put_i32(100);
            w.put_i32(68);
            w.put_i32(1000);
            w.put_i32(672);
            w.put_bool(true);
            w.put_bool(false);
            w.put_bool(true);
            w.put_bool(false);
            w.put_string("[[0,0,1280,32],[500,100,300,200]]");

            let msg = make_method_call(
                endian,
                31,
                0,
                Some(":1.77"),
                "WindowState",
                Some("siiiiiiiibbbbs"),
                w.into_bytes(),
            );
            let wire = msg.encode();
            let (decoded, consumed) = DbusMessage::try_decode(&wire).unwrap().unwrap();
            assert_eq!(consumed, wire.len());
            assert_eq!(
                decode_bridge_method_call(&decoded).unwrap(),
                DbusBridgeEvent::WindowState {
                    app_id: "macos-com.apple.Safari".into(),
                    frame_rect: Rect::new(100, 40, 1000, 700),
                    client_rect: Rect::new(100, 68, 1000, 672),
                    active: true,
                    minimized: false,
                    workspace_visible: true,
                    overview_active: false,
                    occluders: vec![
                        Rect::new(0, 0, 1280, 32),
                        Rect::new(500, 100, 300, 200),
                    ],
                }
            );

            let mut aw = DbusWriter::new(endian);
            aw.put_string("macos-com.apple.Safari");
            let amsg = make_method_call(
                endian,
                32,
                0,
                Some(":1.77"),
                "ActivateWindow",
                Some("s"),
                aw.into_bytes(),
            );
            let (adec, _) = DbusMessage::try_decode(&amsg.encode()).unwrap().unwrap();
            assert_eq!(
                decode_bridge_method_call(&adec).unwrap(),
                DbusBridgeEvent::ActivateWindow {
                    app_id: "macos-com.apple.Safari".into(),
                }
            );
        }
    }

    #[test]
    fn marshal_and_unmarshal_active_window_changed_standard_and_qt_double_pid() {
        assert!(INTROSPECT_XML.contains("<method name=\"ActiveWindowChanged\">"));
        for endian in [Endian::Little, Endian::Big] {
            let mut w = DbusWriter::new(endian);
            w.put_u32(4242);
            w.put_string("org.kde.konsole");
            w.put_string("Konsole — bash");
            w.put_bool(false);
            let msg = make_method_call(
                endian,
                40,
                0,
                Some(":1.88"),
                "ActiveWindowChanged",
                Some("ussb"),
                w.into_bytes(),
            );
            let (dec, _) = DbusMessage::try_decode(&msg.encode()).unwrap().unwrap();
            assert_eq!(
                decode_bridge_method_call(&dec).unwrap(),
                DbusBridgeEvent::ActiveWindowChanged {
                    pid: 4242,
                    app_id: "org.kde.konsole".into(),
                    caption: "Konsole — bash".into(),
                    is_mac_proxy: false,
                }
            );

            // Qt6 callDBus may box JS numbers as D-Bus double ('d').
            let mut dw = DbusWriter::new(endian);
            dw.put_f64(9001.0);
            dw.put_string("macos-com.apple.Safari");
            dw.put_string("Apple");
            dw.put_bool(true);
            let dmsg = make_method_call(
                endian,
                41,
                0,
                Some(":1.88"),
                "ActiveWindowChanged",
                Some("dssb"),
                dw.into_bytes(),
            );
            let (ddec, _) = DbusMessage::try_decode(&dmsg.encode()).unwrap().unwrap();
            assert_eq!(
                decode_bridge_method_call(&ddec).unwrap(),
                DbusBridgeEvent::ActiveWindowChanged {
                    pid: 9001,
                    app_id: "macos-com.apple.Safari".into(),
                    caption: "Apple".into(),
                    is_mac_proxy: true,
                }
            );
        }
    }

    #[test]
    fn introspect_xml_exposes_launch_webkit_browser_method() {
        assert!(
            INTROSPECT_XML.contains("<method name=\"LaunchWebKitBrowser\">"),
            "D-Bus introspection XML must advertise LaunchWebKitBrowser"
        );
        let mut w = DbusWriter::new_le();
        w.put_string("https://example.org");
        let msg = make_method_call(
            Endian::Little,
            55,
            0,
            Some(":1.42"),
            "LaunchWebKitBrowser",
            Some("s"),
            w.into_bytes(),
        );
        let (dec, _) = DbusMessage::try_decode(&msg.encode()).unwrap().unwrap();
        assert_eq!(dec.member.as_deref(), Some("LaunchWebKitBrowser"));
        let mut r = DbusReader::new(&dec.body, dec.endian);
        assert_eq!(r.get_string().unwrap(), "https://example.org");
    }

    #[test]
    fn introspect_xml_exposes_restart_service_and_transient_unit_call_encodes() {
        assert!(
            INTROSPECT_XML.contains("<method name=\"RestartService\">"),
            "D-Bus introspection XML must advertise RestartService"
        );
        let msg = build_systemd_start_transient_unit_call(
            9,
            "waycompose-apps-manager-1.service",
            "/usr/bin/waycompose-macos-apps-manager",
            &[
                "/usr/bin/waycompose-macos-apps-manager",
                "--tab",
                "permissions",
                "--open-pane",
                "screen_recording",
            ],
        );
        let (dec, consumed) = DbusMessage::try_decode(&msg.encode()).unwrap().unwrap();
        assert_eq!(consumed, msg.encode().len());
        assert_eq!(dec.destination.as_deref(), Some("org.freedesktop.systemd1"));
        assert_eq!(dec.member.as_deref(), Some("StartTransientUnit"));
        assert_eq!(dec.signature.as_deref(), Some("ssa(sv)a(sa(sv))"));

        let mut r = DbusReader::new(&dec.body, dec.endian);
        assert_eq!(r.get_string().unwrap(), "waycompose-apps-manager-1.service");
        assert_eq!(r.get_string().unwrap(), "replace");
        let props_len = r.get_u32().unwrap() as usize;
        r.align(8).unwrap();
        let props_end = r.position() + props_len;
        // First property: ExecStart
        r.align(8).unwrap();
        assert_eq!(r.get_string().unwrap(), "ExecStart");
        assert_eq!(r.get_signature().unwrap(), "a(sasb)");
        let execs_len = r.get_u32().unwrap() as usize;
        r.align(8).unwrap();
        let execs_end = r.position() + execs_len;
        r.align(8).unwrap();
        assert_eq!(r.get_string().unwrap(), "/usr/bin/waycompose-macos-apps-manager");
        assert_eq!(
            r.get_string_array().unwrap(),
            vec![
                "/usr/bin/waycompose-macos-apps-manager",
                "--tab",
                "permissions",
                "--open-pane",
                "screen_recording",
            ]
        );
        assert!(!r.get_bool().unwrap());
        assert_eq!(r.position(), execs_end);
        // Second property: CollectMode
        r.align(8).unwrap();
        assert_eq!(r.get_string().unwrap(), "CollectMode");
        assert_eq!(r.get_signature().unwrap(), "s");
        assert_eq!(r.get_string().unwrap(), "inactive-or-failed");
        assert_eq!(r.position(), props_end);
        // Empty aux array
        assert_eq!(r.get_u32().unwrap(), 0);
    }

    #[test]
    fn dbus_reader_rejects_deeply_nested_variants_and_signatures_without_stack_overflow() {
        // 128 nested variants (`\x01v\0` repeated 128 times, ending in `\x01y\0\0`)
        let mut payload = Vec::new();
        for _ in 0..128 {
            payload.extend_from_slice(&[1, b'v', 0]);
        }
        payload.extend_from_slice(&[1, b'y', 0, 0]);
        let mut r = DbusReader::new(&payload, Endian::Little);
        let err = r.skip_variant().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Deeply nested array-of-arrays signature inside a variant.
        let mut sig_payload = Vec::new();
        let nested_sig = format!("{}y", "a".repeat(80));
        sig_payload.push(nested_sig.len() as u8);
        sig_payload.extend_from_slice(nested_sig.as_bytes());
        sig_payload.push(0);
        // Align to 4 and write 0-length outer array.
        while !sig_payload.len().is_multiple_of(4) {
            sig_payload.push(0);
        }
        sig_payload.extend_from_slice(&0u32.to_le_bytes());
        let mut r2 = DbusReader::new(&sig_payload, Endian::Little);
        let err2 = r2.skip_variant().unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
    }
}
