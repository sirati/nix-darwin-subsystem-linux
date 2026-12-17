#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Linux container hardware D-Bus bridge daemon (`wc-linux-hw-bridge`).
//!
//! Pure-Rust (zero external crates) D-Bus v1 binary protocol daemon connecting
//! to the system D-Bus (`/run/dbus/system_bus_socket`) with `EXTERNAL` SASL
//! auth and to the host hardware bridge (`$session/hw-bridge.sock`), running a
//! single blocking `poll(..., -1)` event loop (0.00% idle CPU).
//!
//! Exposes:
//! - `net.reactivated.Fprint` (`/net/reactivated/Fprint/Manager` and
//!   `/net/reactivated/Fprint/Device/0` `"Apple Touch ID"`): `GetDevices`,
//!   `GetDefaultDevice`, `ListEnrolledFingers`, `Claim` (exclusive per-sender
//!   lock + `NameOwnerChanged` auto-release), `Release`, `VerifyStart`,
//!   `VerifyStop`, `VerifyFingerSelected`, `VerifyStatus`.
//! - `org.freedesktop.UPower.PowerProfiles` and `net.hadess.PowerProfiles`:
//!   `ActiveProfile` (read/write), `Profiles`, `PerformanceDegraded`,
//!   `ActiveProfileHolds`, emitting `PropertiesChanged` on host Low Power Mode
//!   or thermal state transitions.

use std::fmt::Write as FmtWrite;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use wc_hl_container::hw_bridge::{
    HW_BRIDGE_SOCK_NAME, HwBridgeClient, HwBridgeEvent, HwBridgeFrame, HwBridgeRequest,
    HwBridgeResponse, PowerProfile, PowerProfileState, TouchIdAvailability, TouchIdRequest,
    TouchIdResult,
};

// ------------------------------------------------------------ D-Bus names ---

const DEFAULT_SYSTEM_BUS_SOCKET: &str = "/run/dbus/system_bus_socket";

const DBUS_DAEMON_DEST: &str = "org.freedesktop.DBus";
const DBUS_DAEMON_PATH: &str = "/org/freedesktop/DBus";
const DBUS_DAEMON_IFACE: &str = "org.freedesktop.DBus";
const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

const FPRINT_SERVICE: &str = "net.reactivated.Fprint";
const FPRINT_MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const FPRINT_MANAGER_IFACE: &str = "net.reactivated.Fprint.Manager";
const FPRINT_DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
const FPRINT_DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
const FPRINT_DEFAULT_FINGER: &str = "right-index-finger";

const FPRINT_ERR_CLAIM_DEVICE: &str = "net.reactivated.Fprint.Error.ClaimDevice";
const FPRINT_ERR_ALREADY_IN_USE: &str = "net.reactivated.Fprint.Error.AlreadyInUse";
const FPRINT_ERR_INTERNAL: &str = "net.reactivated.Fprint.Error.Internal";

const UPOWER_PP_SERVICE: &str = "org.freedesktop.UPower.PowerProfiles";
const UPOWER_PP_PATH: &str = "/org/freedesktop/UPower/PowerProfiles";
const UPOWER_PP_IFACE: &str = "org.freedesktop.UPower.PowerProfiles";

const HADESS_PP_SERVICE: &str = "net.hadess.PowerProfiles";
const HADESS_PP_PATH: &str = "/net/hadess/PowerProfiles";
const HADESS_PP_IFACE: &str = "net.hadess.PowerProfiles";

const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_FAILED: &str = "org.freedesktop.DBus.Error.Failed";

// D-Bus wire constants
const MSG_TYPE_METHOD_CALL: u8 = 1;
const MSG_TYPE_METHOD_RETURN: u8 = 2;
const MSG_TYPE_ERROR: u8 = 3;
const MSG_TYPE_SIGNAL: u8 = 4;

const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;

const MAX_DBUS_MSG_LEN: usize = 4 * 1024 * 1024;

// ------------------------------------------------------ Pure-Rust D-Bus v1 ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid D-Bus endian byte 0x{b:02x}"),
            )),
        }
    }

    const fn to_byte(self) -> u8 {
        match self {
            Self::Little => b'l',
            Self::Big => b'B',
        }
    }

    fn u32_from_bytes(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }

    fn u32_to_bytes(self, v: u32) -> [u8; 4] {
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

#[derive(Clone, Debug)]
struct DbusWriter {
    buf: Vec<u8>,
    endian: Endian,
}

impl DbusWriter {
    fn new_le() -> Self {
        Self {
            buf: Vec::with_capacity(128),
            endian: Endian::Little,
        }
    }

    fn align(&mut self, align: usize) {
        let target = align_up(self.buf.len(), align);
        self.buf.resize(target, 0);
    }

    fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn put_u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&self.endian.u32_to_bytes(v));
    }

    fn put_i32(&mut self, v: i32) {
        self.put_u32(v as u32);
    }

    fn put_bool(&mut self, v: bool) {
        self.put_u32(u32::from(v));
    }

    fn put_str(&mut self, s: &str) {
        self.put_u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    fn put_obj_path(&mut self, p: &str) {
        self.put_str(p);
    }

    fn put_sig(&mut self, sig: &str) {
        self.put_u8(sig.len() as u8);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
    }

    fn put_array<F>(&mut self, elem_align: usize, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&[0u8; 4]);
        self.align(elem_align);
        let start = self.buf.len();
        f(self);
        // The callback can replace the writer, invalidating the reserved length field.
        if let Some(byte_len) = self.buf.len().checked_sub(start)
            && let Some(field) = self.buf.get_mut(len_pos..len_pos + 4)
        {
            field.copy_from_slice(&self.endian.u32_to_bytes(byte_len as u32));
        }
    }

    fn put_variant_str(&mut self, s: &str) {
        self.put_sig("s");
        self.put_str(s);
    }

    fn put_variant_bool(&mut self, v: bool) {
        self.put_sig("b");
        self.put_bool(v);
    }

    fn put_variant_i32(&mut self, v: i32) {
        self.put_sig("i");
        self.put_i32(v);
    }

    fn put_variant_str_array(&mut self, items: &[&str]) {
        self.put_sig("as");
        self.put_array(4, |w| {
            for s in items {
                w.put_str(s);
            }
        });
    }

    fn put_dict_entry_sv<F>(&mut self, key: &str, f: F)
    where
        F: FnOnce(&mut Self),
    {
        self.align(8);
        self.put_str(key);
        f(self);
    }

    fn put_header_field(&mut self, code: u8, sig: &str, f: impl FnOnce(&mut Self)) {
        self.align(8);
        self.put_u8(code);
        self.put_sig(sig);
        f(self);
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

struct DbusReader<'a> {
    buf: &'a [u8],
    pos: usize,
    endian: Endian,
}

impl<'a> DbusReader<'a> {
    fn new(buf: &'a [u8], endian: Endian) -> Self {
        Self {
            buf,
            pos: 0,
            endian,
        }
    }

    fn align(&mut self, align: usize) -> io::Result<()> {
        let target = align_up(self.pos, align);
        if target > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus alignment padding",
            ));
        }
        self.pos = target;
        Ok(())
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus message",
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn get_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn get_u32(&mut self) -> io::Result<u32> {
        self.align(4)?;
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(self.endian.u32_from_bytes(b))
    }

    fn get_str(&mut self) -> io::Result<String> {
        let len = self.get_u32()? as usize;
        let bytes = self.take(len)?;
        let nul = self.get_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus string missing NUL",
            ));
        }
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn get_sig(&mut self) -> io::Result<String> {
        let len = self.get_u8()? as usize;
        let bytes = self.take(len)?;
        let nul = self.get_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus signature missing NUL",
            ));
        }
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn skip_variant_value(&mut self, sig: &str) -> io::Result<()> {
        match sig {
            "y" => {
                let _ = self.get_u8()?;
            }
            "b" | "u" | "i" | "h" => {
                let _ = self.get_u32()?;
            }
            "n" | "q" => {
                self.align(2)?;
                let _ = self.take(2)?;
            }
            "x" | "t" | "d" => {
                self.align(8)?;
                let _ = self.take(8)?;
            }
            "s" | "o" => {
                let _ = self.get_str()?;
            }
            "g" => {
                let _ = self.get_sig()?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported header variant signature '{sig}'"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct DbusMessage {
    endian: Endian,
    msg_type: u8,
    flags: u8,
    serial: u32,
    path: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    error_name: Option<String>,
    reply_serial: Option<u32>,
    destination: Option<String>,
    sender: Option<String>,
    signature: Option<String>,
    body: Vec<u8>,
}

impl DbusMessage {
    fn encode(&self) -> Vec<u8> {
        let mut w = DbusWriter::new_le();
        w.put_u8(Endian::Little.to_byte());
        w.put_u8(self.msg_type);
        w.put_u8(self.flags);
        w.put_u8(1); // protocol version
        w.put_u32(self.body.len() as u32);
        w.put_u32(self.serial);

        w.put_array(8, |w| {
            if let Some(ref p) = self.path {
                w.put_header_field(FIELD_PATH, "o", |w| w.put_obj_path(p));
            }
            if let Some(ref iface) = self.interface {
                w.put_header_field(FIELD_INTERFACE, "s", |w| w.put_str(iface));
            }
            if let Some(ref m) = self.member {
                w.put_header_field(FIELD_MEMBER, "s", |w| w.put_str(m));
            }
            if let Some(ref e) = self.error_name {
                w.put_header_field(FIELD_ERROR_NAME, "s", |w| w.put_str(e));
            }
            if let Some(rs) = self.reply_serial {
                w.put_header_field(FIELD_REPLY_SERIAL, "u", |w| w.put_u32(rs));
            }
            if let Some(ref d) = self.destination {
                w.put_header_field(FIELD_DESTINATION, "s", |w| w.put_str(d));
            }
            if let Some(ref s) = self.sender {
                w.put_header_field(FIELD_SENDER, "s", |w| w.put_str(s));
            }
            if let Some(ref sig) = self.signature
                && !sig.is_empty()
            {
                w.put_header_field(FIELD_SIGNATURE, "g", |w| w.put_sig(sig));
            }
        });
        w.align(8);
        let mut out = w.finish();
        out.extend_from_slice(&self.body);
        out
    }

    fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut fixed = [0u8; 16];
        r.read_exact(&mut fixed)?;
        let endian = Endian::from_byte(fixed[0])?;
        let msg_type = fixed[1];
        let flags = fixed[2];
        let version = fixed[3];
        if version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported D-Bus protocol version {version}"),
            ));
        }
        let body_len = endian.u32_from_bytes(
            fixed[4..8]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ) as usize;
        let serial = endian.u32_from_bytes(
            fixed[8..12]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let fields_len = endian.u32_from_bytes(
            fixed[12..16]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ) as usize;
        let padded_header_tail = align_up(16 + fields_len, 8) - 16;
        if padded_header_tail + body_len > MAX_DBUS_MSG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus message exceeds limit",
            ));
        }

        let mut fields_buf = vec![0u8; padded_header_tail];
        r.read_exact(&mut fields_buf)?;
        let mut body = vec![0u8; body_len];
        r.read_exact(&mut body)?;

        let mut msg = Self {
            endian,
            msg_type,
            flags,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: None,
            body,
        };

        let mut dr = DbusReader::new(&fields_buf[..fields_len], endian);
        while dr.pos < fields_len {
            dr.align(8)?;
            if dr.pos >= fields_len {
                break;
            }
            let code = dr.get_u8()?;
            let sig = dr.get_sig()?;
            match code {
                FIELD_PATH => msg.path = Some(dr.get_str()?),
                FIELD_INTERFACE => msg.interface = Some(dr.get_str()?),
                FIELD_MEMBER => msg.member = Some(dr.get_str()?),
                FIELD_ERROR_NAME => msg.error_name = Some(dr.get_str()?),
                FIELD_REPLY_SERIAL => msg.reply_serial = Some(dr.get_u32()?),
                FIELD_DESTINATION => msg.destination = Some(dr.get_str()?),
                FIELD_SENDER => msg.sender = Some(dr.get_str()?),
                FIELD_SIGNATURE => msg.signature = Some(dr.get_sig()?),
                _ => dr.skip_variant_value(&sig)?,
            }
        }
        Ok(msg)
    }

    fn body_reader(&self) -> DbusReader<'_> {
        DbusReader::new(&self.body, self.endian)
    }
}

fn encode_hex_uid(uid: u32) -> String {
    let dec = uid.to_string();
    let mut out = String::with_capacity(dec.len() * 2);
    for b in dec.bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn read_crlf_line<R: Read>(r: &mut R) -> io::Result<String> {
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while line.len() < 4096 {
        r.read_exact(&mut b)?;
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            return String::from_utf8(line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "SASL line too long",
    ))
}

fn dbus_sasl_external_auth(stream: &mut UnixStream) -> io::Result<()> {
    let uid = wc_unix_ipc::current_euid();
    let hex_uid = encode_hex_uid(uid);
    let mut req = Vec::with_capacity(20 + hex_uid.len());
    req.push(0);
    req.extend_from_slice(b"AUTH EXTERNAL ");
    req.extend_from_slice(hex_uid.as_bytes());
    req.extend_from_slice(b"\r\n");
    stream.write_all(&req)?;
    stream.flush()?;

    let resp = read_crlf_line(stream)?;
    if !resp.starts_with("OK ") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("D-Bus AUTH EXTERNAL rejected: {}", resp.trim()),
        ));
    }
    stream.write_all(b"BEGIN\r\n")?;
    stream.flush()?;
    Ok(())
}

// -------------------------------------------------- Service state machine ---

#[derive(Clone, Debug)]
struct ActiveVerify {
    request_id: u64,
    sender: String,
}

#[derive(Clone, Debug)]
struct ProfileHold {
    cookie: u32,
    owner: String,
    profile: PowerProfile,
    reason: String,
    application_id: String,
}

/// Outbound actions generated by [`HwDbusService`] for the event loop to write.
#[derive(Debug, Default)]
struct DispatchOutput {
    dbus_messages: Vec<DbusMessage>,
    hw_requests: Vec<HwBridgeRequest>,
}

/// Stateful D-Bus handler for `net.reactivated.Fprint` and
/// `org.freedesktop.UPower.PowerProfiles` / `net.hadess.PowerProfiles`.
struct HwDbusService {
    next_serial: u32,
    next_touch_id_req: u64,
    next_hold_cookie: u32,

    touch_id: TouchIdAvailability,
    claimed_by: Option<String>,
    active_verify: Option<ActiveVerify>,

    power_profile: PowerProfileState,
    holds: Vec<ProfileHold>,
}

impl HwDbusService {
    fn new(touch_id: TouchIdAvailability, power_profile: PowerProfileState) -> Self {
        Self {
            next_serial: 1,
            next_touch_id_req: 1,
            next_hold_cookie: 1,
            touch_id,
            claimed_by: None,
            active_verify: None,
            power_profile,
            holds: Vec::new(),
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn make_method_call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: &str,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial: self.alloc_serial(),
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(dest.to_string()),
            sender: None,
            signature: if sig.is_empty() {
                None
            } else {
                Some(sig.to_string())
            },
            body,
        }
    }

    fn make_reply(&mut self, req: &DbusMessage, sig: &str, body: Vec<u8>) -> Option<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return None;
        }
        Some(DbusMessage {
            endian: Endian::Little,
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
            signature: if sig.is_empty() {
                None
            } else {
                Some(sig.to_string())
            },
            body,
        })
    }

    fn make_error(&mut self, req: &DbusMessage, error_name: &str, text: &str) -> Option<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return None;
        }
        let mut w = DbusWriter::new_le();
        w.put_str(text);
        Some(DbusMessage {
            endian: Endian::Little,
            msg_type: MSG_TYPE_ERROR,
            flags: 0,
            serial: self.alloc_serial(),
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

    fn make_signal(
        &mut self,
        path: &str,
        iface: &str,
        member: &str,
        sig: &str,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian: Endian::Little,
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
            signature: if sig.is_empty() {
                None
            } else {
                Some(sig.to_string())
            },
            body,
        }
    }

    /// Build startup D-Bus registration calls (`Hello`, `RequestName` x3, `AddMatch`).
    fn bootstrap_messages(&mut self) -> Vec<DbusMessage> {
        let mut msgs = Vec::new();
        msgs.push(self.make_method_call(
            DBUS_DAEMON_DEST,
            DBUS_DAEMON_PATH,
            DBUS_DAEMON_IFACE,
            "Hello",
            "",
            Vec::new(),
        ));
        for name in [FPRINT_SERVICE, UPOWER_PP_SERVICE, HADESS_PP_SERVICE] {
            let mut w = DbusWriter::new_le();
            w.put_str(name);
            w.put_u32(0x04); // DBUS_NAME_FLAG_DO_NOT_QUEUE
            msgs.push(self.make_method_call(
                DBUS_DAEMON_DEST,
                DBUS_DAEMON_PATH,
                DBUS_DAEMON_IFACE,
                "RequestName",
                "su",
                w.finish(),
            ));
        }
        let mut w = DbusWriter::new_le();
        w.put_str(
            "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'",
        );
        msgs.push(self.make_method_call(
            DBUS_DAEMON_DEST,
            DBUS_DAEMON_PATH,
            DBUS_DAEMON_IFACE,
            "AddMatch",
            "s",
            w.finish(),
        ));
        msgs
    }

    /// Handle one incoming D-Bus message (MethodCall or NameOwnerChanged Signal).
    fn handle_dbus_message(&mut self, msg: &DbusMessage) -> DispatchOutput {
        let mut out = DispatchOutput::default();
        match msg.msg_type {
            MSG_TYPE_SIGNAL => {
                if msg.interface.as_deref() == Some(DBUS_DAEMON_IFACE)
                    && msg.member.as_deref() == Some("NameOwnerChanged")
                {
                    let mut dr = msg.body_reader();
                    if let (Ok(name), Ok(old_owner), Ok(new_owner)) =
                        (dr.get_str(), dr.get_str(), dr.get_str())
                        && new_owner.is_empty()
                    {
                        self.handle_bus_name_lost(&name, &old_owner, &mut out);
                    }
                }
            }
            MSG_TYPE_METHOD_CALL => {
                self.dispatch_method_call(msg, &mut out);
            }
            _ => {}
        }
        out
    }

    /// Handle an asynchronous host hardware event pushed over `hw-bridge.sock`.
    fn handle_hw_event(&mut self, event: HwBridgeEvent) -> DispatchOutput {
        let mut out = DispatchOutput::default();
        match event {
            HwBridgeEvent::TouchIdResult(res) => {
                self.handle_touch_id_result(res, &mut out);
            }
            HwBridgeEvent::PowerProfileChanged(new_state) if new_state != self.power_profile => {
                self.power_profile = new_state;
                self.emit_power_profile_changed(&mut out);
            }
            _ => {}
        }
        out
    }

    fn handle_bus_name_lost(&mut self, name: &str, old_owner: &str, out: &mut DispatchOutput) {
        let matches_owner = |owner: &str| owner == name || (!old_owner.is_empty() && owner == old_owner);

        if self.claimed_by.as_deref().is_some_and(matches_owner) {
            self.claimed_by = None;
            if let Some(active) = self.active_verify.take() {
                out.hw_requests.push(HwBridgeRequest::TouchIdCancel {
                    request_id: active.request_id,
                });
            }
        }

        let prev_holds = self.holds.len();
        self.holds.retain(|h| !matches_owner(&h.owner));
        if self.holds.len() != prev_holds {
            self.emit_power_profile_holds_changed(out);
        }
    }

    fn handle_touch_id_result(&mut self, res: TouchIdResult, out: &mut DispatchOutput) {
        let Some(active) = self.active_verify.as_ref() else {
            return;
        };
        if active.request_id != res.request_id {
            return;
        }
        let _sender = self.active_verify.take().map(|verify| verify.sender);
        let mut w = DbusWriter::new_le();
        w.put_str(res.status.as_fprint_status());
        w.put_bool(true);
        out.dbus_messages.push(self.make_signal(
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStatus",
            "sb",
            w.finish(),
        ));
    }

    fn dispatch_method_call(&mut self, msg: &DbusMessage, out: &mut DispatchOutput) {
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        if iface == DBUS_PEER_IFACE {
            match member {
                "Ping" => {
                    if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                        out.dbus_messages.push(r);
                    }
                    return;
                }
                "GetMachineId" => {
                    let mut w = DbusWriter::new_le();
                    w.put_str("00000000000000000000000000000000");
                    if let Some(r) = self.make_reply(msg, "s", w.finish()) {
                        out.dbus_messages.push(r);
                    }
                    return;
                }
                _ => {}
            }
        }

        if iface == DBUS_INTROSPECT_IFACE && member == "Introspect" {
            let xml = introspect_xml_for(path);
            let mut w = DbusWriter::new_le();
            w.put_str(xml);
            if let Some(r) = self.make_reply(msg, "s", w.finish()) {
                out.dbus_messages.push(r);
            }
            return;
        }

        if iface == DBUS_PROPS_IFACE {
            self.dispatch_properties(msg, path, member, out);
            return;
        }

        match path {
            FPRINT_MANAGER_PATH => self.dispatch_fprint_manager(msg, member, out),
            FPRINT_DEVICE_PATH => self.dispatch_fprint_device(msg, member, out),
            UPOWER_PP_PATH | HADESS_PP_PATH => self.dispatch_power_profiles(msg, member, out),
            _ => {
                if let Some(e) = self.make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown object path {path}"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
        }
    }

    fn dispatch_fprint_manager(&mut self, msg: &DbusMessage, member: &str, out: &mut DispatchOutput) {
        match member {
            "GetDevices" => {
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    w.put_obj_path(FPRINT_DEVICE_PATH);
                });
                if let Some(r) = self.make_reply(msg, "ao", w.finish()) {
                    out.dbus_messages.push(r);
                }
            }
            "GetDefaultDevice" => {
                let mut w = DbusWriter::new_le();
                w.put_obj_path(FPRINT_DEVICE_PATH);
                if let Some(r) = self.make_reply(msg, "o", w.finish()) {
                    out.dbus_messages.push(r);
                }
            }
            _ => {
                if let Some(e) = self.make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {FPRINT_MANAGER_IFACE}.{member}"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
        }
    }

    fn dispatch_fprint_device(&mut self, msg: &DbusMessage, member: &str, out: &mut DispatchOutput) {
        let sender = msg.sender.as_deref().unwrap_or("").to_string();
        match member {
            "ListEnrolledFingers" => {
                // Consume optional username arg (`s`).
                let mut dr = msg.body_reader();
                let _ = dr.get_str();
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    if self.touch_id.available {
                        w.put_str(FPRINT_DEFAULT_FINGER);
                    }
                });
                if let Some(r) = self.make_reply(msg, "as", w.finish()) {
                    out.dbus_messages.push(r);
                }
            }
            "Claim" => {
                let mut dr = msg.body_reader();
                let _username = dr.get_str().unwrap_or_default();
                if let Some(ref owner) = self.claimed_by
                    && owner != &sender
                {
                    if let Some(e) = self.make_error(
                        msg,
                        FPRINT_ERR_ALREADY_IN_USE,
                        "Device is already claimed by another client",
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                }
                self.claimed_by = Some(sender);
                if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                    out.dbus_messages.push(r);
                }
            }
            "Release" => {
                if self.claimed_by.as_deref() != Some(sender.as_str()) {
                    if let Some(e) = self.make_error(
                        msg,
                        FPRINT_ERR_CLAIM_DEVICE,
                        "Device is not claimed by caller",
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                }
                self.claimed_by = None;
                if let Some(active) = self.active_verify.take() {
                    out.hw_requests.push(HwBridgeRequest::TouchIdCancel {
                        request_id: active.request_id,
                    });
                }
                if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                    out.dbus_messages.push(r);
                }
            }
            "VerifyStart" => {
                if self.claimed_by.as_deref() != Some(sender.as_str()) {
                    if let Some(e) = self.make_error(
                        msg,
                        FPRINT_ERR_CLAIM_DEVICE,
                        "Must Claim device before VerifyStart",
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                }
                if self.active_verify.is_some() {
                    if let Some(e) = self.make_error(
                        msg,
                        FPRINT_ERR_ALREADY_IN_USE,
                        "Verification already in progress",
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                }
                let mut dr = msg.body_reader();
                let requested_finger = dr.get_str().unwrap_or_default();
                let selected_finger = if requested_finger.is_empty() || requested_finger == "any" {
                    FPRINT_DEFAULT_FINGER.to_string()
                } else {
                    requested_finger
                };
                if !self.touch_id.available {
                    if let Some(e) = self.make_error(
                        msg,
                        FPRINT_ERR_INTERNAL,
                        "Host Touch ID is not available",
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                }

                let request_id = self.next_touch_id_req;
                self.next_touch_id_req = self.next_touch_id_req.wrapping_add(1).max(1);
                self.active_verify = Some(ActiveVerify { request_id, sender });

                out.hw_requests
                    .push(HwBridgeRequest::TouchIdVerify(TouchIdRequest {
                        request_id,
                        reason: "Authenticate with Apple Touch ID".to_string(),
                    }));

                if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                    out.dbus_messages.push(r);
                }
                let mut sw = DbusWriter::new_le();
                sw.put_str(&selected_finger);
                out.dbus_messages.push(self.make_signal(
                    FPRINT_DEVICE_PATH,
                    FPRINT_DEVICE_IFACE,
                    "VerifyFingerSelected",
                    "s",
                    sw.finish(),
                ));
            }
            "VerifyStop" => {
                if self.claimed_by.as_deref() != Some(sender.as_str()) {
                    if let Some(e) = self.make_error(
                        msg,
                        FPRINT_ERR_CLAIM_DEVICE,
                        "Must Claim device before VerifyStop",
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                }
                if let Some(active) = self.active_verify.take() {
                    out.hw_requests.push(HwBridgeRequest::TouchIdCancel {
                        request_id: active.request_id,
                    });
                }
                if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                    out.dbus_messages.push(r);
                }
            }
            _ => {
                if let Some(e) = self.make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown method {FPRINT_DEVICE_IFACE}.{member}"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
        }
    }

    fn dispatch_power_profiles(
        &mut self,
        msg: &DbusMessage,
        member: &str,
        out: &mut DispatchOutput,
    ) {
        let sender = msg.sender.as_deref().unwrap_or("").to_string();
        match member {
            "HoldProfile" => {
                let mut dr = msg.body_reader();
                let (Ok(profile_s), Ok(reason), Ok(app_id)) =
                    (dr.get_str(), dr.get_str(), dr.get_str())
                else {
                    if let Some(e) = self.make_error(msg, ERR_INVALID_ARGS, "Expected (sss)") {
                        out.dbus_messages.push(e);
                    }
                    return;
                };
                let Some(profile) = PowerProfile::parse_str(&profile_s) else {
                    if let Some(e) = self.make_error(
                        msg,
                        ERR_INVALID_ARGS,
                        &format!("Invalid profile '{profile_s}'"),
                    ) {
                        out.dbus_messages.push(e);
                    }
                    return;
                };
                let cookie = self.next_hold_cookie;
                self.next_hold_cookie = self.next_hold_cookie.wrapping_add(1).max(1);
                self.holds.push(ProfileHold {
                    cookie,
                    owner: sender,
                    profile,
                    reason,
                    application_id: app_id,
                });
                let mut w = DbusWriter::new_le();
                w.put_u32(cookie);
                if let Some(r) = self.make_reply(msg, "u", w.finish()) {
                    out.dbus_messages.push(r);
                }
                self.emit_power_profile_holds_changed(out);
            }
            "ReleaseProfile" => {
                let mut dr = msg.body_reader();
                let Ok(cookie) = dr.get_u32() else {
                    if let Some(e) = self.make_error(msg, ERR_INVALID_ARGS, "Expected (u)") {
                        out.dbus_messages.push(e);
                    }
                    return;
                };
                let prev = self.holds.len();
                self.holds.retain(|h| h.cookie != cookie);
                if self.holds.len() == prev {
                    if let Some(e) = self.make_error(msg, ERR_INVALID_ARGS, "Unknown hold cookie") {
                        out.dbus_messages.push(e);
                    }
                    return;
                }
                if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                    out.dbus_messages.push(r);
                }
                self.emit_power_profile_holds_changed(out);
            }
            _ => {
                if let Some(e) = self.make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown power-profiles method {member}"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
        }
    }

    fn dispatch_properties(
        &mut self,
        msg: &DbusMessage,
        path: &str,
        member: &str,
        out: &mut DispatchOutput,
    ) {
        let mut dr = msg.body_reader();
        match member {
            "Get" => {
                let (Ok(iface), Ok(prop)) = (dr.get_str(), dr.get_str()) else {
                    if let Some(e) = self.make_error(msg, ERR_INVALID_ARGS, "Expected (ss)") {
                        out.dbus_messages.push(e);
                    }
                    return;
                };
                let mut w = DbusWriter::new_le();
                let ok = match (path, iface.as_str()) {
                    (FPRINT_DEVICE_PATH, FPRINT_DEVICE_IFACE | "") => {
                        self.write_fprint_device_prop(&mut w, &prop)
                    }
                    (UPOWER_PP_PATH | HADESS_PP_PATH, UPOWER_PP_IFACE | HADESS_PP_IFACE | "") => {
                        self.write_power_profile_prop(&mut w, &prop)
                    }
                    _ => {
                        if let Some(e) = self.make_error(
                            msg,
                            ERR_UNKNOWN_INTERFACE,
                            &format!("Unknown interface {iface} on {path}"),
                        ) {
                            out.dbus_messages.push(e);
                        }
                        return;
                    }
                };
                if ok {
                    if let Some(r) = self.make_reply(msg, "v", w.finish()) {
                        out.dbus_messages.push(r);
                    }
                } else if let Some(e) = self.make_error(
                    msg,
                    ERR_UNKNOWN_PROPERTY,
                    &format!("Unknown property {iface}.{prop}"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
            "GetAll" => {
                let iface = dr.get_str().unwrap_or_default();
                let mut w = DbusWriter::new_le();
                match (path, iface.as_str()) {
                    (FPRINT_DEVICE_PATH, FPRINT_DEVICE_IFACE | "") => {
                        w.put_array(8, |w| {
                            w.put_dict_entry_sv("name", |w| {
                                w.put_variant_str(&self.touch_id.biometry_name);
                            });
                            w.put_dict_entry_sv("num-enroll-stages", |w| w.put_variant_i32(1));
                            w.put_dict_entry_sv("scan-type", |w| w.put_variant_str("press"));
                            w.put_dict_entry_sv("finger-present", |w| w.put_variant_bool(false));
                            w.put_dict_entry_sv("finger-needed", |w| {
                                w.put_variant_bool(self.active_verify.is_some());
                            });
                        });
                    }
                    (UPOWER_PP_PATH | HADESS_PP_PATH, UPOWER_PP_IFACE | HADESS_PP_IFACE | "") => {
                        w.put_array(8, |w| {
                            w.put_dict_entry_sv("ActiveProfile", |w| {
                                w.put_variant_str(self.power_profile.active_profile.as_str());
                            });
                            w.put_dict_entry_sv("PerformanceInhibited", |w| w.put_variant_str(""));
                            w.put_dict_entry_sv("PerformanceDegraded", |w| {
                                w.put_variant_str(self.power_profile.performance_degraded.as_str());
                            });
                            w.put_dict_entry_sv("Profiles", write_profiles_variant);
                            w.put_dict_entry_sv("Actions", |w| w.put_variant_str_array(&[]));
                            w.put_dict_entry_sv("ActiveProfileHolds", |w| {
                                self.write_holds_variant(w);
                            });
                            w.put_dict_entry_sv("Version", |w| w.put_variant_str("0.21"));
                        });
                    }
                    _ => {
                        if let Some(e) = self.make_error(
                            msg,
                            ERR_UNKNOWN_INTERFACE,
                            &format!("Unknown interface {iface} on {path}"),
                        ) {
                            out.dbus_messages.push(e);
                        }
                        return;
                    }
                }
                if let Some(r) = self.make_reply(msg, "a{sv}", w.finish()) {
                    out.dbus_messages.push(r);
                }
            }
            "Set" => {
                let (Ok(iface), Ok(prop), Ok(vsig)) = (dr.get_str(), dr.get_str(), dr.get_sig())
                else {
                    if let Some(e) = self.make_error(msg, ERR_INVALID_ARGS, "Expected (ssv)") {
                        out.dbus_messages.push(e);
                    }
                    return;
                };
                if matches!(path, UPOWER_PP_PATH | HADESS_PP_PATH)
                    && matches!(iface.as_str(), UPOWER_PP_IFACE | HADESS_PP_IFACE | "")
                    && prop == "ActiveProfile"
                {
                    if vsig != "s" {
                        if let Some(e) =
                            self.make_error(msg, ERR_INVALID_ARGS, "ActiveProfile expects 's'")
                        {
                            out.dbus_messages.push(e);
                        }
                        return;
                    }
                    let Ok(profile_str) = dr.get_str() else {
                        if let Some(e) =
                            self.make_error(msg, ERR_INVALID_ARGS, "Invalid ActiveProfile value")
                        {
                            out.dbus_messages.push(e);
                        }
                        return;
                    };
                    let Some(profile) = PowerProfile::parse_str(&profile_str) else {
                        if let Some(e) = self.make_error(
                            msg,
                            ERR_INVALID_ARGS,
                            &format!("Unknown profile '{profile_str}'"),
                        ) {
                            out.dbus_messages.push(e);
                        }
                        return;
                    };
                    self.power_profile.active_profile = profile;
                    self.power_profile.low_power_mode = profile == PowerProfile::PowerSaver;
                    out.hw_requests
                        .push(HwBridgeRequest::SetPowerProfile { profile });
                    if let Some(r) = self.make_reply(msg, "", Vec::new()) {
                        out.dbus_messages.push(r);
                    }
                    self.emit_power_profile_changed(out);
                } else if let Some(e) = self.make_error(
                    msg,
                    ERR_FAILED,
                    &format!("Property {iface}.{prop} is read-only or unknown"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
            _ => {
                if let Some(e) = self.make_error(
                    msg,
                    ERR_UNKNOWN_METHOD,
                    &format!("Unknown Properties method {member}"),
                ) {
                    out.dbus_messages.push(e);
                }
            }
        }
    }

    fn write_fprint_device_prop(&self, w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "name" => w.put_variant_str(&self.touch_id.biometry_name),
            "num-enroll-stages" => w.put_variant_i32(1),
            "scan-type" => w.put_variant_str("press"),
            "finger-present" => w.put_variant_bool(false),
            "finger-needed" => w.put_variant_bool(self.active_verify.is_some()),
            _ => return false,
        }
        true
    }

    fn write_power_profile_prop(&self, w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "ActiveProfile" => w.put_variant_str(self.power_profile.active_profile.as_str()),
            "PerformanceInhibited" => w.put_variant_str(""),
            "PerformanceDegraded" => {
                w.put_variant_str(self.power_profile.performance_degraded.as_str())
            }
            "Profiles" => write_profiles_variant(w),
            "Actions" => w.put_variant_str_array(&[]),
            "ActiveProfileHolds" => self.write_holds_variant(w),
            "Version" => w.put_variant_str("0.21"),
            _ => return false,
        }
        true
    }

    fn write_holds_variant(&self, w: &mut DbusWriter) {
        w.put_sig("aa{sv}");
        w.put_array(4, |w| {
            for hold in &self.holds {
                w.put_array(8, |w| {
                    w.put_dict_entry_sv("ApplicationId", |w| {
                        w.put_variant_str(&hold.application_id);
                    });
                    w.put_dict_entry_sv("Profile", |w| {
                        w.put_variant_str(hold.profile.as_str());
                    });
                    w.put_dict_entry_sv("Reason", |w| {
                        w.put_variant_str(&hold.reason);
                    });
                });
            }
        });
    }

    fn emit_power_profile_changed(&mut self, out: &mut DispatchOutput) {
        for (path, iface) in [
            (UPOWER_PP_PATH, UPOWER_PP_IFACE),
            (HADESS_PP_PATH, HADESS_PP_IFACE),
        ] {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            w.put_array(8, |w| {
                w.put_dict_entry_sv("ActiveProfile", |w| {
                    w.put_variant_str(self.power_profile.active_profile.as_str());
                });
                w.put_dict_entry_sv("PerformanceDegraded", |w| {
                    w.put_variant_str(self.power_profile.performance_degraded.as_str());
                });
            });
            w.put_array(4, |_| {}); // invalidated_properties: as
            out.dbus_messages.push(self.make_signal(
                path,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }
    }

    fn emit_power_profile_holds_changed(&mut self, out: &mut DispatchOutput) {
        for (path, iface) in [
            (UPOWER_PP_PATH, UPOWER_PP_IFACE),
            (HADESS_PP_PATH, HADESS_PP_IFACE),
        ] {
            let mut w = DbusWriter::new_le();
            w.put_str(iface);
            w.put_array(8, |w| {
                w.put_dict_entry_sv("ActiveProfileHolds", |w| {
                    self.write_holds_variant(w);
                });
            });
            w.put_array(4, |_| {});
            out.dbus_messages.push(self.make_signal(
                path,
                DBUS_PROPS_IFACE,
                "PropertiesChanged",
                "sa{sv}as",
                w.finish(),
            ));
        }
    }
}

fn write_profiles_variant(w: &mut DbusWriter) {
    w.put_sig("aa{sv}");
    w.put_array(4, |w| {
        for name in ["power-saver", "balanced", "performance"] {
            w.put_array(8, |w| {
                w.put_dict_entry_sv("Profile", |w| w.put_variant_str(name));
                w.put_dict_entry_sv("Driver", |w| w.put_variant_str("platform_profile"));
            });
        }
    });
}

fn introspect_xml_for(path: &str) -> &'static str {
    match path {
        FPRINT_MANAGER_PATH => {
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="net.reactivated.Fprint.Manager">
    <method name="GetDevices"><arg name="devices" type="ao" direction="out"/></method>
    <method name="GetDefaultDevice"><arg name="device" type="o" direction="out"/></method>
  </interface>
</node>"#
        }
        FPRINT_DEVICE_PATH => {
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="net.reactivated.Fprint.Device">
    <method name="ListEnrolledFingers"><arg name="username" type="s" direction="in"/><arg name="enrolled_fingers" type="as" direction="out"/></method>
    <method name="Claim"><arg name="username" type="s" direction="in"/></method>
    <method name="Release"/>
    <method name="VerifyStart"><arg name="finger_name" type="s" direction="in"/></method>
    <method name="VerifyStop"/>
    <signal name="VerifyFingerSelected"><arg name="finger_name" type="s"/></signal>
    <signal name="VerifyStatus"><arg name="result" type="s"/><arg name="done" type="b"/></signal>
    <property name="name" type="s" access="read"/>
    <property name="num-enroll-stages" type="i" access="read"/>
    <property name="scan-type" type="s" access="read"/>
    <property name="finger-present" type="b" access="read"/>
    <property name="finger-needed" type="b" access="read"/>
  </interface>
</node>"#
        }
        UPOWER_PP_PATH | HADESS_PP_PATH => {
            r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.UPower.PowerProfiles">
    <method name="HoldProfile">
      <arg name="profile" type="s" direction="in"/>
      <arg name="reason" type="s" direction="in"/>
      <arg name="application_id" type="s" direction="in"/>
      <arg name="cookie" type="u" direction="out"/>
    </method>
    <method name="ReleaseProfile"><arg name="cookie" type="u" direction="in"/></method>
    <property name="ActiveProfile" type="s" access="readwrite"/>
    <property name="PerformanceInhibited" type="s" access="read"/>
    <property name="PerformanceDegraded" type="s" access="read"/>
    <property name="Profiles" type="aa{sv}" access="read"/>
    <property name="Actions" type="as" access="read"/>
    <property name="ActiveProfileHolds" type="aa{sv}" access="read"/>
    <property name="Version" type="s" access="read"/>
  </interface>
</node>"#
        }
        _ => "<node/>",
    }
}

// --------------------------------------------------- Event-driven daemon ---

fn flush_dispatch(
    dbus: &mut UnixStream,
    hw: &mut HwBridgeClient,
    out: DispatchOutput,
) -> io::Result<()> {
    for req in out.hw_requests {
        hw.send_async(&req)?;
    }
    for msg in out.dbus_messages {
        dbus.write_all(&msg.encode())?;
    }
    dbus.flush()
}

fn run_daemon(dbus_sock: &Path, hw_sock: &Path) -> io::Result<()> {
    let mut hw = HwBridgeClient::connect(hw_sock)?;
    hw.subscribe_events()?;
    let snap = hw.get_snapshot()?;

    let mut dbus = UnixStream::connect(dbus_sock)?;
    dbus_sasl_external_auth(&mut dbus)?;

    let mut svc = HwDbusService::new(snap.touch_id, snap.power_profile);
    for msg in svc.bootstrap_messages() {
        dbus.write_all(&msg.encode())?;
    }
    dbus.flush()?;

    // Drain any events buffered during initial subscribe/snapshot.
    while let Some(evt) = hw.pop_event() {
        let out = svc.handle_hw_event(evt);
        flush_dispatch(&mut dbus, &mut hw, out)?;
    }

    // Event-driven poll(..., -1) loop multiplexing D-Bus + hw-bridge.sock (0% idle CPU).
    loop {
        let mut fds = [
            libc::pollfd {
                fd: dbus.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: hw.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: The poll array is initialized and exclusively borrowed for the supplied count.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if (fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (fds[0].revents & libc::POLLIN) == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "system D-Bus disconnected",
            ));
        }
        if (fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (fds[1].revents & libc::POLLIN) == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "hw-bridge.sock disconnected",
            ));
        }

        if (fds[0].revents & libc::POLLIN) != 0 {
            let msg = DbusMessage::read_from(&mut dbus)?;
            let out = svc.handle_dbus_message(&msg);
            flush_dispatch(&mut dbus, &mut hw, out)?;
        }

        if (fds[1].revents & libc::POLLIN) != 0 {
            match hw.recv_frame()? {
                HwBridgeFrame::Event(evt) => {
                    let out = svc.handle_hw_event(evt);
                    flush_dispatch(&mut dbus, &mut hw, out)?;
                }
                HwBridgeFrame::Response {
                    resp: HwBridgeResponse::PowerProfile(new_state),
                    ..
                } => {
                    let out = svc.handle_hw_event(HwBridgeEvent::PowerProfileChanged(new_state));
                    flush_dispatch(&mut dbus, &mut hw, out)?;
                }
                _ => {}
            }
        }
    }
}

fn parse_args() -> (PathBuf, PathBuf) {
    let mut dbus_sock = PathBuf::from(DEFAULT_SYSTEM_BUS_SOCKET);
    let mut hw_sock = std::env::var_os("WAYCOMPOSE_SESSION_DIR")
        .map(|d| PathBuf::from(d).join(HW_BRIDGE_SOCK_NAME))
        .unwrap_or_else(|| PathBuf::from("/run/waycompose").join(HW_BRIDGE_SOCK_NAME));

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dbus-socket" => {
                if let Some(p) = args.next() {
                    dbus_sock = PathBuf::from(p);
                }
            }
            "--hw-socket" => {
                if let Some(p) = args.next() {
                    hw_sock = PathBuf::from(p);
                }
            }
            _ => {}
        }
    }
    (dbus_sock, hw_sock)
}

fn main() {
    let (dbus_sock, hw_sock) = parse_args();
    if let Err(err) = run_daemon(&dbus_sock, &hw_sock) {
        eprintln!("wc-linux-hw-bridge exited: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use wc_hl_container::hw_bridge::{
        HwBridgeServer, HwSnapshot, MockHwBackend, ThermalDegradedReason, TouchIdStatus,
    };

    fn make_call(
        serial: u32,
        sender: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: &str,
        body: Vec<u8>,
    ) -> DbusMessage {
        DbusMessage {
            endian: Endian::Little,
            msg_type: MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(sender.to_string()),
            signature: if sig.is_empty() {
                None
            } else {
                Some(sig.to_string())
            },
            body,
        }
    }

    fn roundtrip_dbus(msg: &DbusMessage) -> DbusMessage {
        let bytes = msg.encode();
        let mut cursor = io::Cursor::new(bytes);
        DbusMessage::read_from(&mut cursor).unwrap()
    }

    fn read_str_array(msg: &DbusMessage) -> Vec<String> {
        let mut dr = msg.body_reader();
        let byte_len = dr.get_u32().unwrap() as usize;
        let end = dr.pos + byte_len;
        let mut out = Vec::new();
        while dr.pos < end {
            out.push(dr.get_str().unwrap());
        }
        out
    }

    fn read_properties_changed_strings(msg: &DbusMessage) -> (String, BTreeMap<String, String>) {
        let mut dr = msg.body_reader();
        let iface = dr.get_str().unwrap();
        let dict_len = dr.get_u32().unwrap() as usize;
        dr.align(8).unwrap();
        let end = dr.pos + dict_len;
        let mut map = BTreeMap::new();
        while dr.pos < end {
            dr.align(8).unwrap();
            let k = dr.get_str().unwrap();
            let sig = dr.get_sig().unwrap();
            assert_eq!(sig, "s");
            let v = dr.get_str().unwrap();
            map.insert(k, v);
        }
        (iface, map)
    }

    #[test]
    fn fprintd_claim_verify_stop_and_name_owner_changed_flow() {
        let mut svc = HwDbusService::new(
            TouchIdAvailability {
                available: true,
                biometry_name: "Apple Touch ID".to_string(),
            },
            PowerProfileState::default(),
        );

        // 1. GetDevices & GetDefaultDevice
        let out = svc.handle_dbus_message(&make_call(
            1,
            ":1.10",
            FPRINT_MANAGER_PATH,
            FPRINT_MANAGER_IFACE,
            "GetDevices",
            "",
            Vec::new(),
        ));
        assert_eq!(out.dbus_messages.len(), 1);
        let reply = roundtrip_dbus(&out.dbus_messages[0]);
        assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(read_str_array(&reply), vec![FPRINT_DEVICE_PATH]);

        let out = svc.handle_dbus_message(&make_call(
            2,
            ":1.10",
            FPRINT_MANAGER_PATH,
            FPRINT_MANAGER_IFACE,
            "GetDefaultDevice",
            "",
            Vec::new(),
        ));
        let reply = roundtrip_dbus(&out.dbus_messages[0]);
        assert_eq!(reply.body_reader().get_str().unwrap(), FPRINT_DEVICE_PATH);

        // 2. ListEnrolledFingers returns ["right-index-finger"] when Touch ID is available.
        let mut w = DbusWriter::new_le();
        w.put_str("alice");
        let out = svc.handle_dbus_message(&make_call(
            3,
            ":1.10",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "ListEnrolledFingers",
            "s",
            w.finish(),
        ));
        let reply = roundtrip_dbus(&out.dbus_messages[0]);
        assert_eq!(read_str_array(&reply), vec![FPRINT_DEFAULT_FINGER]);

        // 3. Exclusive Claim: :1.10 succeeds, :1.20 gets AlreadyInUse.
        let mut w = DbusWriter::new_le();
        w.put_str("alice");
        let out = svc.handle_dbus_message(&make_call(
            4,
            ":1.10",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            "s",
            w.finish(),
        ));
        assert_eq!(out.dbus_messages[0].msg_type, MSG_TYPE_METHOD_RETURN);

        let mut w = DbusWriter::new_le();
        w.put_str("bob");
        let out = svc.handle_dbus_message(&make_call(
            5,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            "s",
            w.finish(),
        ));
        let err = roundtrip_dbus(&out.dbus_messages[0]);
        assert_eq!(err.msg_type, MSG_TYPE_ERROR);
        assert_eq!(err.error_name.as_deref(), Some(FPRINT_ERR_ALREADY_IN_USE));

        // 4. VerifyStart -> emits TouchIdVerify request + VerifyFingerSelected signal.
        let mut w = DbusWriter::new_le();
        w.put_str("any");
        let out = svc.handle_dbus_message(&make_call(
            6,
            ":1.10",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            "s",
            w.finish(),
        ));
        assert_eq!(out.hw_requests.len(), 1);
        let req_id = match &out.hw_requests[0] {
            HwBridgeRequest::TouchIdVerify(r) => r.request_id,
            other => panic!("expected TouchIdVerify, got {other:?}"),
        };
        assert_eq!(out.dbus_messages.len(), 2);
        assert_eq!(out.dbus_messages[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let sig = roundtrip_dbus(&out.dbus_messages[1]);
        assert_eq!(sig.msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(sig.member.as_deref(), Some("VerifyFingerSelected"));
        assert_eq!(sig.body_reader().get_str().unwrap(), FPRINT_DEFAULT_FINGER);

        // 5. Host Touch ID match -> VerifyStatus("verify-match", true).
        let out = svc.handle_hw_event(HwBridgeEvent::TouchIdResult(TouchIdResult {
            request_id: req_id,
            status: TouchIdStatus::Match,
            detail: String::new(),
        }));
        assert_eq!(out.dbus_messages.len(), 1);
        let vs = roundtrip_dbus(&out.dbus_messages[0]);
        assert_eq!(vs.msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(vs.member.as_deref(), Some("VerifyStatus"));
        let mut dr = vs.body_reader();
        assert_eq!(dr.get_str().unwrap(), "verify-match");
        assert_eq!(dr.get_u32().unwrap(), 1);

        // 6. Second VerifyStart + VerifyStop -> sends TouchIdCancel.
        let mut w = DbusWriter::new_le();
        w.put_str("right-index-finger");
        let out = svc.handle_dbus_message(&make_call(
            7,
            ":1.10",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            "s",
            w.finish(),
        ));
        let req_id2 = match &out.hw_requests[0] {
            HwBridgeRequest::TouchIdVerify(r) => r.request_id,
            other => panic!("expected TouchIdVerify, got {other:?}"),
        };
        let out = svc.handle_dbus_message(&make_call(
            8,
            ":1.10",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStop",
            "",
            Vec::new(),
        ));
        assert_eq!(out.dbus_messages[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            out.hw_requests,
            vec![HwBridgeRequest::TouchIdCancel {
                request_id: req_id2
            }]
        );

        // 7. Start VerifyStart again, then simulate :1.10 crashing -> NameOwnerChanged auto-releases & cancels.
        let mut w = DbusWriter::new_le();
        w.put_str("any");
        let out = svc.handle_dbus_message(&make_call(
            9,
            ":1.10",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            "s",
            w.finish(),
        ));
        let req_id3 = match &out.hw_requests[0] {
            HwBridgeRequest::TouchIdVerify(r) => r.request_id,
            other => panic!("expected TouchIdVerify, got {other:?}"),
        };

        let mut nw = DbusWriter::new_le();
        nw.put_str(":1.10");
        nw.put_str(":1.10");
        nw.put_str("");
        let noc = DbusMessage {
            endian: Endian::Little,
            msg_type: MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 100,
            path: Some(DBUS_DAEMON_PATH.to_string()),
            interface: Some(DBUS_DAEMON_IFACE.to_string()),
            member: Some("NameOwnerChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(DBUS_DAEMON_DEST.to_string()),
            signature: Some("sss".to_string()),
            body: nw.finish(),
        };
        let out = svc.handle_dbus_message(&noc);
        assert_eq!(
            out.hw_requests,
            vec![HwBridgeRequest::TouchIdCancel {
                request_id: req_id3
            }]
        );
        assert!(svc.claimed_by.is_none());

        // Now :1.20 can Claim cleanly.
        let mut w = DbusWriter::new_le();
        w.put_str("bob");
        let out = svc.handle_dbus_message(&make_call(
            10,
            ":1.20",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            "s",
            w.finish(),
        ));
        assert_eq!(out.dbus_messages[0].msg_type, MSG_TYPE_METHOD_RETURN);
    }

    #[test]
    fn power_profiles_get_set_and_host_event_properties_changed() {
        let mut svc = HwDbusService::new(
            TouchIdAvailability::default(),
            PowerProfileState::default(),
        );

        // 1. Get ActiveProfile via org.freedesktop.UPower.PowerProfiles
        let mut w = DbusWriter::new_le();
        w.put_str(UPOWER_PP_IFACE);
        w.put_str("ActiveProfile");
        let out = svc.handle_dbus_message(&make_call(
            1,
            ":1.5",
            UPOWER_PP_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            "ss",
            w.finish(),
        ));
        let reply = roundtrip_dbus(&out.dbus_messages[0]);
        let mut dr = reply.body_reader();
        assert_eq!(dr.get_sig().unwrap(), "s");
        assert_eq!(dr.get_str().unwrap(), "balanced");

        // 2. Set ActiveProfile -> "power-saver" via net.hadess.PowerProfiles
        let mut w = DbusWriter::new_le();
        w.put_str(HADESS_PP_IFACE);
        w.put_str("ActiveProfile");
        w.put_variant_str("power-saver");
        let out = svc.handle_dbus_message(&make_call(
            2,
            ":1.5",
            HADESS_PP_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            "ssv",
            w.finish(),
        ));
        assert_eq!(
            out.hw_requests,
            vec![HwBridgeRequest::SetPowerProfile {
                profile: PowerProfile::PowerSaver
            }]
        );
        // Reply + 2 PropertiesChanged signals (UPower + hadess).
        assert_eq!(out.dbus_messages.len(), 3);
        assert_eq!(out.dbus_messages[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let sig1 = roundtrip_dbus(&out.dbus_messages[1]);
        let (iface1, map1) = read_properties_changed_strings(&sig1);
        assert_eq!(iface1, UPOWER_PP_IFACE);
        assert_eq!(map1.get("ActiveProfile").map(String::as_str), Some("power-saver"));
        let sig2 = roundtrip_dbus(&out.dbus_messages[2]);
        let (iface2, map2) = read_properties_changed_strings(&sig2);
        assert_eq!(iface2, HADESS_PP_IFACE);
        assert_eq!(map2.get("ActiveProfile").map(String::as_str), Some("power-saver"));

        // 3. Host thermal throttling pushes PowerProfileChanged -> PerformanceDegraded = "high-operating-temperature"
        let out = svc.handle_hw_event(HwBridgeEvent::PowerProfileChanged(PowerProfileState {
            active_profile: PowerProfile::Balanced,
            performance_degraded: ThermalDegradedReason::HighOperatingTemperature,
            low_power_mode: false,
            thermal_state: 2,
        }));
        assert_eq!(out.dbus_messages.len(), 2);
        let sig = roundtrip_dbus(&out.dbus_messages[0]);
        let (_, map) = read_properties_changed_strings(&sig);
        assert_eq!(map.get("ActiveProfile").map(String::as_str), Some("balanced"));
        assert_eq!(
            map.get("PerformanceDegraded").map(String::as_str),
            Some("high-operating-temperature")
        );

        // 4. GetAll returns full dict including Profiles and ActiveProfileHolds.
        let mut w = DbusWriter::new_le();
        w.put_str(UPOWER_PP_IFACE);
        let out = svc.handle_dbus_message(&make_call(
            3,
            ":1.5",
            UPOWER_PP_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            "s",
            w.finish(),
        ));
        let reply = roundtrip_dbus(&out.dbus_messages[0]);
        assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply.signature.as_deref(), Some("a{sv}"));
        assert!(!reply.body.is_empty());
    }

    #[test]
    fn end_to_end_hw_bridge_socket_and_dbus_service_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock = std::env::temp_dir().join(format!(
            "wc-linux-hw-bridge-e2e-{}-{nanos}.sock",
            std::process::id()
        ));
        let backend = Arc::new(MockHwBackend::new(HwSnapshot {
            touch_id: TouchIdAvailability {
                available: true,
                biometry_name: "Apple Touch ID".to_string(),
            },
            ..HwSnapshot::default()
        }));
        backend.set_auto_complete_touch_id(Some(TouchIdStatus::Match));

        let mut server = HwBridgeServer::start(&sock, backend).unwrap();
        let mut hw = HwBridgeClient::connect(&sock).unwrap();
        hw.subscribe_events().unwrap();
        let snap = hw.get_snapshot().unwrap();
        let mut svc = HwDbusService::new(snap.touch_id, snap.power_profile);

        // Claim + VerifyStart through service -> send to real HwBridgeServer -> receive TouchIdResult.
        let mut w = DbusWriter::new_le();
        w.put_str("alice");
        let _ = svc.handle_dbus_message(&make_call(
            1,
            ":1.99",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "Claim",
            "s",
            w.finish(),
        ));
        let mut w = DbusWriter::new_le();
        w.put_str("any");
        let out = svc.handle_dbus_message(&make_call(
            2,
            ":1.99",
            FPRINT_DEVICE_PATH,
            FPRINT_DEVICE_IFACE,
            "VerifyStart",
            "s",
            w.finish(),
        ));
        for req in out.hw_requests {
            hw.send_async(&req).unwrap();
        }

        // Wait for the TouchIdResult event pushed by HwBridgeServer.
        let mut verified = false;
        for _ in 0..8 {
            if let HwBridgeFrame::Event(evt) = hw.recv_frame().unwrap() {
                let d_out = svc.handle_hw_event(evt);
                if let Some(sig) = d_out.dbus_messages.first() {
                    let mut dr = sig.body_reader();
                    assert_eq!(dr.get_str().unwrap(), "verify-match");
                    assert_eq!(dr.get_u32().unwrap(), 1);
                    verified = true;
                    break;
                }
            }
        }
        assert!(verified, "expected verify-match signal from host roundtrip");
        server.shutdown();
    }
}
