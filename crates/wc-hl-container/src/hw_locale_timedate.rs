//! Lightweight, 0%-idle `org.freedesktop.locale1` and `org.freedesktop.timedate1`
//! D-Bus services for Hyper Linux guests hosted on macOS.
//!
//! Architecture:
//! - Pure-Rust D-Bus v1 binary protocol handlers reusing [`crate::hw_wifi`]'s wire codec.
//! - Zero background threads and zero polling timers: `TimeUSec` / `RTCTimeUSec` and
//!   `ListTimezones` are computed strictly on demand when a client invokes them.
//! - Real host defaults: `Timezone` is resolved from `/etc/localtime` (e.g.
//!   `/var/db/timezone/zoneinfo/Europe/Berlin` -> `"Europe/Berlin"`), and `Locale`
//!   is derived from `LC_ALL` / `LANG` / `LC_CTYPE` with `"en_US.UTF-8"` fallback.

use crate::hw_wifi::{
    DBUS_INTROSPECT_IFACE, DBUS_PEER_IFACE, DBUS_PROPS_IFACE, DbusEndian, DbusMessage, DbusReader,
    DbusWriter, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL, MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL,
};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOCALE1_SERVICE: &str = "org.freedesktop.locale1";
pub const LOCALE1_PATH: &str = "/org/freedesktop/locale1";
pub const LOCALE1_IFACE: &str = "org.freedesktop.locale1";

pub const TIMEDATE1_SERVICE: &str = "org.freedesktop.timedate1";
pub const TIMEDATE1_PATH: &str = "/org/freedesktop/timedate1";
pub const TIMEDATE1_IFACE: &str = "org.freedesktop.timedate1";

const MACHINE_ID_STUB: &str = "0123456789abcdef0123456789abcdef";

const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";

const LOCALE1_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId">
      <arg type="s" name="machine_uuid" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg type="s" name="xml_data" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg type="s" name="interface_name" direction="in"/>
      <arg type="s" name="property_name" direction="in"/>
      <arg type="v" name="value" direction="out"/>
    </method>
    <method name="GetAll">
      <arg type="s" name="interface_name" direction="in"/>
      <arg type="a{sv}" name="properties" direction="out"/>
    </method>
    <method name="Set">
      <arg type="s" name="interface_name" direction="in"/>
      <arg type="s" name="property_name" direction="in"/>
      <arg type="v" name="value" direction="in"/>
    </method>
    <signal name="PropertiesChanged">
      <arg type="s" name="interface_name"/>
      <arg type="a{sv}" name="changed_properties"/>
      <arg type="as" name="invalidated_properties"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.locale1">
    <method name="SetLocale">
      <arg type="as" name="locale" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <method name="SetVConsoleKeyboard">
      <arg type="s" name="keymap" direction="in"/>
      <arg type="s" name="keymap_toggle" direction="in"/>
      <arg type="b" name="convert" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <method name="SetX11Keyboard">
      <arg type="s" name="layout" direction="in"/>
      <arg type="s" name="model" direction="in"/>
      <arg type="s" name="variant" direction="in"/>
      <arg type="s" name="options" direction="in"/>
      <arg type="b" name="convert" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <property type="as" name="Locale" access="read"/>
    <property type="s" name="X11Layout" access="read"/>
    <property type="s" name="X11Model" access="read"/>
    <property type="s" name="X11Variant" access="read"/>
    <property type="s" name="X11Options" access="read"/>
    <property type="s" name="VConsoleKeymap" access="read"/>
    <property type="s" name="VConsoleKeymapToggle" access="read"/>
  </interface>
</node>
"#;

const TIMEDATE1_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId">
      <arg type="s" name="machine_uuid" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg type="s" name="xml_data" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg type="s" name="interface_name" direction="in"/>
      <arg type="s" name="property_name" direction="in"/>
      <arg type="v" name="value" direction="out"/>
    </method>
    <method name="GetAll">
      <arg type="s" name="interface_name" direction="in"/>
      <arg type="a{sv}" name="properties" direction="out"/>
    </method>
    <method name="Set">
      <arg type="s" name="interface_name" direction="in"/>
      <arg type="s" name="property_name" direction="in"/>
      <arg type="v" name="value" direction="in"/>
    </method>
    <signal name="PropertiesChanged">
      <arg type="s" name="interface_name"/>
      <arg type="a{sv}" name="changed_properties"/>
      <arg type="as" name="invalidated_properties"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.timedate1">
    <method name="SetTime">
      <arg type="x" name="usec_utc" direction="in"/>
      <arg type="b" name="relative" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <method name="SetTimezone">
      <arg type="s" name="timezone" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <method name="SetLocalRTC">
      <arg type="b" name="local_rtc" direction="in"/>
      <arg type="b" name="fix_system" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <method name="SetNTP">
      <arg type="b" name="use_ntp" direction="in"/>
      <arg type="b" name="interactive" direction="in"/>
    </method>
    <method name="ListTimezones">
      <arg type="as" name="timezones" direction="out"/>
    </method>
    <property type="s" name="Timezone" access="read"/>
    <property type="b" name="LocalRTC" access="read"/>
    <property type="b" name="CanNTP" access="read"/>
    <property type="b" name="NTP" access="read"/>
    <property type="b" name="NTPSynchronized" access="read"/>
    <property type="t" name="TimeUSec" access="read"/>
    <property type="t" name="RTCTimeUSec" access="read"/>
  </interface>
</node>
"#;

// ------------------------------------------------ Host detection helpers ---

fn normalize_locale_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("C")
        || trimmed.eq_ignore_ascii_case("POSIX")
    {
        return None;
    }
    if trimmed.contains('.') {
        Some(trimmed.to_string())
    } else if trimmed.contains('_') {
        Some(format!("{trimmed}.UTF-8"))
    } else {
        None
    }
}

/// Derive initial `Locale` array (`["LANG=..."]`) from environment variables.
pub fn initial_locale_from_env(
    lc_all: Option<&str>,
    lang: Option<&str>,
    lc_ctype: Option<&str>,
) -> Vec<String> {
    let chosen = lc_all
        .and_then(normalize_locale_value)
        .or_else(|| lang.and_then(normalize_locale_value))
        .or_else(|| lc_ctype.and_then(normalize_locale_value))
        .unwrap_or_else(|| "en_US.UTF-8".to_string());
    vec![format!("LANG={chosen}")]
}

/// Detect the host locale from `LC_ALL` / `LANG` / `LC_CTYPE` with `en_US.UTF-8` fallback.
pub fn detect_initial_locale() -> Vec<String> {
    let lc_all = std::env::var("LC_ALL").ok();
    let lang = std::env::var("LANG").ok();
    let lc_ctype = std::env::var("LC_CTYPE").ok();
    initial_locale_from_env(lc_all.as_deref(), lang.as_deref(), lc_ctype.as_deref())
}

fn is_valid_iana_timezone(tz: &str) -> bool {
    let s = tz.trim();
    if s.is_empty() || s.starts_with('/') || s.ends_with('/') || s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
}

/// Extract an IANA timezone name from a `/etc/localtime` symlink target path
/// (e.g. `/var/db/timezone/zoneinfo/Europe/Berlin` -> `"Europe/Berlin"`).
pub fn parse_timezone_from_localtime_target(target: &Path) -> Option<String> {
    let raw = target.to_str()?;
    for marker in ["zoneinfo.default/", "zoneinfo/"] {
        if let Some(pos) = raw.rfind(marker) {
            let candidate = raw[pos + marker.len()..].trim_matches('/');
            if is_valid_iana_timezone(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

/// Detect the host IANA timezone from `TZ` or `/etc/localtime`, falling back to `"UTC"`.
pub fn detect_host_timezone() -> String {
    if let Ok(raw_tz) = std::env::var("TZ") {
        let stripped = raw_tz.trim().strip_prefix(':').unwrap_or(raw_tz.trim());
        if let Some(parsed) = parse_timezone_from_localtime_target(Path::new(stripped)) {
            return parsed;
        }
        if is_valid_iana_timezone(stripped) {
            return stripped.to_string();
        }
    }
    if let Ok(link) = std::fs::read_link("/etc/localtime")
        && let Some(tz) = parse_timezone_from_localtime_target(&link)
    {
        return tz;
    }
    "UTC".to_string()
}

fn should_skip_zoneinfo_entry(name: &str, is_dir: bool) -> bool {
    if name.is_empty() || name.starts_with('.') || name.starts_with('+') {
        return true;
    }
    if is_dir {
        return matches!(name, "posix" | "right");
    }
    if matches!(
        name,
        "posixrules"
            | "localtime"
            | "leapseconds"
            | "leap-seconds.list"
            | "tzdata.zi"
            | "zone.tab"
            | "zone1970.tab"
            | "iso3166.tab"
            | "SECURITY"
            | "Factory"
    ) {
        return true;
    }
    name.ends_with(".tab") || name.ends_with(".list") || name.ends_with(".zi")
}

fn collect_timezones_recursive(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        let is_dir = meta.is_dir();
        if should_skip_zoneinfo_entry(&name, is_dir) {
            continue;
        }
        if is_dir {
            collect_timezones_recursive(root, &path, depth + 1, out);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(root)
            && let Some(rel_str) = rel.to_str()
            && is_valid_iana_timezone(rel_str)
        {
            out.insert(rel_str.to_string());
        }
    }
}

/// Enumerate valid IANA timezone names from a `zoneinfo` root directory.
pub fn enumerate_timezones_in_dir(root: &Path) -> Vec<String> {
    let mut out = BTreeSet::new();
    collect_timezones_recursive(root, root, 0, &mut out);
    out.into_iter().collect()
}

fn current_time_usec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// --------------------------------------------------- Shared D-Bus helpers ---

fn method_return(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    signature: Option<&str>,
    body: Vec<u8>,
) -> DbusMessage {
    DbusMessage {
        endian: DbusEndian::Little,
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
        signature: signature.map(str::to_string),
        body,
    }
}

fn error_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    error_name: &str,
    message: &str,
) -> DbusMessage {
    let mut w = DbusWriter::new_le();
    w.put_str(message);
    DbusMessage {
        endian: DbusEndian::Little,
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
        body: w.finish(),
    }
}

fn props_changed_signal<F>(
    serial: u32,
    path: &str,
    iface: &str,
    write_changed: F,
) -> DbusMessage
where
    F: FnOnce(&mut DbusWriter),
{
    let mut w = DbusWriter::new_le();
    w.put_str(iface);
    w.put_array(8, write_changed);
    w.put_array(4, |_| {});
    DbusMessage {
        endian: DbusEndian::Little,
        msg_type: MSG_TYPE_SIGNAL,
        flags: 0,
        serial,
        path: Some(path.to_string()),
        interface: Some(DBUS_PROPS_IFACE.to_string()),
        member: Some("PropertiesChanged".to_string()),
        error_name: None,
        reply_serial: None,
        destination: None,
        sender: None,
        signature: Some("sa{sv}as".to_string()),
        body: w.finish(),
    }
}

// ------------------------------------------------- org.freedesktop.locale1 ---

/// Pure-Rust `org.freedesktop.locale1` D-Bus service (0% idle CPU).
pub struct Locale1Service {
    locale: Vec<String>,
    x11_layout: String,
    x11_model: String,
    x11_variant: String,
    x11_options: String,
    vconsole_keymap: String,
    vconsole_keymap_toggle: String,
    next_serial: u32,
}

impl Default for Locale1Service {
    fn default() -> Self {
        Self::new()
    }
}

impl Locale1Service {
    pub fn new() -> Self {
        Self {
            locale: detect_initial_locale(),
            x11_layout: "us".to_string(),
            x11_model: "pc105".to_string(),
            x11_variant: String::new(),
            x11_options: String::new(),
            vconsole_keymap: "us".to_string(),
            vconsole_keymap_toggle: String::new(),
            next_serial: 1,
        }
    }

    pub fn with_locale(locale: Vec<String>) -> Self {
        Self {
            locale,
            ..Self::new()
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn put_prop(&self, w: &mut DbusWriter, prop: &str) -> bool {
        match prop {
            "Locale" => {
                w.put_variant_str_array(&self.locale);
                true
            }
            "X11Layout" => {
                w.put_variant_str(&self.x11_layout);
                true
            }
            "X11Model" => {
                w.put_variant_str(&self.x11_model);
                true
            }
            "X11Variant" => {
                w.put_variant_str(&self.x11_variant);
                true
            }
            "X11Options" => {
                w.put_variant_str(&self.x11_options);
                true
            }
            "VConsoleKeymap" => {
                w.put_variant_str(&self.vconsole_keymap);
                true
            }
            "VConsoleKeymapToggle" => {
                w.put_variant_str(&self.vconsole_keymap_toggle);
                true
            }
            _ => false,
        }
    }

    /// Process a raw D-Bus wire frame and return encoded reply + signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        Ok(self
            .handle_message(&msg)?
            .into_iter()
            .map(|m| m.encode())
            .collect())
    }

    /// Dispatch a decoded D-Bus message against `org.freedesktop.locale1`.
    pub fn handle_message(&mut self, msg: &DbusMessage) -> io::Result<Vec<DbusMessage>> {
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Ok(Vec::new());
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");
        let serial = self.alloc_serial();
        let dest = msg.sender.as_deref();

        match (iface, member) {
            (DBUS_PEER_IFACE, "Ping") => {
                Ok(vec![method_return(serial, msg.serial, dest, None, Vec::new())])
            }
            (DBUS_PEER_IFACE, "GetMachineId") => {
                let mut w = DbusWriter::new_le();
                w.put_str(MACHINE_ID_STUB);
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("s"),
                    w.finish(),
                )])
            }
            (DBUS_INTROSPECT_IFACE, "Introspect") => {
                let xml = match path {
                    LOCALE1_PATH => LOCALE1_INTROSPECT_XML,
                    "/" => "<node><node name=\"org\"/></node>\n",
                    "/org" => "<node><node name=\"freedesktop\"/></node>\n",
                    "/org/freedesktop" => "<node><node name=\"locale1\"/></node>\n",
                    _ => "<node/>\n",
                };
                let mut w = DbusWriter::new_le();
                w.put_str(xml);
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("s"),
                    w.finish(),
                )])
            }
            (DBUS_PROPS_IFACE, "Get") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let prop_name = r.get_str()?;
                let mut w = DbusWriter::new_le();
                let found = path == LOCALE1_PATH
                    && matches!(prop_iface.as_str(), LOCALE1_IFACE | "")
                    && self.put_prop(&mut w, &prop_name);
                if found {
                    Ok(vec![method_return(
                        serial,
                        msg.serial,
                        dest,
                        Some("v"),
                        w.finish(),
                    )])
                } else {
                    Ok(vec![error_reply(
                        serial,
                        msg.serial,
                        dest,
                        ERR_UNKNOWN_PROPERTY,
                        &format!("unknown property {prop_iface}.{prop_name} on {path}"),
                    )])
                }
            }
            (DBUS_PROPS_IFACE, "GetAll") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    if path == LOCALE1_PATH && matches!(prop_iface.as_str(), LOCALE1_IFACE | "") {
                        for key in [
                            "Locale",
                            "X11Layout",
                            "X11Model",
                            "X11Variant",
                            "X11Options",
                            "VConsoleKeymap",
                            "VConsoleKeymapToggle",
                        ] {
                            w.put_dict_entry_sv(key, |w| {
                                let _ = self.put_prop(w, key);
                            });
                        }
                    }
                });
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("a{sv}"),
                    w.finish(),
                )])
            }
            (DBUS_PROPS_IFACE, "Set") => Ok(vec![error_reply(
                serial,
                msg.serial,
                dest,
                ERR_PROPERTY_READ_ONLY,
                "org.freedesktop.locale1 properties are read-only; use SetLocale/SetX11Keyboard/SetVConsoleKeyboard",
            )]),
            (LOCALE1_IFACE | "", "SetLocale") if path == LOCALE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let locales = r.read_array(4, |r| r.get_str())?;
                let _interactive = r.get_bool()?;
                self.locale = locales;
                let sig_serial = self.alloc_serial();
                let locale_snapshot = self.locale.clone();
                let sig = props_changed_signal(sig_serial, LOCALE1_PATH, LOCALE1_IFACE, |w| {
                    w.put_dict_entry_sv("Locale", |w| {
                        w.put_variant_str_array(&locale_snapshot);
                    });
                });
                Ok(vec![
                    method_return(serial, msg.serial, dest, None, Vec::new()),
                    sig,
                ])
            }
            (LOCALE1_IFACE | "", "SetVConsoleKeyboard") if path == LOCALE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let keymap = r.get_str()?;
                let keymap_toggle = r.get_str()?;
                let _convert = r.get_bool()?;
                let _interactive = r.get_bool()?;
                self.vconsole_keymap = keymap;
                self.vconsole_keymap_toggle = keymap_toggle;
                let sig_serial = self.alloc_serial();
                let km = self.vconsole_keymap.clone();
                let kmt = self.vconsole_keymap_toggle.clone();
                let sig = props_changed_signal(sig_serial, LOCALE1_PATH, LOCALE1_IFACE, |w| {
                    w.put_dict_entry_sv("VConsoleKeymap", |w| w.put_variant_str(&km));
                    w.put_dict_entry_sv("VConsoleKeymapToggle", |w| w.put_variant_str(&kmt));
                });
                Ok(vec![
                    method_return(serial, msg.serial, dest, None, Vec::new()),
                    sig,
                ])
            }
            (LOCALE1_IFACE | "", "SetX11Keyboard") if path == LOCALE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let layout = r.get_str()?;
                let model = r.get_str()?;
                let variant = r.get_str()?;
                let options = r.get_str()?;
                let _convert = r.get_bool()?;
                let _interactive = r.get_bool()?;
                self.x11_layout = layout;
                self.x11_model = model;
                self.x11_variant = variant;
                self.x11_options = options;
                let sig_serial = self.alloc_serial();
                let layout_s = self.x11_layout.clone();
                let model_s = self.x11_model.clone();
                let variant_s = self.x11_variant.clone();
                let options_s = self.x11_options.clone();
                let sig = props_changed_signal(sig_serial, LOCALE1_PATH, LOCALE1_IFACE, |w| {
                    w.put_dict_entry_sv("X11Layout", |w| w.put_variant_str(&layout_s));
                    w.put_dict_entry_sv("X11Model", |w| w.put_variant_str(&model_s));
                    w.put_dict_entry_sv("X11Variant", |w| w.put_variant_str(&variant_s));
                    w.put_dict_entry_sv("X11Options", |w| w.put_variant_str(&options_s));
                });
                Ok(vec![
                    method_return(serial, msg.serial, dest, None, Vec::new()),
                    sig,
                ])
            }
            _ => Ok(vec![error_reply(
                serial,
                msg.serial,
                dest,
                ERR_UNKNOWN_METHOD,
                &format!("unknown method {iface}.{member} on {path}"),
            )]),
        }
    }
}

// ----------------------------------------------- org.freedesktop.timedate1 ---

/// Pure-Rust `org.freedesktop.timedate1` D-Bus service (0% idle CPU).
pub struct Timedate1Service {
    timezone: String,
    local_rtc: bool,
    can_ntp: bool,
    ntp: bool,
    ntp_synchronized: bool,
    zoneinfo_dirs: Vec<PathBuf>,
    next_serial: u32,
}

impl Default for Timedate1Service {
    fn default() -> Self {
        Self::new()
    }
}

impl Timedate1Service {
    pub fn new() -> Self {
        let mut zoneinfo_dirs = Vec::new();
        if let Ok(tzdir) = std::env::var("TZDIR")
            && !tzdir.trim().is_empty()
        {
            zoneinfo_dirs.push(PathBuf::from(tzdir));
        }
        zoneinfo_dirs.push(PathBuf::from("/usr/share/zoneinfo"));
        zoneinfo_dirs.push(PathBuf::from("/var/db/timezone/zoneinfo"));
        Self {
            timezone: detect_host_timezone(),
            local_rtc: false,
            can_ntp: true,
            ntp: true,
            ntp_synchronized: true,
            zoneinfo_dirs,
            next_serial: 1,
        }
    }

    pub fn with_timezone_and_zoneinfo(timezone: impl Into<String>, zoneinfo_dirs: Vec<PathBuf>) -> Self {
        Self {
            timezone: timezone.into(),
            local_rtc: false,
            can_ntp: true,
            ntp: true,
            ntp_synchronized: true,
            zoneinfo_dirs,
            next_serial: 1,
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn list_timezones(&self) -> Vec<String> {
        for dir in &self.zoneinfo_dirs {
            let zones = enumerate_timezones_in_dir(dir);
            if !zones.is_empty() {
                return zones;
            }
        }
        let mut fallback = BTreeSet::new();
        fallback.insert("UTC".to_string());
        if is_valid_iana_timezone(&self.timezone) {
            fallback.insert(self.timezone.clone());
        }
        fallback.into_iter().collect()
    }

    fn put_prop(&self, w: &mut DbusWriter, prop: &str, now_usec: u64) -> bool {
        match prop {
            "Timezone" => {
                w.put_variant_str(&self.timezone);
                true
            }
            "LocalRTC" => {
                w.put_variant_bool(self.local_rtc);
                true
            }
            "CanNTP" => {
                w.put_variant_bool(self.can_ntp);
                true
            }
            "NTP" => {
                w.put_variant_bool(self.ntp);
                true
            }
            "NTPSynchronized" => {
                w.put_variant_bool(self.ntp_synchronized);
                true
            }
            "TimeUSec" | "RTCTimeUSec" => {
                w.put_variant_u64(now_usec);
                true
            }
            _ => false,
        }
    }

    /// Process a raw D-Bus wire frame and return encoded reply + signal frames.
    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        Ok(self
            .handle_message(&msg)?
            .into_iter()
            .map(|m| m.encode())
            .collect())
    }

    /// Dispatch a decoded D-Bus message against `org.freedesktop.timedate1`.
    pub fn handle_message(&mut self, msg: &DbusMessage) -> io::Result<Vec<DbusMessage>> {
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Ok(Vec::new());
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");
        let serial = self.alloc_serial();
        let dest = msg.sender.as_deref();

        match (iface, member) {
            (DBUS_PEER_IFACE, "Ping") => {
                Ok(vec![method_return(serial, msg.serial, dest, None, Vec::new())])
            }
            (DBUS_PEER_IFACE, "GetMachineId") => {
                let mut w = DbusWriter::new_le();
                w.put_str(MACHINE_ID_STUB);
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("s"),
                    w.finish(),
                )])
            }
            (DBUS_INTROSPECT_IFACE, "Introspect") => {
                let xml = match path {
                    TIMEDATE1_PATH => TIMEDATE1_INTROSPECT_XML,
                    "/" => "<node><node name=\"org\"/></node>\n",
                    "/org" => "<node><node name=\"freedesktop\"/></node>\n",
                    "/org/freedesktop" => "<node><node name=\"timedate1\"/></node>\n",
                    _ => "<node/>\n",
                };
                let mut w = DbusWriter::new_le();
                w.put_str(xml);
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("s"),
                    w.finish(),
                )])
            }
            (DBUS_PROPS_IFACE, "Get") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let prop_name = r.get_str()?;
                let now_usec = current_time_usec();
                let mut w = DbusWriter::new_le();
                let found = path == TIMEDATE1_PATH
                    && matches!(prop_iface.as_str(), TIMEDATE1_IFACE | "")
                    && self.put_prop(&mut w, &prop_name, now_usec);
                if found {
                    Ok(vec![method_return(
                        serial,
                        msg.serial,
                        dest,
                        Some("v"),
                        w.finish(),
                    )])
                } else {
                    Ok(vec![error_reply(
                        serial,
                        msg.serial,
                        dest,
                        ERR_UNKNOWN_PROPERTY,
                        &format!("unknown property {prop_iface}.{prop_name} on {path}"),
                    )])
                }
            }
            (DBUS_PROPS_IFACE, "GetAll") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let now_usec = current_time_usec();
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    if path == TIMEDATE1_PATH && matches!(prop_iface.as_str(), TIMEDATE1_IFACE | "")
                    {
                        for key in [
                            "Timezone",
                            "LocalRTC",
                            "CanNTP",
                            "NTP",
                            "NTPSynchronized",
                            "TimeUSec",
                            "RTCTimeUSec",
                        ] {
                            w.put_dict_entry_sv(key, |w| {
                                let _ = self.put_prop(w, key, now_usec);
                            });
                        }
                    }
                });
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("a{sv}"),
                    w.finish(),
                )])
            }
            (DBUS_PROPS_IFACE, "Set") => Ok(vec![error_reply(
                serial,
                msg.serial,
                dest,
                ERR_PROPERTY_READ_ONLY,
                "org.freedesktop.timedate1 properties are read-only; use SetTime/SetTimezone/SetLocalRTC/SetNTP",
            )]),
            (TIMEDATE1_IFACE | "", "SetTime") if path == TIMEDATE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let _usec_utc = r.get_u64()? as i64;
                let _relative = r.get_bool()?;
                let _interactive = r.get_bool()?;
                Ok(vec![method_return(serial, msg.serial, dest, None, Vec::new())])
            }
            (TIMEDATE1_IFACE | "", "SetTimezone") if path == TIMEDATE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let tz = r.get_str()?;
                let _interactive = r.get_bool()?;
                if !is_valid_iana_timezone(&tz) {
                    return Ok(vec![error_reply(
                        serial,
                        msg.serial,
                        dest,
                        ERR_INVALID_ARGS,
                        &format!("invalid timezone '{tz}'"),
                    )]);
                }
                self.timezone = tz;
                let sig_serial = self.alloc_serial();
                let tz_snap = self.timezone.clone();
                let sig = props_changed_signal(sig_serial, TIMEDATE1_PATH, TIMEDATE1_IFACE, |w| {
                    w.put_dict_entry_sv("Timezone", |w| w.put_variant_str(&tz_snap));
                });
                Ok(vec![
                    method_return(serial, msg.serial, dest, None, Vec::new()),
                    sig,
                ])
            }
            (TIMEDATE1_IFACE | "", "SetLocalRTC") if path == TIMEDATE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let local_rtc = r.get_bool()?;
                let _fix_system = r.get_bool()?;
                let _interactive = r.get_bool()?;
                self.local_rtc = local_rtc;
                let sig_serial = self.alloc_serial();
                let sig = props_changed_signal(sig_serial, TIMEDATE1_PATH, TIMEDATE1_IFACE, |w| {
                    w.put_dict_entry_sv("LocalRTC", |w| w.put_variant_bool(local_rtc));
                });
                Ok(vec![
                    method_return(serial, msg.serial, dest, None, Vec::new()),
                    sig,
                ])
            }
            (TIMEDATE1_IFACE | "", "SetNTP") if path == TIMEDATE1_PATH => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let use_ntp = r.get_bool()?;
                let _interactive = r.get_bool()?;
                self.ntp = use_ntp;
                self.ntp_synchronized = use_ntp;
                let sig_serial = self.alloc_serial();
                let sig = props_changed_signal(sig_serial, TIMEDATE1_PATH, TIMEDATE1_IFACE, |w| {
                    w.put_dict_entry_sv("NTP", |w| w.put_variant_bool(use_ntp));
                    w.put_dict_entry_sv("NTPSynchronized", |w| w.put_variant_bool(use_ntp));
                });
                Ok(vec![
                    method_return(serial, msg.serial, dest, None, Vec::new()),
                    sig,
                ])
            }
            (TIMEDATE1_IFACE | "", "ListTimezones") if path == TIMEDATE1_PATH => {
                let zones = self.list_timezones();
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    for z in &zones {
                        w.put_str(z);
                    }
                });
                Ok(vec![method_return(
                    serial,
                    msg.serial,
                    dest,
                    Some("as"),
                    w.finish(),
                )])
            }
            _ => Ok(vec![error_reply(
                serial,
                msg.serial,
                dest,
                ERR_UNKNOWN_METHOD,
                &format!("unknown method {iface}.{member} on {path}"),
            )]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw_wifi::DbusVal;
    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq, Eq)]
    enum TestVal {
        Bool(bool),
        Str(String),
        Strings(Vec<String>),
        U64(u64),
    }

    fn read_props_dict(msg: &DbusMessage) -> BTreeMap<String, TestVal> {
        // Parse a{sv} directly from the little-endian wire body to verify exact alignment and types.
        let b = &msg.body;
        let mut pos = 0usize;
        let read_u32 = |pos: &mut usize| -> u32 {
            *pos = (*pos + 3) & !3;
            let v = u32::from_le_bytes(b[*pos..*pos + 4].try_into().unwrap());
            *pos += 4;
            v
        };
        let read_u64 = |pos: &mut usize| -> u64 {
            *pos = (*pos + 7) & !7;
            let v = u64::from_le_bytes(b[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            v
        };
        let read_str = |pos: &mut usize| -> String {
            let len = read_u32(pos) as usize;
            let s = std::str::from_utf8(&b[*pos..*pos + len]).unwrap().to_string();
            *pos += len + 1;
            s
        };
        let read_sig = |pos: &mut usize| -> String {
            let len = b[*pos] as usize;
            *pos += 1;
            let s = std::str::from_utf8(&b[*pos..*pos + len]).unwrap().to_string();
            *pos += len + 1;
            s
        };

        let array_len = read_u32(&mut pos) as usize;
        pos = (pos + 7) & !7;
        let end = pos + array_len;
        let mut map = BTreeMap::new();
        while pos < end {
            pos = (pos + 7) & !7;
            let key = read_str(&mut pos);
            let sig = read_sig(&mut pos);
            let val = match sig.as_str() {
                "b" => TestVal::Bool(read_u32(&mut pos) != 0),
                "s" => TestVal::Str(read_str(&mut pos)),
                "t" => TestVal::U64(read_u64(&mut pos)),
                "as" => {
                    let sub_len = read_u32(&mut pos) as usize;
                    pos = (pos + 3) & !3;
                    let sub_end = pos + sub_len;
                    let mut items = Vec::new();
                    while pos < sub_end {
                        items.push(read_str(&mut pos));
                    }
                    TestVal::Strings(items)
                }
                other => panic!("unexpected variant signature {other}"),
            };
            map.insert(key, val);
        }
        map
    }

    #[test]
    fn locale_env_detection_and_fallbacks() {
        assert_eq!(
            initial_locale_from_env(Some("de_DE.UTF-8"), Some("en_US.UTF-8"), None),
            vec!["LANG=de_DE.UTF-8"]
        );
        assert_eq!(
            initial_locale_from_env(Some("C"), Some("en_GB"), None),
            vec!["LANG=en_GB.UTF-8"]
        );
        assert_eq!(
            initial_locale_from_env(None, Some("POSIX"), Some("fr_FR.UTF-8")),
            vec!["LANG=fr_FR.UTF-8"]
        );
        assert_eq!(
            initial_locale_from_env(None, None, None),
            vec!["LANG=en_US.UTF-8"]
        );
    }

    #[test]
    fn parse_localtime_symlink_targets() {
        assert_eq!(
            parse_timezone_from_localtime_target(Path::new(
                "/var/db/timezone/zoneinfo/Europe/Berlin"
            )),
            Some("Europe/Berlin".to_string())
        );
        assert_eq!(
            parse_timezone_from_localtime_target(Path::new(
                "/usr/share/zoneinfo/America/Argentina/Buenos_Aires"
            )),
            Some("America/Argentina/Buenos_Aires".to_string())
        );
        assert_eq!(
            parse_timezone_from_localtime_target(Path::new(
                "../usr/share/zoneinfo/UTC"
            )),
            Some("UTC".to_string())
        );
        assert_eq!(
            parse_timezone_from_localtime_target(Path::new(
                "/usr/share/zoneinfo.default/Asia/Tokyo"
            )),
            Some("Asia/Tokyo".to_string())
        );
        assert_eq!(
            parse_timezone_from_localtime_target(Path::new("/etc/localtime")),
            None
        );
        assert_eq!(
            parse_timezone_from_localtime_target(Path::new("/usr/share/zoneinfo/../etc/passwd")),
            None
        );
    }

    #[test]
    fn locale1_properties_methods_and_introspection() {
        let mut svc = Locale1Service::with_locale(vec!["LANG=en_US.UTF-8".to_string()]);

        // Introspect at object path and parent paths.
        for (path, expected) in [
            ("/", "org"),
            ("/org", "freedesktop"),
            ("/org/freedesktop", "locale1"),
            (LOCALE1_PATH, "org.freedesktop.locale1"),
        ] {
            let req = DbusMessage::method_call(
                1,
                path,
                DBUS_INTROSPECT_IFACE,
                "Introspect",
                None,
                vec![],
            );
            let out = svc.handle_message(&req).unwrap();
            assert_eq!(out[0].msg_type, MSG_TYPE_METHOD_RETURN);
            let xml = DbusReader::new(&out[0].body, out[0].endian)
                .get_str()
                .unwrap();
            assert!(xml.contains(expected), "path={path} xml={xml}");
        }

        // GetAll returns all 7 standard properties.
        let mut ga_w = DbusWriter::new_le();
        ga_w.put_str(LOCALE1_IFACE);
        let ga_req = DbusMessage::method_call(
            2,
            LOCALE1_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            ga_w.finish(),
        );
        let ga_out = svc.handle_message(&ga_req).unwrap();
        let props = read_props_dict(&ga_out[0]);
        assert_eq!(
            props.get("Locale"),
            Some(&TestVal::Strings(vec!["LANG=en_US.UTF-8".to_string()]))
        );
        assert_eq!(props.get("X11Layout"), Some(&TestVal::Str("us".to_string())));
        assert_eq!(
            props.get("X11Model"),
            Some(&TestVal::Str("pc105".to_string()))
        );
        assert_eq!(props.get("X11Variant"), Some(&TestVal::Str(String::new())));
        assert_eq!(props.get("X11Options"), Some(&TestVal::Str(String::new())));
        assert_eq!(
            props.get("VConsoleKeymap"),
            Some(&TestVal::Str("us".to_string()))
        );
        assert_eq!(
            props.get("VConsoleKeymapToggle"),
            Some(&TestVal::Str(String::new()))
        );

        // Properties.Set returns PropertyReadOnly.
        let mut set_w = DbusWriter::new_le();
        set_w.put_str(LOCALE1_IFACE);
        set_w.put_str("X11Layout");
        set_w.put_variant_str("de");
        let set_req = DbusMessage::method_call(
            3,
            LOCALE1_PATH,
            DBUS_PROPS_IFACE,
            "Set",
            Some("ssv"),
            set_w.finish(),
        );
        let set_out = svc.handle_message(&set_req).unwrap();
        assert_eq!(set_out[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            set_out[0].error_name.as_deref(),
            Some(ERR_PROPERTY_READ_ONLY)
        );

        // SetLocale updates Locale and emits PropertiesChanged.
        let mut sl_w = DbusWriter::new_le();
        sl_w.put_array(4, |w| {
            w.put_str("LANG=de_DE.UTF-8");
        });
        sl_w.put_bool(false);
        let sl_req = DbusMessage::method_call(
            4,
            LOCALE1_PATH,
            LOCALE1_IFACE,
            "SetLocale",
            Some("asb"),
            sl_w.finish(),
        );
        let sl_out = svc.handle_message(&sl_req).unwrap();
        assert_eq!(sl_out.len(), 2);
        assert_eq!(sl_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(sl_out[1].msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(sl_out[1].member.as_deref(), Some("PropertiesChanged"));

        // SetX11Keyboard updates X11* properties and emits PropertiesChanged.
        let mut sx_w = DbusWriter::new_le();
        sx_w.put_str("de");
        sx_w.put_str("pc105");
        sx_w.put_str("nodeadkeys");
        sx_w.put_str("ctrl:nocaps");
        sx_w.put_bool(true);
        sx_w.put_bool(false);
        let sx_req = DbusMessage::method_call(
            5,
            LOCALE1_PATH,
            LOCALE1_IFACE,
            "SetX11Keyboard",
            Some("ssssbb"),
            sx_w.finish(),
        );
        let sx_out = svc.handle_message(&sx_req).unwrap();
        assert_eq!(sx_out.len(), 2);
        assert_eq!(sx_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(sx_out[1].member.as_deref(), Some("PropertiesChanged"));

        // SetVConsoleKeyboard updates VConsoleKeymap* and emits PropertiesChanged.
        let mut sv_w = DbusWriter::new_le();
        sv_w.put_str("de-latin1");
        sv_w.put_str("us");
        sv_w.put_bool(false);
        sv_w.put_bool(false);
        let sv_req = DbusMessage::method_call(
            6,
            LOCALE1_PATH,
            LOCALE1_IFACE,
            "SetVConsoleKeyboard",
            Some("ssbb"),
            sv_w.finish(),
        );
        let sv_out = svc.handle_message(&sv_req).unwrap();
        assert_eq!(sv_out.len(), 2);
        assert_eq!(sv_out[0].msg_type, MSG_TYPE_METHOD_RETURN);

        // Verify updated properties via Properties.Get.
        let mut get_w = DbusWriter::new_le();
        get_w.put_str(LOCALE1_IFACE);
        get_w.put_str("X11Layout");
        let get_req = DbusMessage::method_call(
            7,
            LOCALE1_PATH,
            DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            get_w.finish(),
        );
        let get_out = svc.handle_message(&get_req).unwrap();
        let val = DbusReader::new(&get_out[0].body, get_out[0].endian)
            .get_variant()
            .unwrap();
        assert_eq!(val, DbusVal::Str("de".to_string()));
    }

    #[test]
    fn timedate1_properties_methods_and_zoneinfo_listing() {
        let tmp = std::env::temp_dir().join(format!(
            "wc-timedate1-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(tmp.join("Europe"));
        let _ = std::fs::create_dir_all(tmp.join("America/Argentina"));
        let _ = std::fs::create_dir_all(tmp.join("posix/Europe"));
        let _ = std::fs::write(tmp.join("UTC"), b"TZif2");
        let _ = std::fs::write(tmp.join("Europe/Berlin"), b"TZif2");
        let _ = std::fs::write(tmp.join("America/Argentina/Buenos_Aires"), b"TZif2");
        let _ = std::fs::write(tmp.join("posix/Europe/Berlin"), b"TZif2");
        let _ = std::fs::write(tmp.join("zone.tab"), b"DE");

        let mut svc =
            Timedate1Service::with_timezone_and_zoneinfo("Europe/Berlin", vec![tmp.clone()]);

        // Introspect + GetAll.
        let intro_req = DbusMessage::method_call(
            1,
            TIMEDATE1_PATH,
            DBUS_INTROSPECT_IFACE,
            "Introspect",
            None,
            vec![],
        );
        let intro_out = svc.handle_message(&intro_req).unwrap();
        let xml = DbusReader::new(&intro_out[0].body, intro_out[0].endian)
            .get_str()
            .unwrap();
        assert!(xml.contains("org.freedesktop.timedate1"));
        assert!(xml.contains("ListTimezones"));

        let mut ga_w = DbusWriter::new_le();
        ga_w.put_str(TIMEDATE1_IFACE);
        let ga_req = DbusMessage::method_call(
            2,
            TIMEDATE1_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            ga_w.finish(),
        );
        let ga_out = svc.handle_message(&ga_req).unwrap();
        let props = read_props_dict(&ga_out[0]);
        assert_eq!(
            props.get("Timezone"),
            Some(&TestVal::Str("Europe/Berlin".to_string()))
        );
        assert_eq!(props.get("LocalRTC"), Some(&TestVal::Bool(false)));
        assert_eq!(props.get("CanNTP"), Some(&TestVal::Bool(true)));
        assert_eq!(props.get("NTP"), Some(&TestVal::Bool(true)));
        assert_eq!(props.get("NTPSynchronized"), Some(&TestVal::Bool(true)));
        match (props.get("TimeUSec"), props.get("RTCTimeUSec")) {
            (Some(TestVal::U64(t1)), Some(TestVal::U64(t2))) => {
                assert!(*t1 > 1_700_000_000_000_000);
                assert_eq!(t1, t2);
            }
            other => panic!("expected matching u64 timestamps, got {other:?}"),
        }

        // ListTimezones enumerates valid IANA entries and skips posix/ and zone.tab.
        let lt_req = DbusMessage::method_call(
            3,
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "ListTimezones",
            None,
            vec![],
        );
        let lt_out = svc.handle_message(&lt_req).unwrap();
        assert_eq!(lt_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        let mut r = DbusReader::new(&lt_out[0].body, lt_out[0].endian);
        let zones = r.read_array(4, |r| r.get_str()).unwrap();
        assert_eq!(
            zones,
            vec![
                "America/Argentina/Buenos_Aires".to_string(),
                "Europe/Berlin".to_string(),
                "UTC".to_string(),
            ]
        );

        // SetTimezone updates Timezone & emits PropertiesChanged; invalid timezone rejected.
        let mut bad_tz_w = DbusWriter::new_le();
        bad_tz_w.put_str("../etc/passwd");
        bad_tz_w.put_bool(false);
        let bad_tz_req = DbusMessage::method_call(
            4,
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "SetTimezone",
            Some("sb"),
            bad_tz_w.finish(),
        );
        let bad_tz_out = svc.handle_message(&bad_tz_req).unwrap();
        assert_eq!(bad_tz_out[0].msg_type, MSG_TYPE_ERROR);
        assert_eq!(bad_tz_out[0].error_name.as_deref(), Some(ERR_INVALID_ARGS));

        let mut tz_w = DbusWriter::new_le();
        tz_w.put_str("America/New_York");
        tz_w.put_bool(false);
        let tz_req = DbusMessage::method_call(
            5,
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "SetTimezone",
            Some("sb"),
            tz_w.finish(),
        );
        let tz_out = svc.handle_message(&tz_req).unwrap();
        assert_eq!(tz_out.len(), 2);
        assert_eq!(tz_out[0].msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(tz_out[1].member.as_deref(), Some("PropertiesChanged"));

        // SetNTP, SetLocalRTC, SetTime succeed cleanly.
        let mut ntp_w = DbusWriter::new_le();
        ntp_w.put_bool(false);
        ntp_w.put_bool(false);
        let ntp_req = DbusMessage::method_call(
            6,
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "SetNTP",
            Some("bb"),
            ntp_w.finish(),
        );
        let ntp_out = svc.handle_message(&ntp_req).unwrap();
        assert_eq!(ntp_out.len(), 2);
        assert_eq!(ntp_out[0].msg_type, MSG_TYPE_METHOD_RETURN);

        let mut rtc_w = DbusWriter::new_le();
        rtc_w.put_bool(true);
        rtc_w.put_bool(false);
        rtc_w.put_bool(false);
        let rtc_req = DbusMessage::method_call(
            7,
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "SetLocalRTC",
            Some("bbb"),
            rtc_w.finish(),
        );
        let rtc_out = svc.handle_message(&rtc_req).unwrap();
        assert_eq!(rtc_out.len(), 2);
        assert_eq!(rtc_out[0].msg_type, MSG_TYPE_METHOD_RETURN);

        let mut st_w = DbusWriter::new_le();
        st_w.put_i64(0);
        st_w.put_bool(true);
        st_w.put_bool(false);
        let st_req = DbusMessage::method_call(
            8,
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "SetTime",
            Some("xbb"),
            st_w.finish(),
        );
        let st_out = svc.handle_message(&st_req).unwrap();
        assert_eq!(st_out.len(), 1);
        assert_eq!(st_out[0].msg_type, MSG_TYPE_METHOD_RETURN);

        // Verify updated properties via GetAll.
        let mut ga2_w = DbusWriter::new_le();
        ga2_w.put_str(TIMEDATE1_IFACE);
        let ga2_req = DbusMessage::method_call(
            9,
            TIMEDATE1_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            ga2_w.finish(),
        );
        let props2 = read_props_dict(&svc.handle_message(&ga2_req).unwrap()[0]);
        assert_eq!(
            props2.get("Timezone"),
            Some(&TestVal::Str("America/New_York".to_string()))
        );
        assert_eq!(props2.get("LocalRTC"), Some(&TestVal::Bool(true)));
        assert_eq!(props2.get("NTP"), Some(&TestVal::Bool(false)));
        assert_eq!(props2.get("NTPSynchronized"), Some(&TestVal::Bool(false)));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
